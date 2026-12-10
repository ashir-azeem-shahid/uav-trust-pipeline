"""
tools/live_eval.py
==================
The thesis results from the LIVE pipeline: score what the pipeline decided
while every recorded flight streamed through Kafka with no attack named,
and check that the S3 archive it wrote holds everything.

Input is the archive that `sink.py --events` wrote while it consumed the
uav.telemetry topic (one session per flight, live-flight-1 ...). Nothing is
re-run here: this script only reads what the live run stored, through the
same functions the session report uses (tools/session_report.py), so the
report and the results can never disagree.

Ground truth: since 2026-12-09 the topic carries none. It comes from a
separate labels file (--labels labels/recorded.json, written by
tools/make_labels.py from the simulator's Attack_Type / Attack_Target
columns and the producer's join time). Older archives with gt_* columns are
still read.

Which decision is scored: with --decisions, what the deployed processes
published: respond.py's actions on uav.action (final state, time of
isolation on the flight clock) and detect.py's rule verdicts on uav.verdict
(first alert, attack type). The archive's own copy of the pipeline
(sink.py --events) is scored too and kept per flight, with where the two
differ. Without --decisions only the archive copy is scored (as before).

What it measures, per flight and over all flights:

  detection    attacked drones that ended MALICIOUS (isolated), with the
               delay from attack onset to isolation (the 15 s override
               window included) and to the first alert
  type named   whether the attack type the rules named is the true one
  false alarm  honest drones isolated (false isolations), and honest drones
               left in MONITOR at the end
  drone level  2 x 3 table truth x final state, and precision / recall /
               F1 of "isolated" as the positive decision
  storage      objects and bytes under the archive, rows per session read
               back, rule alerts found again with their attack type, and
               the time to read one session versus the whole archive
               (partition pruning)

Intervals (as tools/confidence.py): Wilson score for shares [Wilson 1927;
Brown, Cai & DasGupta 2001]; exact Clopper-Pearson upper bound when zero
events were seen [Clopper & Pearson 1934]. Each flight is one recording, so
n is small and the intervals are wide; that is the honest statement.

Usage
-----
  python tools/live_eval.py --archive s3://<bucket>/uav-final/<run>/ --name live
  python tools/live_eval.py --archive out/ --name live --out results_live.json
  python tools/live_eval.py --archive out/ --labels labels/recorded.json --decisions
"""

from __future__ import annotations

import argparse
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import session_report as SR      # noqa: E402
from provenance import provenance   # noqa: E402
from confidence import cp_upper, wilson   # noqa: E402


def _norm(t) -> str:
    return "".join(ch for ch in str(t).lower() if ch.isalnum())


def _fs(archive: str):
    import fsspec
    if archive.startswith("s3://"):
        fs, p = fsspec.core.url_to_fs(archive)
        return fs, p.rstrip("/")
    return fsspec.filesystem("file"), str(Path(archive).resolve())


def score_flight(rep: dict) -> dict:
    att = set(rep["attacked"])
    final = rep["final"]
    tr = rep["truth"] or {}
    named = tr.get("types_named") or []
    honest = [d for d in final if d not in att]
    return {
        "session": rep["session"],
        "attack_type": rep["attack_type"],
        "onset_s": rep["onset"],
        "drones": rep["drones"],
        "records": rep["records"],
        "quarantined": rep["quarantined"],
        "attacked": sorted(att),
        "attacked_isolated": sorted(d for d in att if final.get(d) == "MALICIOUS"),
        "isolation_delay_s": tr.get("isolation_delay"),
        "first_alert_delay_s": tr.get("first_alert_delay"),
        "types_named": named,
        "type_named_correctly": any(_norm(t) == _norm(rep["attack_type"]) for t in named),
        "honest_isolated": sorted(d for d in honest if final.get(d) == "MALICIOUS"),
        "honest_monitor_at_end": sorted(d for d in honest if final.get(d) == "MONITOR"),
        "honest_drones": len(honest),
        "matrix": tr.get("matrix"),
        "dq_score": rep["dq"]["score"],
        "dq_band": rep["dq"]["band"],
    }


def read_decisions(archive: str, session: str):
    """The verdicts and actions sink.py --decisions archived for one flight,
    or None when the run did not record them."""
    import pandas as pd
    p = SR._join(archive, "_decisions", f"session={session}")
    if not SR._exists(p):
        return None
    return pd.read_parquet(p).sort_values("wall", kind="stable")


def score_responder(base: dict, rep: dict, dec) -> dict:
    """Score one flight from what respond.py published on uav.action (final
    state of each drone, time of isolation on the flight clock) and what
    detect.py published on uav.verdict (first rule alert, attack type
    named). This is the deployed system's decision, not a recomputation."""
    att = set(base["attacked"])
    onset = base["onset_s"] or 0
    act = dec[dec["topic"] == "uav.action"]
    ver = dec[dec["topic"] == "uav.verdict"]
    final = {}
    for r in act.itertuples():
        if r.state:
            final[r.drone] = r.state
    def first_t(df):
        ts = [t for t in df["t_flight"].dropna() if t >= onset]
        return round(min(ts) - onset, 1) if ts else None
    iso = act[(act["action"] == "ISOLATED") & act["drone"].isin(att)]
    pend = act[(act["action"] == "ISOLATE_PENDING") & act["drone"].isin(att)]
    rule = ver[(ver["stage"] == "rule") & ver["drone"].isin(att)]
    drones = set(rep["final"]) | set(final) | att
    honest = sorted(d for d in drones if d not in att)
    states = ("TRUSTWORTHY", "MONITOR", "MALICIOUS")
    matrix = {"attacked": dict.fromkeys(states, 0), "honest": dict.fromkeys(states, 0)}
    for d in drones:
        matrix["attacked" if d in att else "honest"][final.get(d, "TRUSTWORTHY")] += 1
    named = sorted({str(t) for t in rule["attack_type"].dropna()})
    by = sorted({"rule" if str(r).startswith("rule:") else "ML trust test (SPRT)"
                 for r in act[act["action"] == "ISOLATE_PENDING"]["reason"].fillna("")})
    out = dict(base)
    out.update({
        "scored_from": "responder (uav.action) and detector (uav.verdict) messages",
        "attacked_isolated": sorted(d for d in att if final.get(d) == "MALICIOUS"),
        "isolation_delay_s": first_t(iso),
        "decision_delay_s": first_t(pend),
        "first_alert_delay_s": first_t(rule),
        "types_named": named,
        "type_named_correctly": any(_norm(t) == _norm(base["attack_type"]) for t in named),
        "isolations_decided_by": by,
        "honest_isolated": sorted(d for d in honest if final.get(d) == "MALICIOUS"),
        "honest_monitor_at_end": sorted(d for d in honest if final.get(d) == "MONITOR"),
        "honest_drones": len(honest),
        "matrix": matrix,
        "verdicts": int(len(ver)), "actions": int(len(act)),
    })
    return out


def agreement(resp: dict, copy: dict) -> dict:
    """Where the deployed responder and the archive's own pipeline copy differ."""
    keys = ("attacked_isolated", "honest_isolated", "honest_monitor_at_end", "type_named_correctly")
    return {"same": all(resp[k] == copy[k] for k in keys),
            "differs_in": [k for k in keys if resp[k] != copy[k]],
            "isolation_delay_s": {"responder": resp["isolation_delay_s"],
                                  "archive_copy": copy["isolation_delay_s"]}}


def aggregate(flights: list[dict]) -> dict:
    n_att = sum(len(f["attacked"]) for f in flights)
    k_att = sum(len(f["attacked_isolated"]) for f in flights)
    n_hon = sum(f["honest_drones"] for f in flights)
    k_fi = sum(len(f["honest_isolated"]) for f in flights)
    k_mon = sum(len(f["honest_monitor_at_end"]) for f in flights)
    n_fl = len(flights)
    k_fl = sum(bool(f["attacked_isolated"]) for f in flights)
    k_type = sum(f["type_named_correctly"] for f in flights)
    tp, fn, fp = k_att, n_att - k_att, k_fi
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = (2 * prec * rec / (prec + rec)) if prec and rec else 0.0 if prec is not None else None
    delays = sorted(f["isolation_delay_s"] for f in flights if f["isolation_delay_s"] is not None)
    states = ("TRUSTWORTHY", "MONITOR", "MALICIOUS")
    matrix = {"attacked": dict.fromkeys(states, 0), "honest": dict.fromkeys(states, 0)}
    for f in flights:
        for row in ("attacked", "honest"):
            for s in states:
                matrix[row][s] += ((f["matrix"] or {}).get(row) or {}).get(s, 0)
    return {
        "flights": n_fl,
        "flights_attack_isolated": {"k": k_fl, "n": n_fl, "share": round(k_fl / n_fl, 4) if n_fl else None,
                                    "ci": wilson(k_fl, n_fl)},
        "attacked_drones_isolated": {"k": k_att, "n": n_att,
                                     "share": round(k_att / n_att, 4) if n_att else None,
                                     "ci": wilson(k_att, n_att)},
        "attack_type_named_correctly": {"k": k_type, "n": n_fl, "ci": wilson(k_type, n_fl)},
        "honest_drones_falsely_isolated": {
            "k": k_fi, "n": n_hon, "share": round(k_fi / n_hon, 4) if n_hon else None,
            "ci": wilson(k_fi, n_hon),
            "upper_95_if_zero": cp_upper(n_hon) if k_fi == 0 else None},
        "honest_drones_in_monitor_at_end": {"k": k_mon, "n": n_hon, "ci": wilson(k_mon, n_hon)},
        "drone_level": {"tp": tp, "fn": fn, "fp": fp, "tn": n_hon - fp,
                        "precision": None if prec is None else round(prec, 4),
                        "recall": None if rec is None else round(rec, 4),
                        "f1": None if f1 is None else round(f1, 4)},
        "isolation_delay_s": {"values": delays,
                              "median": delays[len(delays) // 2] if delays else None,
                              "max": delays[-1] if delays else None},
        "truth_x_final_state": matrix,
    }


def storage(archive: str, sessions: list[str]) -> dict:
    import pandas as pd
    fs, root = _fs(archive)
    files = [p for p in fs.find(root) if p.endswith(".parquet") or p.endswith(".json")]
    sizes = [fs.info(p)["size"] for p in files]
    per, alerts_ok, times = {}, True, []
    base = archive if archive.startswith("s3://") else root
    for s in sessions:
        t0 = time.perf_counter()
        df = SR._read_rows(SR._join(base, f"session={s}"))
        times.append(time.perf_counter() - t0)
        rule = df[df["verdict_stage"] == "rule"]
        per[s] = {"rows": int(len(df)), "rule_alerts": int(len(rule)),
                  "rule_alerts_with_type": int(rule["verdict_attack_type"].notna().sum())}
        alerts_ok &= per[s]["rule_alerts"] == per[s]["rule_alerts_with_type"]
    t_one, t_full = (times[0], sum(times)) if times else (None, None)
    return {"archive": archive, "objects": len(files), "bytes": int(sum(sizes)),
            "sessions": per,
            "rows_read_back": sum(v["rows"] for v in per.values()),
            "every_rule_alert_has_its_attack_type": bool(alerts_ok),
            "read_all_sessions_s": None if t_full is None else round(t_full, 3),
            "read_one_session_s": None if t_one is None else round(t_one, 3)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--archive", required=True, help="folder or s3:// prefix sink.py wrote to")
    ap.add_argument("--name", action="append", default=None,
                    help="session prefix of a live run (sink.py --name); repeatable. "
                         "Default: every session")
    ap.add_argument("--out", default=str(ROOT / "results_live.json"))
    ap.add_argument("--run-info", default=str(ROOT / "docs" / "aws_final" / "logs"),
                    help="folder with the <name>_run.json files tools/aws_final_run.sh writes "
                         "(fault, speed, responder actions of each live run)")
    ap.add_argument("--labels", default=None,
                    help="ground truth by flight number (labels/recorded.json, "
                         "tools/make_labels.py). Needed since the topic carries no labels")
    ap.add_argument("--decisions", action="store_true",
                    help="score from the responder's and detector's published "
                         "messages (sink.py --decisions); the archive copy is kept "
                         "alongside for comparison")
    args = ap.parse_args()
    labels = (json.loads(Path(args.labels).read_text())["flights"]
              if args.labels else {})

    sessions = SR.sessions_in(args.archive)
    if args.name:
        sessions = [s for s in sessions if any(s == n or s.startswith(n + "-flight-")
                                                 for n in args.name)]
    if not sessions:
        print(f"no sessions found in {args.archive}", file=sys.stderr)
        return 1

    runs: dict = {}
    for s in sessions:
        lab = labels.get(s.rsplit("-flight-", 1)[-1]) if "-flight-" in s else None
        rep = SR.analyse(SR.load(args.archive, s), lab)
        if not rep["has_gt"]:
            print(f"  {s}: no ground truth (archive or --labels), skipped", file=sys.stderr)
            continue
        prefix = s.split("-flight-")[0]
        copy = score_flight(rep)
        dec = read_decisions(args.archive, s) if args.decisions else None
        if dec is None:
            if args.decisions:
                print(f"  {s}: no _decisions archived, scored from the archive copy",
                      file=sys.stderr)
            copy["scored_from"] = "archive copy (sink.py --events pipeline, flight clock)"
            runs.setdefault(prefix, []).append(copy)
            continue
        f = score_responder(copy, rep, dec)
        f["archive_copy"] = {k: copy[k] for k in ("attacked_isolated", "isolation_delay_s",
                                                  "first_alert_delay_s", "types_named",
                                                  "type_named_correctly", "honest_isolated",
                                                  "honest_monitor_at_end", "matrix")}
        f["agreement"] = agreement(f, copy)
        runs.setdefault(prefix, []).append(f)

    def fnum(f):
        tail = f["session"].rsplit("-", 1)[-1]
        return int(tail) if tail.isdigit() else 0

    res = {"what": "live Kafka run: produce.py streamed every recorded flight with no attack "
                   "named and no ground truth on the topic; detect.py and respond.py "
                   "decided; sink.py archived the topic"
                   + (", the verdicts and the actions (--decisions). Scored from the "
                      "responder's published actions; the archive's own pipeline copy "
                      "(sink.py --events) is kept per flight as archive_copy"
                      if args.decisions else
                      " and ran its own copy of the pipeline (--events), which is scored"),
           "labels": args.labels and Path(args.labels).name,
           "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "note": "The forest and the SPRT were trained on the recorded sessions (CriticalNode "
                   "excluded, train_ml.py default), so for the other attack types this run shows "
                   "the deployed system working end to end, not generalisation to an unseen "
                   "attack type. Generalisation is measured with the attack type held out in "
                   "results_states.json and results_ml.json (cascade, unseen_attack_type).",
           "provenance": provenance(),
           "machine": {"python": platform.python_version(), "platform": platform.platform()},
           "method": {"shares": "Wilson score interval, 95%",
                      "zero_events": "Clopper-Pearson exact upper bound, 95%"},
           "runs": {}}
    try:
        from storage_check import _instance_type
        res["machine"]["ec2_instance_type"] = _instance_type()
    except Exception:
        pass

    for prefix, flights in sorted(runs.items()):
        flights.sort(key=fnum)
        man = (SR.load(args.archive, flights[0]["session"])["manifest"] or {})
        info_p = Path(args.run_info) / f"{prefix}_run.json"
        info = json.loads(info_p.read_text()) if info_p.exists() else {}
        res["runs"][prefix] = {"fault": info.get("fault") or (man.get("settings") or {}).get("fault"),
                               "producer_speed": info.get("speed"),
                               "responder_actions": info.get("responder_actions"),
                               "code": man.get("code"),
                               "flights": flights, "summary": aggregate(flights)}
    res["storage"] = storage(args.archive, sessions)
    Path(args.out).write_text(json.dumps(res, indent=2, default=str))

    for prefix, r in res["runs"].items():
        s = r["summary"]
        a, fi = s["attacked_drones_isolated"], s["honest_drones_falsely_isolated"]
        print(f"\n== {prefix}  (fault: {r['fault'] if isinstance(r['fault'], str) else (r['fault'] or {}).get('name', 'none')}) ==")
        for f in r["flights"]:
            print(f"  {f['session']:<22} {str(f['attack_type']):<18} isolated "
                  f"{len(f['attacked_isolated'])}/{len(f['attacked'])}  "
                  f"delay {f['isolation_delay_s']}s  type ok {f['type_named_correctly']}  "
                  f"false isol. {len(f['honest_isolated'])}  monitor {len(f['honest_monitor_at_end'])}")
        print(f"  attacked drones isolated  {a['k']}/{a['n']}  95% CI {a['ci']}")
        print(f"  type named correctly      {s['attack_type_named_correctly']['k']}/{s['flights']}")
        print(f"  honest falsely isolated   {fi['k']}/{fi['n']}"
              + (f"  (<= {fi['upper_95_if_zero']:.1%} at 95%)" if fi["upper_95_if_zero"] is not None else
                 f"  95% CI {fi['ci']}"))
        dis = [f["session"] for f in r["flights"] if not f.get("agreement", {}).get("same", True)]
        if any("agreement" in f for f in r["flights"]):
            print(f"  responder vs archive copy  {'agree on every flight' if not dis else 'differ on ' + ', '.join(dis)}")
        print(f"  drone level P/R/F1        {s['drone_level']['precision']} / "
              f"{s['drone_level']['recall']} / {s['drone_level']['f1']}")
    st = res["storage"]
    print(f"\nstorage: {st['objects']} objects, {st['bytes']/1024:,.0f} KB, "
          f"{st['rows_read_back']:,} rows read back, alerts with type: "
          f"{st['every_rule_alert_has_its_attack_type']}, one session "
          f"{st['read_one_session_s']}s vs all {st['read_all_sessions_s']}s")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
