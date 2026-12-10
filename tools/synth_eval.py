"""
tools/synth_eval.py
===================
Score the FROZEN pipeline on the synthetic flights of synth.py
(docs/design_rationale.md, section 21). Kept apart from every real-data
result: it writes results_synthetic.json and nothing else.

Input: the archive sink.py wrote while the synthetic flights streamed
through Kafka (session synth-flight-<n>, or any --name), plus the folder
synth.py wrote (one JSON manifest per flight: scenario, strength, target,
onset). The pipeline never saw the manifests.

SUCCESS, FIXED BEFORE THE RUN (design shown to Ashir 2026-12-08)
  known attack   (Critical Node, MITM, Data manipulation, Sybil)
                 detected = every attacked identity ends MALICIOUS (isolated);
                 also reported: the rules named the right type, delay
  novel attack   (Replayed twin, On-off; no rule was written for them)
                 detected = the attacked drone reached at least MONITOR after
                 the onset; isolation reported alongside
  benign anomaly (radio interference zone) and clean flights
                 success = no honest drone isolated; honest drones in
                 MONITOR at the end reported alongside
  every flight   false isolations = honest drones that ended MALICIOUS

Intervals: Wilson score (shares), Clopper-Pearson upper bound when zero
events were seen (tools/confidence.py), per scenario and per strength.

The model bundle is checked against the SHA-256 recorded before the run
(--expect-sha); a mismatch stops the scoring, because the result would no
longer be "frozen models".

Usage
-----
  python tools/synth_eval.py --archive out/ --flights synth_out/ --name synth
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import session_report as SR                 # noqa: E402
from confidence import cp_upper, wilson     # noqa: E402

ORDER = ["Clean", "CriticalNode", "MITM", "DataManipulation", "Sybil",
         "ReplayTwin", "OnOff", "Interference"]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _norm(t) -> str:
    return "".join(ch for ch in str(t).lower() if ch.isalnum())


def score(rep: dict, man: dict) -> dict:
    onset = man["onset_s"]
    final = rep["final"]
    if man["scenario"] == "Sybil":
        attacked = set(man["ghosts"])
    elif man["target"]:
        attacked = {man["target"]}
    else:
        attacked = set()
    seen = set(final) | attacked
    honest = [d for d in seen if d not in attacked]
    # earliest time each attacked drone left TRUSTWORTHY after the onset
    first_flag, first_iso = {}, {}
    for s in rep["states_log"]:
        if s["drone"] in attacked and s["t"] >= onset:
            if s["state"] in ("MONITOR", "MALICIOUS"):
                first_flag.setdefault(s["drone"], s["t"])
            if s["state"] == "MALICIOUS":
                first_iso.setdefault(s["drone"], s["t"])
    # types named by alerts, and by the trust state (which also carries the
    # type of a rule verdict that was not archived on a record row)
    named = sorted({a["attack_type"] for a in rep["alerts"] + rep["states_log"]
                    if a["drone"] in attacked and a["t"] >= onset and a.get("attack_type")})
    iso = sorted(d for d in attacked if final.get(d) == "MALICIOUS")
    return {
        "flight": man["flight"], "session": rep["session"], "scenario": man["scenario"],
        "kind": man["kind"], "level": man["level_name"], "drones": man["drones"],
        "swarms": man["swarms"], "onset_s": onset, "attacked": sorted(attacked),
        "attacked_isolated": iso,
        "attacked_flagged": sorted(first_flag),
        "all_attacked_isolated": bool(attacked) and len(iso) == len(attacked),
        "any_attacked_flagged": bool(first_flag),
        "isolation_delay_s": (round(min(first_iso.values()) - onset, 1) if first_iso else None),
        "flag_delay_s": (round(min(first_flag.values()) - onset, 1) if first_flag else None),
        "types_named": named,
        "type_named_correctly": bool(man["attack_type"]) and any(
            _norm(t) == _norm(man["attack_type"]) for t in named),
        "honest_drones": len(honest),
        "honest_isolated": sorted(d for d in honest if final.get(d) == "MALICIOUS"),
        "honest_monitor_at_end": sorted(d for d in honest if final.get(d) == "MONITOR"),
    }


def _share(k, n):
    return {"k": k, "n": n, "share": round(k / n, 4) if n else None, "ci": wilson(k, n),
            "upper_95_if_zero": cp_upper(n) if (k == 0 and n) else None}


def summarise(flights: list[dict]) -> dict:
    kind = flights[0]["kind"]
    n = len(flights)
    out = {"kind": kind, "flights": n}
    if kind == "known":
        out["success"] = "every attacked identity isolated"
        out["detected"] = _share(sum(f["all_attacked_isolated"] for f in flights), n)
        out["type_named_correctly"] = _share(sum(f["type_named_correctly"] for f in flights), n)
        out["flagged_at_least_monitor"] = _share(sum(f["any_attacked_flagged"] for f in flights), n)
    elif kind == "novel":
        out["success"] = "attacked drone reached at least MONITOR after the onset"
        out["detected"] = _share(sum(f["any_attacked_flagged"] for f in flights), n)
        out["isolated"] = _share(sum(f["all_attacked_isolated"] for f in flights), n)
    else:
        out["success"] = "no honest drone isolated"
        out["detected"] = _share(sum(not f["honest_isolated"] for f in flights), n)
    d = sorted(f["isolation_delay_s"] for f in flights if f["isolation_delay_s"] is not None)
    out["isolation_delay_s"] = {"median": d[len(d) // 2] if d else None,
                                "min": d[0] if d else None, "max": d[-1] if d else None}
    hon = sum(f["honest_drones"] for f in flights)
    out["honest_falsely_isolated"] = _share(sum(len(f["honest_isolated"]) for f in flights), hon)
    out["honest_monitor_at_end"] = _share(sum(len(f["honest_monitor_at_end"]) for f in flights), hon)
    out["flights_with_a_false_isolation"] = _share(sum(bool(f["honest_isolated"]) for f in flights), n)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--archive", required=True)
    ap.add_argument("--flights", required=True, help="folder synth.py wrote")
    ap.add_argument("--name", default="synth", help="session prefix (sink.py --name)")
    ap.add_argument("--models", default=str(ROOT / "models" / "ml.joblib"))
    ap.add_argument("--expect-sha", default=None,
                    help="SHA-256 of the model bundle recorded before the run")
    ap.add_argument("--out", default=str(ROOT / "results_synthetic.json"))
    ap.add_argument("--mode", default="live Kafka",
                    help="how the flights reached the pipeline, recorded in the results")
    args = ap.parse_args()

    sha = sha256(Path(args.models))
    if args.expect_sha and sha != args.expect_sha:
        print(f"model bundle changed since the run started ({sha} != {args.expect_sha})",
              file=sys.stderr)
        return 2

    mans = {}
    for p in sorted(Path(args.flights).glob("synth_*.json")):
        m = json.loads(p.read_text())
        mans[m["flight"]] = m
    flights = []
    for s in SR.sessions_in(args.archive):
        if not s.startswith(args.name + "-flight-"):
            continue
        n = int(s.rsplit("-", 1)[-1])
        if n not in mans:
            continue
        flights.append(score(SR.analyse(SR.load(args.archive, s)), mans[n]))
    flights.sort(key=lambda f: f["flight"])
    missing = sorted(set(mans) - {f["flight"] for f in flights})

    by_sc, by_lv = defaultdict(list), defaultdict(list)
    for f in flights:
        by_sc[f["scenario"]].append(f)
        if f["level"]:
            by_lv[(f["scenario"], f["level"])].append(f)
    res = {
        "what": "frozen pipeline on synthetic flights (synth.py), never trained or tuned on; "
                "separate from every result on the recordings",
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": args.mode,
        "model_bundle_sha256": sha,
        "machine": {"python": platform.python_version(), "platform": platform.platform()},
        "method": {"shares": "Wilson score interval, 95%",
                   "zero_events": "Clopper-Pearson exact upper bound, 95%"},
        "flights_generated": len(mans), "flights_scored": len(flights),
        "flights_missing": missing,
        "by_scenario": {sc: summarise(by_sc[sc]) for sc in ORDER if sc in by_sc},
        "by_strength": {f"{sc}/{lv}": summarise(v) for (sc, lv), v in sorted(by_lv.items())},
        "flights": flights,
    }
    allf = flights
    hon = sum(f["honest_drones"] for f in allf)
    res["all_flights"] = {
        "honest_falsely_isolated": _share(sum(len(f["honest_isolated"]) for f in allf), hon)}
    Path(args.out).write_text(json.dumps(res, indent=2, default=str))

    print(f"{len(flights)} flights scored ({len(missing)} missing), models {sha[:12]}")
    print(f"{'scenario':<17}{'kind':<7}{'success':>8}  {'95% CI':<16}{'type ok':>8}"
          f"{'false isol.':>13}  median delay")
    for sc, s in res["by_scenario"].items():
        d = s["detected"]
        ci = f"[{d['ci'][0]:.2f}, {d['ci'][1]:.2f}]" if d["ci"] else ""
        t = s.get("type_named_correctly")
        fi = s["honest_falsely_isolated"]
        print(f"{sc:<17}{s['kind']:<7}{d['k']:>4}/{d['n']:<3}  {ci:<16}"
              f"{(str(t['k']) + '/' + str(t['n'])) if t else '':>8}"
              f"{fi['k']:>6}/{fi['n']:<6}  {s['isolation_delay_s']['median']}")
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
