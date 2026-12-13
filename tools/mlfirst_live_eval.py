"""
tools/mlfirst_live_eval.py
==========================
Score a LIVE ML-first run (detect.py --ml-first, respond.py --model, sink.py
--decisions) from the decisions the deployed processes published, and put
it next to the two offline modes of the same model on the same sessions:

  live      what the responder decided on Kafka (archive _decisions/,
            uav.action rows; times are the flight clock at arrival, t_flight)
  online    the same decision code run offline on the same sessions
            (train_mlfirst.run_session): differences to "live" come from the
            stream (ordering, late messages, partitions), not from the model
  offline   post-hoc decision after the session (tools/model_select.py)

Same metrics as tools/model_select.py. The session order must be the order
produce.py streamed them: flight n = n-th session of --cache.

Usage
-----
  python tools/mlfirst_live_eval.py --archive s3://bucket/uav-mlfirst/STAMP \\
      --name live-rf --cache cache_live_s27.pkl --bundle bundles/rf.joblib \\
      --logs LOGDIR --out results_mlfirst_live_rf.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import mlfirst as F           # noqa: E402
import model_select as MS     # noqa: E402
import train_mlfirst as T     # noqa: E402


def live_outcomes(df, rec, lane: str = "") -> dict:
    t_act = f"uav.action.{lane}" if lane else "uav.action"
    t_ver = f"uav.verdict.{lane}" if lane else "uav.verdict"
    act = df[df["topic"] == t_act]
    bad = T.attacked(rec)
    nodes = set(rec["subject"]) | set(rec["rule_labels"]) | set(act["drone"].dropna())
    out = {}
    for n in nodes:
        a = act[act["drone"] == n]
        iso = a[a["action"] == "ISOLATE_PENDING"]
        mon = a[a["action"] == "MONITOR"]
        v = df[(df["topic"] == t_ver) & (df["drone"] == n)]
        lab = v[v["verdict"] == "RULE_LABEL"]
        mal = len(iso) > 0
        r0 = iso.iloc[0] if mal else None
        out[n] = {"attacked": n in bad, "state": "MALICIOUS" if mal else "TRUSTWORTHY",
                  "decided_t": float(r0["t_flight"]) if mal else None,
                  "first_monitor_t": float(mon.iloc[0]["t_flight"]) if len(mon) else None,
                  "ml_type": (r0.get("ml_type") if mal else None),
                  "type": (r0.get("attack_type") if mal else None),
                  "type_source": (r0.get("type_source") if mal else None),
                  "path": (r0.get("path") if mal else None),
                  "rule_label": (lab.iloc[0].get("attack_type") if len(lab) else None),
                  "false_isolation": mal and n not in bad}
    return out


def rules_as_detector(scored, live) -> dict:
    """RQ2, rules vs ML on the same live run: treat a rule's type label as a
    detection. Per attack type: attacked nodes, how many any rule labelled,
    how many with the right type; and trustworthy nodes that got a label
    (false labels). The ML side of the comparison is "live" (isolations)."""
    per, false_labels, honest = {}, 0, 0
    for rec in scored:
        sc = T.scenario(rec)
        for n, o in live.get(rec["name"], {}).items():
            if o["attacked"]:
                d = per.setdefault(sc, {"attacked": 0, "labelled": 0, "labelled_right_type": 0,
                                        "isolated_by_ml": 0})
                d["attacked"] += 1
                d["labelled"] += o["rule_label"] is not None
                d["labelled_right_type"] += o["rule_label"] == sc
                d["isolated_by_ml"] += o["state"] == "MALICIOUS"
            else:
                honest += 1
                false_labels += o["rule_label"] is not None
    return {"per_attack": per, "trustworthy_nodes": honest, "trustworthy_nodes_labelled": false_labels}


def run_logs(logs: Path | None, name: str, lane: str = "") -> dict:
    if logs is None:
        return {}
    out = {}
    p = logs / f"{name}_producer.log"
    if p.exists():
        m = re.search(r"sent ([\d,]+) messages in ([\d.]+)s", p.read_text())
        if m:
            n, s = int(m.group(1).replace(",", "")), float(m.group(2))
            out["producer"] = {"messages": n, "seconds": s, "msg_per_s": round(n / s, 1)}
        f = re.search(r"([\d,]+) with fault (\w+)", p.read_text())
        if f:
            out["producer"]["fault"] = {"name": f.group(2),
                                        "messages_with_fault": int(f.group(1).replace(",", ""))}
    d = logs / (f"{name}_{lane}_detector.log" if lane else f"{name}_detector.log")
    if d.exists():
        p99 = [float(x) for x in re.findall(r"p99 per-message ([\d.]+)ms", d.read_text())]
        if p99:
            out["detector_p99_ms_per_message_max_over_flights"] = max(p99)
    return out


def main() -> None:
    import pandas as pd
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", required=True)
    ap.add_argument("--name", required=True, help="session prefix of the run (sink --name)")
    ap.add_argument("--cache", required=True)
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--logs", type=Path, default=None)
    ap.add_argument("--out", required=True)
    ap.add_argument("--lane", default="", help="UAV_LANE of the model (shared replay)")
    a = ap.parse_args()
    import provenance as PV
    recs = T.load_cache(a.cache)
    b = F.load(a.bundle)
    live, missing = {}, []
    quarantine = {"CONTRACT": 0, "DQ": 0}
    t_ver = f"uav.verdict.{a.lane}" if a.lane else "uav.verdict"
    for n, rec in enumerate(recs, 1):
        path = f"{a.archive.rstrip('/')}/_decisions/session={a.name}-flight-{n}/part-00000.parquet"
        try:
            df = pd.read_parquet(path)
        except Exception:                                    # noqa: BLE001
            missing.append(n)
            continue
        live[rec["name"]] = live_outcomes(df, rec, a.lane)
        q = df[(df["topic"] == t_ver) & (df["verdict"] == "QUARANTINE")]
        for tr, c in q["track"].value_counts().items():
            quarantine[str(tr)] = quarantine.get(str(tr), 0) + int(c)
    scored = [r for r in recs if r["name"] in live]
    ev = MS.evaluate(b, scored)
    out = {"what": "ML-first: live Kafka decisions vs the same model online-simulated and "
                   "offline (post-hoc) on the same sessions",
           "archive": a.archive, "name": a.name, "model": b.info.get("model"),
           "sessions_streamed": len(recs), "sessions_scored": len(scored),
           "sessions_missing": missing,
           "live": MS.node_metrics(scored, live),
           "online_simulated": ev["online"], "offline": ev["offline"],
           "window": ev["window"], "cost": ev["cost"],
           "live_quarantined_records": quarantine,
           "rules_as_detector": rules_as_detector(scored, live),
           "lane": a.lane, "run": run_logs(a.logs, a.name, a.lane), "provenance": PV.provenance()}
    Path(a.out).write_text(json.dumps(out, indent=1, default=float))
    print(f"  {a.name}: live macro-F1 {out['live']['per_class_ml_type']['macro_f1']}, "
          f"false isolations {out['live']['false_isolations_total']}; "
          f"{len(missing)} sessions missing -> {a.out}")


if __name__ == "__main__":
    main()
