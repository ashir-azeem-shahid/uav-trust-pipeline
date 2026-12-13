"""RQ2 held-out recording: the testbed's second clean flight
(20260510_123058_Baseline.csv, never used for training or fitting) streamed
live through every model lane. It has no attacker, so every isolation is a
false isolation and every rule label a false label.
Usage: python tools/mlfirst_clean_eval.py --archive A --name live-heldout --lanes rf xgb svm knn lr --out r.json"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def main() -> None:
    import pandas as pd
    import provenance as PV
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--lanes", nargs="+", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    sess = f"{a.name}-flight-1"
    dec = pd.read_parquet(f"{a.archive.rstrip('/')}/_decisions/session={sess}/part-00000.parquet")
    rows = pd.read_parquet(f"{a.archive.rstrip('/')}/session={sess}")
    nodes = sorted(set(rows["contacted"].dropna()) | set(rows["requester"].dropna()))
    out = {"what": "held-out clean testbed recording streamed live; no attacker, so every "
                   "isolation is false", "session": sess, "nodes": len(nodes),
           "records_archived": int(len(rows)), "lanes": {}, "provenance": PV.provenance()}
    for m in a.lanes:
        act = dec[dec["topic"] == f"uav.action.{m}"]
        ver = dec[dec["topic"] == f"uav.verdict.{m}"]
        iso = sorted(set(act.loc[act["action"] == "ISOLATE_PENDING", "drone"]))
        mon = sorted(set(act.loc[act["action"] == "MONITOR", "drone"]))
        lab = sorted(set(ver.loc[ver["verdict"] == "RULE_LABEL", "drone"]))
        q = int((ver["verdict"] == "QUARANTINE").sum())
        out["lanes"][m] = {"false_isolations": len(iso), "isolated": iso,
                           "ever_monitor": len(mon), "false_rule_labels": len(lab),
                           "rule_labelled": lab, "quarantined_records": q,
                           "ml_windows": int((ver["verdict"] == "SCORE").sum())}
        print(f"  {m}: false isolations {len(iso)} of {len(nodes)} nodes, monitor {len(mon)}, "
              f"false rule labels {len(lab)}")
    Path(a.out).write_text(json.dumps(out, indent=1, default=str))


if __name__ == "__main__":
    main()
