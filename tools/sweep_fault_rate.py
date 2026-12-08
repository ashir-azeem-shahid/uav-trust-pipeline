"""
tools/sweep_fault_rate.py
=========================
Why 5%? The dashboard and produce.py corrupt 5% of records by default when a
test fault is switched on. That number is a demonstration default, not a
measured rate, so this sweep removes the dependence on it: every recorded
flight, every fault type, at 1, 5, 10, 20 and 50% of records.

For each run it reports
  quarantined   records data quality removed from the trust path
  flagged %     share of all records data quality flagged
  caught        attacked drones the pipeline decided Malicious
  honest        honest drones decided Malicious (0 on the real recordings
                without a fault; a fault must not add any)
  same          whether the Malicious decisions equal the no-fault run
and at the end, per fault type, the lowest rate at which anything changed.

Faults and the quarantine rule are in faults.py and dq.py (a record is
quarantined when a trust metric is outside [0,1] or its mean score over the
five dimensions is below 0.5). Quarantine is decided per record, so a higher
fault rate quarantines more records but does not change which kind of fault
is quarantined.

Usage:  python tools/sweep_fault_rate.py [--rates 0.01 0.05 0.1 0.2 0.5]
        (about 150 runs; uses ML and trust states when models/ml.joblib exists)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config as C          # noqa: E402
import faults as F          # noqa: E402
from feed import Player     # noqa: E402
from ml import MODEL_PATH   # noqa: E402


def run(flight, fault, rate, ml):
    p = Player(flight, fault=fault, fault_rate=rate, fault_seed=7, ml=ml, wall_clock=False)
    p.advance(None)
    s = p.state
    sc = s.run_scorecard() or {}
    mal = sorted((n, i.attack_type or "") for n, i in s.incidents.items()
                 if i.severity == "alert")
    return {"quarantined": s.dq_quarantined, "records": s.dq_summary().get("checked"),
            "flagged_pct": s.dq_summary()["flagged_pct"],
            "caught": len(sc.get("caught", [])), "attacked": len(sc.get("attacked", [])),
            "honest": sc.get("false_alerts", []), "malicious": mal}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--rates", nargs="+", type=float, default=[0.01, 0.05, 0.10, 0.20, 0.50])
    ap.add_argument("--out", default="results_fault_rate_sweep.json")
    args = ap.parse_args()
    ml = MODEL_PATH.exists()
    print(f"\n  {'rules + data quality + ML + trust states' if ml else 'rules + data quality only'}"
          f"; seed 7; rates {', '.join(f'{r:.0%}' for r in args.rates)}\n")
    rows, first_change = [], {}
    print(f"  {'flight':<18} {'fault':<14} {'rate':>5} {'quarantined':>11} {'flagged':>8} "
          f"{'caught':>8} {'honest':>6}  same")
    for flight in C.ATTACK_SESSIONS:
        ref = run(flight, None, 0.0, ml)
        rows.append({"flight": flight, "fault": "none", "rate": 0.0, **ref, "same": True})
        for fault in F.FAULTS:
            for rate in args.rates:
                r = run(flight, fault, rate, ml)
                same = r["malicious"] == ref["malicious"]
                new_honest = sorted(set(r["honest"]) - set(ref["honest"]))
                rows.append({"flight": flight, "fault": fault, "rate": rate, **r, "same": same,
                             "honest_added_by_fault": new_honest})
                if (not same or new_honest) and rate < first_change.get(fault, 9):
                    first_change[fault] = rate
                print(f"  {flight:<18} {fault:<14} {rate:>5.0%} {r['quarantined']:>11,} "
                      f"{r['flagged_pct']:>7.1f}% {r['caught']:>3} of {r['attacked']:<2} "
                      f"{len(r['honest']):>6}  {'yes' if same else 'NO'}")
    print("\n  lowest rate at which a decision changed or an honest drone was raised:")
    for fault in F.FAULTS:
        x = first_change.get(fault)
        print(f"    {fault:<14} {'never, up to ' + format(max(args.rates), '.0%') if x is None else format(x, '.0%')}")
    Path(args.out).write_text(json.dumps({"ml": ml, "rates": args.rates, "rows": rows,
                                          "first_change": first_change}, indent=1, default=str))
    print(f"\n  written to {args.out}")


if __name__ == "__main__":
    main()
