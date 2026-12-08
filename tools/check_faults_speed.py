"""
tools/check_faults_speed.py
===========================
Two checks behind the dashboard's test options, on the real recordings.

1. INJECT A SENSOR FAULT. For every recorded flight and every fault type in
   faults.py (5% of records, seed 7): what share of the faulty records data
   quality flagged and quarantined, and whether the pipeline's decisions
   changed. A fault must never make an honest drone Malicious: the
   "honest raised" column compares with the same flight without a fault.

2. SPEED. The speed slider only sets how fast the recording is played. Each
   flight is played in 1-second steps at 1x and at 50x through the same
   pipeline, and the decisions (which drones, which type, at which session
   second) are compared. They must be identical.

The run uses the trust states and ML when models/ml.joblib exists
(python train_ml.py --states), otherwise rules and data quality only.
Session time is used for the 15 s override window here (wall_clock=False),
so the run is reproducible; in the dashboard that window runs in real seconds.

Usage:  python tools/check_faults_speed.py [--out results_faults_speed.json]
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


def decisions(state) -> list[tuple]:
    """(drone, severity, attack type, first alert second) for every incident."""
    return sorted((n, i.severity, i.attack_type or "", i.alert_t)
                  for n, i in state.incidents.items())


def play(flight: str, fault: str | None, ml: bool, speed: float = 10.0,
         step: float | None = None):
    p = Player(flight, fault=fault, fault_rate=0.05, fault_seed=7, ml=ml,
               speed=speed, wall_clock=False)
    if step is None:
        p.advance(None)
    else:                              # one real second at a time, like the dashboard
        while not p.done:
            p.advance(step * speed)
    return p.state


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default="results_faults_speed.json")
    args = ap.parse_args()
    ml = MODEL_PATH.exists()
    print(f"\n  {'rules + data quality + ML + trust states' if ml else 'rules + data quality (no models/ml.joblib)'}\n")

    out = {"ml": ml, "faults": [], "speed": []}
    print(f"  {'flight':<18} {'fault':<14} {'quarantined':>11} {'flagged %':>9} "
          f"{'attackers caught':>16} {'honest raised':>13}  decisions vs no fault")
    for flight in C.ATTACK_SESSIONS:
        ref = None
        for fault in [None] + list(F.FAULTS):
            s = play(flight, fault, ml)
            sc = s.run_scorecard() or {}
            dq = s.dq_summary()
            mal = sorted((n, i.attack_type or "") for n, i in s.incidents.items()
                         if i.severity == "alert")
            if ref is None:
                ref = mal
            row = {"flight": flight, "fault": fault or "none",
                   "quarantined": s.dq_quarantined, "flagged_pct": dq["flagged_pct"],
                   "caught": len(sc.get("caught", [])), "attacked": len(sc.get("attacked", [])),
                   "honest_raised": sc.get("false_alerts", []),
                   "malicious": mal, "same_as_no_fault": mal == ref}
            out["faults"].append(row)
            print(f"  {flight:<18} {row['fault']:<14} {row['quarantined']:>11,} "
                  f"{row['flagged_pct']:>8.1f}% {row['caught']:>9} of {row['attacked']:<4} "
                  f"{len(row['honest_raised']):>13}  "
                  f"{'same' if row['same_as_no_fault'] else 'CHANGED: ' + str(mal)}")

    print(f"\n  {'flight':<18} {'decisions at 1x':>16} {'at 50x':>8}  identical")
    for flight in C.ATTACK_SESSIONS:
        a = decisions(play(flight, None, ml, speed=1, step=1.0))
        b = decisions(play(flight, None, ml, speed=50, step=1.0))
        out["speed"].append({"flight": flight, "decisions_1x": a, "decisions_50x": b,
                             "identical": a == b})
        print(f"  {flight:<18} {len(a):>16} {len(b):>8}  {'yes' if a == b else 'NO'}")

    Path(args.out).write_text(json.dumps(out, indent=1, default=str))
    print(f"\n  written to {args.out}")


if __name__ == "__main__":
    main()
