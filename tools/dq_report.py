"""
tools/dq_report.py
==================
A data quality scorecard per session and per drone, in the shape an
industry data quality platform reports it (an idea adopted from Collibra
Data Quality & Observability, public documentation): every check is a
"monitor" with a dimension; the score is passing checks / active checks x
100; Passing 90-100, Warning 76-89, Failing 0-75 (dq.BAND_*).

Monitors per record (target copy, one per exchange):
  the five dq.py dimensions        completeness, validity, timeliness,
                                   uniqueness, consistency
  the ODCS contract clauses        conformity (format) and accuracy
                                   (plausibility) checks of contract.py

The scorecard is reporting only: it does not change any verdict. It is
also the JSON a governance catalog could ingest as results from an
"external data quality tool"; no catalog API is called.

Writes results_dq_score.json.

Usage
-----
  python tools/dq_report.py
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config as C              # noqa: E402
import contract as K            # noqa: E402
import dq as DQ                 # noqa: E402
import replay as R              # noqa: E402

CONTRACT_DIM = {"error": "conformity", "warning": "accuracy"}


def score(p: int, n: int) -> dict:
    pct = round(100.0 * p / n, 2) if n else None
    return {"passing": p, "active": n, "score": pct, "band": DQ.band(pct)}


def session_card(name: str, stream) -> dict:
    v, k = DQ.DQValidator(), K.Contract()
    by_dim = defaultdict(lambda: [0, 0])
    by_drone = defaultdict(lambda: [0, 0])
    breaks = defaultdict(int)
    for _key, msg, _o in stream:
        if msg["role"] != "target":
            continue
        d = msg["contacted"]
        res = v.evaluate(msg)
        for dim in DQ.DIMENSIONS:
            ok = getattr(res, dim) >= 1.0
            by_dim[dim][0] += ok
            by_dim[dim][1] += 1
            by_drone[d][0] += ok
            by_drone[d][1] += 1
        viol = k.check(msg)
        bad = {CONTRACT_DIM[s] for _c, s, _d in viol}
        for dim in ("conformity", "accuracy"):
            ok = dim not in bad
            by_dim[f"contract_{dim}"][0] += ok
            by_dim[f"contract_{dim}"][1] += 1
            by_drone[d][0] += ok
            by_drone[d][1] += 1
        for c, _s, _d in viol:
            breaks[c] += 1
    total = [sum(x[0] for x in by_dim.values()), sum(x[1] for x in by_dim.values())]
    drones = {d: score(*x) for d, x in sorted(by_drone.items())}
    return {"session": name, **score(*total),
            "monitors": {m: score(*x) for m, x in by_dim.items()},
            "drones_by_band": {b: sorted(d for d, s in drones.items() if s["band"] == b)
                               for b in ("Passing", "Warning", "Failing")},
            "drones": drones, "contract_breaks": dict(breaks)}


def main() -> None:
    cards = {s: session_card(s, R.replay_with_onset(s)) for s in C.ATTACK_SESSIONS}
    import inject as I
    rows = I.load_flight(C.BASELINE_HELD_OUT)
    cards["_heldout_clean"] = session_card("_heldout_clean", I.stream(rows, 0))
    out = {"scoring": "passing checks / active checks x 100",
           "bands": {"Passing": f">= {DQ.BAND_PASSING}",
                     "Warning": f"{DQ.BAND_WARNING}-{DQ.BAND_PASSING - 1}",
                     "Failing": f"< {DQ.BAND_WARNING}"},
           "contract": f"{K.CONTRACT.name} v{K.Contract().version}",
           "sessions": cards}
    Path("results_dq_score.json").write_text(json.dumps(out, indent=2))
    for s, c in cards.items():
        nb = {b: len(v) for b, v in c["drones_by_band"].items()}
        print(f"  {s:<18} score {c['score']:6.2f} ({c['band']})  drones {nb}  "
              f"contract breaks {sum(c['contract_breaks'].values())}")
    print("  saved results_dq_score.json")


if __name__ == "__main__":
    main()
