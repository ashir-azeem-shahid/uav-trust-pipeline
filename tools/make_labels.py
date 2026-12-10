"""
tools/make_labels.py
====================
Writes the ground truth of a live run to its own file, apart from the
stream. produce.py sends no labels (replay.OFF_WIRE); the evaluators
(tools/live_eval.py) join this file by flight number.

Source of every label: the simulator's own columns in the recordings
(Attack_Type, Attack_Target) and its Sybil ghost identities; the onset is
where produce.py starts the attack recording, after the clean flight.

Usage:  python tools/make_labels.py                     -> labels/recorded.json
        python tools/make_labels.py --out my_labels.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config as C      # noqa: E402
import replay as R      # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default=str(ROOT / "labels" / "recorded.json"))
    ap.add_argument("--source", default=None, help="raw CSVs folder or S3 prefix (sources.py)")
    a = ap.parse_args()
    C.set_source(a.source)
    out = {"what": "ground truth of the flights produce.py streams (no argument), by flight "
                   "number; read only by the evaluators",
           "flights": R.all_labels()}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2))
    for k, v in out["flights"].items():
        print(f"  flight {k}: {v['attack_type']:<18} attackers {', '.join(v['attackers'])}  onset {v['onset_s']} s")
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
