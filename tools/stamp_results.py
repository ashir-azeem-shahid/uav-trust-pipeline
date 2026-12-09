"""
tools/stamp_results.py
======================
Add a "provenance" block (provenance.py) to results_*.json files.

  python tools/stamp_results.py results_live.json ...   # after a run: this commit, this machine
  python tools/stamp_results.py --backfill               # every file without a block

--backfill does not pretend: for a file written before stamping existed it
records the commit that last changed the file (git log), the machine only
if the file itself recorded one, and says how it was filled in.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from provenance import provenance   # noqa: E402


def _git(*a) -> str:
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, text=True).stdout.strip()


def backfill_block(p: Path, d: dict) -> dict:
    line = _git("log", "-1", "--format=%h %cI", "--", p.name)
    sha, when = (line.split(" ", 1) + [None])[:2] if line else (None, None)
    m = next((d[k] for k in ("machine", "environment") if d.get(k)), None)
    if m is not None and not isinstance(m, (dict, str)):
        m = None
    return {"how": "back-filled 2026-12-09 from git history: commit = the last commit "
                   "that changed this file; machine only if the file recorded it",
            "commit": sha, "committed": when,
            "machine": m or "not recorded"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*")
    ap.add_argument("--backfill", action="store_true")
    a = ap.parse_args()
    if a.backfill:
        for p in sorted(ROOT.glob("results_*.json")):
            d = json.loads(p.read_text())
            if not isinstance(d, dict) or "provenance" in d:
                continue
            d["provenance"] = backfill_block(p, d)
            p.write_text(json.dumps(d, indent=2, default=str) + "\n")
            print(f"  {p.name}: {d['provenance']['commit']}  machine "
                  f"{'recorded' if d['provenance']['machine'] != 'not recorded' else 'not recorded'}")
        return 0
    block = provenance()
    for f in a.files:
        p = Path(f)
        d = json.loads(p.read_text())
        d["provenance"] = block
        p.write_text(json.dumps(d, indent=2, default=str) + "\n")
        print(f"  stamped {p.name}: {block['commit']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
