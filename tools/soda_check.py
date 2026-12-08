"""
tools/soda_check.py
===================
Runs the Soda Core contract (contracts/uav_telemetry.soda.yaml, generated
from the ODCS contract) on the archived Parquet: an independent second
check of the stored data with an open-source data quality engine.

The Parquet files are loaded into a DuckDB table `telemetry` (DuckDB reads
Parquet natively), and `soda contract verify` runs against it.

Needs Soda in its own environment (requirements-soda.txt), because its
dependencies are not pinned with the pipeline's:

  python -m venv .venv-soda && .venv-soda/bin/pip install -r requirements-soda.txt
  python sink.py --local out/ --from-replay all          # the archive
  .venv-soda/bin/python tools/soda_check.py out/         # the check

Writes results_soda.json (the verification log and a pass/warn/fail summary).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "contracts" / "uav_telemetry.soda.yaml"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("archive", help="folder sink.py wrote (session=*/part-*.parquet)")
    ap.add_argument("--out", default=str(ROOT / "results_soda.json"))
    a = ap.parse_args()
    import duckdb
    tmp = Path(tempfile.mkdtemp())
    db = tmp / "uav.duckdb"
    files = sorted(str(p) for p in Path(a.archive).glob("session=*/*.parquet"))
    if not files:
        sys.exit(f"no Parquet under {a.archive}/session=*/")
    con = duckdb.connect(str(db))
    con.execute(f"CREATE TABLE telemetry AS SELECT * FROM read_parquet({files!r}, union_by_name=true)")
    rows = con.execute("SELECT count(*) FROM telemetry").fetchone()[0]
    con.close()
    ds = tmp / "ds.yml"
    ds.write_text(f"type: duckdb\nname: uav\nconnection:\n  database: \"{db}\"\n  schema: main\n")
    soda = Path(sys.executable).parent / "soda"
    import os
    env = {**os.environ, "SODA_CORE_TELEMETRY_ENABLED": "false"}   # no usage telemetry
    p = subprocess.run([str(soda), "contract", "verify", "-ds", str(ds), "-c", str(CONTRACT)],
                       capture_output=True, text=True, env=env)
    log = (p.stdout + p.stderr).replace(str(ROOT) + "/", "").replace(str(tmp), "<tmp>")
    print(log[-6000:])
    summary = {k.lower().replace(" ", "_"): int(v) for k, v in re.findall(
        r"\|\s*(Checks|Passed|Failed|Warned|Not Evaluated|Excluded|Runtime Errors)\s*\|\s*(\d+)", log)}
    warned = sorted(set(re.findall(r"\|\s*([^|]+?)\s*\|\s*level: warn[^|]*\|\s*⚠", log)))
    print("  summary:", summary, "warned:", warned)
    sys.path.insert(0, str(ROOT))
    from dq_crosscheck import parse_soda_log           # stdlib only: fine in Soda's venv
    import time
    res = {"at": time.time(), "checks": parse_soda_log(log), "summary": summary, "warned_checks": warned, "archive_files": len(files), "rows": rows, "exit_code": p.returncode,
           "contract": str(CONTRACT.relative_to(ROOT)), "log": log}
    Path(a.out).write_text(json.dumps(res, indent=2))
    print(f"  {rows:,} rows from {len(files)} files; soda exit code {p.returncode}; saved {a.out}")


if __name__ == "__main__":
    main()
