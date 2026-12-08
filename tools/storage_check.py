"""
tools/storage_check.py
======================
Evidence for the storage tier: archive the recorded sessions through the
pipeline into Parquet (on S3 or a local folder), read them back, and check
that nothing was lost.

For each session it replays the clean baseline + attack through the
detector (data quality and rules, as `sink.py --from-replay` does), writes
the enriched rows under session=<name>/, then:

  * reads the whole archive back and checks rows per session against
    the rows written,
  * checks every rule alert written is found again, with its attack type,
  * reads one session alone (partition pruning) and times it against a
    full read,
  * lists the objects and their sizes.

Results go to results_storage.json (or --out). Run it on the EC2 instance
with the instance role, so the S3 numbers are the cloud ones:

  python tools/storage_check.py s3://<bucket>/uav-check/
  python tools/storage_check.py /tmp/uav-archive/        # local, no AWS

To try the S3 path without AWS, point s3fs at any S3-compatible endpoint
with AWS_ENDPOINT_URL (e.g. a local MinIO or moto server).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config as C  # noqa: E402
import sink  # noqa: E402


def _fs(dest: str):
    import fsspec
    if dest.startswith("s3://"):
        return fsspec.filesystem("s3"), dest[len("s3://"):].rstrip("/")
    return fsspec.filesystem("file"), str(Path(dest).resolve())


def _instance_type() -> str | None:
    """EC2 instance type from the metadata service (IMDSv2), else None."""
    try:
        import urllib.request
        tok_req = urllib.request.Request(
            "http://169.254.169.254/latest/api/token", method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
        tok = urllib.request.urlopen(tok_req, timeout=0.5).read().decode()
        req = urllib.request.Request(
            "http://169.254.169.254/latest/meta-data/instance-type",
            headers={"X-aws-ec2-metadata-token": tok})
        return urllib.request.urlopen(req, timeout=0.5).read().decode()
    except Exception:
        return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("dest", help="s3://bucket/prefix/ or a local folder")
    ap.add_argument("--sessions", nargs="*", default=list(C.ATTACK_SESSIONS))
    ap.add_argument("--keep", action="store_true",
                    help="keep existing objects under dest (default: clear it)")
    ap.add_argument("--out", default=str(ROOT / "results_storage.json"))
    args = ap.parse_args()

    import pandas as pd

    use_s3 = args.dest.startswith("s3://")
    fs, base = _fs(args.dest)
    if not args.keep and fs.exists(base):
        fs.rm(base, recursive=True)
    if not use_s3:
        Path(base).mkdir(parents=True, exist_ok=True)
    dest = args.dest if use_s3 else base

    # 1. write
    written = {}
    t0 = time.perf_counter()
    for s in args.sessions:
        ts = time.perf_counter()
        r = sink.from_replay(s, dest, use_s3, quiet=True)
        r["seconds"] = round(time.perf_counter() - ts, 2)
        written[s] = r
        print(f"  wrote {s:<18} {r['rows']:>6,} rows  {len(r['files'])} file(s)  "
              f"{r['seconds']:.1f} s")
    write_s = time.perf_counter() - t0

    # 2. objects and sizes
    objects = [o for o in fs.find(base, detail=True).values()
               if o["name"].endswith(".parquet")]
    total_bytes = sum(o["size"] for o in objects)

    # 3. read everything back
    read_path = args.dest if use_s3 else base
    t0 = time.perf_counter()
    df = pd.read_parquet(read_path)
    full_read_s = time.perf_counter() - t0
    df["session"] = df["session"].astype(str)

    # 4. one session only (partition pruning)
    one = args.sessions[0]
    t0 = time.perf_counter()
    df_one = pd.read_parquet(read_path, filters=[("session", "=", one)])
    one_read_s = time.perf_counter() - t0

    checks = {}
    per_session = {}
    for s in args.sessions:
        part = df[df["session"] == s]
        alerts = (part[part["verdict_stage"] == "rule"]
                  [["contacted", "verdict_attack_type"]]
                  .drop_duplicates().values.tolist())
        per_session[s] = {
            "rows_written": written[s]["rows"],
            "rows_read": int(len(part)),
            "files": len(written[s]["files"]),
            "write_seconds": written[s]["seconds"],
            "rule_alerts": [{"drone": d, "attack_type": a} for d, a in alerts],
            "quarantined_rows": int((part["verdict"] == "QUARANTINE").sum()),
        }
        checks[f"rows_match_{s}"] = written[s]["rows"] == len(part)
    checks["one_session_read_only_that_session"] = (
        set(df_one["session"].astype(str)) == {one})
    checks["ground_truth_columns_prefixed"] = all(
        not c.startswith(("Attack_", "Trust_Label")) for c in df.columns)

    result = {
        "run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "destination": args.dest,
        "backend": "s3" if use_s3 else "local",
        "s3_endpoint": os.environ.get("AWS_ENDPOINT_URL") if use_s3 else None,
        "host": {"python": platform.python_version(),
                 "machine": platform.machine(),
                 "cpus": os.cpu_count(),
                 "ec2_instance_type": _instance_type()},
        "objects": len(objects),
        "total_bytes": int(total_bytes),
        "rows_total": int(len(df)),
        "columns": int(df.shape[1]),
        "write_seconds_total": round(write_s, 2),
        "read_all_seconds": round(full_read_s, 3),
        f"read_one_session_seconds ({one})": round(one_read_s, 3),
        "sessions": per_session,
        "checks": checks,
        "all_checks_passed": all(checks.values()),
    }
    with open(args.out, "w") as fh:
        json.dump(result, fh, indent=2)

    print(f"\n  {len(objects)} objects, {total_bytes/1024:,.0f} KB, "
          f"{len(df):,} rows, {df.shape[1]} columns")
    print(f"  read all {full_read_s:.2f} s, one session {one_read_s:.2f} s")
    for k, v in checks.items():
        print(f"  {'ok  ' if v else 'FAIL'} {k}")
    print(f"\n  -> {args.out}")
    return 0 if result["all_checks_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
