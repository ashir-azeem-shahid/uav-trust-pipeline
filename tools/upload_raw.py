"""
tools/upload_raw.py
===================
Puts the raw AirSim recordings into the S3 raw zone, unchanged, with a
SHA-256 manifest. The pipeline then picks them up from there
(`produce.py --source s3://...`, see sources.py).

    AirSim CSV (local)  --this tool-->  s3://bucket/prefix/raw/*.csv
                                        s3://bucket/prefix/raw/manifest.json

The files are not cleaned, labelled or classified here: the raw zone keeps
the simulator's bytes, so any later result can be traced back to them.

Usage
-----
  python tools/upload_raw.py s3://my-bucket/uav/raw/
  python tools/upload_raw.py s3://my-bucket/uav/raw/ --dry-run
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config as C          # noqa: E402
import sources as S         # noqa: E402


def session_files() -> list[Path]:
    return [C.BASELINE, C.BASELINE_HELD_OUT, *C.ATTACK_SESSIONS.values()]


def build_manifest(files: list[Path]) -> dict:
    return {
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "source": "AirSim digital twin recordings (Fecak), unchanged",
        "files": {f.name: {"sha256": S.sha256(f), "bytes": f.stat().st_size}
                  for f in files},
    }


def upload(uri: str, files: list[Path], client=None, dry_run: bool = False) -> dict:
    bucket, prefix = S.split_s3(uri)
    manifest = build_manifest(files)
    if dry_run:
        return manifest
    if client is None:
        import boto3
        client = boto3.client("s3")
    for f in files:
        client.upload_file(str(f), bucket, prefix + f.name)
    client.put_object(Bucket=bucket, Key=prefix + S.MANIFEST,
                      Body=json.dumps(manifest, indent=2).encode(),
                      ContentType="application/json")
    return manifest


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("uri", help="S3 raw prefix, e.g. s3://my-bucket/uav/raw/")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the manifest, upload nothing")
    args = ap.parse_args()
    files = session_files()
    missing = [f for f in files if not f.exists()]
    if missing:
        sys.exit(f"missing: {', '.join(map(str, missing))} (clone bsc-reference first)")
    m = upload(args.uri, files, dry_run=args.dry_run)
    for name, e in m["files"].items():
        print(f"  {name:<40} {e['bytes']:>9,} B  sha256 {e['sha256'][:12]}")
    print(("would upload" if args.dry_run else "uploaded") +
          f" {len(m['files'])} files + manifest to {args.uri}")


if __name__ == "__main__":
    main()
