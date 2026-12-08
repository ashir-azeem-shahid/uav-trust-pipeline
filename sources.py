"""
sources.py
==========
Where the raw AirSim recordings are picked up from: a local folder (the
default, bsc-reference/simulation/sessions) or an S3 "raw" prefix.

    AirSim CSV  ->  S3 raw/  ->  produce.py  ->  Redpanda  ->  detect.py
                                                           ->  sink.py -> S3 processed/

The raw zone holds the CSVs exactly as the simulator wrote them: unlabelled
input, not classified or changed in any way. Classification into
Trustworthy / Monitor / Malicious happens downstream, in the pipeline.

How S3 is read
--------------
The pipeline reads every session with plain file access (pandas, csv), so an
S3 source is downloaded once into a local cache (.cache/raw/<bucket>/<prefix>)
and the paths in config.py are pointed at the cache. Every file is checked
against the SHA-256 manifest that tools/upload_raw.py wrote next to the
CSVs, so what the pipeline reads is provably the bytes that were uploaded
(integrity and lineage, ISO/IEC 25012 "traceability").

Select the source in one of two ways:
    python produce.py CriticalNode --source s3://my-bucket/uav/raw/
    UAV_SOURCE=s3://my-bucket/uav/raw/ python train_ml.py

Credentials come from the usual boto3 chain (the EC2 instance role in the
AWS deployment, see docs/aws_setup.md). Nothing here hard-codes a key.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

MANIFEST = "manifest.json"
CACHE = Path(".cache") / "raw"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def split_s3(uri: str) -> tuple[str, str]:
    """'s3://bucket/a/b/' -> ('bucket', 'a/b/')."""
    if not uri.startswith("s3://"):
        raise ValueError(f"not an s3:// URI: {uri!r}")
    rest = uri[len("s3://"):]
    bucket, _, prefix = rest.partition("/")
    if not bucket:
        raise ValueError(f"no bucket in {uri!r}")
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    return bucket, prefix


def fetch_s3(uri: str, names: list[str], cache: Path = CACHE, client=None) -> Path:
    """
    Download the named CSVs (and the manifest) from an S3 prefix into the
    cache and verify each against the manifest. Returns the local folder.
    A file already cached with the right hash is not downloaded again.
    """
    bucket, prefix = split_s3(uri)
    if client is None:
        import boto3
        client = boto3.client("s3")
    local = cache / bucket / prefix
    local.mkdir(parents=True, exist_ok=True)
    man_path = local / MANIFEST
    client.download_file(bucket, prefix + MANIFEST, str(man_path))
    manifest = json.loads(man_path.read_text())["files"]
    for name in names:
        if name not in manifest:
            raise FileNotFoundError(f"{name} is not in {uri}{MANIFEST}")
        dst = local / name
        if not (dst.exists() and sha256(dst) == manifest[name]["sha256"]):
            client.download_file(bucket, prefix + name, str(dst))
        got = sha256(dst)
        if got != manifest[name]["sha256"]:
            raise ValueError(f"{name}: SHA-256 {got[:12]} does not match the "
                             f"manifest ({manifest[name]['sha256'][:12]})")
    return local


def resolve(source: str | None, names: list[str]) -> Path | None:
    """Folder that holds the session CSVs for this source (None = default)."""
    if not source:
        return None
    if source.startswith("s3://"):
        return fetch_s3(source, names)
    p = Path(source)
    if not p.is_dir():
        raise FileNotFoundError(f"source folder {source!r} not found")
    return p


def from_env() -> str | None:
    return os.environ.get("UAV_SOURCE") or None
