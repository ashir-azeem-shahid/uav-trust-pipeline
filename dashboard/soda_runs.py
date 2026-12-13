"""
dashboard/soda_runs.py
======================
Finds the runs the sink archived and checks the newest finished one with our
data contract and Soda Core side by side, with no manual step.

A run is one archive root (a sink destination, e.g. s3://<bucket>/uav-final/
<run time>/ on AWS or out/ locally) and one group of flights in it
(live-flight-1..5 is one group, live-fault-flight-1..5 another). A flight is
finished when the sink has closed it: it writes _runs/session=<flight>/run.json
at that moment. A run is finished when all its flights are.

Where to look:
  UAV_S3_ARCHIVE   s3://<bucket>/uav-final/  (one sub-folder per run time)
  UAV_ARCHIVE      local sink folder(s), comma-separated (default: out)

Results are saved per run in results_soda_runs/ (not committed):
  results_soda_<run id>.json, results_dq_crosscheck_<run id>.json
Run ids are "<run time>_<group>", so the newest run sorts first. The two runs
of the final AWS live run are committed as results_soda.json /
results_soda_fault.json (+ results_dq_crosscheck*.json); when those runs are
found they are shown from the committed files and never checked again.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import dq_crosscheck as X

ROOT = X.ROOT
RUNS_DIR = ROOT / "results_soda_runs"
CACHE = Path(os.environ.get("UAV_SODA_CACHE", Path.home() / ".cache" / "uav-soda"))
STAMP = re.compile(r"^\d{8}T\d{6}Z$")
# runs whose results are committed: run id -> SAVED_RUNS key
COMMITTED = {"20261213T045352Z_live-rec-flight": "mlfirst-clean",       # newest first
             "20261213T045352Z_live-recfault-flight": "mlfirst-fault",
             "20261209T180115Z_live-flight": "clean",
             "20261209T180115Z_live-fault-flight": "fault"}


@dataclass
class Run:
    root: str                      # archive root (local folder or s3:// prefix)
    group: str                     # flight group, e.g. live-flight
    stamp: str                     # run time, YYYYMMDDTHHMMSSZ
    flights: list[str] = field(default_factory=list)
    closed: list[str] = field(default_factory=list)

    @property
    def id(self) -> str:
        return f"{self.stamp}_{self.group}"

    @property
    def done(self) -> bool:
        return bool(self.flights) and set(self.flights) <= set(self.closed)

    @property
    def label(self) -> str:
        t = time.strptime(self.stamp, "%Y%m%dT%H%M%SZ")
        where = "S3" if self.root.startswith("s3://") else "local"
        return f"{time.strftime('%d %b %H:%M UTC', t)} · {self.group} · {where}"


def group_of(flight: str) -> str:
    return re.sub(r"-\d+$", "", flight)


def _runs_in(root: str, flights: list[str], closed: list[str], stamp: str) -> list[Run]:
    runs: dict[str, Run] = {}
    for f in flights:
        g = group_of(f)
        runs.setdefault(g, Run(root, g, stamp)).flights.append(f)
    for r in runs.values():
        r.closed = [c for c in closed if group_of(c) == r.group]
    return list(runs.values())


def _sessions(names) -> list[str]:
    return sorted(n.split("=", 1)[1].strip("/") for n in names if n.startswith("session="))


def local_runs(base: str | Path) -> list[Run]:
    """Runs under a local sink folder, or under its run-time sub-folders."""
    base = Path(base)
    if not base.is_dir():
        return []
    roots = [base] + [p for p in base.iterdir() if p.is_dir() and STAMP.match(p.name)]
    out = []
    for root in roots:
        flights = _sessions(p.name for p in root.glob("session=*") if p.is_dir())
        if not flights:
            continue
        closed = _sessions(p.parent.name for p in root.glob("_runs/session=*/run.json"))
        if STAMP.match(root.name):
            stamp = root.name
        else:   # a plain folder: the time of its newest file
            newest = max(p.stat().st_mtime for p in root.glob("session=*/*.parquet"))
            stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(newest))
        out += _runs_in(str(root), flights, closed, stamp)
    return out


def _s3():
    import boto3
    return boto3.client("s3")


def _split(uri: str) -> tuple[str, str]:
    b, _, k = uri[len("s3://"):].partition("/")
    return b, (k.rstrip("/") + "/") if k else ""


def _prefixes(client, bucket: str, prefix: str) -> list[str]:
    out, tok = [], None
    while True:
        kw = {"Bucket": bucket, "Prefix": prefix, "Delimiter": "/"}
        if tok:
            kw["ContinuationToken"] = tok
        r = client.list_objects_v2(**kw)
        out += [p["Prefix"][len(prefix):] for p in r.get("CommonPrefixes", [])]
        if not r.get("IsTruncated"):
            return out
        tok = r["NextContinuationToken"]


def s3_runs(uri: str, client=None, newest: int = 12) -> list[Run]:
    """Runs under s3://<bucket>/<prefix>/<run time>/ (the newest few run times)."""
    client = client or _s3()
    bucket, prefix = _split(uri)
    stamps = sorted((p.strip("/") for p in _prefixes(client, bucket, prefix)
                     if STAMP.match(p.strip("/"))), reverse=True)[:newest]
    out = []
    for s in stamps:
        root = f"{prefix}{s}/"
        flights = _sessions(_prefixes(client, bucket, root))
        if not flights:
            continue
        closed = _sessions(_prefixes(client, bucket, f"{root}_runs/"))
        out += _runs_in(f"s3://{bucket}/{root}", flights, closed, s)
    return out


def find_runs() -> tuple[list[Run], list[str]]:
    """Every run found, newest first, and any place that could not be read."""
    runs, problems = [], []
    for base in filter(None, os.environ.get("UAV_ARCHIVE", "out").split(",")):
        runs += local_runs(base.strip())
    s3 = os.environ.get("UAV_S3_ARCHIVE")
    if s3:
        try:
            runs += s3_runs(s3)
        except Exception as e:        # no credentials, no network, no bucket
            problems.append(f"{s3}: {type(e).__name__}: {e}"[:300])
    runs.sort(key=lambda r: (r.stamp, r.group), reverse=True)
    return runs, problems


def latest_done(runs: list[Run]) -> Run | None:
    return next((r for r in runs if r.done), None)


def paths(run: Run) -> tuple[Path, Path]:
    return RUNS_DIR / f"results_soda_{run.id}.json", RUNS_DIR / f"results_dq_crosscheck_{run.id}.json"


def stage(run: Run, client=None) -> Path:
    """A folder with only this run's flights, as session=<flight>/*.parquet."""
    dst = CACHE / run.id
    dst.mkdir(parents=True, exist_ok=True)
    if run.root.startswith("s3://"):
        client = client or _s3()
        bucket, root = _split(run.root)
        for f in run.flights:
            pre = f"{root}session={f}/"
            for page in client.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=pre):
                for o in page.get("Contents", []):
                    if not o["Key"].endswith(".parquet"):
                        continue
                    p = dst / f"session={f}" / o["Key"][len(pre):]
                    if p.exists() and p.stat().st_size == o["Size"]:
                        continue
                    p.parent.mkdir(parents=True, exist_ok=True)
                    client.download_file(bucket, o["Key"], str(p))
    else:
        for f in run.flights:
            link = dst / f"session={f}"
            if not link.exists():
                link.symlink_to(Path(run.root).resolve() / f"session={f}", target_is_directory=True)
    return dst


def load(run_id: str) -> tuple[dict, dict] | None:
    """Saved results of a run: committed ones first, then results_soda_runs/."""
    if run_id in COMMITTED:
        return X.load_saved(COMMITTED[run_id])
    s_f, x_f = RUNS_DIR / f"results_soda_{run_id}.json", RUNS_DIR / f"results_dq_crosscheck_{run_id}.json"
    if not x_f.exists():
        return None
    return X.load_soda(s_f), json.loads(x_f.read_text())


def check(run: Run, client=None) -> tuple[dict | None, dict]:
    """Our contract and (if installed) Soda on the run's rows; both saved."""
    folder = stage(run, client)
    RUNS_DIR.mkdir(exist_ok=True)
    s_f, x_f = paths(run)
    o = X.ours(folder)
    s = None
    if X.soda_python():
        r = X.run_soda(folder, out=s_f)
        s = X.load_soda(s_f) if r["ok"] else None
    rows = X.compare(o, s)
    same = bool(s) and s.get("rows") == o["rows"]
    xc = {"archive": f"{run.root} {run.group}", "run": run.id, "ours": o, "rows": rows,
          "agree": sum(bool(r["agree"]) for r in rows) if same else None,
          "checks": len(rows), "soda": bool(s)}
    x_f.write_text(json.dumps(xc, indent=1, default=str))
    return s, xc
