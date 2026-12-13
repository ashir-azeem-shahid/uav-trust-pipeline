"""
dq_crosscheck.py
================
Our data contract against Soda Core, check by check, on the same archive.

Both engines check the archived Parquet against one specification
(contracts/uav_telemetry.odcs.yaml; Soda reads the generated
uav_telemetry.soda.yaml). Ours is contract.Contract, the code that runs at
ingest. Soda Core is an independent, open-source engine. If they agree on
every check, the in-pipeline check does what the contract says; if they
disagree, one of the two implementations is wrong, and the row says where.

  parse_soda_log(log)   Soda's result table -> one dict per check
  ours(archive)         contract.Contract over every archived row
  run_soda(archive)     tools/soda_check.py in Soda's own environment
                        (writes results_soda_demo.json, never the saved runs)
  load_saved(kind)      a saved AWS run: Soda's result + the comparison
  compare(ours, soda)   the side-by-side table the dashboard shows

Soda lives in its own environment (requirements-soda.txt). Its Python is
found through UAV_SODA_PYTHON or .venv-soda/bin/python; without it the
dashboard shows the last saved Soda result (results_soda.json) and says when
it was made.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SODA_RESULT = ROOT / "results_soda.json"
# a Soda run started from the dashboard goes here, never over the saved runs
DEMO_RESULT = ROOT / "results_soda_demo.json"
# the saved runs on the S3 archive of the final AWS live run:
# (label, Soda result, our contract next to it)
SAVED_RUNS = {
    # ML-first run 20261213T045352Z, checked by run 20261213T142029Z (commit 4f048bb)
    "mlfirst-clean": ("AWS ML-first run, recorded flights", "results_soda_mlfirst_live-rec-flight.json",
                      "results_dq_crosscheck_mlfirst_live-rec-flight.json"),
    "mlfirst-fault": ("AWS ML-first run, recorded flights with faults",
                      "results_soda_mlfirst_live-recfault-flight.json",
                      "results_dq_crosscheck_mlfirst_live-recfault-flight.json"),
    "clean": ("AWS live run, clean", "results_soda.json", "results_dq_crosscheck.json"),
    "fault": ("AWS live run, with faults", "results_soda_fault.json",
              "results_dq_crosscheck_fault.json"),
}

_ROW = re.compile(r"^\|\s*([^|]*?)\s*\|\s*([^|]*?)\s*\|\s*level:\s*(\w+)[^|]*\|\s*(.*?)\s*\|\s*([^|]*?)\s*\|\s*$")
_OUT = {"PASSED": "pass", "WARN": "warn", "FAILED": "fail", "FAIL": "fail"}


def parse_soda_log(log: str) -> list[dict]:
    """One entry per check in Soda's table: column, name, level, outcome, failing rows."""
    checks, cur, col = [], None, ""
    for line in log.splitlines():
        if line.startswith("+-"):
            cur = None
            continue
        m = _ROW.match(line)
        if m and m.group(2):
            c, name, level, outcome, diag = m.groups()
            col = c or col
            word = re.sub(r"[^A-Z]", "", outcome)
            cur = {"column": col, "check": name, "level": level,
                   "outcome": _OUT.get(word, word.lower() or "?"), "failing": None}
            checks.append(cur)
            line_diag = diag
        elif cur is not None and line.startswith("|"):
            line_diag = line.rsplit("|", 2)[-2].strip()
        else:
            continue
        mm = re.match(r"(invalid_count|missing_count|failed_rows_count|duplicate_count):\s*(\d+)", line_diag)
        if mm and cur["failing"] is None:
            # a missing check counts missing rows; an invalid check counts invalid rows
            if (mm.group(1) == "missing_count") == ("present" in cur["check"]) or mm.group(1) != "missing_count":
                cur["failing"] = int(mm.group(2))
    return checks


def clause_of(soda_name: str) -> str:
    """'Distance_m in_range (accuracy, warning)' -> 'Distance_m.in_range';
    'Timestamp present (ODCS required)' -> 'Timestamp.required'."""
    base = soda_name.split(" (")[0].strip()
    parts = base.split(" ")
    if len(parts) == 1:
        return base
    name, what = parts[0], " ".join(parts[1:])
    return f"{name}.required" if what == "present" else f"{name}.{what}"


def _rows(archive: str | Path):
    import pandas as pd
    files = sorted(Path(archive).glob("session=*/*.parquet"))
    if not files:
        return None, 0
    frames = [d for d in (pd.read_parquet(f) for f in files) if len(d)]
    df = pd.concat(frames, ignore_index=True)
    return df, len(files)


def ours(archive: str | Path) -> dict:
    """Run contract.Contract.check over every archived row; count failing rows per clause."""
    import contract as K
    df, n_files = _rows(archive)
    if df is None:
        return {"rows": 0, "files": 0, "failing": {}, "columns_missing": [], "at": time.time()}
    c = K.Contract()
    top = {v: k for k, v in K.TOP.items()}            # sink column -> contract column
    skip = {"t_session", "dq_score", "detection_delay_s"} | {x for x in df.columns
            if x.startswith("verdict") or x.startswith("gt_")}
    other = [x for x in df.columns if x not in skip and x not in top]
    failing: dict[str, int] = {}
    t0 = time.perf_counter()
    for rec in df.to_dict("records"):
        msg = {K.TOP[top[x]]: (None if _nan(rec.get(x)) else rec.get(x)) for x in top if x in rec}
        msg["dt"] = {x: rec[x] for x in other if not _nan(rec.get(x))}
        for clause in {v[0] for v in c.check(msg)}:
            failing[clause] = failing.get(clause, 0) + 1
    present = [top.get(x, x) for x in df.columns]
    missing = [n for n in c.columns if n not in present
               and "evaluation-only" not in (c.props[n].get("tags") or [])]
    return {"rows": len(df), "files": n_files, "failing": failing, "columns_missing": missing,
            "seconds": round(time.perf_counter() - t0, 2), "at": time.time(),
            "severity": {f"{n}.{q.get('name')}": q.get("severity", "error")
                         for n, p in c.props.items() for q in p.get("quality", [])}}


def _nan(v) -> bool:
    return v is None or (isinstance(v, float) and v != v)


def soda_python() -> str | None:
    for p in (os.environ.get("UAV_SODA_PYTHON"), str(ROOT / ".venv-soda" / "bin" / "python")):
        if p and Path(p).exists():
            return p
    return None


def run_soda(archive: str | Path, timeout: int = 600, out: str | Path = DEMO_RESULT) -> dict:
    py = soda_python()
    if py is None:
        return {"ok": False, "error": "Soda environment not found (set UAV_SODA_PYTHON or create .venv-soda)"}
    out = Path(out)
    out.unlink(missing_ok=True)
    p = subprocess.run([py, str(ROOT / "tools" / "soda_check.py"), str(archive), "--out", str(out)],
                       capture_output=True, text=True, timeout=timeout,
                       env={**os.environ, "SODA_CORE_TELEMETRY_ENABLED": "false"})
    return {"ok": p.returncode in (0, 1, 2, 3) and out.exists(),
            "error": None if out.exists() else p.stderr[-2000:]}


def load_soda(path: str | Path = SODA_RESULT) -> dict | None:
    path = Path(path)
    if not path.exists():
        return None
    r = json.loads(path.read_text())
    r["checks"] = r.get("checks") or parse_soda_log(r.get("log", ""))
    r["at"] = r.get("at") or path.stat().st_mtime
    return r


def load_saved(kind: str) -> tuple[dict, dict] | None:
    """A saved run (SAVED_RUNS): Soda's result and the side-by-side comparison."""
    _label, soda_f, xc_f = SAVED_RUNS[kind]
    s, xc = load_soda(ROOT / soda_f), ROOT / xc_f
    if s is None or not xc.exists():
        return None
    return s, json.loads(xc.read_text())


def compare(o: dict, s: dict | None) -> list[dict]:
    """One row per Soda check: what each engine found on the same rows."""
    rows = []
    for ch in (s or {}).get("checks", []):
        name = ch["check"]
        if name.startswith("Schema") or ch["column"] == "" and "schema" in name.lower():
            ours_fail = len(o.get("columns_missing", []))
            kind = "schema"
        elif "row count" in name.lower() or "row_count" in name.lower():
            ours_fail = 0 if o.get("rows") else 1
            kind = "row count"
        else:
            ours_fail = o["failing"].get(clause_of(name), 0)
            kind = "rows"
        sev = "warning" if ch["level"] == "warn" else "error"
        ours_out = "pass" if ours_fail == 0 else ("warn" if sev == "warning" else "fail")
        soda_fail = ch["failing"] if ch["failing"] is not None else (0 if ch["outcome"] == "pass" else None)
        rows.append({"check": name.split(" (")[0], "column": ch["column"], "severity": sev, "kind": kind,
                     "ours_failing": ours_fail, "ours": ours_out,
                     "soda_failing": soda_fail, "soda": ch["outcome"],
                     "agree": ours_out == ch["outcome"] and (soda_fail is None or kind != "rows" or soda_fail == ours_fail)})
    return rows
