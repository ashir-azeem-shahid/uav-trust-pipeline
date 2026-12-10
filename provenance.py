"""
provenance.py
=============
Where a results file came from: the commit, whether files differed from it,
the machine and the library versions. Every results_*.json carries this
block under "provenance" (tools/stamp_results.py adds it after a run and
back-fills older files from git history), so a number quoted in the thesis
can be traced to the code and machine that produced it (audit 2026-12-09).
"""

from __future__ import annotations

import os
import platform
from datetime import datetime, timezone


def _versions() -> dict:
    out = {"python": platform.python_version()}
    for mod in ("numpy", "pandas", "sklearn", "confluent_kafka", "pyarrow"):
        try:
            m = __import__(mod)
            out[mod] = getattr(m, "__version__", None) or getattr(m, "version", lambda: None)()
        except Exception:
            out[mod] = None
    return out


def machine() -> dict:
    m = {"platform": platform.platform(), "cpus": os.cpu_count()}
    try:
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).resolve().parent / "tools"))
        from storage_check import _instance_type      # EC2 only, else None
        it = _instance_type()
        if it:
            m["ec2_instance_type"] = it
    except Exception:
        pass
    return m


def provenance() -> dict:
    from session_events import git_commit
    return {"stamped": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "how": "written by the run",
            **git_commit(), "machine": machine(), "versions": _versions()}
