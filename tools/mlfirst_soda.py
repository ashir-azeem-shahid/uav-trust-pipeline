"""
tools/mlfirst_soda.py
=====================
Soda Core cross-check on the archive of an ML-first run: our data contract
(contract.py) and Soda Core check the same archived Parquet of one flight
group (for example live-rec-flight, live-recfault-flight) against the ODCS contract, check by
check. The same code as the dashboard's step 3 cross-check
(dashboard/soda_runs.check), run from the runbook so the result carries a
provenance block.

The ML-first sink runs without --events, so it writes no _runs/ cards and the
groups never count as "closed": this tool checks a group that has archived
flights, and states the number of flights in the result. Run it after the run
has finished (the runbook's exit-0 line), never during one.

  UAV_SODA_PYTHON=.venv-soda/bin/python python tools/mlfirst_soda.py \\
      --archive s3://<bucket>/uav-mlfirst/<run time> --groups live-rec-flight live-recfault-flight --out-dir results/
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def runs_of(archive: str):
    from dashboard import soda_runs as R
    archive = archive.rstrip("/")
    if archive.startswith("s3://"):
        parent, stamp = archive.rsplit("/", 1)
        return [r for r in R.s3_runs(parent + "/", newest=1000) if r.stamp == stamp]
    return R.local_runs(archive)


def soda_version(py: str) -> str | None:
    p = subprocess.run([py, "-c", "import importlib.metadata as m; print(m.version('soda-core'))"],
                       capture_output=True, text=True)
    return p.stdout.strip() or None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--archive", required=True, help="the run's archive root (s3://... or a local folder)")
    ap.add_argument("--groups", nargs="+", default=["live-rec-flight", "live-recfault-flight"])
    ap.add_argument("--out-dir", required=True)
    a = ap.parse_args()
    import dq_crosscheck as X
    import provenance as PV
    from dashboard import soda_runs as R
    py = X.soda_python()
    if py is None:
        sys.exit("Soda environment not found: create .venv-soda (requirements-soda.txt) "
                 "or set UAV_SODA_PYTHON. Stop.")
    runs = {r.group: r for r in runs_of(a.archive)}
    missing = [g for g in a.groups if g not in runs]
    if missing:
        sys.exit(f"no archived flights for {missing} under {a.archive} "
                 f"(found: {sorted(runs)}). Stop.")
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    summary = {}
    for g in a.groups:
        run = runs[g]
        print(f"== {g}: {len(run.flights)} flights ({', '.join(run.flights)})", flush=True)
        s, xc = R.check(run)
        if s is None:
            sys.exit(f"Soda did not produce a result for {g} (see results_soda_runs/). Stop.")
        prov = {**PV.provenance(), "soda_core": soda_version(py), "archive": a.archive,
                "group": g, "flights": run.flights, "closed_by_sink": len(run.closed),
                "tool": "tools/mlfirst_soda.py"}
        s_out = {**s, "provenance": prov}
        x_out = {**xc, "provenance": prov}
        (out / f"results_soda_mlfirst_{g}.json").write_text(json.dumps(s_out, indent=1, default=str))
        (out / f"results_dq_crosscheck_mlfirst_{g}.json").write_text(json.dumps(x_out, indent=1, default=str))
        summary[g] = {"rows": xc["ours"]["rows"], "files": xc["ours"]["files"],
                      "soda_rows": s.get("rows"), "soda_summary": s.get("summary"),
                      "soda_exit": s.get("exit_code"), "agree": xc["agree"], "checks": xc["checks"],
                      "ours_failing": xc["ours"]["failing"]}
        print(f"  rows ours {xc['ours']['rows']:,} / soda {s.get('rows')}; soda {s.get('summary')}; "
              f"exit {s.get('exit_code')}; agree {xc['agree']} of {xc['checks']}", flush=True)
    (out / "results_soda_mlfirst_summary.json").write_text(
        json.dumps({"provenance": PV.provenance(), "archive": a.archive, "groups": summary}, indent=1))


if __name__ == "__main__":
    main()
