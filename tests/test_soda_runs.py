"""The Soda panel finds the newest finished run by itself and never touches committed results."""
import json

import pandas as pd

import dq_crosscheck as X
from dashboard import soda_runs as R

ROW = {"ts_original": "2025-01-01 00:00:00", "requester": "Drone1", "contacted": "Drone2",
       "swarm": "S1", "exchange_type": "timeout", "distance_m": 5.0, "Trust_Score": 0.7}


def _flight(root, name, closed=True, bad=0):
    d = root / f"session={name}"
    d.mkdir(parents=True)
    pd.DataFrame([ROW, ROW] + [{**ROW, "Trust_Score": 1.7}] * bad).to_parquet(d / "part-00000.parquet")
    if closed:
        m = root / "_runs" / f"session={name}"
        m.mkdir(parents=True)
        (m / "run.json").write_text("{}")


def test_groups_and_finished_runs(tmp_path):
    old, new = tmp_path / "20261201T100000Z", tmp_path / "20261210T120000Z"
    for f in ("live-flight-1", "live-flight-2", "live-fault-flight-1"):
        _flight(old, f)
    _flight(new, "live-flight-1")
    _flight(new, "live-flight-2", closed=False)          # still streaming
    runs = sorted(R.local_runs(tmp_path), key=lambda r: (r.stamp, r.group), reverse=True)
    assert [(r.stamp, r.group, r.done) for r in runs] == [
        ("20261210T120000Z", "live-flight", False),
        ("20261201T100000Z", "live-flight", True),
        ("20261201T100000Z", "live-fault-flight", True)]
    assert R.latest_done(runs).id == "20261201T100000Z_live-flight"


def test_check_saves_per_run_and_never_committed_files(tmp_path, monkeypatch):
    monkeypatch.setattr(R, "RUNS_DIR", tmp_path / "saved")
    monkeypatch.setattr(R, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(X, "soda_python", lambda: None)   # Soda not installed: ours only
    committed = (X.ROOT / "results_soda.json").read_text()
    root = tmp_path / "20261210T120000Z"
    _flight(root, "live-fault-flight-1", bad=1)
    (run,) = R.local_runs(tmp_path)
    s, xc = R.check(run)
    assert s is None and xc["ours"]["rows"] == 3
    assert xc["ours"]["failing"]["Trust_Score.in_range"] == 1
    saved = tmp_path / "saved" / "results_dq_crosscheck_20261210T120000Z_live-fault-flight.json"
    assert json.loads(saved.read_text())["run"] == run.id
    assert R.load(run.id)[1]["ours"]["rows"] == 3
    assert (X.ROOT / "results_soda.json").read_text() == committed


def test_committed_aws_runs_load_from_the_repo():
    s, xc = R.load("20261209T180115Z_live-fault-flight")
    assert xc["agree"] == xc["checks"] == 24
    assert s["summary"]["failed"] == 7


class _FakeS3:
    """list_objects_v2 with Delimiter over a fixed key list."""
    def __init__(self, keys):
        self.keys = keys

    def list_objects_v2(self, Bucket, Prefix, Delimiter, **_):
        subs = sorted({Prefix + k[len(Prefix):].split("/", 1)[0] + "/"
                       for k in self.keys if k.startswith(Prefix) and "/" in k[len(Prefix):]})
        return {"CommonPrefixes": [{"Prefix": p} for p in subs], "IsTruncated": False}


def test_s3_runs_by_run_time():
    keys = ["uav-final/20261209T180115Z/session=live-flight-1/part-0.parquet",
            "uav-final/20261209T180115Z/_runs/session=live-flight-1/run.json",
            "uav-final/20261210T150000Z/session=live-flight-1/part-0.parquet",
            "uav-final/soda/results_soda.json"]
    runs = R.s3_runs("s3://b/uav-final/", client=_FakeS3(keys))
    assert [(r.stamp, r.done, r.root) for r in runs] == [
        ("20261210T150000Z", False, "s3://b/uav-final/20261210T150000Z/"),
        ("20261209T180115Z", True, "s3://b/uav-final/20261209T180115Z/")]
