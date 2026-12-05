"""The storage tier writes every target-role row once, keeps rule alerts
with their attack type, and partitions by session (sink.py)."""

import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config as C  # noqa: E402
import sink  # noqa: E402

pytestmark = pytest.mark.skipif(
    not Path(C.ATTACK_SESSIONS["DataManipulation"]).exists(),
    reason="reference sessions not cloned into bsc-reference/")


def test_archive_round_trip(tmp_path):
    r = sink.from_replay("DataManipulation", str(tmp_path), use_s3=False,
                         quiet=True)
    assert r["rows"] > 0 and r["files"]
    df = pd.read_parquet(tmp_path)
    assert len(df) == r["rows"]
    assert set(df["session"].astype(str)) == {"DataManipulation"}
    alerts = df[df["verdict_stage"] == "rule"]
    assert not alerts.empty
    assert set(alerts["verdict_attack_type"]) == {"DataManipulation"}
    # ground truth is archived only under the gt_ prefix
    assert "gt_attack_target" in df.columns
    assert not any(c.startswith(("Attack_", "Trust_Label")) for c in df.columns)
