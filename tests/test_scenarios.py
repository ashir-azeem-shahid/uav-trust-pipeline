"""The test-option labels name the simulated scenario, from the data when it is there."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config as C
from dashboard.scenarios import scenario_of, session_label


def test_label_read_from_the_attack_type_column(tmp_path):
    f = tmp_path / "x.csv"
    f.write_text(f"Timestamp,{C.C_ATK_TYPE}\n12:00:00,\n12:00:01,MITM\n12:00:02,MITM\n")
    assert scenario_of("whatever", f) == "MITM"


def test_falls_back_to_the_recording_name_when_not_on_disk(tmp_path):
    assert scenario_of("DataManipulation2", tmp_path / "missing.csv") == "Data manipulation"
    assert scenario_of("CriticalNode", None) == "Critical Node"


def test_session_label():
    assert session_label(2, "MITM") == "Session 2: MITM scenario"


def test_the_pipeline_never_imports_the_label():
    # only the dashboard's test option uses it
    root = Path(__file__).resolve().parent.parent
    for mod in ("replay.py", "dq.py", "rules.py", "detect.py", "ml.py", "feed.py",
                "trust_state.py", "respond.py"):
        assert "scenarios" not in (root / mod).read_text(), mod
