"""The final-run additions: typed archive columns and the live scorer."""
import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import sink  # noqa: E402
import live_eval as LE  # noqa: E402
import session_report as SR  # noqa: E402


def _row(verdict=None, t=0.0):
    return {"t_session": t, "contacted": "Drone1", "verdict": verdict,
            "verdict_track": None, "verdict_reason": None,
            "verdict_attack_type": "MITM" if verdict else None,
            "verdict_stage": "rule" if verdict else None,
            "detection_delay_s": None, "dq_score": None,
            "gt_attack_type": None, "gt_attack_target": None, "gt_malicious": False}


def test_parts_without_verdicts_read_back_together(tmp_path):
    # a calm part (no verdict at all) and a part with one alert
    sink._flush([_row() for _ in range(3)], str(tmp_path), "s", 0, False)
    sink._flush([_row(), _row("MALICIOUS", 1.0)], str(tmp_path), "s", 1, False)
    df = pd.read_parquet(tmp_path / "session=s")
    assert len(df) == 5
    assert (df["verdict"] == "MALICIOUS").sum() == 1
    assert len(SR._read_rows(str(tmp_path / "session=s"))) == 5


def _flight(att, iso, honest, fi, named, true):
    return {"attacked": att, "attacked_isolated": iso, "honest_drones": honest,
            "honest_isolated": fi, "honest_monitor_at_end": [],
            "type_named_correctly": named == true, "isolation_delay_s": 20.0 if iso else None,
            "matrix": {"attacked": {"MALICIOUS": len(iso), "TRUSTWORTHY": len(att) - len(iso)},
                       "honest": {"TRUSTWORTHY": honest - len(fi), "MALICIOUS": len(fi)}}}


def test_aggregate_counts_drones_and_flights():
    s = LE.aggregate([_flight(["A"], ["A"], 50, [], "MITM", "MITM"),
                      _flight(["B", "C"], ["B"], 50, ["H"], "Sybil", "MITM")])
    assert s["attacked_drones_isolated"]["k"] == 2 and s["attacked_drones_isolated"]["n"] == 3
    assert s["flights_attack_isolated"]["k"] == 2
    assert s["attack_type_named_correctly"]["k"] == 1
    assert s["honest_drones_falsely_isolated"]["k"] == 1
    d = s["drone_level"]
    assert (d["tp"], d["fn"], d["fp"]) == (2, 1, 1)
    assert abs(d["f1"] - 2 / 3) < 1e-3
    assert s["truth_x_final_state"]["attacked"]["MALICIOUS"] == 2


def test_type_names_match_across_spellings():
    assert LE._norm("Critical Node") == LE._norm("CriticalNode")
