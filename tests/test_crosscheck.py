"""Our contract check and Soda's result table line up check by check."""
import json
from pathlib import Path

import pandas as pd

import dq_crosscheck as X

ROOT = Path(__file__).resolve().parent.parent


def test_parse_saved_soda_result():
    r = json.loads((ROOT / "results_soda.json").read_text())
    checks = X.parse_soda_log(r["log"])
    assert len(checks) == r["summary"]["checks"]
    warned = {c["check"] for c in checks if c["outcome"] == "warn"}
    assert warned == set(r["warned_checks"])


def test_clause_names_match_contract():
    assert X.clause_of("Distance_m in_range (accuracy, warning)") == "Distance_m.in_range"
    assert X.clause_of("Timestamp present (ODCS required)") == "Timestamp.required"
    assert X.clause_of("required_on_inter (completeness, warning)") == "required_on_inter"


def test_ours_finds_a_broken_trust_value(tmp_path):
    d = tmp_path / "session=t"
    d.mkdir()
    row = {"ts_original": "2025-01-01 00:00:00", "requester": "Drone1", "contacted": "Drone2",
           "swarm": "S1", "exchange_type": "timeout", "distance_m": 5.0, "Trust_Score": 0.7}
    bad = {**row, "Trust_Score": 1.7}
    pd.DataFrame([row, row, bad]).to_parquet(d / "part-00000.parquet")
    o = X.ours(tmp_path)
    assert o["rows"] == 3
    assert o["failing"].get("Trust_Score.in_range") == 1
    soda = {"checks": [{"column": "Trust_Score", "check": "Trust_Score in_range (conformity, error)",
                        "level": "fail", "outcome": "fail", "failing": 1}]}
    (row_,) = X.compare(o, soda)
    assert row_["agree"] and row_["ours"] == "fail"
