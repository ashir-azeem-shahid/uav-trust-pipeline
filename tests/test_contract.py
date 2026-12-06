"""Data contract (ODCS), feed observability, DQ score bands, quarantine zone."""

import copy
import itertools
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import config as C          # noqa: E402
import contract as K        # noqa: E402
import dq as DQ             # noqa: E402
import observability as O   # noqa: E402

need_data = pytest.mark.skipif(not C.BASELINE.exists(), reason="reference data not present")


def test_contract_is_valid_odcs():
    import jsonschema
    import yaml
    doc = yaml.safe_load(K.CONTRACT.read_text())
    schema = json.loads((ROOT / "contracts" / "odcs-json-schema-v3.2.0.json").read_text())
    jsonschema.validate(doc, schema)
    assert doc["apiVersion"] == "v3.2.0"


def test_soda_contract_is_generated_from_odcs():
    sys.path.insert(0, str(ROOT / "tools"))
    import odcs_to_soda as S
    import yaml
    on_disk = yaml.safe_load((ROOT / "contracts" / "uav_telemetry.soda.yaml").read_text())
    assert on_disk == S.build(), "re-run tools/odcs_to_soda.py"


def _msgs(n=4000, session="CriticalNode"):
    import replay as R
    return [m for _k, m, _o in itertools.islice(R.replay_with_onset(session), n)
            if m["role"] == "target"]


@need_data
def test_recorded_clean_traffic_breaks_no_error_clause():
    k = K.Contract()
    assert not any(K.errors(k.check(m)) for m in _msgs())


@need_data
def test_format_breaks_are_errors_with_the_clause():
    k = K.Contract()
    m = next(x for x in _msgs() if x["exchange_type"] != "timeout")
    bad = copy.deepcopy(m)
    bad["trust"]["Trust_RI"] = "0.9"                     # text instead of a number
    assert ("Trust_RI.type", "error") in [(c, s) for c, s, _ in k.check(bad)]
    bad = copy.deepcopy(m)
    bad["exchange_type"] = "broadcast"
    assert any(c == "Exchange_Type.allowed_values" for c, _s, _d in K.errors(k.check(bad)))
    bad = copy.deepcopy(m)
    bad["requester"] = None
    assert any(c == "Requester.required" for c, _s, _d in K.errors(k.check(bad)))


@need_data
def test_plausibility_is_a_warning_not_a_rejection():
    """An attack can produce impossible values; they must reach the rules."""
    k = K.Contract()
    m = copy.deepcopy(next(x for x in _msgs() if x["exchange_type"] != "timeout"))
    m["dt"]["DT_RotorAvgSpeed"] = 50.0
    v = k.check(m)
    assert v and not K.errors(v)


@need_data
def test_schema_drift_is_reported():
    import pandas as pd
    df = pd.read_csv(C.BASELINE, nrows=5).rename(columns={"Trust_RI": "Trust_RI_v2"})
    d = K.Contract().check_columns(df.columns)
    assert d == {"missing": ["Trust_RI"], "unexpected": ["Trust_RI_v2"]}


def _feed():
    return O.FeedMonitor(K.Contract())


def test_freshness_warning_and_failure():
    f = _feed()
    base = {"dt": {}, "trust": {}}
    assert f.observe({**base, "t_session": 0}) == []
    w = f.observe({**base, "t_session": 40})
    assert w[0]["verdict"] == "FEED_STALE" and w[0]["severity"] == "warning"
    x = f.observe({**base, "t_session": 200})
    assert x[0]["severity"] == "failure" and x[0]["drone"] == O.FEED


def test_volume_flood_and_unknown_field():
    f = _feed()
    out = []
    for i in range(f.max_rows + 1):
        out += f.observe({"t_session": 0, "dt": {}, "trust": {}})
    out += f.observe({"t_session": 15, "dt": {"DT_NewSensor": 1.0}, "trust": {}})
    kinds = {v["verdict"] for v in out}
    assert kinds == {"FEED_VOLUME", "FEED_SCHEMA"}


@need_data
def test_contract_stage_changes_no_verdict_on_recorded_sessions():
    """Off by default; switched on, the recorded sessions give the same
    rule verdicts (no record is rejected)."""
    import replay as R
    from detect import Pipeline

    def verdicts(contract):
        p = Pipeline(contract=contract)
        out = []
        for _k, m, _o in itertools.islice(R.replay_with_onset("DataManipulation"), 12000):
            v = p.handle(m)
            if v and v["verdict"] != "QUARANTINE":
                out.append((v["drone"], v["verdict"], v["t_session"]))
        return out, p.contract_rejected

    plain, _ = verdicts(False)
    with_contract, rejected = verdicts(True)
    assert plain == with_contract and rejected == 0


def test_bands():
    assert DQ.band(100) == "Passing" and DQ.band(90) == "Passing"
    assert DQ.band(89.9) == "Warning" and DQ.band(76) == "Warning"
    assert DQ.band(75.9) == "Failing" and DQ.band(None) is None


@need_data
def test_quarantine_zone(tmp_path):
    import pandas as pd
    import sink
    rows = [{"verdict": "QUARANTINE", "verdict_reason": "validity: Trust_RI=1.7 outside [0,1]",
             "contacted": "Drone1"}, {"verdict": None, "verdict_reason": None,
                                      "contacted": "Drone2"}]
    sink.QUARANTINE = True
    try:
        sink._flush(rows, str(tmp_path), "S", 0, False)
    finally:
        sink.QUARANTINE = False
    q = pd.read_parquet(tmp_path / "quarantine" / "session=S" / "part-00000.parquet")
    main = pd.read_parquet(tmp_path / "session=S" / "part-00000.parquet")
    assert list(q["contacted"]) == ["Drone1"] and len(main) == 2
