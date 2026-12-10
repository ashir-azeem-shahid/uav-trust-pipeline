"""
Fixes from the 2026-12-09 audit:
  * no ground truth on the wire; labels live in a separate file
  * the live detector builds one communication graph across all partitions
  * a live run is scored from what the responder published
"""

import itertools
import sys
import zlib
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import config as C        # noqa: E402

needs_data = pytest.mark.skipif(not C.BASELINE.exists(), reason="reference data not present")


@needs_data
def test_wire_carries_no_ground_truth():
    import replay as R
    for _k, m, _o in itertools.islice(R.replay_all(), 2000):
        w = R.wire(m)
        assert "_gt" not in w and "onset" not in w
        assert w["about"] == m["about"] and w["flight"] == m["flight"]
    assert "R.wire(msg)" in (ROOT / "produce.py").read_text()


@needs_data
def test_labels_file_matches_the_recordings():
    import replay as R
    labels = R.all_labels()
    seen: dict = {}
    for _k, m, _o in R.replay_all():
        f = str(m["flight"])
        s = seen.setdefault(f, {"targets": set(), "onset": None})
        if m["_gt"].get("attack_target"):
            s["targets"].add(m["_gt"]["attack_target"])
        if s["onset"] is None and m.get("onset") is not None:
            s["onset"] = m["onset"]
    for f, lab in labels.items():
        assert lab["onset_s"] == seen[f]["onset"]
        if str(lab["attack_type"]).lower() == "sybil":
            assert lab["attackers"] and all("ghost" in a.lower() for a in lab["attackers"])
            assert lab["attack_target"] not in lab["attackers"]   # the anchor is honest
        else:
            assert set(lab["attackers"]) == seen[f]["targets"]


@needs_data
def test_graph_is_built_across_partitions():
    """Four partitions must give the graph the same verdicts as one stream."""
    from pathlib import Path as P
    if not P(ROOT / "models" / "ml.joblib").exists():
        pytest.skip("no model bundle")
    import replay as R
    from detect import Pipeline

    def run(parts):
        pipe = Pipeline(ml=True)
        out = []
        for _k, m, _o in R.replay_with_onset("Sybil"):
            pipe.handle(m, (zlib.crc32(m["about"].encode()) % 4) if parts else 0)
            out += pipe.drain_ml()
        pipe.finish()
        out += pipe.drain_ml()
        return {(v["drone"], v.get("window_start")): v.get("graph_flag") for v in out}

    one, four = run(False), run(True)
    assert one and set(one) == set(four)
    assert sum(one[k] != four[k] for k in one) == 0


def test_score_responder_reads_published_actions():
    import live_eval as LE
    base = {"session": "live-flight-9", "attack_type": "MITM", "onset_s": 100,
            "drones": 3, "records": 10, "quarantined": 0, "attacked": ["D1"],
            "attacked_isolated": [], "isolation_delay_s": None, "first_alert_delay_s": None,
            "types_named": [], "type_named_correctly": False, "honest_isolated": [],
            "honest_monitor_at_end": [], "honest_drones": 2, "matrix": None,
            "dq_score": 1.0, "dq_band": "good"}
    rep = {"final": {"D1": "TRUSTWORTHY", "D2": "TRUSTWORTHY", "D3": "TRUSTWORTHY"}}
    rows = [
        {"topic": "uav.verdict", "wall": 1, "t_flight": 120, "drone": "D1", "stage": "rule",
         "attack_type": "MITM"},
        {"topic": "uav.action", "wall": 2, "t_flight": 121, "drone": "D1",
         "action": "ISOLATE_PENDING", "state": "MALICIOUS", "reason": "rule: x"},
        {"topic": "uav.action", "wall": 3, "t_flight": 136, "drone": "D1",
         "action": "ISOLATED", "state": "MALICIOUS", "reason": None},
        {"topic": "uav.action", "wall": 4, "t_flight": 200, "drone": "D2",
         "action": "MONITOR", "state": "MONITOR", "reason": "2 of 4"},
    ]
    dec = pd.DataFrame(rows)
    f = LE.score_responder(base, rep, dec)
    assert f["attacked_isolated"] == ["D1"]
    assert f["isolation_delay_s"] == 36 and f["decision_delay_s"] == 21
    assert f["first_alert_delay_s"] == 20 and f["type_named_correctly"]
    assert f["honest_monitor_at_end"] == ["D2"] and f["honest_isolated"] == []
    assert f["isolations_decided_by"] == ["rule"]
    assert not LE.agreement(f, base)["same"]
