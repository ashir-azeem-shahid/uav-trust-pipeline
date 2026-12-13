"""dashboard/summary.py: the one-page session summary counts per lane."""
from types import SimpleNamespace

from dashboard import summary as S


def _feed():
    dq = {"checked": 100, "flagged": 4, "quarantined": 1, "messages": 120,
          "dimensions": [{"dimension": "timeliness", "records_failing": 3},
                         {"dimension": "validity", "records_failing": 1}]}
    return SimpleNamespace(
        lane="knn", flight_dq={1: dq, 2: dq},
        lane_actions={"knn": {1: {"A": "ISOLATED", "H": "ISOLATED"}, 2: {"B": "ISOLATE_PENDING"}},
                      "rf": {1: {"A": "ISOLATED"}, 2: {"H2": "MONITOR"}}},
        lane_first={"knn": {1: {"A": 300.0, "H": 200.0}, 2: {"B": 320.0}}})


LABELS = {"1": {"attack_type": "MITM", "attackers": ["A"], "onset_s": 275},
          "2": {"attack_type": "Sybil", "attackers": ["B", "C"], "onset_s": 275}}


def test_decider_counts_pending_as_decided_and_scores_against_labels():
    s = S.build(_feed(), LABELS, {"knn": "kNN", "rf": "RF"})
    d = s["decider"]
    assert (d["caught"], d["attackers"], d["false"]) == (2, 3, 1)
    assert d["rows"][1]["missed"] == ["C"] and d["rows"][0]["false"] == ["H"]
    assert d["delay_s"] == 35.0                     # median of 25 and 45
    assert s["totals"]["messages"] == 240 and s["dims"]["timeliness"] == 6
    rf = s["shadow"][0]
    assert (rf["caught"], rf["false"]) == (1, 0)    # MONITOR is not a decision


def test_page_renders_and_is_none_before_any_flight_ends():
    s = S.build(_feed(), LABELS, {})
    assert "Session summary" in S.to_html(s) and "Missed by the decider: C." in S.headline(s)
    assert S.build(SimpleNamespace(lane="knn", flight_dq={}), LABELS, {}) is None
