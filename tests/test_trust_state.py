"""Trust states: SPRT decisions, 15 s override window, release."""

import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import trust_state as TS    # noqa: E402

# p0/p1 shaped like the trained ones: honest windows mostly k=0,
# attacked windows mostly k=3
SPRT = TS.SPRT([0.67, 0.23, 0.085, 0.014, 0.001],
               [0.035, 0.042, 0.035, 0.83, 0.058])


def score(drone, t, k, kind="MITM"):
    names = TS.DETECTORS
    v = {"drone": drone, "verdict": "SCORE", "track": "B", "t_session": t,
         "attack_type": kind}
    for i, n in enumerate(names):
        v[n] = i < k
    if k >= 4:
        v["compromised"] = True
    return v


def test_wald_limits():
    assert math.isclose(SPRT.upper, math.log(0.95 / 0.01))
    assert math.isclose(SPRT.lower, math.log(0.05 / 0.99))


def test_quiet_drone_stays_trustworthy():
    s = TS.TrustStates(SPRT)
    for t in range(0, 300, 15):
        assert s.on_verdict(score("D1", t, 0), t) == []
    assert s.snapshot()["D1"] if "D1" in s.drones else True
    assert s.drones.get("D1", TS.DroneTrust()).state == TS.TRUSTWORTHY


def test_one_weak_flag_is_weighed_not_shown():
    s = TS.TrustStates(SPRT)
    out = s.on_verdict(score("D1", 15, 1), 15)
    assert out == [] and s.drones["D1"].state == TS.TRUSTWORTHY
    s.on_verdict(score("D1", 30, 0), 30)          # cleared, test closed
    assert s.drones["D1"].n == 0


def test_strong_evidence_monitor_then_malicious_then_isolated_after_15s():
    s = TS.TrustStates(SPRT, decision_s=15)
    out = s.on_verdict(score("D2", 15, 3), 15)
    assert [o["action"] for o in out] == ["MONITOR"]
    assert s.drones["D2"].state == TS.MONITOR
    out = s.on_verdict(score("D2", 30, 3), 30)
    assert [o["action"] for o in out] == ["ISOLATE_PENDING"]
    assert out[0]["deadline"] == 45
    assert out[0]["attack_type"] == "unknown anomaly"   # forest never called it
    assert s.tick(44) == []
    iso = s.tick(45)
    assert iso[0]["action"] == "ISOLATED" and iso[0]["by"] == "auto"


def test_ml_guess_names_type_when_no_rule():
    s = TS.TrustStates(SPRT)
    s.on_verdict(score("D3", 15, 4, kind="Sybil"), 15)
    s.on_verdict(score("D3", 30, 3, kind="Sybil"), 30)
    d = s.drones["D3"]
    assert d.state == TS.MALICIOUS and d.attack_type == "Sybil" and d.type_source == "ml"


def test_rule_names_type_and_is_malicious_at_once():
    s = TS.TrustStates(SPRT)
    out = s.on_verdict({"drone": "D4", "track": "A", "verdict": "SYBIL",
                        "attack_type": "Sybil", "reason": "unregistered"}, 100)
    assert out[0]["action"] == "ISOLATE_PENDING" and out[0]["type_source"] == "rule"


def test_overrule_within_window_cancels():
    s = TS.TrustStates(SPRT, decision_s=15)
    s.on_verdict({"drone": "D5", "track": "A", "attack_type": "MITM"}, 0)
    out = s.on_operator({"drone": "D5", "decision": "OVERRULE"}, 5)
    assert out[0]["action"] == "OVERRULED" and out[0]["by"] == "operator"
    assert s.tick(20) == [] and s.drones["D5"].state == TS.TRUSTWORTHY


def test_confirm_isolates_now_and_release_reverses():
    s = TS.TrustStates(SPRT, decision_s=15)
    s.on_verdict({"drone": "D6", "track": "A", "attack_type": "MITM"}, 0)
    assert s.on_operator({"drone": "D6", "decision": "CONFIRM"}, 3)[0]["action"] == "ISOLATED"
    assert s.tick(20) == []
    out = s.on_operator({"drone": "D6", "decision": "RELEASE"}, 60)
    assert out[0]["action"] == "RELEASED" and s.drones["D6"].state == TS.TRUSTWORTHY


def test_test_is_truncated():
    """Mixed evidence never stays open past max_windows."""
    s = TS.TrustStates(TS.SPRT([0.5, 0.5, 1e-9, 1e-9, 1e-9],
                               [0.45, 0.55, 1e-9, 1e-9, 1e-9], max_windows=4))
    for i, k in enumerate([1, 0, 1, 1]):
        s.on_verdict(score("D7", 15 * (i + 1), k), 15 * (i + 1))
    assert s.drones["D7"].state == TS.MALICIOUS     # leaned to attack at the cap
    assert "no decision after 4 windows" in s.log[-1]["reason"]


def test_fit_counts_round_trip():
    sp = TS.SPRT.from_counts([0] * 90 + [1] * 10, [3] * 9 + [0])
    d = TS.SPRT.from_dict(sp.to_dict())
    assert math.isclose(sum(d.p0), 1) and math.isclose(sum(d.p1), 1)
    assert d.step(3) > 0 > d.step(0)
