"""Dashboard read model: the running SPRT replica (feed.LiveState._live_step)
follows mlfirst.MLFirstStates._step, and the measured playback speed."""
import math

import trust_state as TS
from feed import LiveState


def _score(s, drone, L, p=0.9, t=0):
    s.apply_verdict({"drone": drone, "t_session": t, "verdict": "SCORE",
                     "p_attack": p, "attack_type": "CriticalNode", "L": L})


def test_replica_opens_only_on_positive_evidence_and_accumulates():
    s = LiveState()
    _score(s, "Drone1", -0.5)
    assert s.evidence("Drone1").get("windows", 0) == 0
    _score(s, "Drone1", 1.0, t=15)
    _score(s, "Drone1", 0.7, t=30)
    ev = s.evidence("Drone1")
    assert ev["windows"] == 2 and math.isclose(ev["llr"], 1.7)
    assert s.ml_peak["Drone1"] == 0.9


def test_replica_resets_at_lower_limit():
    s = LiveState()
    _score(s, "Drone2", 0.5)
    _score(s, "Drone2", math.log(TS.BETA / (1 - TS.ALPHA)) - 1)
    assert s.live_ev["Drone2"] == {"llr": 0.0, "windows": 0}


def test_snapshot_wins_when_responder_saw_more_windows():
    s = LiveState()
    s.trust_states["Drone3"] = {"state": "MONITOR", "action": "MONITOR",
                                "evidence": {"llr": 2.0, "windows": 3, "upper": 4.55}}
    _score(s, "Drone3", 1.0)
    assert s.evidence("Drone3")["windows"] == 3


def test_playback_speed_measured_from_flight_clock():
    s = LiveState()
    s.clock = 100.0
    s.mark_rate(now=1000.0)
    s.clock = 150.0
    s.mark_rate(now=1010.0)
    assert math.isclose(s.playback_speed(), 5.0)
