"""ML-first read model (feed.py): rule labels never open an incident, the
responder's notes never touch an isolation, and lanes are tallied per model."""
import json

import feed as FD
from feed import KafkaFeed, LiveState


def test_rule_label_is_not_an_incident():
    s = LiveState()
    s.apply_verdict({"drone": "Ghost1", "t_session": 280, "verdict": "RULE_LABEL",
                     "track": "A-LABEL", "rule": "SYBIL", "attack_type": "Sybil",
                     "stage": "rule", "reason": "SYBIL: not in registry"})
    assert "Ghost1" not in s.incidents
    assert s.rule_labels["Ghost1"]["attack_type"] == "Sybil"


def test_type_conflict_keeps_the_pending_isolation():
    s = LiveState()
    base = {"drone": "Drone18", "state": "MALICIOUS", "by": "auto", "at": 1.0,
            "t_session": 300, "evidence": {"llr": 5, "upper": 4.55, "windows": 2}}
    s.apply_action({**base, "action": "ISOLATE_PENDING", "deadline": 16.0,
                    "attack_type": "CriticalNode", "reason": "ML evidence crossed the limit"})
    s.apply_action({**base, "action": "TYPE_CONFLICT", "rule_type": "CriticalNode",
                    "ml_type": "MITM"})
    inc = s.incidents["Drone18"]
    assert inc.action == "ISOLATE_PENDING" and inc.due_at == 16.0


class _Rec:
    def __init__(self, topic, payload, partition=0):
        self._t, self._v, self._p = topic, json.dumps(payload).encode(), partition

    def topic(self):
        return self._t

    def value(self):
        return self._v

    def partition(self):
        return self._p

    def error(self):
        return None


class _Consumer:
    def __init__(self, recs):
        self.recs = list(recs)

    def poll(self, _t):
        return self.recs.pop(0) if self.recs else None


def test_lanes_are_tallied_and_only_the_shown_lane_drives_the_view():
    f = object.__new__(KafkaFeed)
    f.lane = "knn"
    f.topic_verdict, f.topic_action = "uav.verdict.knn", "uav.action.knn"
    f.topic_operator = "uav.operator.knn"
    f.compare = {"uav.action.knn": "knn", "uav.action.rf": "rf"}
    f.lane_actions = {"knn": {}, "rf": {}}
    act = {"drone": "Drone34", "state": "MALICIOUS", "action": "ISOLATED", "by": "auto",
           "t_session": 320, "flight": 2}
    f.consumer = _Consumer([_Rec("uav.action.rf", act),
                            _Rec("uav.action.knn", {**act, "drone": "Drone35"})])
    s = LiveState()
    f.drain(s)
    assert f.lane_actions["rf"][2] == {"Drone34": "ISOLATED"}
    assert f.lane_actions["knn"][2] == {"Drone35": "ISOLATED"}
    assert set(s.trust_states) == {"Drone35"}      # only the shown lane drives the view
    assert FD.MODEL_NAMES["knn"] == "k-Nearest Neighbours"
