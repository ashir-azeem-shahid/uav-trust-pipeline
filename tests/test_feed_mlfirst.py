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


def _combined_feed(models):
    f = object.__new__(KafkaFeed)
    f.lane = FD.ALL_LANES
    f.lanes = list(models)
    f.verdict_topics = {f"uav.verdict.{m}": m for m in models}
    f.action_topics = {f"uav.action.{m}": m for m in models}
    f.operator_topics = [f"uav.operator.{m}" for m in models]
    f.topic_verdict, f.topic_action = f"uav.verdict.{models[0]}", f"uav.action.{models[0]}"
    f.topic_operator = f.operator_topics[0]
    f.compare = dict(f.action_topics)
    f.lane_actions = {m: {} for m in models}
    return f


def test_combined_view_names_every_model_that_isolated_a_drone():
    f = _combined_feed(["rf", "knn", "lr"])
    base = {"drone": "Drone34", "by": "auto", "t_session": 320, "flight": 2,
            "attack_type": "MITM", "evidence": {"llr": 5, "upper": 4.55, "windows": 2}}
    mon = {**base, "state": "MONITOR", "action": "MONITOR"}
    pend = {**base, "state": "MALICIOUS", "action": "ISOLATE_PENDING", "deadline": 30.0}
    iso = {**base, "state": "MALICIOUS", "action": "ISOLATED"}
    clr = {**base, "state": "TRUSTWORTHY", "action": "CLEARED"}
    f.consumer = _Consumer([_Rec("uav.action.rf", mon), _Rec("uav.action.knn", pend),
                            _Rec("uav.action.rf", clr),      # RF lets go, kNN still holds
                            _Rec("uav.action.knn", iso), _Rec("uav.action.rf", pend),
                            _Rec("uav.action.rf", iso)])
    s = LiveState()
    f.drain(s)
    assert s.incidents["Drone34"].action == "ISOLATED"
    assert s.decided_by["Drone34"] == {"action": "ISOLATED", "models": ["knn", "rf"]}
    assert any("also isolated by RF" in txt for _t, _k, txt in s.events)
    assert f.lane_actions["lr"] == {}


def test_combined_view_clears_only_when_no_model_holds_a_decision():
    f = _combined_feed(["rf", "knn"])
    base = {"drone": "Drone7", "by": "auto", "t_session": 100, "flight": 1,
            "evidence": {"llr": 1, "upper": 4.55, "windows": 1}}
    mon = {**base, "state": "MONITOR", "action": "MONITOR"}
    clr = {**base, "state": "TRUSTWORTHY", "action": "CLEARED"}
    f.consumer = _Consumer([_Rec("uav.action.rf", mon), _Rec("uav.action.knn", mon),
                            _Rec("uav.action.rf", clr)])
    s = LiveState()
    f.drain(s)
    assert s.trust_states["Drone7"]["state"] == "MONITOR"
    assert s.decided_by["Drone7"]["models"] == ["knn"]
    f.consumer = _Consumer([_Rec("uav.action.knn", clr)])
    f.drain(s)
    assert s.trust_states["Drone7"]["state"] == "TRUSTWORTHY"


def test_combined_view_reads_rule_labels_once_and_scores_per_model():
    f = _combined_feed(["rf", "knn"])
    lab = {"drone": "Ghost1", "t_session": 280, "verdict": "RULE_LABEL", "track": "A-LABEL",
           "rule": "SYBIL", "attack_type": "Sybil", "flight": 5}
    sc = {"drone": "Ghost1", "t_session": 290, "verdict": "SCORE", "track": "B-ML1",
          "attack_type": "Sybil", "L": 1.2, "flight": 5}
    f.consumer = _Consumer([_Rec("uav.verdict.rf", lab), _Rec("uav.verdict.knn", lab),
                            _Rec("uav.verdict.rf", {**sc, "p_attack": 0.9}),
                            _Rec("uav.verdict.knn", {**sc, "p_attack": 0.4})])
    s = LiveState()
    f.drain(s)
    assert sum(1 for _t, k, _x in s.events if k == "rule") == 1
    r = s.ml_latest["Ghost1"]
    assert r["model"] == "rf" and r["p_attack"] == 0.9 and r["models_hot"] == ["rf"]
    assert s.ml_by_model["Ghost1"]["knn"]["p_attack"] == 0.4


def test_combined_view_needs_the_quorum_before_isolated():
    f = _combined_feed(["rf", "xgb", "svm", "knn", "lr"])
    f.quorum = 4
    base = {"drone": "Drone9", "by": "auto", "t_session": 300, "flight": 2,
            "evidence": {"llr": 5, "upper": 4.55, "windows": 2}}
    pend = {**base, "state": "MALICIOUS", "action": "ISOLATE_PENDING", "attack_type": "MITM"}
    iso = {**base, "state": "MALICIOUS", "action": "ISOLATED"}
    recs = []
    for m in ("rf", "xgb", "svm"):          # 3 of 5 isolate: below the quorum
        recs += [_Rec(f"uav.action.{m}", pend), _Rec(f"uav.action.{m}", iso)]
    f.consumer = _Consumer(recs)
    s = LiveState()
    f.drain(s)
    assert s.decided_by["Drone9"] == {"action": "MONITOR", "models": ["rf", "svm", "xgb"]}
    assert not s.drones["Drone9"].isolated
    f.consumer = _Consumer([_Rec("uav.action.knn", pend), _Rec("uav.action.knn", iso)])
    f.drain(s)                               # the 4th model: shown as isolated
    assert s.decided_by["Drone9"] == {"action": "ISOLATED", "models": ["knn", "rf", "svm", "xgb"]}
    assert s.drones["Drone9"].isolated
