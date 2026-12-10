"""Live method comparison (method_compare.py): what each method said, scored
against a flight's labels only once the flight has ended."""

import method_compare as MC
from feed import LiveState


def _score(drone, t, **flags):
    return {"drone": drone, "t_session": t, "verdict": "SCORE", "p_compromised": .9
            if flags.get("compromised") else .1, **flags}


def test_methods_tally_and_score():
    s = LiveState()
    s.apply_verdict({"drone": "Ghost1", "t_session": 280, "verdict": "ALERT", "track": "A",
                     "attack_type": "Sybil", "reason": "r"})
    s.apply_verdict(_score("Drone7", 290, compromised=True, anomalous=True))
    s.apply_verdict(_score("Drone8", 290, ocsvm_anomalous=True))
    s.apply_action({"drone": "Ghost1", "state": "MALICIOUS", "action": "ISOLATE_PENDING",
                    "t_session": 281})
    t = s.methods
    assert t.flagged("Ghost1") == {"Rules", "Cascade", "Trust states"}
    assert t.flagged("Drone7") == {"Random Forest", "Cascade", "Isolation Forest"}
    assert t.flagged("Drone8") == {"One-Class SVM"}

    label = {"flight": 5, "attack_type": "Sybil", "attackers": ["Ghost1", "Ghost2"], "onset_s": 275}
    r = MC.score_flight(t, ["Drone7", "Drone8", "Drone9", "Ghost1"], label)
    rules = r["methods"]["Rules"]
    # Ghost2 was never seen: it still counts as an attacker the rules missed
    assert (rules["tp"], rules["fp"], rules["fn"], rules["tn"]) == (1, 0, 1, 3)
    assert rules["precision"] == 1 and rules["recall"] == .5
    assert rules["first_delay_s"] == 5
    casc = r["methods"]["Cascade"]
    assert (casc["tp"], casc["fp"]) == (1, 1)
    ocsvm = r["methods"]["One-Class SVM"]
    assert ocsvm["tp"] == 0 and ocsvm["fp"] == 1 and ocsvm["f1"] == 0.0


def test_leaderboard_pools_flights_and_names_every_method():
    t = MC.MethodTally()
    t.on_verdict({"drone": "D1", "t_session": 300, "track": "A", "verdict": "ALERT"})
    f1 = MC.score_flight(t, ["D1", "D2"], {"attackers": ["D1"], "attack_type": "MITM"}, 1)
    f2 = MC.score_flight(MC.MethodTally(), ["D1", "D2"], {"attackers": ["D2"],
                                                          "attack_type": "Critical Node"}, 2)
    lb = {r["Method"]: r for r in MC.leaderboard([f1, f2])}
    assert set(lb) == set(MC.METHODS)
    assert (lb["Rules"]["TP"], lb["Rules"]["FN"], lb["Rules"]["TN"]) == (1, 1, 2)
    assert lb["Rules"]["Accuracy"] == .75
    per = MC.per_attack([f1, f2])
    assert {r["Attack"] for r in per} == {"MITM", "Critical Node"}


def test_no_method_reads_labels_during_a_flight(monkeypatch):
    """Labels are opened only by score_flight's caller at flight end, never by
    the tally that runs while messages arrive."""
    def boom(*_a, **_k):
        raise AssertionError("labels read during the flight")
    monkeypatch.setattr(MC, "load_labels", boom)
    s = LiveState()
    s.apply_verdict(_score("Drone1", 15, compromised=True))
    s.apply_action({"drone": "Drone1", "action": "MONITOR", "state": "MONITOR"})
    assert s.methods.agreement(["Drone1"])[0]["RF"] == "⚑"


def test_labels_file_names_every_streamed_flight():
    lab = MC.load_labels()
    assert set(lab) == {"1", "2", "3", "4", "5"}
    assert all(v["attackers"] for v in lab.values())


def test_behaviour_has_trust_for_every_drone_and_p_for_scored_ones():
    t = MC.MethodTally()
    for s in (1, 5, 20):
        t.on_trust("Ghost1", s, 0.2)
        t.on_trust("Drone1", s, 0.9)
    t.on_verdict({"drone": "Drone1", "t_session": 15, "verdict": "SCORE", "p_compromised": .3})
    r = MC.score_flight(t, ["Drone1", "Ghost1"], {"attackers": ["Ghost1"]})
    trust = {(x["group"], x["t"]): x["value"] for x in r["behaviour"] if x["metric"] == "Trust score"}
    assert trust[("Attacked", 0)] == .2 and trust[("Honest", 15)] == .9
    assert [x for x in r["behaviour"] if x["metric"] == "RF P(attack)"][0]["group"] == "Honest"
