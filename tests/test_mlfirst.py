"""
tests/test_mlfirst.py
=====================
The ML-first design (mlfirst.py, detect.Pipeline(rule_mode="label")).

  * in label mode a rule never isolates and never gates the ML stage
  * a RULE_LABEL alone never changes a trust state
  * strong ML evidence isolates; the type comes from the rule label if any,
    else from the ML class evidence; a 15 s override window still applies
  * surprise with no likely attack class isolates as "unknown anomaly"
  * evidence for "trustworthy" clears the node
  * the conformal p-value is valid on its own calibration set

These tests need no recordings: they generate a synthetic session.
Run:  python -m pytest tests/test_mlfirst.py -v
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import mlfirst as F          # noqa: E402
import trust_state as TS     # noqa: E402

PARAMS = {"alpha": 0.01, "beta": 0.05, "max_windows": 8, "kappa": 1.0, "h": 10.0,
          "tau_type": 0.5}


def _score(drone, t, L, s=0.0, p=None):
    p = p or {"normal": 0.2, "CriticalNode": 0.1, "DataManipulation": 0.1,
              "MITM": 0.5, "Sybil": 0.1}
    return {"drone": drone, "verdict": "SCORE", "t_session": t, "L": L, "s": s, "p": p}


def test_label_mode_rules_never_isolate_and_never_gate(tmp_path):
    import replay as R
    import synth
    from detect import Pipeline
    rows, man = synth.make_flight("Sybil", 2, seed=4242)
    path = tmp_path / "synth_001.csv"
    synth.write_flight(rows, man, path)
    pipe = Pipeline(collect_windows=True, rule_mode="label",
                    registry=frozenset(synth.FLEET))
    out = []
    for _k, msg, _o in R.replay_files([path]):
        v = pipe.handle(R.wire(msg))
        if v:
            out.append(v)
    pipe.finish()
    assert not [v for v in out if v.get("track") == "A"], "a rule isolated in label mode"
    labels = {v["drone"] for v in out if v["verdict"] == "RULE_LABEL"}
    assert labels and all(d.startswith("Ghost") for d in labels)
    assert not pipe.already_flagged and pipe.ml_gated == 0
    # every labelled ghost still has windows for the ML stage
    subjects = {w.subject for w in pipe.windows}
    assert labels <= subjects


def test_rule_label_alone_changes_nothing():
    st = F.MLFirstStates(PARAMS)
    st.on_verdict({"drone": "D1", "verdict": "RULE_LABEL", "attack_type": "MITM"}, 10)
    assert st.drones["D1"].state == TS.TRUSTWORTHY
    assert st.label["D1"] == "MITM"


def test_strong_evidence_isolates_with_the_rule_type_after_override():
    st = F.MLFirstStates(PARAMS)
    st.on_verdict({"drone": "D1", "verdict": "RULE_LABEL", "attack_type": "Sybil"}, 5)
    a1 = st.on_verdict(_score("D1", 15, 3.0), 20)
    assert st.drones["D1"].state == TS.MONITOR and a1[-1]["action"] == "MONITOR"
    a2 = st.on_verdict(_score("D1", 30, 3.0), 35)       # LLR 6 >= ln(0.95/0.01)
    acts = [a["action"] for a in a2]
    assert "ISOLATE_PENDING" in acts and "TYPE_CONFLICT" in acts   # ML says MITM
    d = st.drones["D1"]
    assert d.state == TS.MALICIOUS and d.attack_type == "Sybil" and d.type_source == "rule"
    assert st.ml_type["D1"] == "MITM"
    assert st.tick(49) == [] and st.tick(50)[0]["action"] == "ISOLATED"


def test_ml_names_the_type_without_a_rule():
    st = F.MLFirstStates(PARAMS)
    st.on_verdict(_score("D2", 15, 3.0), 20)
    st.on_verdict(_score("D2", 30, 3.0), 35)
    d = st.drones["D2"]
    assert d.state == TS.MALICIOUS and d.attack_type == "MITM" and d.type_source == "ml"


def test_surprise_without_attack_class_is_unknown_anomaly():
    st = F.MLFirstStates(PARAMS)
    p = {"normal": 0.9, "CriticalNode": 0.025, "DataManipulation": 0.025, "MITM": 0.025,
         "Sybil": 0.025}
    for k in range(4):                                   # G grows by 4 per window
        st.on_verdict(_score("D3", 15 * (k + 1), -1.0, s=5.0, p=p), 15 * (k + 1) + 5)
    d = st.drones["D3"]
    assert d.state == TS.MALICIOUS and d.attack_type == F.UNKNOWN
    assert d.type_source == "ml-open-set"


def test_evidence_for_trustworthy_clears():
    st = F.MLFirstStates(PARAMS)
    st.on_verdict(_score("D4", 15, 1.0), 20)
    assert st.drones["D4"].state == TS.MONITOR
    st.on_verdict(_score("D4", 30, -5.0), 35)
    assert st.drones["D4"].state == TS.TRUSTWORTHY and st.drones["D4"].n == 0


def test_conformal_p_is_valid_on_its_calibration_set():
    rng = np.random.default_rng(0)
    cal = np.sort(rng.normal(size=2000))
    new = rng.normal(size=20000)
    u = F.conformal_p(cal, new)
    for a in (0.01, 0.05, 0.1):
        assert np.mean(u <= a) <= a + 0.01
    assert F.conformal_p(cal, np.array([cal.max() + 1]))[0] == 1 / (len(cal) + 1)
