"""rules_extra.py: off by default, blind to ground truth, corroboration."""
import copy

import pytest

import config as C
import replay as R
import rules_extra as RX
import synth
from detect import Pipeline


def _flight(tmp_path, scenario="DataManipulation", level=2, seed=11, duration=180):
    rows, man = synth.make_flight(scenario, level, seed, duration=duration)
    synth.write_flight(rows, man, tmp_path / "synth_001.csv")
    return [m for _k, m, _o in R.replay_files([tmp_path / "synth_001.csv"])], man


def _verdicts(pipe, msgs):
    out = []
    for m in msgs:
        v = pipe.handle(copy.deepcopy(m))
        out.append(None if v is None else (v.get("drone"), v.get("verdict"), v.get("reason")))
    return out


def test_off_by_default_leaves_verdicts_unchanged(tmp_path):
    msgs, _ = _flight(tmp_path)
    a = Pipeline()
    assert getattr(a, "extra", None) is None
    assert _verdicts(a, msgs) == _verdicts(Pipeline(extra_rules=None), msgs)


def test_blind_to_ground_truth(tmp_path):
    msgs, _ = _flight(tmp_path)
    reg = Pipeline().rules.registry
    x, y = RX.ExtraRules(reg), RX.ExtraRules(reg)
    for m in msgs:
        n = copy.deepcopy(m)
        n.pop("_gt", None)
        assert x.handle(copy.deepcopy(m)) == y.handle(n)


def _msg(t, asker, other, dist, pos, role="initiator"):
    return {"about": asker if role == "initiator" else other, "role": role,
            "t_session": t, "contacted": other, "requester": asker,
            "exchange_type": "inter", "distance_m": dist,
            "dt": {"DT_Pos_X": pos[0], "DT_Pos_Y": pos[1], "DT_Pos_Z": pos[2]},
            "trust": {}}


def test_position_needs_two_observers_and_two_ticks():
    reg = frozenset({"Drone1", "Drone2", "Drone3", "Drone4"})
    r = RX.ExtraRules(reg, ("POSITION",))
    # askers declare where they are (as targets of someone else's request)
    def own(t, d, p):
        r.handle(_msg(t, "Drone4", d, 5.0, p, role="target"))
    # Drone2 declares (0,0,0) but both observers measure 30 m off that
    hits = []
    for t in range(1, 6):
        own(t, "Drone1", (10.0, 0.0, 0.0))
        hits.append(r.handle(_msg(t, "Drone1", "Drone2", 40.0, (0.0, 0.0, 0.0)))[0])
    assert "POSITION" not in hits                 # one observer is never enough
    own(6, "Drone3", (0.0, 10.0, 0.0))
    assert r.handle(_msg(6, "Drone3", "Drone2", 40.0, (0.0, 0.0, 0.0)))[2] == "Drone2"


def test_one_clock_tick_is_not_enough():
    reg = frozenset({"Drone1", "Drone2", "Drone3", "Drone4"})
    r = RX.ExtraRules(reg, ("POSITION",))
    got = []
    for asker, p in (("Drone1", (10.0, 0.0, 0.0)), ("Drone3", (0.0, 10.0, 0.0))):
        r.handle(_msg(5, "Drone4", asker, 5.0, p, role="target"))
        got.append(r.handle(_msg(5, asker, "Drone2", 40.0, (0.0, 0.0, 0.0)))[0])
    assert got == [None, None]                    # all evidence from one logging tick


def test_fit_fires_on_no_honest_training_drone():
    import json
    from pathlib import Path
    p = Path(__file__).resolve().parents[1] / "legacy" / "v1" / "results_extra_rules_fit.json"
    if not p.exists():
        pytest.skip("fit results not present")
    assert json.loads(p.read_text())["honest_fired_on_training"] == []
