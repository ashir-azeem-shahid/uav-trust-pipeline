"""synth.py: schema, determinism, ground truth, and the producer/sink path."""
import csv
import json
from pathlib import Path

import pandas as pd
import pytest

import config as C
import replay as R
import synth


def test_columns_match_the_recordings():
    if not C.BASELINE.exists():
        pytest.skip("recordings not present")
    with open(C.BASELINE, newline="") as fh:
        header = next(csv.reader(fh))
    assert header == synth.COLUMNS


def test_same_seed_same_flight():
    a, ma = synth.make_flight("MITM", 2, 5, duration=120)
    b, mb = synth.make_flight("MITM", 2, 5, duration=120)
    assert ma == mb and len(a) == len(b)
    assert [r["Trust_Score"] for r in a[:200]] == [r["Trust_Score"] for r in b[:200]]


def test_ground_truth_only_after_onset_and_names_registered(tmp_path):
    rows, man = synth.make_flight("DataManipulation", 2, 11, duration=150)
    onset = man["onset_s"]
    for r in rows:
        if r["Attack_Target"]:
            assert r["_t"] >= onset and r["Attack_Target"] == man["target"]
        for d in (r["Requester"], r["ContactedDrone"]):
            assert d in synth.FLEET
    assert any(r["Attack_Target"] for r in rows)


def test_clean_and_benign_carry_no_target():
    for sc in ("Clean", "Interference"):
        rows, man = synth.make_flight(sc, 1, 3, duration=120)
        assert man["target"] is None
        assert not any(r["Attack_Target"] for r in rows)


def test_sybil_ghosts_never_answer():
    rows, man = synth.make_flight("Sybil", 0, 4, duration=150)
    ghost = [r for r in rows if r["ContactedDrone"].startswith("Ghost")]
    assert ghost and all(r["Exchange_Type"] == "timeout" for r in ghost)


def test_replay_files_streams_each_csv_as_one_flight(tmp_path):
    for n, sc in enumerate(("Clean", "CriticalNode"), 1):
        rows, man = synth.make_flight(sc, 2, 20 + n, duration=120)
        man["flight"] = n
        synth.write_flight(rows, man, tmp_path / f"synth_{n:03d}.csv")
    msgs = list(R.replay_files(sorted(tmp_path.glob("synth_*.csv"))))
    assert {m["flight"] for _, m, _ in msgs} == {1, 2}
    assert all(k == m["about"] for k, m, _ in msgs)
    first = [m for _, m, _ in msgs if m["flight"] == 1]
    assert all(m["onset"] is None and not m["_gt"]["malicious"] for m in first)
    second = [m for _, m, _ in msgs if m["flight"] == 2]
    man2 = json.loads((tmp_path / "synth_002.json").read_text())
    assert second[0]["onset"] is not None
    assert any(m["_gt"]["attack_target"] == man2["target"] for m in second)
