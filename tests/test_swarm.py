"""
tests/test_swarm.py
===================
The swarm comparison (swarm.py) on small synthetic windows.

  * a drone whose answers are slower and lost more often than its peers'
    is flagged after `persist` windows in a row, and no honest drone is
  * one odd window is not enough
  * fewer than MIN_PEERS drones in a window -> no score
  * the detector survives to_dict / from_dict (it is stored in the bundle)

Run:  python -m pytest tests/ -v
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config as C  # noqa: E402
import swarm as SW  # noqa: E402

FLOOR = {"Trust_RI_mean": 0.05, "unanswered_rate": 0.05}


def _w(drone, k, ri=0.8, un=0.3):
    start = k * C.WINDOW_SECONDS
    return SimpleNamespace(subject=drone, start=start, end=start + C.WINDOW_SECONDS,
                           features={"n_requests": 10, "Trust_RI_mean": ri,
                                     "unanswered_rate": un})


def _flight(bad_windows, n_windows=6, n_drones=8):
    ws = []
    for k in range(n_windows):
        for d in range(n_drones):
            ri, un = 0.8 + 0.01 * d, 0.3 + 0.01 * d
            if d == 0 and k in bad_windows:
                ri, un = 0.3, 0.9
            ws.append(_w(f"Drone{d}", k, ri, un))
    return ws


def test_persistent_link_anomaly_is_flagged_and_nobody_else():
    det = SW.SwarmComparison(FLOOR, threshold=3.0, persist=2)
    flags = det.flags(_flight({2, 3}))
    assert set(flags) == {"Drone0"}
    assert flags["Drone0"][0] == 4 * C.WINDOW_SECONDS   # end of the 2nd bad window


def test_one_odd_window_is_not_enough():
    det = SW.SwarmComparison(FLOOR, threshold=3.0, persist=2)
    assert det.flags(_flight({2, 4})) == {}


def test_too_few_peers_gives_no_score():
    det = SW.SwarmComparison(FLOOR, threshold=0.0, persist=1)
    ws = _flight({0, 1}, n_drones=SW.MIN_PEERS - 1)
    assert det.scores(ws) == []


def test_round_trip_and_fit_on_clean_flight():
    clean = _flight(set())
    det = SW.fit(clean, quantile=0.95, persist=2)
    scores = sorted(v for _w, v in det.scores(clean))
    assert scores[0] <= det.threshold <= scores[-1]
    det2 = SW.SwarmComparison.from_dict(det.to_dict())
    assert (det2.threshold, det2.persist, det2.floor) == (det.threshold, det.persist, det.floor)
