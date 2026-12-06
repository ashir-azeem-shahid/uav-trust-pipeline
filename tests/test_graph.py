"""Communication graph: a drone nobody can reach scores low."""

import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import graph as G          # noqa: E402
from ml import Window      # noqa: E402


def win(subject, edges, start=0):
    f = {"n_requests": sum(n for n, _ in edges.values())}
    return Window(subject, start, f, None, meta={"in_edges": edges})


def swarm(ghost_answers=0):
    names = [f"D{i}" for i in range(6)]
    ws = []
    for s in names:
        ws.append(win(s, {r: [5, 5] for r in names if r != s}))
    ws.append(win("Ghost1", {r: [5, ghost_answers] for r in names}))
    return ws


def test_pagerank_sums_to_n_and_ghost_is_lowest():
    sc = G.scores(swarm())
    pr = {k[0]: v[0] for k, v in sc.items()}
    assert np.isclose(sum(pr.values()), len(pr))
    assert min(pr, key=pr.get) == "Ghost1"
    ev = {k[0]: v[1] for k, v in sc.items()}
    assert ev["Ghost1"] < 1e-9


def test_floor_fitted_on_clean_flags_ghost_only():
    clean = [w for start in (0, 15, 30) for w in swarm() if w.subject != "Ghost1"
             for w in [win(w.subject, w.meta["in_edges"], start)]]
    g = G.GraphScorer.fit(clean, alpha=0.0)
    flags = {k[0]: v["graph_flag"] for k, v in g.score(swarm()).items()}
    assert flags["Ghost1"] and not any(v for k, v in flags.items() if k != "Ghost1")


def test_windows_carry_in_edges():
    import itertools
    import config as C
    import pytest
    if not C.BASELINE.exists():
        pytest.skip("reference data not present")
    import replay as R
    from detect import Pipeline
    pipe = Pipeline(collect_windows=True)
    for _k, m, _o in itertools.islice(R.replay_with_onset("Sybil"), 3000):
        pipe.handle(m)
    pipe.finish()
    w = next(w for w in pipe.windows if w.features["n_requests"] > 0)
    assert sum(n for n, _ok in w.meta["in_edges"].values()) == w.features["n_requests"]
