"""
graph.py
========
The swarm's communication graph, one per 15 s window, and two centrality
scores per drone: PageRank and eigenvector centrality. Unsupervised: no
labels, fitted on the clean training flight only.

WHY A GRAPH
-----------
Thresholds on one drone's own numbers ignore the swarm. A graph asks a
different question: how much does the rest of the swarm successfully rely
on this drone? Each answered request R -> S is an edge from R to S
(weight = answered requests in the window). A drone that is asked but does
not answer -- a Sybil ghost, a suppressed Critical Node victim, a drone
whose link is cut by a man in the middle -- receives little or no weight
and its centrality drops towards the floor. Critical drones in a swarm are
found by their communication-graph centrality in [Complex & Intelligent
Systems 2024, doi:10.1007/s40747-023-01316-9]; PageRank is [Page et al.
1999] and eigenvector centrality [Bonacich 1972] -- the definitions.

WHICH SCORE IS PRIMARY
----------------------
PageRank. Eigenvector centrality is undefined on a directed graph with
nodes that only receive (a ghost that never answers or asks has no
outgoing edge), so it is computed on the undirected graph, where a ghost
simply gets 0. PageRank handles such "dangling" nodes by definition
(teleport, damping d = 0.85 as in the original paper). Both are reported
in tools/compare_models.py; PageRank feeds the trust state.

SCALE
-----
Scores are multiplied by the number of drones in the window, so 1.0 is
"average" whatever the swarm size.

THE FLAG
--------
A drone is flagged when its score is below the alpha quantile of the
clean training flight's scores (alpha = 0.01, the same rule as the
Isolation Forest threshold in train_ml.py). Only drones that were asked at
least once are scored -- a silent drone has no evidence either way.

LIMITATION
----------
A consumer sees only the requests TO its own drones (Kafka partitions by
the evaluated drone). With one consumer -- the deployed setup -- the graph
is complete. With several, each consumer's graph is the part it holds, and
the scores are an approximation; tools/compare_models.py measures the
single-consumer case.
"""

from __future__ import annotations

from collections import defaultdict

import numpy as np

DAMPING = 0.85
ALPHA = 0.01
ITERS = 100


def adjacency(windows) -> tuple[list[str], np.ndarray]:
    """Nodes and W[i, j] = answered requests from node i to node j."""
    nodes: list[str] = []
    idx: dict[str, int] = {}

    def ix(n):
        if n not in idx:
            idx[n] = len(nodes)
            nodes.append(n)
        return idx[n]

    edges = []
    for w in windows:
        j = ix(w.subject)
        for req, (n, ok) in w.meta.get("in_edges", {}).items():
            edges.append((ix(req), j, ok))
    W = np.zeros((len(nodes), len(nodes)))
    for i, j, ok in edges:
        W[i, j] += ok
    return nodes, W


def pagerank(W: np.ndarray, d: float = DAMPING) -> np.ndarray:
    n = len(W)
    if n == 0:
        return np.zeros(0)
    out = W.sum(axis=1)
    P = np.divide(W, out[:, None], out=np.zeros_like(W), where=out[:, None] > 0)
    dangling = out == 0
    r = np.full(n, 1.0 / n)
    for _ in range(ITERS):
        new = (1 - d) / n + d * (r @ P + r[dangling].sum() / n)
        if np.abs(new - r).sum() < 1e-10:
            r = new
            break
        r = new
    return r * n


def eigenvector(W: np.ndarray) -> np.ndarray:
    n = len(W)
    if n == 0:
        return np.zeros(0)
    A = W + W.T
    x = np.ones(n) / n
    for _ in range(ITERS):
        y = A @ x + 1e-12 * x       # tiny shift: converges on bipartite parts
        s = y.sum()
        if s <= 0:
            return np.zeros(n)
        y = y / s
        if np.abs(y - x).sum() < 1e-10:
            x = y
            break
        x = y
    return x * n


def scores(windows) -> dict[tuple[str, int], tuple[float, float]]:
    """(subject, window start) -> (PageRank, eigenvector) for every window,
    one graph per window start."""
    by_start = defaultdict(list)
    for w in windows:
        by_start[w.start].append(w)
    out = {}
    for start, ws in by_start.items():
        nodes, W = adjacency(ws)
        pr, ev = pagerank(W), eigenvector(W)
        pos = {n: i for i, n in enumerate(nodes)}
        for w in ws:
            i = pos[w.subject]
            out[(w.subject, start)] = (float(pr[i]), float(ev[i]))
    return out


class GraphScorer:
    """Low-centrality flag, threshold from clean windows."""

    def __init__(self, pr_floor: float, ev_floor: float) -> None:
        self.pr_floor = pr_floor
        self.ev_floor = ev_floor

    @classmethod
    def fit(cls, clean_windows, alpha: float = ALPHA) -> "GraphScorer":
        sc = scores(clean_windows)
        asked = [sc[(w.subject, w.start)] for w in clean_windows
                 if w.features["n_requests"] > 0]
        pr = np.array([a for a, _ in asked])
        ev = np.array([b for _, b in asked])
        return cls(float(np.quantile(pr, alpha)), float(np.quantile(ev, alpha)))

    def score(self, windows) -> dict[tuple[str, int], dict]:
        out = {}
        for k, (pr, ev) in scores(windows).items():
            out[k] = {"pagerank": pr, "eigenvector": ev,
                      "graph_flag": pr < self.pr_floor,
                      "ev_flag": ev <= self.ev_floor}
        return out

    def to_dict(self) -> dict:
        return {"pr_floor": self.pr_floor, "ev_floor": self.ev_floor}

    @classmethod
    def from_dict(cls, d: dict) -> "GraphScorer":
        return cls(d["pr_floor"], d["ev_floor"])
