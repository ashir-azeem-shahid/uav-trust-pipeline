"""
swarm.py
========
Swarm comparison: an unsupervised detector for link attacks (MITM-like
delay and loss) that compares each drone with the rest of the swarm in the
same 15 s window, instead of with a fixed picture of "normal".

WHY IT EXISTS
-------------
The Isolation Forest (ml.py) learns one picture of normal from a clean
flight over all 47 window features. MITM changes only two or three of them
(how slowly a drone answers -> lower RI trust; how many requests go
unanswered), and how much loss is "normal" depends on how busy the flight
is. In the busy training flight about half of all requests time out; in the
quieter held-out flight almost none do. A fixed threshold learned on one
traffic regime does not transfer to the other (README, injection test).

Comparing a drone with its peers *at the same moment* removes the regime:
if every drone is losing replies, nobody stands out; if one drone answers
slowly and loses replies while its peers do not, it does. This is the
"consistency-based" family of misbehaviour detection in cooperative
vehicle networks (van der Heijden et al., IEEE COMST 2019), applied to the
two signals by which interception shows up (delay and loss; Ahmad et al.,
Sensors 2018). Peers are summarised with the median and the median absolute
deviation (MAD), which a few attacked drones cannot drag (Leys et al. 2013).

WHAT IT COMPUTES, per closed 15 s window
---------------------------------------
For every feature f and every drone d with at least one request in the
window, among the drones scored in the same window (>= MIN_PEERS of them):

    z_f(d) = (x_f(d) - median_f) / max(1.4826 * MAD_f, floor_f)

floor_f = 0.25 x the feature's standard deviation over the clean training
flight, so a feature on which all peers happen to agree exactly (MAD = 0)
does not turn a tiny difference into an infinite z.

    link score(d) = ( max(0, -z_RI_mean) + max(0, z_unanswered_rate) ) / 2

i.e. how much slower (RI trust down) and lossier (unanswered up) than its
peers the drone is, averaged. A drone is flagged after PERSIST windows in a
row with link score >= threshold.

HOW THE SETTINGS WERE CHOSEN (training flight only; never the test flight)
------------------------------------------------------------------------
* threshold = the QUANTILE-th percentile of link scores over every window of
  the clean training flight (baseline.csv);
* QUANTILE and PERSIST by a rule stated before testing (select()): the
  most sensitive setting that flags no honest drone over the whole clean
  training flight, over a grid of quantiles {0.80, 0.85, 0.90, 0.95}
  and persistence {2, 3}. Result: 0.95 and 2.
* floor factor 0.25 and MIN_PEERS 5 are our own choices, not from a source
  (documented in docs/design_rationale.md).

Where peers come from live: each Kafka consumer holds the drones of its own
partitions (54 drones over 4 partitions -> ~13 per consumer), a random
subset of the swarm, which is enough peers for a median.
"""

from __future__ import annotations

from collections import defaultdict

import numpy as np

import config as C

FEATURES = ("Trust_RI_mean", "unanswered_rate")
MIN_PEERS = 5
FLOOR_FACTOR = 0.25
QUANTILES = (0.80, 0.85, 0.90, 0.95)
PERSISTS = (2, 3)
MAX_HONEST_PER_RUN = 0.1


def _scored(windows):
    ws = [w[0] if isinstance(w, tuple) else w for w in windows]
    return [w for w in ws if w.features["n_requests"] > 0]


class SwarmComparison:
    def __init__(self, floor: dict[str, float], threshold: float,
                 persist: int = 2) -> None:
        self.floor = floor
        self.threshold = threshold
        self.persist = persist
        self._run: dict[str, tuple[int, int]] = {}
        self.flagged: set[str] = set()

    def scores(self, windows) -> list[tuple[object, float]]:
        """(window, link score) for every window that has enough peers."""
        by = defaultdict(list)
        for w in _scored(windows):
            by[w.start].append(w)
        out = []
        for _start, group in by.items():
            if len(group) < MIN_PEERS:
                continue
            z = {}
            for f in FEATURES:
                x = np.array([w.features[f] for w in group], dtype=float)
                med = float(np.median(x))
                mad = 1.4826 * float(np.median(np.abs(x - med)))
                z[f] = (x - med) / max(mad, self.floor[f])
            s = (np.clip(-z["Trust_RI_mean"], 0, None)
                 + np.clip(z["unanswered_rate"], 0, None)) / 2
            out += list(zip(group, s.tolist()))
        return out

    def update(self, windows) -> list[tuple[object, float]]:
        """Streaming: feed the windows closed at one boundary; returns the
        (window, score) pairs of drones flagged for the first time."""
        new = []
        for w, s in sorted(self.scores(windows), key=lambda t: t[0].end):
            last, n = self._run.get(w.subject, (None, 0))
            if s >= self.threshold:
                n = n + 1 if last is not None and w.start - last == C.WINDOW_SECONDS else 1
            else:
                n = 0
            self._run[w.subject] = (w.start, n)
            if n >= self.persist and w.subject not in self.flagged:
                self.flagged.add(w.subject)
                new.append((w, s))
        return new

    def flags(self, windows) -> dict[str, tuple[int, str]]:
        """Offline: drone -> (time, 'link anomaly') of its first flag."""
        self._run, self.flagged = {}, set()
        by = defaultdict(list)
        for w in _scored(windows):
            by[w.end].append(w)
        out = {}
        for end in sorted(by):
            for w, _s in self.update(by[end]):
                out[w.subject] = (w.end, "link anomaly")
        return out

    def to_dict(self) -> dict:
        return {"floor": self.floor, "threshold": self.threshold,
                "persist": self.persist, "features": list(FEATURES)}

    @classmethod
    def from_dict(cls, d: dict) -> "SwarmComparison":
        return cls(d["floor"], d["threshold"], d.get("persist", 2))


def fit(clean_windows, quantile: float = 0.95, persist: int = 2) -> SwarmComparison:
    """Floors and threshold from the windows of a clean flight."""
    ws = _scored(clean_windows)
    floor = {f: max(FLOOR_FACTOR * float(np.std([w.features[f] for w in ws])), 1e-3)
             for f in FEATURES}
    probe = SwarmComparison(floor, 0.0, persist)
    s = [v for _w, v in probe.scores(ws)]
    return SwarmComparison(floor, float(np.quantile(s, quantile)), persist)


def select(clean_windows) -> tuple[SwarmComparison, list[dict]]:
    """The pre-stated selection rule, on the clean training flight only:
    the most sensitive setting that flags at most MAX_HONEST_PER_RUN honest
    drones over the whole flight. Returns the detector and its table."""
    table = []
    for q in QUANTILES:
        for p in PERSISTS:
            det = fit(clean_windows, q, p)
            honest = len(det.flags(clean_windows))
            table.append({"quantile": q, "persist": p, "honest_per_run": honest})
    ok = [t for t in table if t["honest_per_run"] <= MAX_HONEST_PER_RUN]
    # the most sensitive admissible setting: lowest quantile, then fewest windows
    best = min(ok, key=lambda t: (t["quantile"], t["persist"])) if ok else \
        min(table, key=lambda t: (t["honest_per_run"], -t["quantile"]))
    return fit(clean_windows, best["quantile"], best["persist"]), table
