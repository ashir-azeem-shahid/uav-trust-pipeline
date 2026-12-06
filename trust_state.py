"""
trust_state.py
==============
The three trust states and how a drone moves between them, automatically.

    TRUSTWORTHY  no evidence against the drone, or the evidence cleared it
    MONITOR      the detectors' evidence leans towards an attack but has not
                 reached the limit yet
    MALICIOUS    a rule named an attack, or the evidence crossed the limit:
                 the drone is isolated after a 15 s override window

The raw data in S3 is never labelled with these states: they are the
pipeline's output, computed from the rules and the ML readings.

HOW MONITOR IS RESOLVED: A SEQUENTIAL PROBABILITY RATIO TEST (SPRT)
-------------------------------------------------------------------
Every 15 s window, four detectors give a yes/no reading for the drone:
Isolation Forest, One-Class SVM, low PageRank in the communication graph,
and the Random Forest classifier. The observation is how many of them say
yes, k in {0..4}. Two distributions of k are measured on TRAINING data
only: p0(k) on honest drones, p1(k) on attacked drones. Each window adds
log(p1(k) / p0(k)) to the drone's evidence (log-likelihood ratio, LLR).

    LLR >= upper = ln((1 - beta) / alpha)    -> MALICIOUS
    LLR <= lower = ln(beta / (1 - alpha))    -> back to TRUSTWORTHY
    otherwise                                -> stays MONITOR

alpha = 1 %  chance of isolating an honest drone          [policy]
beta  = 5 %  chance of clearing an attacked drone         [policy]
The limits follow from alpha and beta by Wald's formula [Wald 1945, the
definition]; nothing is fitted to the test data. Feeding anomaly-detector
flags into an SPRT to decide automatically that a device is compromised is
the design of [Mainuddin, Duan & Dong 2024, arXiv:2404.13690].

A test may not run for ever: after MAX_WINDOWS (8 windows = 2 minutes)
without a decision, the side the evidence leans to decides (truncated SPRT).

Caveat, stated in the thesis: Wald's error bounds assume independent
observations, and consecutive windows of one drone are correlated. The
1 % / 5 % are therefore design targets; the measured false-isolation rate
on the held-out flight (tools/eval_states.py) is the number to report.

WHO NAMES THE ATTACK
--------------------
The rule, when one fired (type_source = "rule"). Otherwise the Random
Forest's most likely attack class, marked as an unconfirmed ML guess
(type_source = "ml"); if the forest never called the drone compromised,
the type is "unknown anomaly".

THE 15 s OVERRIDE WINDOW (human ON the loop, not IN it)
-------------------------------------------------------
When a drone becomes MALICIOUS, the isolation is announced with a 15 s
deadline. An operator may Confirm (isolate now) or Overrule (cancel)
within it; with no click the isolation happens automatically. Nothing ever
waits longer. 15 s = one window: no new evidence can arrive sooner, so
waiting longer gains nothing [stated rule]. An isolated drone can be
Released later (EU AI Act Art. 14(4)(d): "reverse the output"). Every
operator action is logged next to the automatic decision.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

TRUSTWORTHY, MONITOR, MALICIOUS = "TRUSTWORTHY", "MONITOR", "MALICIOUS"
STATES = (TRUSTWORTHY, MONITOR, MALICIOUS)

ALPHA = 0.01
BETA = 0.05
MAX_WINDOWS = 8
DECISION_S = 15.0
DETECTORS = ("anomalous", "ocsvm_anomalous", "graph_flag", "compromised")
K_MAX = len(DETECTORS)
SMOOTH = 0.5            # add-half (Jeffreys) smoothing of the k counts


def flags_of(score: dict) -> dict[str, bool]:
    """The four yes/no readings in one SCORE verdict (missing = no)."""
    return {d: bool(score.get(d)) for d in DETECTORS}


@dataclass
class SPRT:
    p0: list[float]                 # P(k | honest),   k = 0..K_MAX
    p1: list[float]                 # P(k | attacked)
    alpha: float = ALPHA
    beta: float = BETA
    max_windows: int = MAX_WINDOWS
    counts: dict = field(default_factory=dict)

    @property
    def upper(self) -> float:
        return math.log((1 - self.beta) / self.alpha)

    @property
    def lower(self) -> float:
        return math.log(self.beta / (1 - self.alpha))

    def step(self, k: int) -> float:
        return math.log(self.p1[k] / self.p0[k])

    def to_dict(self) -> dict:
        return {"p0": self.p0, "p1": self.p1, "alpha": self.alpha,
                "beta": self.beta, "max_windows": self.max_windows,
                "upper": round(self.upper, 4), "lower": round(self.lower, 4),
                "step": [round(self.step(k), 4) for k in range(K_MAX + 1)],
                "counts": self.counts}

    @classmethod
    def from_dict(cls, d: dict) -> "SPRT":
        return cls(d["p0"], d["p1"], d.get("alpha", ALPHA), d.get("beta", BETA),
                   d.get("max_windows", MAX_WINDOWS), d.get("counts", {}))

    @classmethod
    def from_counts(cls, k_honest: list[int], k_attacked: list[int], **kw) -> "SPRT":
        def dist(ks):
            c = [ks.count(k) + SMOOTH for k in range(K_MAX + 1)]
            s = sum(c)
            return [x / s for x in c]
        return cls(dist(k_honest), dist(k_attacked),
                   counts={"honest_windows": len(k_honest),
                           "attacked_windows": len(k_attacked),
                           "honest_k": [k_honest.count(k) for k in range(K_MAX + 1)],
                           "attacked_k": [k_attacked.count(k) for k in range(K_MAX + 1)]},
                   **kw)

    @property
    def p0_any(self) -> float:
        return 1 - self.p0[0]

    @property
    def p1_any(self) -> float:
        return 1 - self.p1[0]


@dataclass
class DroneTrust:
    state: str = TRUSTWORTHY
    llr: float = 0.0
    n: int = 0                       # windows in the open test
    history: list = field(default_factory=list)   # last windows' flags
    attack_type: str | None = None
    type_source: str | None = None
    ml_guess: str | None = None
    action: str | None = None        # ISOLATE_PENDING / ISOLATED / OVERRULED / RELEASED
    deadline: float | None = None
    since: float | None = None       # when it entered the current state
    first_flag_t: float | None = None


class TrustStates:
    """
    The state machine for every drone, fed with pipeline verdicts.
    Separate from Kafka and from wall time: `now` is passed in, so the same
    code runs live (wall clock) and offline (session time).
    """

    def __init__(self, sprt: SPRT, decision_s: float = DECISION_S) -> None:
        self.sprt = sprt
        self.decision_s = decision_s
        self.drones: dict[str, DroneTrust] = {}
        self.log: list[dict] = []

    # -- helpers --------------------------------------------------------
    def _d(self, drone: str) -> DroneTrust:
        return self.drones.setdefault(drone, DroneTrust())

    def _emit(self, drone: str, action: str, by: str, now: float, **extra) -> dict:
        d = self._d(drone)
        out = {"drone": drone, "state": d.state, "action": action, "by": by,
               "at": now, "attack_type": d.attack_type,
               "type_source": d.type_source,
               "evidence": {"llr": round(d.llr, 3),
                            "upper": round(self.sprt.upper, 3),
                            "lower": round(self.sprt.lower, 3),
                            "windows": d.n,
                            "max_windows": self.sprt.max_windows,
                            "recent": d.history[-self.sprt.max_windows:]}}
        if d.deadline is not None and action == "ISOLATE_PENDING":
            out["deadline"] = d.deadline
            out["decision_s"] = self.decision_s
        out.update(extra)
        self.log.append(out)
        return out

    def _malicious(self, drone: str, now: float, by: str, reason: str) -> list[dict]:
        d = self._d(drone)
        if d.state == MALICIOUS:
            return []
        d.state, d.since = MALICIOUS, now
        d.action, d.deadline = "ISOLATE_PENDING", now + self.decision_s
        return [self._emit(drone, "ISOLATE_PENDING", by, now, reason=reason)]

    def _reset(self, d: DroneTrust) -> None:
        d.llr, d.n, d.first_flag_t = 0.0, 0, None

    # -- inputs ---------------------------------------------------------
    def on_verdict(self, v: dict, now: float) -> list[dict]:
        drone = v.get("drone")
        if drone is None:
            return []
        if v.get("track") == "A":                     # a rule named the attack
            d = self._d(drone)
            if d.state == MALICIOUS:
                return []
            d.attack_type, d.type_source = v.get("attack_type"), "rule"
            return self._malicious(drone, now, "auto",
                                   f"rule: {v.get('reason', '')}")
        if v.get("verdict") == "SCORE":
            return self._window(v, now)
        return []

    def _window(self, v: dict, now: float) -> list[dict]:
        """
        One SCORE reading. The test opens at the first flagged window and
        runs until a limit is crossed. The drone SHOWS as MONITOR only while
        the evidence leans towards an attack (LLR > 0): a lone weak flag
        (one or two detectors, whose step is negative) is weighed but does
        not put an honest drone on the watch list.
        """
        drone = v["drone"]
        d = self._d(drone)
        if d.state == MALICIOUS:
            return []
        fl = flags_of(v)
        k = sum(fl.values())
        if fl["compromised"] and v.get("attack_type"):
            d.ml_guess = v["attack_type"]
        d.history.append({"t": v.get("t_session"), "k": k,
                          **{n: int(b) for n, b in fl.items()},
                          "pagerank": v.get("pagerank")})
        del d.history[:-self.sprt.max_windows]
        if d.n == 0 and k == 0:
            return []                                  # no open test, nothing seen
        if d.n == 0:
            d.first_flag_t = now
        d.llr += self.sprt.step(k)
        d.n += 1
        out = []
        if d.llr >= self.sprt.upper or (d.n >= self.sprt.max_windows and d.llr > 0):
            if d.state != MONITOR:
                d.state, d.since = MONITOR, now
                out.append(self._emit(drone, "MONITOR", "auto", now,
                                      reason=f"{k} of {K_MAX} detectors flagged it"))
            if d.ml_guess:
                d.attack_type, d.type_source = d.ml_guess, "ml"
            else:
                d.attack_type, d.type_source = "unknown anomaly", None
            why = (f"evidence crossed the limit (LLR {d.llr:.2f} >= "
                   f"{self.sprt.upper:.2f})" if d.llr >= self.sprt.upper else
                   f"no decision after {d.n} windows; evidence leans to attack "
                   f"(LLR {d.llr:.2f})")
            return out + self._malicious(drone, now, "auto", why)
        if d.llr <= self.sprt.lower or d.n >= self.sprt.max_windows:
            was = d.state
            why = (f"evidence cleared it (LLR {d.llr:.2f} <= {self.sprt.lower:.2f})"
                   if d.llr <= self.sprt.lower else
                   f"no decision after {d.n} windows; evidence leans to honest")
            d.state = TRUSTWORTHY
            if was == MONITOR:
                d.since = now
                out.append(self._emit(drone, "CLEARED", "auto", now, reason=why))
            self._reset(d)
            return out
        if d.llr > 0 and d.state != MONITOR:
            d.state, d.since = MONITOR, now
            out.append(self._emit(drone, "MONITOR", "auto", now,
                                  reason=f"{k} of {K_MAX} detectors flagged it; "
                                         f"evidence leans to attack (LLR {d.llr:.2f})"))
        elif d.llr <= 0 and d.state == MONITOR:
            d.state, d.since = TRUSTWORTHY, now
            out.append(self._emit(drone, "CLEARED", "auto", now,
                                  reason=f"evidence leans to honest again (LLR {d.llr:.2f})"))
        return out

    def on_operator(self, msg: dict, now: float) -> list[dict]:
        """CONFIRM / OVERRULE within the window; RELEASE after isolation."""
        drone, decision = msg.get("drone"), msg.get("decision")
        d = self.drones.get(drone)
        if d is None:
            return []
        if decision in ("CONFIRM", "ACCEPT") and d.action == "ISOLATE_PENDING":
            d.action, d.deadline = "ISOLATED", None
            return [self._emit(drone, "ISOLATED", "operator", now)]
        if decision in ("OVERRULE", "REJECT") and d.action == "ISOLATE_PENDING":
            d.action, d.deadline = "OVERRULED", None
            d.state, d.since = TRUSTWORTHY, now
            self._reset(d)
            return [self._emit(drone, "OVERRULED", "operator", now)]
        if decision == "RELEASE" and d.action == "ISOLATED":
            d.action = "RELEASED"
            d.state, d.since = TRUSTWORTHY, now
            self._reset(d)
            return [self._emit(drone, "RELEASED", "operator", now)]
        return []

    def tick(self, now: float) -> list[dict]:
        """Apply every isolation whose 15 s override window has passed."""
        out = []
        for drone, d in self.drones.items():
            if d.action == "ISOLATE_PENDING" and d.deadline is not None \
                    and now >= d.deadline:
                d.action, d.deadline = "ISOLATED", None
                out.append(self._emit(drone, "ISOLATED", "auto", now))
        return out

    def snapshot(self) -> dict[str, str]:
        return {k: v.state for k, v in self.drones.items()}


# ---------------------------------------------------------------------
# fitting p0 / p1 on training data only
# ---------------------------------------------------------------------
def k_values(bundle: dict, sessions: dict, rf_oof: dict | None = None) -> tuple[list, list]:
    """
    Count how many of the four detectors flag each window.

    sessions: name -> list of (Window, label), one session's windows each
              (graph scores need one session's windows together).
    rf_oof:   (name, subject, start) -> bool, out-of-fold Random Forest
              calls; without it the bundle's forest is used (in-sample).
    Returns (k for honest windows, k for attacked windows).
    """
    import ml as M
    sc = M.MLScorer(bundle=bundle)
    honest, attacked = [], []
    for name, rows in sessions.items():
        ws = [w for w, _ in rows if w.features["n_requests"] > 0]
        if not ws:
            continue
        labels = {(w.subject, w.start): l for w, l in rows}
        anomalies, proba = sc.score_full(ws)
        extra = sc._extra(ws)
        for w, a, row, ex in zip(ws, anomalies, proba, extra):
            p_bad = 1.0 - float(row[sc._normal])
            rf = (rf_oof[(name, w.subject, w.start)] if rf_oof is not None
                  else p_bad >= sc.rf_threshold)
            k = (int(a >= sc.if_threshold) + int(ex.get("ocsvm_anomalous", False))
                 + int(ex.get("graph_flag", False)) + int(rf))
            (attacked if labels[(w.subject, w.start)] else honest).append(k)
    return honest, attacked


def fit_sprt(bundle: dict, sessions: dict, rf_oof: dict | None = None,
             **kw) -> SPRT:
    """p0 / p1 from the training sessions' post-onset windows."""
    honest, attacked = k_values(bundle, sessions, rf_oof)
    return SPRT.from_counts(honest, attacked, **kw)
