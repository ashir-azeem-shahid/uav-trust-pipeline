"""
mlfirst.py
==========
ML-first detection: machine learning detects, classifies and isolates; the
rules only name the attack type. Design: ML_FIRST_ARCHITECTURE.md (project
files, 2026-12-12), stages 4 to 9.

  stage 4  windows         ml.SubjectWindower, the same 47 features
  stage 5  detectors       Isolation Forest, One-Class SVM and low PageRank,
                           fitted on clean windows only. Each score becomes a
                           conformal p-value against held-out clean windows;
                           the combined p-value is the Bonferroni minimum
  stage 6  classifier      one supervised model (selected by
                           tools/model_select.py) with calibrated class
                           probabilities over normal + the four attacks
  stage 7  evidence        known: L = ln[P(attack)/P(normal)] - ln(prior odds)
                           unknown: s = -ln u while no attack class is likely
  stage 8  decision        SPRT on the sum of L (Wald limits), CUSUM on s.
                           The ONLY stage that isolates (MLFirstStates)

Every symbol is defined next to the code that computes it. Nothing here
reads msg['_gt']: labels are attached in train_mlfirst.py from the flight
manifests, after the pipeline has produced the windows.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np

import ml as M
import trust_state as TS

MODEL_PATH = Path("models") / "mlfirst.joblib"
NORMAL = M.NORMAL
ATTACKS = list(M.ATTACK_CLASSES)          # CriticalNode, DataManipulation, MITM, Sybil
DETECTORS = ("iforest", "ocsvm", "pagerank")
UNKNOWN = "unknown anomaly"

# Policy constants, kept from the frozen design (trust_state.py L69-72)
ALPHA = TS.ALPHA          # target P(isolate a trustworthy node)
BETA = TS.BETA            # target P(clear an attacked node)
MAX_WINDOWS = TS.MAX_WINDOWS
TAU_TYPE = 0.5            # share of class evidence needed to name a known type [policy]


# ---------------------------------------------------------------------
# stage 5: detectors and conformal p-values
# ---------------------------------------------------------------------
def detector_scores(models: dict, X: np.ndarray, pagerank: np.ndarray) -> dict:
    """Anomaly score per detector; higher = more anomalous.
    iforest: -score_samples; ocsvm: -decision_function (unsup.py);
    pagerank: -PageRank (a node the swarm stops relying on drops to the floor)."""
    import unsup
    return {"iforest": -models["iforest"].score_samples(X),
            "ocsvm": unsup.ocsvm_scores(models["ocsvm"], X),
            "pagerank": -np.asarray(pagerank, dtype=float)}


def conformal_p(cal_sorted: np.ndarray, s: np.ndarray) -> np.ndarray:
    """u = (1 + #{b in B_cal : s(b) >= s}) / (|B_cal| + 1).
    cal_sorted: the detector's scores on the clean calibration windows,
    ascending. Under clean traffic P(u <= a) <= a (a valid p-value)."""
    n = len(cal_sorted)
    ge = n - np.searchsorted(cal_sorted, s, side="left")
    return (1.0 + ge) / (n + 1.0)


def combined_p(ps: dict) -> np.ndarray:
    """u = min(1, D * min_d u_d): Bonferroni over the D detectors."""
    P = np.vstack([ps[d] for d in DETECTORS])
    return np.minimum(1.0, len(DETECTORS) * P.min(axis=0))


# ---------------------------------------------------------------------
# the model bundle and the per-window readings (stages 5 to 7)
# ---------------------------------------------------------------------
@dataclass
class Bundle:
    names: list                    # the 47 feature names, in order
    clf: object                    # calibrated classifier, predict_proba
    classes: list                  # clf.classes_ as strings
    detectors: dict                # iforest, ocsvm
    cal: dict                      # detector -> sorted clean calibration scores
    log_prior_odds: float          # ln(pi_A / pi_N), training shares
    kappa: float                   # CUSUM drift allowance (90th percentile of -ln u on clean calibration windows)
    h: float                       # CUSUM limit
    l_max: float                   # bound on one window's SPRT step
    alpha: float = ALPHA
    beta: float = BETA
    max_windows: int = MAX_WINDOWS
    tau_type: float = TAU_TYPE
    info: dict = field(default_factory=dict)

    def readings(self, X: np.ndarray, pagerank: np.ndarray) -> list[dict]:
        """Stage 5 to 7 for a batch of windows: p, u and the two steps."""
        X = np.asarray(X, dtype=float)
        P = self.clf.predict_proba(X)
        sc = detector_scores(self.detectors, X, pagerank)
        ps = {d: conformal_p(self.cal[d], sc[d]) for d in DETECTORS}
        u = combined_p(ps)
        i_n = self.classes.index(NORMAL)
        out = []
        for k in range(len(X)):
            p = {c: float(P[k, j]) for j, c in enumerate(self.classes)}
            pn = min(max(p[NORMAL], 1e-6), 1 - 1e-6)
            # L: known-attack step. Posterior odds / prior odds = likelihood
            # ratio (Bayes), clipped to +-l_max
            L_raw = math.log((1 - pn) / pn) - self.log_prior_odds
            L = max(-self.l_max, min(self.l_max, L_raw))
            # s: surprise, counted only when no attack class is likely
            s = -math.log(float(u[k])) if (1 - p[NORMAL]) < 0.5 else 0.0
            best = max(ATTACKS, key=lambda c: p.get(c, 0.0))
            out.append({"p": p, "p_attack": round(1 - p[NORMAL], 4), "u": float(u[k]),
                        "u_det": {d: float(ps[d][k]) for d in DETECTORS},
                        "L": L, "L_raw": L_raw, "s": s, "ml_class": best if p[NORMAL] < 0.5 else NORMAL})
        return out

    def params(self) -> dict:
        """What MLFirstStates needs."""
        return {"alpha": self.alpha, "beta": self.beta, "max_windows": self.max_windows,
                "kappa": self.kappa, "h": self.h, "tau_type": self.tau_type}


def save(bundle: Bundle, path: Path | str = MODEL_PATH) -> None:
    import joblib
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"mlfirst": bundle.__dict__}, path)


def load(path: Path | str = MODEL_PATH) -> Bundle:
    import joblib
    d = joblib.load(path)
    if "mlfirst" not in d:
        raise ValueError(f"{path} is not an ML-first bundle (train_mlfirst.py)")
    return Bundle(**d["mlfirst"])


# ---------------------------------------------------------------------
# live scorer: plugs into detect.Pipeline(scorer=...)
# ---------------------------------------------------------------------
class MLFirstScorer:
    """Scores closed windows and emits one SCORE verdict per window with the
    calibrated readings. It never alerts by itself: stage 8 decides."""

    def __init__(self, bundle: Bundle) -> None:
        self.b = bundle
        self.names = bundle.names
        self.graph = True        # detect.Pipeline holds windows until the swarm's window is complete
        self.windows_scored = 0

    @classmethod
    def from_path(cls, path=MODEL_PATH) -> "MLFirstScorer":
        return cls(load(path))

    def verdicts(self, windows) -> list[dict]:
        import graph as G
        windows = [w for w in windows if w.features["n_requests"] > 0]
        if not windows:
            return []
        self.windows_scored += len(windows)
        pr = G.scores(windows)
        X = np.array([[w.features[n] for n in self.names] for w in windows], dtype=float)
        prv = np.array([pr[(w.subject, w.start)][0] for w in windows])
        out = []
        for w, r, p in zip(windows, self.b.readings(X, prv), prv):
            out.append({"drone": w.subject, "t_session": w.end, "window_start": w.start,
                        "onset": w.onset, "verdict": "SCORE", "track": "B-ML1",
                        "stage": "ml", "pagerank": round(float(p), 4),
                        "p": {c: round(v, 4) for c, v in r["p"].items()},
                        "p_attack": r["p_attack"], "u": round(r["u"], 6),
                        "u_det": {d: round(v, 6) for d, v in r["u_det"].items()},
                        "L": round(r["L"], 4), "s": round(r["s"], 4),
                        "attack_type": r["ml_class"], "reason": ""})
        return out


# ---------------------------------------------------------------------
# stage 8: the sequential decision, the only isolator
# ---------------------------------------------------------------------
class MLFirstStates(TS.TrustStates):
    """
    Trust states driven by the ML-first readings.

    Per node i:
      Lambda_i   SPRT log-likelihood ratio, sum of L over the open test
      n_i        windows in the open test
      S_i(c)     class evidence, sum of ln p(c) over the open test
      G_i        CUSUM statistic, G <- max(0, G + s - kappa)
      lab(i)     the first RULE_LABEL type, if a rule named one
    Decision (upper a = ln((1-beta)/alpha), lower b = ln(beta/(1-alpha))):
      Lambda >= a, or n >= N_max with Lambda > 0   -> MALICIOUS, known attack
      G >= h                                        -> MALICIOUS, unknown anomaly
      Lambda <= b, or n >= N_max                    -> TRUSTWORTHY, test reset
      Lambda > 0 or G >= h/2                        -> MONITOR
    Type: lab(i) if it exists (type_source "rule"); otherwise the attack
    class with the largest summed log-probability if its softmax share is at
    least tau_type (type_source "ml"); otherwise "unknown anomaly"
    (type_source "ml-open-set"). The ML-only type is always kept in ml_type.
    """

    def __init__(self, params: dict, decision_s: float = TS.DECISION_S) -> None:
        sprt = TS.SPRT([1.0] * (TS.K_MAX + 1), [1.0] * (TS.K_MAX + 1),
                       params["alpha"], params["beta"], params["max_windows"])
        super().__init__(sprt, decision_s)
        self.kappa = params["kappa"]
        self.h = params["h"]
        self.tau = params["tau_type"]
        self.G: dict[str, float] = {}
        self.S: dict[str, dict] = {}
        self.label: dict[str, str] = {}
        self.ml_type: dict[str, str] = {}

    def on_verdict(self, v: dict, now: float) -> list[dict]:
        drone = v.get("drone")
        if drone is None:
            return []
        if v.get("verdict") == "RULE_LABEL":
            if drone not in self.label:
                self.label[drone] = v.get("attack_type")
                return [self._emit(drone, "RULE_LABEL", "auto", now,
                                   rule_type=self.label[drone],
                                   reason=v.get("reason", ""))]
            return []
        if v.get("verdict") == "SCORE" and "L" in v:
            return self._step(v, now)
        return []

    def _ml_type(self, drone: str) -> str:
        S = self.S.get(drone)
        if not S:
            return UNKNOWN
        m = max(S.values())
        w = {c: math.exp(x - m) for c, x in S.items()}
        tot = sum(w.values())
        best = max(w, key=w.get)
        return best if w[best] / tot >= self.tau else UNKNOWN

    def _isolate(self, drone: str, now: float, ml_type: str, why: str, path: str) -> list[dict]:
        d = self._d(drone)
        lab = self.label.get(drone)
        if lab:
            d.attack_type, d.type_source = lab, "rule"
        elif ml_type != UNKNOWN:
            d.attack_type, d.type_source = ml_type, "ml"
        else:
            d.attack_type, d.type_source = UNKNOWN, "ml-open-set"
        self.ml_type[drone] = ml_type
        out = []
        if d.state != TS.MONITOR:
            d.state, d.since = TS.MONITOR, now
            out.append(self._emit(drone, "MONITOR", "auto", now, reason=why, path=path))
        d.state, d.since = TS.MALICIOUS, now
        d.action, d.deadline = "ISOLATE_PENDING", now + self.decision_s
        out.append(self._emit(drone, "ISOLATE_PENDING", "auto", now, reason=why,
                              path=path, ml_type=ml_type, cusum=round(self.G.get(drone, 0.0), 3)))
        if lab and ml_type not in (UNKNOWN, lab):
            out.append(self._emit(drone, "TYPE_CONFLICT", "auto", now, rule_type=lab,
                                  ml_type=ml_type))
        return out

    def _step(self, v: dict, now: float) -> list[dict]:
        drone = v["drone"]
        d = self._d(drone)
        if d.state == TS.MALICIOUS:
            return []
        L, s, p = float(v["L"]), float(v["s"]), v.get("p", {})
        G = self.G[drone] = max(0.0, self.G.get(drone, 0.0) + s - self.kappa)
        d.history.append({"t": v.get("t_session"), "L": round(L, 3), "s": round(s, 3),
                          "G": round(G, 3), "p_attack": v.get("p_attack")})
        del d.history[:-self.sprt.max_windows]
        if d.n > 0 or L > 0:                       # the SPRT opens at evidence for an attack
            if d.n == 0:
                d.first_flag_t = now
                self.S[drone] = {c: 0.0 for c in ATTACKS}
            d.llr += L
            d.n += 1
            for c in ATTACKS:
                self.S[drone][c] += math.log(max(p.get(c, 0.0), 1e-6))
        up, lo = self.sprt.upper, self.sprt.lower
        if d.n and (d.llr >= up or (d.n >= self.sprt.max_windows and d.llr > 0)):
            why = (f"ML evidence crossed the limit (LLR {d.llr:.2f} >= {up:.2f})"
                   if d.llr >= up else
                   f"no decision after {d.n} windows; ML evidence leans to attack (LLR {d.llr:.2f})")
            return self._isolate(drone, now, self._ml_type(drone), why, "sprt")
        if G >= self.h:
            return self._isolate(drone, now, UNKNOWN,
                                 f"unlike clean traffic: CUSUM {G:.2f} >= {self.h:.2f}", "cusum")
        out = []
        if d.n and (d.llr <= lo or d.n >= self.sprt.max_windows):
            was = d.state
            self._reset(d)
            self.S.pop(drone, None)
            if G < self.h / 2:
                d.state = TS.TRUSTWORTHY
                if was == TS.MONITOR:
                    d.since = now
                    out.append(self._emit(drone, "CLEARED", "auto", now,
                                          reason="ML evidence cleared it"))
            return out
        lean = (d.n and d.llr > 0) or G >= self.h / 2
        if lean and d.state != TS.MONITOR:
            d.state, d.since = TS.MONITOR, now
            out.append(self._emit(drone, "MONITOR", "auto", now,
                                  reason=f"ML evidence leans to attack (LLR {d.llr:.2f}, CUSUM {G:.2f})"))
        elif not lean and d.state == TS.MONITOR:
            d.state, d.since = TS.TRUSTWORTHY, now
            out.append(self._emit(drone, "CLEARED", "auto", now,
                                  reason=f"ML evidence leans to trustworthy again (LLR {d.llr:.2f}, CUSUM {G:.2f})"))
        return out

    def on_operator(self, msg: dict, now: float) -> list[dict]:
        out = super().on_operator(msg, now)
        if out and out[-1]["action"] in ("OVERRULED", "RELEASED"):
            self.G.pop(msg.get("drone"), None)
            self.S.pop(msg.get("drone"), None)
        return out
