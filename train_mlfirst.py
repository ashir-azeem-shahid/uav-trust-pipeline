"""
train_mlfirst.py
================
Training data, training, and the offline decision run of the ML-first
design (mlfirst.py; ML_FIRST_ARCHITECTURE.md sections 4 and 5).

DATA. Synthetic sessions from synth.py (one CSV and one JSON manifest per
session). Every session is replayed through the SAME detect.Pipeline that
runs live (rule_mode="label", no cascade gate), so the windows, their 47
features, and the rule labels come from the serving code path. The
manifest (scenario, target, ghosts) is read only AFTER the pipeline has
produced the windows, to attach labels; the pipeline never sees it.

  window label   post-onset window of an attacked identity -> its scenario
                 (Sybil: the ghost identities; else the named target);
                 every other window -> normal; a window of an attacked
                 identity that straddles the onset -> dropped from training
  clean windows  every window of a Clean session, and windows that end at or
                 before the onset of a known-attack session (Interference
                 is benign but NOT clean: it is never used to fit detectors)

TRAINING (fit_bundle), on the training sessions only
  1. sessions split 75 / 25 into FIT and TUNE, per scenario (seeded)
  2. IF and OCSVM fitted on FIT clean windows; their scores on TUNE clean
     windows are the conformal calibration set B_cal
  3. classifier fitted on FIT labelled windows, probabilities calibrated
     (sigmoid, 3 grouped folds by session)
  4. on TUNE sessions, out of sample: l_max = the largest of 5, 3, 2 with no
     SPRT isolation of a trustworthy node; h = 1.1 x the highest CUSUM value
     any trustworthy node reaches (at least 3); kappa = 90th percentile of -ln u on
     TUNE clean windows
  Novel scenarios (ReplayTwin, OnOff) are never used here.

Usage
-----
  python train_mlfirst.py cache --flights synth_s26 --out cache_s26.pkl
  python train_mlfirst.py fit --cache cache_s26.pkl --model hgb --out models/mlfirst.joblib
"""

from __future__ import annotations

import argparse
import json
import math
import pickle
import sys
import time
from pathlib import Path

import numpy as np

import ml as M
import mlfirst as F

KNOWN = list(M.ATTACK_CLASSES)
CLEAN, BENIGN = "Clean", "Interference"
NOVEL = ["ReplayTwin", "OnOff"]
TRAIN_SCENARIOS = KNOWN + [CLEAN, BENIGN]
GRACE = M.GRACE
IF_TREES = 300
OCSVM_MAX = 8000          # OCSVM is O(n^2): fitted on a seeded sample of clean windows


def fleet_registry() -> frozenset:
    """synth.py draws every node name from this fleet (synth.FLEET)."""
    import synth
    return frozenset(synth.FLEET)


# ---------------------------------------------------------------------
# one session through the live pipeline
# ---------------------------------------------------------------------
def session_record(path: str, registry: frozenset | None = None) -> dict:
    """One synthetic session (synth.py CSV + JSON manifest)."""
    import replay as R
    path = Path(path)
    man_path = path.with_suffix(".json")
    man = json.loads(man_path.read_text()) if man_path.exists() else {}
    return _record(path.stem, R.replay_files([path]), man,
                   registry if registry is not None else fleet_registry())


def recorded_record(flight: int, labels: dict, registry: frozenset | None = None,
                    contract: bool = False, dq_quarantine: bool = True,
                    fault: str | None = None, rate: float = 0.05, seed: int = 7) -> dict:
    """One recorded testbed flight as produce.py streams it (baseline, then
    the attack recording; replay.replay_all), with the truth of
    labels/recorded.json (tools/make_labels.py). Needs the recordings
    (bsc-reference/ or --source)."""
    import config as C
    import replay as R
    lab = labels["flights"][str(flight)]
    name = list(C.ATTACK_SESSIONS)[flight - 1]
    sc = M.session_class(name)
    man = {"scenario": sc, "kind": "known", "target": lab["attack_target"],
           "ghosts": lab["attackers"] if sc == "Sybil" else [],
           "recording": lab["recording"], "onset_s": lab["onset_s"]}
    from rules import load_registry
    stream = R.replay_with_onset(name)
    if fault:
        import faults as FA
        stream = ((k, m, o) for k, m, o, _f in FA.inject(stream, fault, rate, seed))
    return _record(f"recorded-flight-{flight}", stream, man,
                   registry if registry is not None else load_registry(), contract=contract,
                   dq_quarantine=dq_quarantine)


def recorded_fault_records(labels: dict, fault: str, rate: float = 0.05, seed: int = 7,
                           contract: bool = True) -> list[dict]:
    """The 5 recorded flights with a benign fault injected the way produce.py
    does it (faults.inject over replay.replay_all, one random stream for all
    flights), so the simulated records are the ones the live run corrupts."""
    import config as C
    import faults as FA
    import replay as R
    from rules import load_registry
    per: dict[int, list] = {}
    for k, m, o, _f in FA.inject(R.replay_all(), fault, rate, seed):
        per.setdefault(m["flight"], []).append((k, m, o))
    out = []
    for n in sorted(per):
        lab = labels["flights"][str(n)]
        name = list(C.ATTACK_SESSIONS)[n - 1]
        sc = M.session_class(name)
        man = {"scenario": sc, "kind": "known", "target": lab["attack_target"],
               "ghosts": lab["attackers"] if sc == "Sybil" else [],
               "recording": lab["recording"], "onset_s": lab["onset_s"]}
        out.append(_record(f"recorded-flight-{n}", iter(per[n]), man, load_registry(),
                           contract=contract))
    return out


def _record(name: str, stream, man: dict, registry, contract: bool = False,
            dq_quarantine: bool = True) -> dict:
    import graph as G
    import replay as R
    from detect import Pipeline
    pipe = Pipeline(collect_windows=True, rule_mode="label", registry=registry,
                    contract=contract, dq_quarantine=dq_quarantine)
    onset = None
    for _k, msg, ons in stream:
        onset = ons
        msg = R.wire(msg)                        # what the live consumer receives
        pipe.handle(msg)
    pipe.finish()
    ws = [w for w in pipe.windows if w.features["n_requests"] > 0]
    pr = G.scores(ws)
    names = sorted(ws[0].features) if ws else []
    return {
        "name": name, "manifest": man, "onset": onset, "names": names,
        "X": np.array([[w.features[n] for n in names] for w in ws], dtype=np.float32),
        "subject": [w.subject for w in ws],
        "start": np.array([w.start for w in ws]),
        "pagerank": np.array([pr[(w.subject, w.start)][0] for w in ws]),
        "rule_labels": {d: (r, t, ts) for d, (r, t, ts) in pipe.rule_labels.items()},
        "stats": {"messages": pipe.messages_seen, "quarantined": pipe.quarantined,
                  "contract_rejected": getattr(pipe, "contract_rejected", 0)},
    }


def build_cache(flights: str, out: str, jobs: int = 4, registry=None) -> list[dict]:
    from multiprocessing import Pool
    files = sorted(str(p) for p in Path(flights).glob("synth_*.csv"))
    if not files:
        sys.exit(f"no synth_*.csv in {flights}")
    t0 = time.monotonic()
    with Pool(jobs) as pool:
        recs = pool.map(session_record, files, chunksize=4)
    Path(out).write_bytes(pickle.dumps(recs))
    print(f"  {len(recs)} sessions, {sum(len(r['X']) for r in recs):,} windows "
          f"in {time.monotonic() - t0:.0f}s -> {out}")
    return recs


def load_cache(path: str) -> list[dict]:
    return pickle.loads(Path(path).read_bytes())


# ---------------------------------------------------------------------
# labels (from the manifest, after the fact)
# ---------------------------------------------------------------------
def scenario(rec) -> str:
    return rec["manifest"].get("scenario", "?")


def attacked(rec) -> set:
    m = rec["manifest"]
    if m.get("scenario") == "Sybil":
        return set(m.get("ghosts") or [])
    if m.get("kind") in ("known", "novel") and m.get("target"):
        return {m["target"]}
    return set()


def window_labels(rec) -> np.ndarray:
    """Class per window, or None (dropped: attacked identity, window
    straddles the onset)."""
    sc, bad, onset = scenario(rec), attacked(rec), rec["onset"]
    lab = []
    for subj, st in zip(rec["subject"], rec["start"]):
        if subj in bad and onset is not None:
            if st >= onset:
                lab.append(sc)
            elif st + M.WINDOW <= onset:
                lab.append(F.NORMAL)
            else:
                lab.append(None)
        else:
            lab.append(F.NORMAL)
    return np.array(lab, dtype=object)


def clean_mask(rec) -> np.ndarray:
    sc, onset = scenario(rec), rec["onset"]
    if sc == CLEAN:
        return np.ones(len(rec["X"]), bool)
    if sc in KNOWN and onset is not None:
        return rec["start"] + M.WINDOW <= onset
    return np.zeros(len(rec["X"]), bool)


# ---------------------------------------------------------------------
# candidate classifiers
# ---------------------------------------------------------------------
MODELS = ("rf", "xgb", "svm", "knn", "lr")   # Ashir 2026-12-13: ET and HGB dropped, XGBoost added
SUBSAMPLE = {"svm": 20000, "knn": 40000}     # O(n^2) or slow predict: seeded sample


def make_model(name: str, seed: int):
    from sklearn.ensemble import (ExtraTreesClassifier, HistGradientBoostingClassifier,
                                  RandomForestClassifier)
    from sklearn.linear_model import LogisticRegression
    from sklearn.neighbors import KNeighborsClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import SVC
    if name == "rf":       # the frozen design's settings (train_ml.fit_rf)
        return RandomForestClassifier(n_estimators=300, class_weight="balanced",
                                      min_samples_leaf=2, random_state=seed, n_jobs=-1)
    if name == "et":
        return ExtraTreesClassifier(n_estimators=300, class_weight="balanced",
                                    min_samples_leaf=2, random_state=seed, n_jobs=-1)
    if name == "hgb":
        return HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1,
                                              class_weight="balanced", random_state=seed)
    if name == "xgb":
        return XGBStr(n_estimators=300, max_depth=6, learning_rate=0.1,
                      random_state=seed, n_jobs=-1, eval_metric="mlogloss")
    if name == "lr":
        return make_pipeline(StandardScaler(), LogisticRegression(
            max_iter=2000, class_weight="balanced", C=1.0))
    if name == "svm":      # the testbed's second model (Fecak 2026), RBF
        return make_pipeline(StandardScaler(), SVC(kernel="rbf", C=1.0, gamma="scale",
                                                   class_weight="balanced",
                                                   random_state=seed))
    if name == "knn":
        return make_pipeline(StandardScaler(), KNeighborsClassifier(n_neighbors=15,
                                                                    weights="distance"))
    raise ValueError(f"unknown model {name!r}; choose from {MODELS}")


from sklearn.base import BaseEstimator, ClassifierMixin


class XGBStr(ClassifierMixin, BaseEstimator):
    """XGBoost classifier on string class labels (XGBoost needs 0..k-1),
    with balanced sample weights like the other models' class_weight."""
    def __init__(self, n_estimators=300, max_depth=6, learning_rate=0.1,
                 random_state=0, n_jobs=-1, eval_metric="mlogloss"):
        self.n_estimators, self.max_depth, self.learning_rate = n_estimators, max_depth, learning_rate
        self.random_state, self.n_jobs, self.eval_metric = random_state, n_jobs, eval_metric

    def fit(self, X, y):
        from xgboost import XGBClassifier
        self.classes_, yi = np.unique(np.asarray(y), return_inverse=True)
        cnt = np.bincount(yi).astype(float)
        sw = (len(yi) / (len(cnt) * cnt))[yi]
        self.model_ = XGBClassifier(n_estimators=self.n_estimators, max_depth=self.max_depth,
                                    learning_rate=self.learning_rate, random_state=self.random_state,
                                    n_jobs=self.n_jobs, eval_metric=self.eval_metric)
        self.model_.fit(X, yi, sample_weight=sw)
        return self

    def predict_proba(self, X):
        return self.model_.predict_proba(X)

    def predict(self, X):
        return self.classes_[self.predict_proba(X).argmax(1)]


def fit_classifier(name: str, X, y, groups, seed: int):
    from sklearn.calibration import CalibratedClassifierCV
    from sklearn.model_selection import GroupKFold
    rng = np.random.default_rng(seed)
    if name in SUBSAMPLE and len(X) > SUBSAMPLE[name]:
        # keep every attack window, sample the normal ones
        att = np.where(y != F.NORMAL)[0]
        nor = np.where(y == F.NORMAL)[0]
        keep = np.concatenate([att, rng.choice(nor, max(SUBSAMPLE[name] - len(att), 1000),
                                               replace=False)])
        X, y, groups = X[keep], y[keep], groups[keep]
    cv = list(GroupKFold(3).split(X, y, groups))
    clf = CalibratedClassifierCV(make_model(name, seed), method="sigmoid", cv=cv)
    return clf.fit(X, y)


# ---------------------------------------------------------------------
# fit_bundle
# ---------------------------------------------------------------------
def split_fit_tune(recs, seed: int, share: float = 0.25):
    rng = np.random.default_rng(seed)
    fit, tune = [], []
    by = {}
    for r in recs:
        by.setdefault(scenario(r), []).append(r)
    for sc in sorted(by):
        rs = by[sc]
        idx = rng.permutation(len(rs))
        k = max(1, int(round(len(rs) * share)))
        tune += [rs[i] for i in idx[:k]]
        fit += [rs[i] for i in idx[k:]]
    return fit, tune


def _stack(recs, mask_fn):
    X = [r["X"][mask_fn(r)] for r in recs]
    pr = [r["pagerank"][mask_fn(r)] for r in recs]
    return (np.vstack(X) if X else np.zeros((0, 0))), (np.concatenate(pr) if pr else np.zeros(0))


def fit_bundle(recs, model: str = "rf", seed: int = 0, exclude=(), open_set: bool = False) -> F.Bundle:
    """open_set False (Ashir 2026-12-13): no "unknown anomaly" path; every
    isolation takes the ML class (tau_type 0) and the CUSUM is off (h = inf)."""
    import unsup
    from sklearn.ensemble import IsolationForest
    t0 = time.monotonic()
    recs = [r for r in recs if scenario(r) in TRAIN_SCENARIOS and scenario(r) not in exclude]
    names = recs[0]["names"]
    fit, tune = split_fit_tune(recs, seed)

    # stage 5: detectors on FIT clean windows, conformal set on TUNE clean windows
    Xc, _ = _stack(fit, clean_mask)
    iso = IsolationForest(n_estimators=IF_TREES, random_state=seed).fit(Xc)
    rng = np.random.default_rng(seed)
    Xo = Xc[rng.choice(len(Xc), min(OCSVM_MAX, len(Xc)), replace=False)]
    oc, _thr = unsup.fit_ocsvm(Xo)
    dets = {"iforest": iso, "ocsvm": oc}
    Xt, prt = _stack(tune, clean_mask)
    sc = F.detector_scores(dets, Xt, prt)
    cal = {d: np.sort(sc[d]) for d in F.DETECTORS}

    # stage 6: calibrated classifier on FIT labelled windows
    Xs, ys, gs = [], [], []
    for gi, r in enumerate(fit):
        lab = window_labels(r)
        keep = np.array([l is not None for l in lab])
        Xs.append(r["X"][keep]); ys.append(lab[keep]); gs.append(np.full(keep.sum(), gi))
    X, y, g = np.vstack(Xs), np.concatenate(ys).astype(str), np.concatenate(gs)
    clf = fit_classifier(model, X, y, g, seed)
    share_a = float(np.mean(y != F.NORMAL))
    lpo = math.log(share_a / (1 - share_a))

    b = F.Bundle(names=names, clf=clf, classes=[str(c) for c in clf.classes_],
                 detectors=dets, cal=cal, log_prior_odds=lpo, kappa=0.0,
                 h=float("inf"), l_max=5.0)
    # stage 7/8 constants on TUNE, out of sample
    rt = b.readings(Xt, prt)
    # kappa: the CUSUM only climbs on windows more surprising than 9 in 10
    # clean calibration windows
    b.kappa = float(np.quantile([-math.log(r["u"]) for r in rt], 0.9)) if rt else math.log(10)
    tune_reads = {r["name"]: b.readings(r["X"], r["pagerank"]) if len(r["X"]) else []
                  for r in tune}
    choice = None
    for lm in (5.0, 3.0, 2.0):
        b.l_max = lm
        fi = sum(o["false_isolation"] for r in tune
                 for o in run_session(b, r, tune_reads[r["name"]], cusum=False).values())
        if fi == 0:
            choice = lm
            break
    b.l_max = choice or 2.0
    gmax = 0.0
    for r in tune:
        for node, o in run_session(b, r, tune_reads[r["name"]]).items():
            if not o["attacked"]:
                gmax = max(gmax, o["g_max"])
    b.h = max(3.0, 1.1 * gmax)
    if not open_set:
        b.h, b.tau_type = float("inf"), 0.0
    b.info = {"model": model, "seed": seed, "excluded": list(exclude),
              "fit_sessions": len(fit), "tune_sessions": len(tune),
              "train_windows": int(len(X)), "clean_fit_windows": int(len(Xc)),
              "clean_cal_windows": int(len(Xt)), "class_counts":
              {c: int((y == c).sum()) for c in sorted(set(y))},
              "l_max_choice": choice, "h_from_tune_gmax": gmax, "open_set": open_set,
              "seconds": round(time.monotonic() - t0, 1)}
    return b


# ---------------------------------------------------------------------
# offline decision run of one session (stage 8 + override)
# ---------------------------------------------------------------------
def run_session(b: F.Bundle, rec: dict, readings=None, cusum: bool = True) -> dict:
    """Feed one session's RULE_LABEL and SCORE events, in stream order, to
    MLFirstStates. SCORE events are timed when the live windower emits them
    (window end + grace). Returns per-node outcomes."""
    if readings is None:
        readings = b.readings(rec["X"], rec["pagerank"]) if len(rec["X"]) else []
    ev = []
    for d, (rule, atype, t) in rec["rule_labels"].items():
        ev.append((t, 0, {"drone": d, "verdict": "RULE_LABEL", "attack_type": atype,
                          "reason": rule}))
    for subj, st, r in zip(rec["subject"], rec["start"], readings):
        ev.append((int(st) + M.WINDOW + GRACE, 1,
                   {"drone": subj, "verdict": "SCORE", "t_session": int(st) + M.WINDOW,
                    "L": max(-b.l_max, min(b.l_max, r["L_raw"])),
                    "s": r["s"] if cusum else 0.0, "p": r["p"], "p_attack": r["p_attack"]}))
    ev.sort(key=lambda e: (e[0], e[1]))
    params = b.params()
    if not cusum:
        params["h"] = float("inf")
    states = F.MLFirstStates(params)
    first_mon, decided, gmax, path = {}, {}, {}, {}
    for t, _o, v in ev:
        for a in states.on_verdict(v, t):
            if a["action"] == "MONITOR":
                first_mon.setdefault(a["drone"], t)
            if a["action"] == "ISOLATE_PENDING":
                decided[a["drone"]] = t
                path[a["drone"]] = a.get("path")
        d = v["drone"]
        gmax[d] = max(gmax.get(d, 0.0), states.G.get(d, 0.0))
    bad = attacked(rec)
    nodes = set(rec["subject"]) | set(rec["rule_labels"])
    out = {}
    for n in nodes:
        d = states.drones.get(n)
        st = d.state if d else TS_TRUSTWORTHY
        out[n] = {"attacked": n in bad, "state": st, "decided_t": decided.get(n),
                  "first_monitor_t": first_mon.get(n), "path": path.get(n),
                  "type": d.attack_type if d and st == "MALICIOUS" else None,
                  "type_source": d.type_source if d and st == "MALICIOUS" else None,
                  "ml_type": states.ml_type.get(n),
                  "rule_label": states.label.get(n), "g_max": gmax.get(n, 0.0),
                  "false_isolation": (n not in bad) and st == "MALICIOUS"}
    return out


TS_TRUSTWORTHY = "TRUSTWORTHY"


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("cache", help="replay synthetic sessions through the pipeline")
    c.add_argument("--flights", required=True)
    c.add_argument("--out", required=True)
    c.add_argument("--jobs", type=int, default=4)
    rc = sub.add_parser("cache-recorded", help="the 5 recorded flights as produce.py sends them")
    rc.add_argument("--labels", default="labels/recorded.json")
    rc.add_argument("--out", required=True)
    rc.add_argument("--source", default=None)
    rc.add_argument("--no-contract", action="store_true",
                    help="skip the stage 0 contract (the live detector runs with --contract)")
    rc.add_argument("--fault", default=None, help="faults.FAULTS name, injected exactly as "
                    "produce.py --fault does: one draw over the whole 5-flight stream")
    rc.add_argument("--fault-rate", type=float, default=0.05)
    rc.add_argument("--fault-seed", type=int, default=7)
    f = sub.add_parser("fit", help="train a deployable ML-first bundle")
    f.add_argument("--cache", required=True)
    f.add_argument("--model", default="rf", choices=MODELS)
    f.add_argument("--seed", type=int, default=0)
    f.add_argument("--exclude", nargs="*", default=[])
    f.add_argument("--out", default=str(F.MODEL_PATH))
    a = ap.parse_args()
    if a.cmd == "cache":
        build_cache(a.flights, a.out, a.jobs)
    elif a.cmd == "cache-recorded":
        import config as C
        C.set_source(a.source)
        labels = json.loads(Path(a.labels).read_text())
        if a.fault:
            recs = recorded_fault_records(labels, a.fault, a.fault_rate, a.fault_seed,
                                          contract=not a.no_contract)
        else:
            recs = [recorded_record(int(k), labels, contract=not a.no_contract)
                    for k in sorted(labels["flights"], key=int)]
        Path(a.out).write_bytes(pickle.dumps(recs))
        print(f"  {len(recs)} recorded flights, {sum(len(r['X']) for r in recs):,} windows -> {a.out}")
    else:
        b = fit_bundle(load_cache(a.cache), a.model, a.seed, a.exclude)
        F.save(b, a.out)
        print(json.dumps(b.info, indent=1))
        print(f"  kappa {b.kappa:.3f}  h {b.h:.3f}  l_max {b.l_max}  -> {a.out}")


if __name__ == "__main__":
    main()
