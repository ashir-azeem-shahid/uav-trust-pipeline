"""
tools/attack_compare.py
=======================
Per-attack comparison of every ML/DL model of the thesis (offline, E2).

It repeats, unchanged, the known-attack-type evaluation behind
results_predictions.json (same data, blocked 5-fold splits, seeds and
settings as train_ml.evaluate_cascade and tools/compare_models.py) and, in
addition, keeps each model's score for every window:
  * RF (deployed settings, "ml"), RF and SVM on 4 windows, 1D-CNN:
    P(attack) = 1 - P(normal) from predict_proba / softmax;
  * SVM: Platt-scaled probabilities of libsvm (probability=True); the
    decision rule, and so every label, is the same as without them;
  * iForest and OCSVM: anomaly scores, fitted on clean windows as in
    tools/compare_models.py.
Gate: every label must equal the label stored in results_predictions.json
for the same method and seed, and the per-recording counts of the rules,
RF, SVM, 1D-CNN and cascade must equal results_twin_eval.json. If not, the
script stops without writing anything.

It also scores the windows before the onset of each attack recording, for
the actual-versus-predicted figure. Those windows are never in a training
set, except in the CNA recording, whose clean windows are the "normal"
training data of E2; they are scored by blocked 5-fold cross-validation
over time instead (each block left out of training in turn).

Per recording and model: accuracy, precision, recall, F1, false positive
rate, AUC-ROC, average precision, ROC and precision-recall curves, and the
detection delay of the attacked node(s) (end of the first window predicted
as an attack minus the onset, as detection_delay_s in the pipeline).

This is an offline evaluation on the recorded flights, not a pipeline run.

Writes results_attack_compare.json.
Usage: python tools/attack_compare.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import config as C            # noqa: E402
import ml as M                # noqa: E402
import train_ml as T          # noqa: E402
import compare_models as CM   # noqa: E402
import unsup                  # noqa: E402
import provenance as PV       # noqa: E402

NORMAL = M.NORMAL
SEEDS = {"ml": 5, "rf": 3, "svm": 1, "rf_seq": 3, "svm_seq": 1, "cnn": 3}
MODELS = ("ml", "svm", "cnn", "rf_seq", "svm_seq", "iforest", "ocsvm")
REFERENCE = ("rules", "cascade")


class CNNP(CM.CNN):
    def predict_proba(self, X):
        import torch
        self.net.eval()
        with torch.no_grad():
            Xt = torch.tensor((X - self.mu) / self.sd, dtype=torch.float32).transpose(1, 2)
            return torch.softmax(self.net(Xt), 1).numpy()


def make_model(model, seed):
    """The model of compare_models.fit_predict, able to give probabilities."""
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import SVC
    if model in ("rf", "rf_seq"):
        return RandomForestClassifier(n_estimators=T.RF_TREES, class_weight="balanced",
                                      min_samples_leaf=2, random_state=seed, n_jobs=-1)
    if model in ("svm", "svm_seq"):
        return make_pipeline(StandardScaler(),
                             SVC(kernel="rbf", C=1.0, gamma="scale", class_weight="balanced",
                                 probability=True, random_state=0))
    return CNNP(seed)


def fit_score(model, seed, tr_X, tr_y, te_list):
    """Fit once, return (labels, P(attack)) for each test array in te_list."""
    flat = model in ("rf_seq", "svm_seq")
    f = (lambda X: X.reshape(len(X), -1)) if flat else (lambda X: X)
    m = make_model(model, seed).fit(f(tr_X), tr_y)
    out = []
    for X in te_list:
        if len(X) == 0:
            out.append((np.array([], dtype=object), np.array([])))
            continue
        lab = m.predict(f(X))
        pr = m.predict_proba(f(X))
        k = list(m.classes_).index(NORMAL)
        out.append((lab, 1.0 - pr[:, k]))
    return m, out


def pre_blocks(ws, k=5):
    """Contiguous time blocks of clean (pre-onset) windows."""
    st = np.array([w.start for w, _ in ws])
    lo, hi = st.min(), st.max() + 1
    return np.minimum(((st - lo) * k / (hi - lo)).astype(int), k - 1)


def metrics(y, pred, score):
    from sklearn.metrics import (average_precision_score, precision_recall_curve,
                                 roc_auc_score, roc_curve)
    y, pred = np.asarray(y, bool), np.asarray(pred, bool)
    tp, fp = int((y & pred).sum()), int((~y & pred).sum())
    fn, tn = int((y & ~pred).sum()), int((~y & ~pred).sum())
    out = {"accuracy": round((tp + tn) / len(y), 4),
           "precision": round(tp / (tp + fp), 4) if tp + fp else 0.0,
           "recall": round(tp / (tp + fn), 4) if tp + fn else 0.0,
           "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0,
           "tp": tp, "fp": fp, "fn": fn, "tn": tn}
    p, r = out["precision"], out["recall"]
    out["f1"] = round(2 * p * r / (p + r), 4) if p + r else 0.0
    if score is not None and y.any() and (~y).any():
        out["auc_roc"] = round(float(roc_auc_score(y, score)), 4)
        out["average_precision"] = round(float(average_precision_score(y, score)), 4)
        fpr, tpr, _ = roc_curve(y, score)
        pp, rr, _ = precision_recall_curve(y, score)
        out["roc"] = {"fpr": [round(float(v), 4) for v in fpr],
                      "tpr": [round(float(v), 4) for v in tpr]}
        out["pr"] = {"recall": [round(float(v), 4) for v in rr],
                     "precision": [round(float(v), 4) for v in pp]}
    return out


def delays(rows, truth, pred, onset):
    """Per attacked node: end of its first window predicted as an attack
    minus the onset (None if never)."""
    out = {}
    for (w, _), t, p in zip(rows, truth, pred):
        if t == NORMAL:
            continue
        out.setdefault(w.subject, None)
        if p != NORMAL:
            d = float(w.end - onset)
            if out[w.subject] is None or d < out[w.subject]:
                out[w.subject] = d
    return out


def load_archive(archive: Path, run: str = "live") -> dict:
    """Windows of the telemetry as it left the pipeline on AWS.

    Reads the processed zone of a live run's archive (sink.py --events:
    one row per exchange after the contract and data quality stage) and
    feeds it, in flight-time order, through the same Pipeline code that the
    recordings go through (ml.session_windows). The stream carries no ground
    truth, so the labels come from labels/recorded.json (attack type, target,
    onset), the file the live evaluation uses; they are never features."""
    import pandas as pd
    lab = json.loads((ROOT / "labels" / "recorded.json").read_text())["flights"]
    name_of = {p.name: a for a, p in C.ATTACK_SESSIONS.items()}
    dt_cols, tr_cols = list(C.DT_COLS), list(C.TRUST_COLS)

    def clean(v):
        if v is None:
            return None
        try:
            if pd.isna(v):
                return None
        except (TypeError, ValueError):
            pass
        return v.item() if hasattr(v, "item") else v

    data, info = {}, {}
    for n, f in lab.items():
        attack = name_of[f["recording"]]
        df = pd.read_parquet(archive / f"session={run}-flight-{n}")
        df = df.sort_values("t_session", kind="stable").reset_index(drop=True)
        victim, onset = f["attack_target"], int(f["onset_s"])

        def stream():
            seq = 0
            for r in df.itertuples(index=False):
                r = r._asdict()
                payload = {
                    "t_session": int(r["t_session"]), "ts_original": clean(r["ts_original"]),
                    "requester": r["requester"], "contacted": r["contacted"],
                    "swarm": clean(r["swarm"]), "exchange_type": clean(r["exchange_type"]),
                    "distance_m": clean(r["distance_m"]),
                    "dt": {c: clean(r[c]) for c in dt_cols},
                    "trust": {c: clean(r[c]) for c in tr_cols},
                    # labels from labels/recorded.json: the stream carries no ground truth
                    "_gt": {"attack_type": f["attack_type"] if r["t_session"] >= onset else None,
                            "attack_target": victim if r["t_session"] >= onset else None,
                            "malicious": bool(r["contacted"] == victim
                                              and r["t_session"] >= onset),
                            "trust_label_csv": None}}
                for role, key in (("target", r["contacted"]), ("initiator", r["requester"])):
                    msg = dict(payload)
                    msg.update(role=role, about=key, seq=seq, onset=onset)
                    seq += 1
                    yield key, msg, onset
        data[attack] = M.session_windows(attack, stream=stream())
        info[attack] = {"session": f"{run}-flight-{n}", "rows": int(len(df)),
                        "quarantined_rows_left_out": None}
        q = archive / "quarantine" / f"session={run}-flight-{n}"
        if q.exists():
            info[attack]["quarantined_rows_left_out"] = int(len(pd.read_parquet(q)))
    return data, info


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", type=Path, default=None,
                    help="archive of a live AWS run (processed zone); score the pipeline output")
    ap.add_argument("--run", default="live", help="run name in the archive (live or live-fault)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    t_start = time.monotonic()
    if args.archive is None:
        data = T.load_all()
        source_info = None
    else:
        data, source_info = load_archive(args.archive, args.run)
        rec = T.load_all()
        # how far the pipeline output differs from the recordings, window by window
        same = {}
        for a in data:
            fa = {(w.subject, w.start): w.features for w, _ in data[a]}
            fr = {(w.subject, w.start): w.features for w, _ in rec[a]}
            keys = set(fa) | set(fr)
            diff = sum(1 for k in keys if fa.get(k) != fr.get(k))
            same[a] = {"windows_pipeline": len(fa), "windows_recording": len(fr),
                       "windows_differing": diff}
            source_info[a]["vs_recording"] = same[a]
        data["_heldout"] = rec["_heldout"]
    names = sorted(next(iter(data.values()))[0][0].features)
    attacks = list(C.ATTACK_SESSIONS)
    base = T._pre(data[attacks[0]])
    held = T._pre(data["_heldout"])
    post = {a: T._post(data[a]) for a in attacks}
    pre = {a: T._pre(data[a]) for a in attacks}           # pre[attacks[0]] is base
    blk = {a: T._blocks(post[a], 5) for a in attacks}
    bblk = pre_blocks(base)
    onset = {a: float(post[a][0][0].onset) for a in attacks}

    stored = json.loads((ROOT / "results_predictions.json").read_text())
    twin = json.loads((ROOT / "results_twin_eval.json").read_text())["per_attack"]
    n_post = {a: len(post[a]) for a in attacks}
    off = {}
    o = 0
    for a in attacks:
        off[a] = o
        o += n_post[a]
    if args.archive is None:
        assert o + len(held) == len(stored["truth"]), "window count differs from results_predictions.json"
    truth = {a: T._yc(post[a]) for a in attacks}

    lab = {}    # method -> seed -> {session: labels of post windows}
    score = {}  # method -> seed -> {session: P(attack) of post windows}
    pre_score = {}  # method -> seed -> {session: P(attack) of pre windows}

    # ---- deployed RF ("ml"): as train_ml.evaluate_cascade ----------------
    for seed in range(SEEDS["ml"]):
        L = {a: np.empty(n_post[a], dtype=object) for a in attacks}
        S = {a: np.empty(n_post[a]) for a in attacks}
        for b in range(5):
            train = base + [x for a in attacks for x, bi in zip(post[a], blk[a]) if bi != b]
            rf, _ = T.fit_rf(train, names, seed)
            for a in attacks:
                m = blk[a] == b
                if m.any():
                    rows = [x for x, keep in zip(post[a], m) if keep]
                    X = T._X(rows, names)
                    L[a][m] = T._ml_labels(rf, X, 0.5)
                    S[a][m] = T._p_attack(rf, X)
        rf_all, _ = T.fit_rf(base + sum(post.values(), []), names, seed)
        PS = {a: T._p_attack(rf_all, T._X(pre[a], names)) for a in attacks[1:]}
        ps0 = np.empty(len(base))
        for b in range(5):
            keep = [x for x, bi in zip(base, bblk) if bi != b]
            rf, _ = T.fit_rf(keep + sum(post.values(), []), names, seed)
            m = bblk == b
            ps0[m] = T._p_attack(rf, T._X([x for x, k in zip(base, m) if k], names))
        PS[attacks[0]] = ps0
        lab.setdefault("ml", []).append(L)
        score.setdefault("ml", []).append(S)
        pre_score.setdefault("ml", []).append(PS)
        print(f"  ml seed {seed} done", flush=True)

    # rules and cascade: labels only, from the window metadata
    rules = {a: np.array([w.meta["rule"] or NORMAL for w, _ in post[a]]) for a in attacks}
    lab["rules"] = [rules]
    lab["cascade"] = [{a: np.where(rules[a] != NORMAL, rules[a], lab["ml"][0][a]) for a in attacks}]

    # ---- rf, svm, rf_seq, svm_seq, cnn: as tools/compare_models.py --------
    idx = {s: CM.session_index(data[s], names) for s in attacks}
    idx["_base"] = idx[attacks[0]]

    def tensors(rows, sess):
        return T._X(rows, names), CM.seq_tensor(rows, names, idx[sess])

    Xb, Sb = tensors(base, "_base")
    yb = T._yc(base)
    P = {s: tensors(post[s], s) for s in attacks}
    PR = {s: tensors(pre[s], s) for s in attacks}
    timing = {}
    for model in ("rf", "svm", "rf_seq", "svm_seq", "cnn"):
        for seed in range(SEEDS[model]):
            L = {s: np.empty(n_post[s], dtype=object) for s in attacks}
            S = {s: np.empty(n_post[s]) for s in attacks}
            for b in range(5):
                trX, trY = [CM.inputs(model, Xb, Sb)], [yb]
                for s in attacks:
                    m = blk[s] != b
                    trX.append(CM.inputs(model, *P[s])[m])
                    trY.append(T._yc(post[s])[m])
                tests = [CM.inputs(model, *P[s])[blk[s] == b] for s in attacks]
                _, res = fit_score(model, seed, np.concatenate(trX), np.concatenate(trY), tests)
                for s, (l_, s_) in zip(attacks, res):
                    m = blk[s] == b
                    if m.any():
                        L[s][m], S[s][m] = l_, s_
            allX = np.concatenate([CM.inputs(model, Xb, Sb)] + [CM.inputs(model, *P[s]) for s in attacks])
            allY = np.concatenate([yb] + [T._yc(post[s]) for s in attacks])
            full, res = fit_score(model, seed, allX, allY,
                                  [CM.inputs(model, *PR[s]) for s in attacks[1:]])
            PS = {s: r[1] for s, r in zip(attacks[1:], res)}
            ps0 = np.empty(len(base))
            for b in range(5):
                mb = bblk == b
                trX = np.concatenate([CM.inputs(model, Xb, Sb)[~mb]]
                                     + [CM.inputs(model, *P[s]) for s in attacks])
                trY = np.concatenate([yb[~mb]] + [T._yc(post[s]) for s in attacks])
                _, res = fit_score(model, seed, trX, trY, [CM.inputs(model, Xb, Sb)[mb]])
                ps0[mb] = res[0][1]
            PS[attacks[0]] = ps0
            if seed == 0:
                # inference time for one swarm (54 windows), median of 50 calls
                X54 = CM.inputs(model, *P["Sybil"])[:54]
                flat = model in ("rf_seq", "svm_seq")
                X54 = X54.reshape(len(X54), -1) if flat else X54
                ts = []
                for _ in range(50):
                    t0 = time.perf_counter()
                    full.predict_proba(X54)
                    ts.append(time.perf_counter() - t0)
                timing[model] = round(1000 * float(np.median(ts)), 2)
            lab.setdefault(model, []).append(L)
            score.setdefault(model, []).append(S)
            pre_score.setdefault(model, []).append(PS)
            print(f"  {model} seed {seed} done", flush=True)

    # ---- gate: labels identical to results_predictions.json ---------------
    bad = []
    for meth, runs in (lab.items() if args.archive is None else []):
        for seed, L in enumerate(runs):
            ref = stored["predictions"][meth][seed]
            for a in attacks:
                got = [str(v) for v in L[a]]
                if got != ref[off[a]:off[a] + n_post[a]]:
                    diff = sum(g != r for g, r in zip(got, ref[off[a]:off[a] + n_post[a]]))
                    bad.append(f"{meth} seed {seed} {a}: {diff} labels differ")
    if bad:
        print("  GATE FAILED, nothing written:\n   " + "\n   ".join(bad))
        sys.exit(1)
    print("  gate 1 passed: every label equals results_predictions.json")

    # ---- unsupervised: as tools/compare_models.py -------------------------
    from sklearn.ensemble import IsolationForest
    iso = IsolationForest(n_estimators=T.IF_TREES, random_state=0).fit(Xb)
    if_thr = float(np.quantile(-iso.score_samples(Xb), 0.99))
    oc, oc_thr = unsup.fit_ocsvm(Xb)
    for a in attacks:
        X = P[a][0]
        s_if, s_oc = -iso.score_samples(X), unsup.ocsvm_scores(oc, X)
        score.setdefault("iforest", [{}])[0][a] = s_if
        score.setdefault("ocsvm", [{}])[0][a] = s_oc
        lab.setdefault("iforest", [{}])[0][a] = np.where(s_if >= if_thr, "attack", NORMAL)
        lab.setdefault("ocsvm", [{}])[0][a] = np.where(s_oc >= oc_thr, "attack", NORMAL)
    for name, model in (("iforest", iso), ("ocsvm", oc)):
        X54 = P["Sybil"][0][:54]
        f = (lambda X: -model.score_samples(X)) if name == "iforest" else (lambda X: unsup.ocsvm_scores(model, X))
        ts = []
        for _ in range(50):
            t0 = time.perf_counter()
            f(X54)
            ts.append(time.perf_counter() - t0)
        timing[name] = round(1000 * float(np.median(ts)), 2)

    # ---- per recording ----------------------------------------------------
    per = {}
    for a in attacks:
        y = truth[a] != NORMAL
        per[a] = {"onset_s": onset[a], "support_malicious": int(y.sum()),
                  "support_trustworthy": int((~y).sum()), "models": {}}
        for meth in MODELS + REFERENCE:
            L0 = lab[meth][0][a]
            sc = score[meth][0][a] if meth in score else None
            out = metrics(y, L0 != NORMAL, sc)
            if meth in score and len(score[meth]) > 1:
                aucs = [metrics(y, lab[meth][k][a] != NORMAL, score[meth][k][a])["auc_roc"]
                        for k in range(len(score[meth]))]
                out["auc_roc_seeds"] = {"mean": round(float(np.mean(aucs)), 4),
                                        "std": round(float(np.std(aucs)), 4), "n": len(aucs)}
            d = delays(post[a], truth[a], L0, onset[a])
            out["delay_s_per_attacked_node"] = d
            ok = [v for v in d.values() if v is not None]
            out["delay_s_median"] = float(np.median(ok)) if ok else None
            out["attacked_nodes_detected"] = f"{len(ok)} of {len(d)}"
            per[a]["models"][meth] = out

    # gate 2: counts equal results_twin_eval.json (seed 0)
    for a in (attacks if args.archive is None else []):
        for meth, ref_name in (("rules", "rules"), ("ml", "ml"), ("svm", "svm"),
                               ("cnn", "cnn"), ("cascade", "cascade")):
            got, ref = per[a]["models"][meth], twin[a][ref_name]
            for k in ("tp", "fp", "fn", "tn"):
                if got[k] != ref[k]:
                    print(f"  GATE 2 FAILED: {a} {meth} {k} {got[k]} vs {ref[k]}")
                    sys.exit(1)
    print("  gate 2 passed: counts equal results_twin_eval.json")

    # ---- before/after series of the attacked node(s) ----------------------
    series = {}
    for a in attacks:
        att = sorted({w.subject for (w, _), t in zip(post[a], truth[a]) if t != NORMAL})
        rows_pre = [(i, w) for i, (w, _) in enumerate(pre[a]) if w.subject in att]
        rows_post = [(i, w) for i, (w, _) in enumerate(post[a]) if w.subject in att]
        starts = sorted({w.start for _, w in rows_pre + rows_post})
        ser = {"attacked": att, "t_from_onset": [s - onset[a] for s in starts],
               "actual": [], "models": {}}
        for s in starts:
            ser["actual"].append(round(float(np.mean(
                [truth[a][i] != NORMAL for i, w in rows_post if w.start == s] or [0.0])), 4))
        for meth in ("ml", "svm", "cnn"):
            vals = []
            for s in starts:
                v = [pre_score[meth][k][a][i] for k in range(len(pre_score[meth]))
                     for i, w in rows_pre if w.start == s]
                v += [score[meth][k][a][i] for k in range(len(score[meth]))
                      for i, w in rows_post if w.start == s]
                vals.append(round(float(np.mean(v)), 4))
            ser["models"][meth] = vals
        ser["pre_windows_scored"] = len(rows_pre)
        series[a] = ser

    out = {
        "what": "per-attack comparison of every ML/DL model, offline (E2 recordings, "
                "blocked 5-fold cross-validation over time); not a pipeline run",
        "source": "same data, splits, seeds and settings as results_predictions.json; "
                  "labels checked identical (gate 1) and counts equal to results_twin_eval.json (gate 2)",
        "models": {"ml": "RF, deployed settings (attack if P(attack) >= 0.5)",
                   "svm": "SVM, RBF kernel, 1 window (Platt probabilities as score)",
                   "cnn": "1D-CNN, last 4 windows (softmax as score)",
                   "rf_seq": "RF on the last 4 windows", "svm_seq": "SVM on the last 4 windows",
                   "iforest": "iForest on clean windows, threshold 99th percentile (compare_models.py)",
                   "ocsvm": "OCSVM on clean windows (unsup.py)",
                   "rules": "reference, thresholds set on these recordings",
                   "cascade": "reference, rules then RF"},
        "metric_notes": {"positive": "window of an attacked node after the onset (malicious)",
                         "scores_seed": "metrics of seed 0, as Table tab:twin; auc_roc_seeds over all seeds",
                         "fpr": "fp / (fp + tn) within the recording",
                         "delay": "end of the first window predicted as an attack minus the onset (s)",
                         "unsupervised": "iForest and OCSVM say anomalous or not; their positives are any attack"},
        "inference_ms_per_54_windows": timing,
        "per_recording": per,
        "before_after": series,
        "before_after_note": "mean P(attack) over seeds of the attacked node(s) per 15 s window; "
                             "windows before the onset are never in training, except the CNA "
                             "recording's, scored by blocked 5-fold CV over its clean windows",
        "seconds": round(time.monotonic() - t_start, 1),
        "provenance": PV.provenance(),
    }
    try:
        import torch
        out["provenance"]["versions"]["torch"] = torch.__version__
    except Exception:
        pass
    if args.archive is not None:
        out["what"] = ("per-attack comparison of every ML model on the telemetry that passed "
                       "through the live pipeline on AWS (archive of run " + str(args.archive.name)
                       + ", " + args.run + "), offline scoring with the E2 protocol "
                       "(blocked 5-fold cross-validation over time); not a pipeline run")
        out["source"] = {"archive": str(args.archive), "run": args.run, "flights": source_info}
    name = args.out or ("results_attack_compare.json" if args.archive is None
                        else "results_attack_compare_pipeline.json")
    (ROOT / name).write_text(json.dumps(out, indent=1))
    print("  saved", name)
    for a in attacks:
        print(f"  {a}")
        for meth in MODELS:
            r = per[a]["models"][meth]
            print(f"    {meth:<8} F1 {r['f1']:.2f} FPR {r['fpr']:.3f} AUC {r.get('auc_roc', float('nan')):.3f} "
                  f"AP {r.get('average_precision', float('nan')):.3f} delay {r['delay_s_median']}")


if __name__ == "__main__":
    main()
