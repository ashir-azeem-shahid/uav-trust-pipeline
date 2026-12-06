"""
tools/compare_models.py
=======================
Which model works best on this data? Random Forest, SVM and a 1D-CNN, on
exactly the same windows and splits, plus the unsupervised detectors.

SUPERVISED (multiclass: normal / Critical Node / data manipulation / MITM / Sybil)
  rf        Random Forest, one window (the deployed model, train_ml.py settings)
  svm       SVM, RBF kernel, standardised features, class_weight="balanced",
            C = 1, gamma = "scale" (scikit-learn defaults) [selected, not tuned]
  rf_seq    Random Forest on the drone's last 4 windows, flattened
  svm_seq   SVM on the same 4 windows, flattened
  cnn       1D-CNN over the drone's last 4 windows (time axis): two Conv1d
            layers (32 filters, kernel 2, ReLU), global max pool, linear
            layer; class-weighted cross-entropy, Adam lr 1e-3, 300 epochs,
            standardised features. Fixed in advance [selected, not tuned].
            A CNN needs a sequence, so the sequence variants of RF and SVM
            are there to show whether any gain comes from the model or from
            seeing more history.

Splits (identical for every model, as in train_ml.evaluate_cascade):
  known types   blocked 5-fold cross-validation over time within each attack
                session (contiguous blocks, so neighbouring windows do not
                leak); the held-out clean flight is predicted by a model
                trained on everything
  unseen types  leave one attack type out (attack vs normal F1)
No setting is chosen on either.

UNSUPERVISED (attack vs normal, fitted on the clean baseline flight only)
  Isolation Forest, One-Class SVM, low PageRank, low eigenvector centrality
  (thresholds: the 1% tail of the clean windows, as in train_ml.py).

Metrics: accuracy, macro F1 with a 95% bootstrap interval (1,000 resamples
of the test windows), per-class precision / recall / F1, confusion
matrices, and the time to score 54 windows (one swarm-wide batch).

Writes results_model_comparison.json and docs/model_comparison/*.png.

Usage
-----
  python tools/compare_models.py            # 3 seeds
  python tools/compare_models.py --seeds 1  # quick
Needs torch for the CNN (requirements-compare.txt); without it the CNN is
skipped and the rest still runs.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config as C              # noqa: E402
import graph as G               # noqa: E402
import ml as M                  # noqa: E402
import train_ml as T            # noqa: E402
import unsup                    # noqa: E402

SEQ = 4
SUPERVISED = ("rf", "svm", "rf_seq", "svm_seq", "cnn")
UNSUP = ("iforest", "ocsvm", "pagerank", "eigenvector")
LABEL = {"rf": "Random Forest", "svm": "SVM (RBF)", "rf_seq": "RF, 4 windows",
         "svm_seq": "SVM, 4 windows", "cnn": "1D-CNN, 4 windows",
         "iforest": "Isolation Forest", "ocsvm": "One-Class SVM",
         "pagerank": "Low PageRank", "eigenvector": "Low eigenvector c."}
# reference categorical palette (dataviz skill), fixed order, never cycled
COLOR = {"rf": "#257de0", "svm": "#f47230", "rf_seq": "#00b894",
         "svm_seq": "#f2a600", "cnn": "#ee7fac",
         "iforest": "#257de0", "ocsvm": "#f47230", "pagerank": "#00b894",
         "eigenvector": "#f2a600"}


# ---------------------------------------------------------------------
# inputs
# ---------------------------------------------------------------------
def seq_tensor(ws, names, index):
    """(n, SEQ, n_features): the window and the drone's SEQ-1 previous ones
    in the same session (zeros where it has none). index: (subject, start)
    -> feature vector for the session."""
    out = np.zeros((len(ws), SEQ, len(names)))
    for i, (w, _) in enumerate(ws):
        for j in range(SEQ):
            v = index.get((w.subject, w.start - (SEQ - 1 - j) * M.WINDOW))
            if v is not None:
                out[i, j] = v
    return out


def session_index(rows, names):
    return {(w.subject, w.start): np.array([w.features[n] for n in names], dtype=float)
            for w, _ in rows}


# ---------------------------------------------------------------------
# models
# ---------------------------------------------------------------------
def make_svm():
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    from sklearn.svm import SVC
    return make_pipeline(StandardScaler(),
                         SVC(kernel="rbf", C=1.0, gamma="scale",
                             class_weight="balanced"))


class CNN:
    EPOCHS = 300

    def __init__(self, seed):
        self.seed = seed

    def fit(self, X, y):
        import torch
        import torch.nn as nn
        torch.manual_seed(self.seed)
        self.classes_ = np.array(sorted(set(y)))
        yi = np.searchsorted(self.classes_, y)
        flat = X.reshape(-1, X.shape[2])
        self.mu, self.sd = flat.mean(0), flat.std(0) + 1e-6
        Xt = torch.tensor((X - self.mu) / self.sd, dtype=torch.float32).transpose(1, 2)
        yt = torch.tensor(yi)
        k = len(self.classes_)
        self.net = nn.Sequential(
            nn.Conv1d(X.shape[2], 32, 2), nn.ReLU(),
            nn.Conv1d(32, 32, 2), nn.ReLU(),
            nn.AdaptiveMaxPool1d(1), nn.Flatten(), nn.Linear(32, k))
        counts = np.bincount(yi, minlength=k)
        wts = torch.tensor(len(yi) / (k * np.maximum(counts, 1)), dtype=torch.float32)
        opt = torch.optim.Adam(self.net.parameters(), lr=1e-3)
        loss = nn.CrossEntropyLoss(weight=wts)
        self.net.train()
        for _ in range(self.EPOCHS):
            opt.zero_grad()
            loss(self.net(Xt), yt).backward()
            opt.step()
        return self

    def predict(self, X):
        import torch
        self.net.eval()
        with torch.no_grad():
            Xt = torch.tensor((X - self.mu) / self.sd, dtype=torch.float32).transpose(1, 2)
            return self.classes_[self.net(Xt).argmax(1).numpy()]


def fit_predict(model, seed, tr_X, tr_y, te_X):
    from sklearn.ensemble import RandomForestClassifier
    if model in ("rf", "rf_seq"):
        m = RandomForestClassifier(n_estimators=T.RF_TREES, class_weight="balanced",
                                   min_samples_leaf=2, random_state=seed, n_jobs=-1)
    elif model in ("svm", "svm_seq"):
        m = make_svm()
    else:
        m = CNN(seed)
    flat = model in ("rf_seq", "svm_seq")
    Xa = tr_X.reshape(len(tr_X), -1) if flat else tr_X
    Xb = te_X.reshape(len(te_X), -1) if flat else te_X
    m.fit(Xa, tr_y)
    return m, m.predict(Xb), (lambda X: m.predict(X.reshape(len(X), -1) if flat else X))


def inputs(model, single, seq):
    return seq if model in ("rf_seq", "svm_seq", "cnn") else single


# ---------------------------------------------------------------------
# metrics
# ---------------------------------------------------------------------
def boot_macro_f1(y, pred, n=1000, seed=0):
    from sklearn.metrics import f1_score
    rng = np.random.default_rng(seed)
    present = [c for c in M.CLASSES if (y == c).any()]
    vals = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        vals.append(f1_score(y[i], pred[i], labels=present, average="macro",
                             zero_division=0))
    return [round(float(np.quantile(vals, 0.025)), 4),
            round(float(np.quantile(vals, 0.975)), 4)]


def binary(y, pred):
    from sklearn.metrics import precision_recall_fscore_support
    yb, pb = np.asarray(y) != M.NORMAL, np.asarray(pred) != M.NORMAL
    p, r, f, _ = precision_recall_fscore_support(yb, pb, average="binary",
                                                 zero_division=0)
    return {"precision": round(float(p), 4), "recall": round(float(r), 4),
            "f1": round(float(f), 4)}


# ---------------------------------------------------------------------
# main
# ---------------------------------------------------------------------
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--out", default="results_model_comparison.json")
    ap.add_argument("--figs", default="docs/model_comparison")
    a = ap.parse_args()
    try:
        import torch  # noqa: F401
        models = SUPERVISED
    except ImportError:
        print("  torch not installed: the CNN is skipped")
        models = tuple(m for m in SUPERVISED if m != "cnn")
    t0 = time.monotonic()
    data = T.load_all()
    names = sorted(next(iter(data.values()))[0][0].features)
    attacks = list(C.ATTACK_SESSIONS)
    base = T._pre(data[attacks[0]])
    held = T._pre(data["_heldout"])
    post = {s: T._post(data[s]) for s in attacks}
    idx = {s: session_index(data[s], names) for s in attacks}
    idx["_heldout"] = session_index(data["_heldout"], names)
    idx["_base"] = idx[attacks[0]]

    def tensors(rows, sess):
        return T._X(rows, names), seq_tensor(rows, names, idx[sess])

    Xb, Sb = tensors(base, "_base")
    yb = T._yc(base)
    P = {s: tensors(post[s], s) for s in attacks}
    Ph = tensors(held, "_heldout")
    blk = {s: T._blocks(post[s], a.folds) for s in attacks}
    test_y = np.concatenate([T._yc(post[s]) for s in attacks] + [T._yc(held)])
    res = {"n_test_windows": int(len(test_y)), "folds": a.folds, "seeds": a.seeds,
           "seq_windows": SEQ,
           "class_support": {c: int((test_y == c).sum()) for c in M.CLASSES},
           "known_attack_types": {}, "unseen_attack_type": {}, "unsupervised": {},
           "score_ms_per_54_windows": {}}

    # ---- known types: blocked CV ----------------------------------------
    print(f"\n  known attack types, blocked {a.folds}-fold CV, {a.seeds} seeds")
    preds_seed0 = {}
    for model in models:
        per_seed = []
        for seed in range(a.seeds if model not in ("svm", "svm_seq") else 1):
            pred = {s: np.empty(len(post[s]), dtype=object) for s in attacks}
            for b in range(a.folds):
                trX = [inputs(model, Xb, Sb)]
                trY = [yb]
                for s in attacks:
                    m = blk[s] != b
                    trX.append(inputs(model, *P[s])[m])
                    trY.append(T._yc(post[s])[m])
                tr_X, tr_y = np.concatenate(trX), np.concatenate(trY)
                for s in attacks:
                    m = blk[s] == b
                    if m.any():
                        _, p, _ = fit_predict(model, seed, tr_X, tr_y,
                                              inputs(model, *P[s])[m])
                        pred[s][m] = p
            allX = np.concatenate([inputs(model, Xb, Sb)] + [inputs(model, *P[s]) for s in attacks])
            allY = np.concatenate([yb] + [T._yc(post[s]) for s in attacks])
            mdl, ph, predict = fit_predict(model, seed, allX, allY, inputs(model, *Ph))
            full = np.concatenate([pred[s] for s in attacks] + [ph]).astype(str)
            per_seed.append(full)
            if seed == 0:
                probe = inputs(model, *P[attacks[0]])[:54]
                t1 = time.perf_counter()
                for _ in range(10):
                    predict(probe)
                res["score_ms_per_54_windows"][model] = round(
                    (time.perf_counter() - t1) / 10 * 1000, 2)
        mm = [T.multiclass_metrics(test_y, p) for p in per_seed]
        m0 = mm[0]
        m0["macro_f1_ci95_bootstrap"] = boot_macro_f1(test_y, per_seed[0])
        m0["seed_spread_macro_f1"] = T._ms([m["macro_f1"] for m in mm])
        res["known_attack_types"][model] = m0
        preds_seed0[model] = per_seed[0]
        print(f"    {LABEL[model]:<20} macro F1 {m0['macro_f1']:.3f} "
              f"{m0['macro_f1_ci95_bootstrap']}  acc {m0['accuracy']:.3f}  "
              f"attack-vs-normal F1 {m0['attack_vs_normal']['f1']:.3f}")

    # ---- unseen types: leave one attack type out ------------------------
    print("\n  unseen attack type (attack vs normal F1)")
    for s in attacks:
        cls = M.session_class(s)
        others = [o for o in attacks if M.session_class(o) != cls]
        res["unseen_attack_type"][s] = {}
        for model in models:
            trX = np.concatenate([inputs(model, Xb, Sb)] + [inputs(model, *P[o]) for o in others])
            trY = np.concatenate([yb] + [T._yc(post[o]) for o in others])
            teX = np.concatenate([inputs(model, *P[s]), inputs(model, *Ph)])
            teY = np.concatenate([T._yc(post[s]), T._yc(held)])
            _, p, _ = fit_predict(model, 0, trX, trY, teX)
            res["unseen_attack_type"][s][model] = binary(teY, p)
        print(f"    {s:<18} " + "  ".join(
            f"{m} {res['unseen_attack_type'][s][m]['f1']:.2f}" for m in models))

    # ---- unsupervised ---------------------------------------------------
    print("\n  unsupervised (fitted on the clean flight; attack vs normal)")
    from sklearn.metrics import roc_auc_score
    from sklearn.ensemble import IsolationForest
    iso = IsolationForest(n_estimators=T.IF_TREES, random_state=0).fit(Xb)
    if_thr = float(np.quantile(-iso.score_samples(Xb), 0.99))
    oc, oc_thr = unsup.fit_ocsvm(Xb)
    gs = G.GraphScorer.fit([w for w, _ in base])
    groups = [(post[s], P[s][0]) for s in attacks] + [(held, Ph[0])]
    scores = {m: [] for m in UNSUP}
    flags = {m: [] for m in UNSUP}
    ys = []
    for rows, X in groups:
        ys.append(T._yc(rows) != M.NORMAL)
        s_if = -iso.score_samples(X)
        s_oc = unsup.ocsvm_scores(oc, X)
        g = gs.score([w for w, _ in rows])
        pr = np.array([g[(w.subject, w.start)]["pagerank"] for w, _ in rows])
        ev = np.array([g[(w.subject, w.start)]["eigenvector"] for w, _ in rows])
        scores["iforest"].append(s_if); flags["iforest"].append(s_if >= if_thr)
        scores["ocsvm"].append(s_oc); flags["ocsvm"].append(s_oc >= oc_thr)
        scores["pagerank"].append(-pr); flags["pagerank"].append(pr < gs.pr_floor)
        scores["eigenvector"].append(-ev); flags["eigenvector"].append(ev <= gs.ev_floor)
    y_all = np.concatenate(ys)
    for m in UNSUP:
        f = np.concatenate(flags[m])
        out = binary(np.where(y_all, "x", M.NORMAL), np.where(f, "x", M.NORMAL))
        out["auc"] = round(float(roc_auc_score(y_all, np.concatenate(scores[m]))), 4)
        out["flagged_rate"] = round(float(f.mean()), 4)
        res["unsupervised"][m] = out
        print(f"    {LABEL[m]:<20} P {out['precision']:.2f} R {out['recall']:.2f} "
              f"F1 {out['f1']:.2f} AUC {out['auc']:.2f}")

    res["seconds"] = round(time.monotonic() - t0, 1)
    import sklearn
    res["versions"] = {"sklearn": sklearn.__version__}
    try:
        import torch
        res["versions"]["torch"] = torch.__version__
    except ImportError:
        pass
    Path(a.out).write_text(json.dumps(res, indent=2))
    figs = plot(res, preds_seed0, test_y, models, Path(a.figs))
    print(f"\n  saved {a.out} and {len(figs)} figures in {a.figs} ({res['seconds']} s)")


# ---------------------------------------------------------------------
# figures
# ---------------------------------------------------------------------
def _style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.spines["left"].set_color("#bbbbbb")
    ax.spines["bottom"].set_color("#bbbbbb")
    ax.tick_params(colors="#444444")
    ax.yaxis.grid(True, color="#eeeeee", linewidth=0.8)
    ax.set_axisbelow(True)


def plot(res, preds, y, models, out: Path) -> list[str]:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from sklearn.metrics import confusion_matrix
    out.mkdir(parents=True, exist_ok=True)
    files = []

    # 1. macro F1 with bootstrap interval
    fig, ax = plt.subplots(figsize=(7.5, 3.6), dpi=150)
    k = res["known_attack_types"]
    vals = [k[m]["macro_f1"] for m in models]
    lo = [k[m]["macro_f1"] - k[m]["macro_f1_ci95_bootstrap"][0] for m in models]
    hi = [k[m]["macro_f1_ci95_bootstrap"][1] - k[m]["macro_f1"] for m in models]
    ax.bar(range(len(models)), vals, color=[COLOR[m] for m in models], width=0.6,
           edgecolor="white", linewidth=2)
    ax.errorbar(range(len(models)), vals, yerr=[lo, hi], fmt="none",
                ecolor="#444444", capsize=4, linewidth=1)
    for i, v in enumerate(vals):
        ax.text(i, 0.02, f"{v:.2f}", ha="center", va="bottom", color="white",
                fontsize=9, fontweight="bold")
    ax.set_xticks(range(len(models)), [LABEL[m] for m in models], fontsize=8)
    ax.set_ylim(0, 1)
    ax.set_ylabel("macro F1 (95% bootstrap CI)", fontsize=8, color="#444444")
    ax.set_title("Known attack types, blocked cross-validation", fontsize=10,
                 loc="left", color="#191919")
    _style(ax)
    fig.tight_layout()
    fig.savefig(out / "macro_f1.png"); plt.close(fig)
    files.append("macro_f1.png")

    # 2. confusion matrices
    labels = M.CLASSES
    short = ["normal", "CritNode", "DataManip", "MITM", "Sybil"]
    fig, axes = plt.subplots(1, len(models), figsize=(3.0 * len(models), 3.9), dpi=150)
    for ax, m in zip(np.atleast_1d(axes), models):
        cm = confusion_matrix(y, preds[m], labels=labels)
        norm = cm / np.maximum(cm.sum(1, keepdims=True), 1)
        ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
        for i in range(len(labels)):
            for j in range(len(labels)):
                ax.text(j, i, str(cm[i, j]), ha="center", va="center", fontsize=7,
                        color="white" if norm[i, j] > 0.55 else "#191919")
        ax.set_xticks(range(len(labels)), short, rotation=45, ha="right", fontsize=6)
        ax.set_yticks(range(len(labels)), short if m == models[0] else [""] * 5,
                      fontsize=6)
        ax.set_title(LABEL[m], fontsize=8, color="#191919")
    fig.suptitle("Confusion matrices (rows true, columns predicted; shade = row share)",
                 fontsize=9, x=0.01, ha="left", color="#191919")
    fig.tight_layout(rect=(0, 0.02, 1, 0.97))
    fig.savefig(out / "confusion_matrices.png"); plt.close(fig)
    files.append("confusion_matrices.png")

    # 3. per-class F1
    fig, ax = plt.subplots(figsize=(8, 3.6), dpi=150)
    classes = M.CLASSES
    width = 0.8 / len(models)
    for i, m in enumerate(models):
        f = [k[m]["per_class"][c]["f1"] for c in classes]
        ax.bar(np.arange(len(classes)) + (i - (len(models) - 1) / 2) * width, f,
               width=width, color=COLOR[m], label=LABEL[m], edgecolor="white",
               linewidth=1)
    ax.set_xticks(range(len(classes)), short, fontsize=8)
    ax.set_ylim(0, 1)
    ax.set_ylabel("F1", fontsize=8, color="#444444")
    ax.set_title("F1 per class", fontsize=10, loc="left", color="#191919")
    ax.legend(fontsize=7, frameon=False, ncol=len(models), loc="upper center",
              bbox_to_anchor=(0.5, -0.12))
    _style(ax)
    fig.tight_layout()
    fig.savefig(out / "per_class_f1.png"); plt.close(fig)
    files.append("per_class_f1.png")

    # 4. unseen attack types
    u = res["unseen_attack_type"]
    sess = list(u)
    fig, ax = plt.subplots(figsize=(8, 3.6), dpi=150)
    for i, m in enumerate(models):
        f = [u[s][m]["f1"] for s in sess]
        ax.bar(np.arange(len(sess)) + (i - (len(models) - 1) / 2) * width, f,
               width=width, color=COLOR[m], label=LABEL[m], edgecolor="white",
               linewidth=1)
    ax.set_xticks(range(len(sess)), sess, fontsize=8)
    ax.set_ylim(0, 1)
    ax.set_ylabel("attack vs normal F1", fontsize=8, color="#444444")
    ax.set_title("Attack type never seen in training (leave one type out)",
                 fontsize=10, loc="left", color="#191919")
    ax.legend(fontsize=7, frameon=False, ncol=len(models), loc="upper center",
              bbox_to_anchor=(0.5, -0.12))
    _style(ax)
    fig.tight_layout()
    fig.savefig(out / "unseen_types.png"); plt.close(fig)
    files.append("unseen_types.png")

    # 5. unsupervised
    un = res["unsupervised"]
    mets = ("precision", "recall", "f1", "auc")
    fig, ax = plt.subplots(figsize=(7.5, 3.4), dpi=150)
    w = 0.8 / len(UNSUP)
    for i, m in enumerate(UNSUP):
        ax.bar(np.arange(len(mets)) + (i - (len(UNSUP) - 1) / 2) * w,
               [un[m][x] for x in mets], width=w, color=COLOR[m], label=LABEL[m],
               edgecolor="white", linewidth=1)
    ax.set_xticks(range(len(mets)), ["precision", "recall", "F1", "ROC AUC"], fontsize=8)
    ax.set_ylim(0, 1)
    ax.set_title("Unsupervised detectors (no labels; attack vs normal, per window)",
                 fontsize=10, loc="left", color="#191919")
    ax.legend(fontsize=7, frameon=False, ncol=4, loc="upper center",
              bbox_to_anchor=(0.5, -0.12))
    _style(ax)
    fig.tight_layout()
    fig.savefig(out / "unsupervised.png"); plt.close(fig)
    files.append("unsupervised.png")
    return files


if __name__ == "__main__":
    main()
