"""The unsupervised anomaly detectors of the ML-first bundles, each on its own
(assignment item "ML models for anomaly detection"; Ashir 2026-12-13).

A bundle holds an Isolation Forest and a One-Class SVM fitted on clean S26
windows, the graph score (-PageRank), and each detector's clean calibration
scores, which turn a score into a conformal p-value u (mlfirst.conformal_p).
In the deployed configuration (open set off: CUSUM limit h = inf) these
p-values never change a decision: mlfirst.MLFirstStates only isolates on the
classifier's evidence L. This tool measures what each detector WOULD catch on
its own, on the same windows the classifiers were tested on.

Per detector (iforest, ocsvm, pagerank, and "combined" = Bonferroni min of the
three, mlfirst.combined_p), per cache:
  window level   ROC-AUC and PR-AUC of the anomaly score, attack windows vs
                 normal windows (all attacks, and each attack type alone);
                 share of windows flagged at u <= alpha, per class
  node level     attacked nodes with at least one flagged window after the
                 onset; trustworthy nodes with at least one flagged window
                 at any time (a would-be false alarm)
Window classes come from train_mlfirst.window_labels (windows that straddle
the onset are left out). alpha = 0.01 (the SPRT's alpha) and 0.05.

The detectors are fitted with the same split and seed in every bundle; the
tool checks that their calibration scores are identical across --bundles and
reports one set if so, else one set per bundle.

Usage:
  python tools/mlfirst_anomaly_eval.py --bundles BUN --models rf xgb svm knn lr \\
      --cache S28=cache_s28.pkl --cache REC=cache_rec.pkl --out results_mlfirst_anomaly.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

ALPHAS = (0.01, 0.05)
DETS = ("iforest", "ocsvm", "pagerank", "combined")


def scores_and_p(b, X, pr):
    import mlfirst as MF
    sc = MF.detector_scores(b.detectors, np.asarray(X, dtype=float), pr)
    ps = {d: MF.conformal_p(b.cal[d], sc[d]) for d in MF.DETECTORS}
    ps["combined"] = MF.combined_p(ps)
    sc["combined"] = -np.log(ps["combined"])
    return sc, ps


def auc(y, s):
    from sklearn.metrics import average_precision_score, roc_auc_score
    if len(set(y)) < 2:
        return None, None
    return round(float(roc_auc_score(y, s)), 4), round(float(average_precision_score(y, s)), 4)


def evaluate(b, recs) -> dict:
    import train_mlfirst as T
    S, P, L = defaultdict(list), defaultdict(list), []
    node_flag = {a: defaultdict(lambda: defaultdict(bool)) for a in ALPHAS}  # alpha -> det -> (sess,node)
    node_truth = {}
    for r in recs:
        if not len(r["X"]):
            continue
        sc, ps = scores_and_p(b, r["X"], r["pagerank"])
        lab = T.window_labels(r)
        bad, onset = T.attacked(r), r["onset"]
        for i, (subj, st) in enumerate(zip(r["subject"], r["start"])):
            key = (r["name"], subj)
            node_truth[key] = T.scenario(r) if subj in bad else "normal"
            post = onset is not None and st >= onset
            for a in ALPHAS:
                for d in DETS:
                    if ps[d][i] <= a and (subj not in bad or post):
                        node_flag[a][d][key] = True
                    else:
                        node_flag[a][d].setdefault(key, False)
            if lab[i] is None:
                continue
            L.append(lab[i])
            for d in DETS:
                S[d].append(sc[d][i]); P[d].append(ps[d][i])
    L = np.array(L, dtype=object)
    classes = sorted(set(L) - {"normal"})
    out = {"windows": {c: int((L == c).sum()) for c in ["normal"] + classes},
           "nodes": {c: int(sum(1 for v in node_truth.values() if v == c)) for c in ["normal"] + classes},
           "detectors": {}}
    for d in DETS:
        s, p = np.array(S[d]), np.array(P[d])
        y = (L != "normal").astype(int)
        roc, pr_ = auc(y, s)
        per = {}
        for c in classes:
            m = (L == c) | (L == "normal")
            r_, p2 = auc((L[m] == c).astype(int), s[m])
            per[c] = {"roc_auc": r_, "pr_auc": p2}
        flag = {}
        for a in ALPHAS:
            f = {c: round(float((p[L == c] <= a).mean()), 4) for c in ["normal"] + classes}
            nf = node_flag[a][d]
            nodes = {c: {"flagged": int(sum(1 for k, v in nf.items() if v and node_truth[k] == c)),
                         "of": out["nodes"][c]} for c in ["normal"] + classes}
            flag[str(a)] = {"window_share_flagged": f, "nodes_flagged": nodes}
        out["detectors"][d] = {"roc_auc_all": roc, "pr_auc_all": pr_, "per_attack": per,
                               "at_alpha": flag}
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundles", required=True)
    ap.add_argument("--models", nargs="+", default=["rf", "xgb", "svm", "knn", "lr"])
    ap.add_argument("--cache", action="append", required=True, help="NAME=path.pkl")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    import mlfirst as MF
    import provenance as PV
    import train_mlfirst as T
    prov = PV.provenance()
    t0 = time.monotonic()
    bundles = {m: MF.load(str(Path(a.bundles) / f"{m}.joblib")) for m in a.models}
    ref = bundles[a.models[0]]
    same = {m: all(np.array_equal(ref.cal[d], b.cal[d]) for d in MF.DETECTORS)
            for m, b in bundles.items()}
    use = [a.models[0]] if all(same.values()) else a.models
    res = {"what": "unsupervised detectors of the ML-first bundles on their own (not used for "
                   "decisions when h = inf); offline harness",
           "alphas": ALPHAS, "detectors_identical_across_bundles": same,
           "bundle_used": use, "h": {m: b.h for m, b in bundles.items()}, "sets": {}}
    for spec in a.cache:
        name, path = spec.split("=", 1)
        recs = T.load_cache(path)
        res["sets"][name] = {m: evaluate(bundles[m], recs) for m in use}
        for m in use:
            dd = res["sets"][name][m]["detectors"]
            print(f"  {name} {m}: " + "  ".join(
                f"{d} AUC {v['roc_auc_all']} flag@0.01 normal {v['at_alpha']['0.01']['window_share_flagged']['normal']}"
                for d, v in dd.items()), flush=True)
    res["seconds"] = round(time.monotonic() - t0, 1)
    res["provenance"] = prov
    Path(a.out).write_text(json.dumps(res, indent=1, default=str))
    print(f"  -> {a.out}")


if __name__ == "__main__":
    main()
