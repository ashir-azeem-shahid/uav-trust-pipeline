"""
Real-data study on the swarm simulation testbed recordings (Fecak 2026).

Part A  reproduction: Fecak's own Stage 2 + Stage 3 code (dashboard/ui_app.py
        _ml_run), executed unchanged for RF and SVM, and with the model block
        widened to RF, XGBoost, SVM, kNN, LR. Same windows, labels, CV, grids,
        isotonic calibration and F1 threshold as his code.
Part B  regression: Trust_CR from his 6 context features, 5 regressors.
        offline = per-recording random 80/20 (his protocol), test RMSE.
        online  = fitted on the clean baseline only, applied to each attack
                  recording (causal), RMSE on every row and on attacker rows.
Part C  corrected classification: real 15 s windows (time parsed), one sample
        per evaluated UAV per window, 5 classes (normal + 4 attacks).
        Blocked time CV (5 contiguous blocks per recording).
        offline = per-recording regression features, post-hoc node verdict
                  (majority of the node's windows) after the recording ends.
        online  = baseline-only regression features, windows scored as they
                  close, isolation at 2 consecutive attack windows.
Part D  data quality and contract on the same recordings: contract errors,
        DQ dimensions as window features (on/off), 5 % trust_corrupt
        (faults.py, seed 7) with DQ quarantine on/off.

Container run on the testbed CSVs, not an AWS run.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.ensemble import RandomForestClassifier, RandomForestRegressor
from sklearn.linear_model import LinearRegression, LogisticRegression
from sklearn.metrics import (confusion_matrix, f1_score, mean_absolute_error,
                             mean_squared_error, r2_score)
from sklearn.model_selection import train_test_split
from sklearn.neighbors import KNeighborsClassifier, KNeighborsRegressor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC, SVR
from xgboost import XGBClassifier, XGBRegressor

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import config as C          # noqa: E402
import contract as K        # noqa: E402
import dq as DQ             # noqa: E402
import faults as F          # noqa: E402
import replay as R          # noqa: E402

SESS = ROOT / "bsc-reference/simulation/sessions"
BASE = "baseline.csv"
RECS = {   # recording key -> (file, attack class)
    "CN":   ("CriticalNode_20260513_233052.csv", "Critical Node"),
    "DM1":  ("DataManipulation_20260513_234805.csv", "Data Manipulation"),
    "DM2":  ("DataManipulation_20260513_235829.csv", "Data Manipulation"),
    "MITM": ("MITM_20260518_170536.csv", "MITM"),
    "SYB":  ("Sybil_54.csv", "Sybil"),
}
CLASSES = ["normal", "Critical Node", "Data Manipulation", "MITM", "Sybil"]
MODELS = ["RF", "XGBoost", "SVM", "kNN", "LR"]
PUBLISHED = {  # Fecak 2026, Ch8 per-attack window F1 (RF, SVM)
    "MITM": (0.7654, 0.7805), "Data Manipulation": (0.7037, 0.8519),
    "Sybil": (0.9057, 0.9009), "Critical Node": (0.6000, 0.7536)}
WIN = 15


# ---------------------------------------------------------------- Part A
class _St:
    """Stand-in for streamlit so Fecak's _ml_run runs unchanged."""
    def __init__(self):
        self.session_state = {}
    def error(self, m): raise RuntimeError(m)
    def success(self, m): print("   [fecak]", m)
    def rerun(self): pass


_GENERIC = '''
        fold_models = {}
        for _mn, (_base, _grid) in _model_specs(y_tr_in).items():
            _clf, _par = _fit_calibrated(_base, _grid, X_tr_in, y_tr_in)
            best_params_per_fold[_mn].append(_par)
            fold_models[_mn] = _clf
'''


def _model_specs(y):
    pos = max(1, int(y.sum())); neg = max(1, int(len(y) - y.sum()))
    return {
        "RF": (RandomForestClassifier(random_state=42, class_weight="balanced", n_jobs=-1),
               {"n_estimators": [200, 400], "max_depth": [None, 10], "min_samples_leaf": [1, 4]}),
        "XGBoost": (XGBClassifier(random_state=42, n_jobs=4, eval_metric="logloss",
                                  scale_pos_weight=neg / pos),
                    {"n_estimators": [200, 400], "max_depth": [3, 6]}),
        "SVM": (SVC(kernel="rbf", probability=True, random_state=42, class_weight="balanced"),
                {"C": [0.5, 2, 10], "gamma": ["scale", 0.05]}),
        "kNN": (KNeighborsClassifier(), {"n_neighbors": [5, 15], "weights": ["uniform", "distance"]}),
        "LR": (LogisticRegression(class_weight="balanced", max_iter=5000), {"C": [0.1, 1, 10]}),
    }


def fecak_namespace(widen: bool):
    src = (SESS.parents[1] / "dashboard/ui_app.py").read_text()
    tree = ast.parse(src)
    ns = {"pd": pd, "np": np, "os": os, "SESSIONS_DIR": str(SESS), "st": _St(),
          "_model_specs": _model_specs}
    for node in tree.body:
        name = getattr(node, "name", None)
        tgt = [getattr(t, "id", None) for t in getattr(node, "targets", [])]
        if name in {"_ml_load", "_row_labels", "_drone_windows", "_ml_run"} or \
           set(tgt) & {"REG_FEATURES", "REG_TARGET", "CLF_FEATURES", "ML_FEATURES", "WINDOW_SEC"}:
            code = ast.get_source_segment(src, node)
            if name == "_ml_run" and widen:
                a = code.index("        rf_base = RandomForestClassifier(")
                b = code.index('        fold_models = {"RF": rf_clf, "SVM": svm_clf}')
                b += len('        fold_models = {"RF": rf_clf, "SVM": svm_clf}')
                code = code[:a] + _GENERIC + code[b:]
                code = code.replace('model_names = ["RF", "SVM"]', f"model_names = {MODELS!r}")
                assert "_model_specs" in code and str(MODELS) in code
            exec(compile(code, "ui_app.py", "exec"), ns)
    return ns


def part_a(dm_key: str):
    files = [RECS[k][0] for k in ("CN", dm_key, "MITM", "SYB")]
    out = {}
    for label, widen in (("fecak_code_as_is", False), ("five_models", True)):
        ns = fecak_namespace(widen)
        t0 = time.time()
        ns["_ml_run"](BASE, files)
        res = ns["st"].session_state["ml_results"]
        per = {}
        for m, d in res["classification"].items():
            per[m] = {a: {"f1_malicious": round(d[a]["report"]["MALICIOUS"]["f1-score"], 4),
                          "cm": d[a]["cm"]} for a in d if a != "overall"}
            per[m]["overall"] = {"f1_malicious": round(d["overall"]["report"]["MALICIOUS"]["f1-score"], 4),
                                 "cm": d["overall"]["cm"]}
        out[label] = {"files": [BASE] + files, "n_windows": res["clf_n_windows"],
                      "split": res["clf_split_kind"], "diagnostics": res["clf_diagnostics"],
                      "per_model": per, "seconds": round(time.time() - t0, 1)}
    return out


# ---------------------------------------------------------------- data
REG = ["Distance_m", "DT_Speed_mps", "DT_RotorAvgSpeed", "DT_NearestNeighbor_m",
       "DT_RelSpeedNearest_mps", "DT_YawRate_rps"]
TGT = "Trust_CR"
CLF = ["Trust_Score", "Trust_CR", "Trust_SM", "Trust_CDM", "Trust_BFM"]
DQF = ["dq_completeness", "dq_validity", "dq_timeliness", "dq_uniqueness", "dq_consistency"]


def load(key, fault=None, rate=0.05, seed=7):
    """One recording as rows sorted by time (replay._session_rows), with the
    DQ result and contract errors of its target message. With fault, the
    trust/dt values of faulted rows are replaced by the faulted payload."""
    fname = BASE if key == "BASE" else RECS[key][0]
    df, _victim = R._session_rows(SESS / fname)
    con, val = K.Contract(), DQ.DQValidator()
    n = len(df)
    dqv = np.ones((n, 5)); quar = np.zeros(n, bool); cerr = np.zeros(n, int); isf = np.zeros(n, bool)
    stream = R.replay_files([SESS / fname])
    if fault:
        stream = F.inject(stream, fault, rate, seed)
    else:
        stream = ((k, m, o, False) for k, m, o in stream)
    for _k, msg, _o, is_fault in stream:
        if msg["role"] != "target":
            continue
        i = msg["seq"] // 2
        if is_fault:
            isf[i] = True
            for c, v in msg["trust"].items():
                df.at[i, c] = v
            for c, v in msg["dt"].items():
                df.at[i, c] = v
        cerr[i] = len(K.errors(con.check(msg)))
        r = val.evaluate(msg)
        dqv[i] = [r.completeness, r.validity, r.timeliness, r.uniqueness, r.consistency]
        quar[i] = r.quarantine
    df[DQF] = dqv
    df["dq_quarantined"] = quar
    df["contract_errors"] = cerr
    df["is_fault"] = isf
    df["rec"] = key
    cls = "normal" if key == "BASE" else RECS[key][1]
    node = df[C.C_RES].astype(str)
    if key == "SYB":
        attacker = node.str.contains("ghost", case=False)
    elif key == "BASE":
        attacker = pd.Series(False, index=df.index)
    else:
        attacker = node == str(df[C.C_ATK_TGT].dropna().iloc[0])
    df["y"] = np.where(attacker, cls, "normal")
    return df


# ---------------------------------------------------------------- Part B
def regressors():
    return {"RF": RandomForestRegressor(n_estimators=100, random_state=42, n_jobs=-1),
            "XGBoost": XGBRegressor(n_estimators=300, max_depth=4, random_state=42, n_jobs=4),
            "SVM": SVR(kernel="rbf", C=1.0),
            "kNN": KNeighborsRegressor(n_neighbors=15),
            "LR": LinearRegression()}


def reg_rows(df):
    d = df[df[C.C_EXCHANGE] != C.TIMEOUT].dropna(subset=REG + [TGT])
    return d


def _m(y, p):
    return {"rmse": round(float(np.sqrt(mean_squared_error(y, p))), 4),
            "mae": round(float(mean_absolute_error(y, p)), 4),
            "r2": round(float(r2_score(y, p)), 4), "n": int(len(y))}


def part_b(data):
    off, on = {}, {}
    pred_off, pred_on = {}, {}
    base = reg_rows(data["BASE"])
    on_models = {m: make_pipeline(StandardScaler(), r).fit(base[REG].values, base[TGT].values)
                 for m, r in regressors().items()}
    for key, df in data.items():
        d = reg_rows(df)
        X, y = d[REG].values, d[TGT].values
        tr, te = train_test_split(np.arange(len(d)), test_size=0.2, random_state=42)
        off[key], on[key] = {}, {}
        ens_off, ens_on = [], []
        for m, r in regressors().items():
            mod = make_pipeline(StandardScaler(), r).fit(X[tr], y[tr])
            off[key][m] = _m(y[te], mod.predict(X[te]))
            ens_off.append(mod.predict(X))
            p = on_models[m].predict(X)
            ens_on.append(p)
            if key != "BASE":
                att = (d["y"] != "normal").values
                on[key][m] = {"all_rows": _m(y, p),
                              "attacker_rows": _m(y[att], p[att]) if att.sum() > 2 else None,
                              "normal_rows": _m(y[~att], p[~att])}
        # Fecak: predicted_CR = mean of RF and SVR; kept the same here
        pred_off[key] = pd.Series(np.mean([ens_off[0], ens_off[2]], axis=0), index=d.index)
        pred_on[key] = pd.Series(np.mean([ens_on[0], ens_on[2]], axis=0), index=d.index)
    return {"offline_test": off, "online_baseline_fitted": on}, pred_off, pred_on


# ---------------------------------------------------------------- Part C
def windows(df, pred, dq_mode):
    """One sample per (evaluated UAV, 15 s window). dq_mode: 'none' (no DQ),
    'feat' (DQ dims as features), 'quar' (features + quarantined rows' trust
    values left out, as ml.py does)."""
    w = df.copy()
    w["predicted_CR"] = pred.reindex(w.index)
    w["residual_CR"] = w["predicted_CR"] - w[TGT]
    if dq_mode == "quar":
        w.loc[w["dq_quarantined"], CLF + ["predicted_CR", "residual_CR"]] = np.nan
    w["win"] = (w["_t"] // WIN).astype(int)
    w["is_to"] = (w[C.C_EXCHANGE] == C.TIMEOUT).astype(float)
    w["zero"] = (pd.to_numeric(w["Trust_Score"], errors="coerce").fillna(1.0) <= 0).astype(float)
    feats = CLF + ["predicted_CR", "residual_CR"]
    agg = {f: ["mean", "std", "min"] for f in feats}
    agg.update({"is_to": "mean", "zero": "mean", "_t": "count"})
    if dq_mode != "none":
        agg.update({f: "mean" for f in DQF})
        agg["dq_quarantined"] = "mean"
    g = w.groupby([C.C_RES, "win"]).agg(agg)
    g.columns = ["_".join(c) for c in g.columns]
    g = g.reset_index().rename(columns={C.C_RES: "node"})
    g = g.fillna(0.0)
    lab = w.groupby([C.C_RES, "win"])["y"].first().values
    g["y"] = lab
    g["rec"] = df["rec"].iloc[0]
    return g


def classifiers():
    return {"RF": RandomForestClassifier(n_estimators=400, class_weight="balanced",
                                         random_state=42, n_jobs=-1),
            "XGBoost": XGBClassifier(n_estimators=300, max_depth=4, random_state=42, n_jobs=4,
                                     eval_metric="mlogloss"),
            "SVM": SVC(kernel="rbf", C=2, probability=True, class_weight="balanced", random_state=42),
            "kNN": KNeighborsClassifier(n_neighbors=5, weights="distance"),
            "LR": LogisticRegression(C=1, class_weight="balanced", max_iter=5000)}


def fit_predict(m, Xtr, ytr, Xte):
    yi = np.array([CLASSES.index(c) for c in ytr])
    est = make_pipeline(StandardScaler(), clone(classifiers()[m]))
    kw = {}
    if m == "XGBoost":
        cnt = np.bincount(yi, minlength=len(CLASSES)).astype(float)
        sw = (len(yi) / (len(CLASSES) * np.maximum(cnt, 1)))[yi]
        kw = {"xgbclassifier__sample_weight": sw}
        present = np.unique(yi)       # xgb needs 0..k-1
        remap = {c: i for i, c in enumerate(present)}
        est.fit(Xtr, np.array([remap[c] for c in yi]), **kw)
        p = est.predict_proba(Xte)
        full = np.zeros((len(Xte), len(CLASSES)))
        full[:, present] = p
        return full
    est.fit(Xtr, yi)
    p = est.predict_proba(Xte)
    full = np.zeros((len(Xte), len(CLASSES)))
    full[:, est.classes_] = p
    return full


def blocked_cv(W, m, feats, k=5):
    """Fold f tests the f-th contiguous fifth (by window index) of every recording."""
    fold = np.zeros(len(W), int)
    for rec, idx in W.groupby("rec").groups.items():
        wins = W.loc[idx, "win"]
        edges = np.linspace(wins.min(), wins.max() + 1, k + 1)
        fold[W.index.get_indexer(idx)] = np.clip(np.searchsorted(edges, wins, side="right") - 1, 0, k - 1)
    P = np.zeros((len(W), len(CLASSES)))
    X = W[feats].values
    for f in range(k):
        te = fold == f
        P[te] = fit_predict(m, X[~te], W["y"].values[~te], X[te])
    return P


def evaluate(W, P, online: bool):
    pred = np.array(CLASSES)[P.argmax(1)]
    y = W["y"].values
    out = {"window": {}, "node": {}}
    cm = confusion_matrix(y, pred, labels=CLASSES)
    out["window"]["confusion_5class"] = cm.tolist()
    out["window"]["macro_f1_5class"] = round(float(f1_score(y, pred, labels=CLASSES, average="macro",
                                                            zero_division=0)), 4)
    for rec in RECS:
        sub = W["rec"].isin([rec, "BASE"]).values
        yt = (y[sub] != "normal").astype(int); yp = (pred[sub] != "normal").astype(int)
        out["window"][rec] = {"f1_detect": round(float(f1_score(yt, yp, zero_division=0)), 4),
                              "cm_detect": confusion_matrix(yt, yp, labels=[0, 1]).tolist(),
                              "type_correct_share": round(float((pred[sub][yt == 1] == y[sub][yt == 1]).mean()), 4)
                              if yt.sum() else None}
    # node level
    W = W.assign(pred=pred)
    for rec in ["BASE"] + list(RECS):
        R_ = W[W["rec"] == rec]
        nodes = []
        for node, g in R_.groupby("node"):
            g = g.sort_values("win")
            truth = g["y"].iloc[0]
            flag = (g["pred"] != "normal").values
            if online:
                hit = np.where(flag[1:] & flag[:-1])[0]
                iso = bool(len(hit))
                t_iso = int((g["win"].values[hit[0] + 1] + 1) * WIN) if iso else None
                typ = g["pred"].values[hit[0] + 1] if iso else None
            else:
                iso = bool(flag.mean() > 0.5)
                t_iso = int((R_["win"].max() + 1) * WIN) if iso else None
                typ = g.loc[g["pred"] != "normal", "pred"].mode().iloc[0] if iso else None
            nodes.append({"node": node, "truth": truth, "isolated": iso, "t_isolate_s": t_iso,
                          "type": typ})
        nd = pd.DataFrame(nodes)
        att = nd[nd["truth"] != "normal"]
        nor = nd[nd["truth"] == "normal"]
        out["node"][rec] = {
            "attackers": int(len(att)), "attackers_isolated": int(att["isolated"].sum()),
            "attackers_type_correct": int((att["type"] == att["truth"]).sum()),
            "median_delay_s": float(att.loc[att["isolated"], "t_isolate_s"].median()) if att["isolated"].any() else None,
            "trustworthy": int(len(nor)), "false_isolations": int(nor["isolated"].sum())}
    return out


def part_c(data, pred_off, pred_on, dq_mode="none", tag=""):
    res = {}
    W = {}
    for mode, pred in (("offline", pred_off), ("online", pred_on)):
        W[mode] = pd.concat([windows(data[k], pred[k], dq_mode) for k in data], ignore_index=True)
        feats = [c for c in W[mode].columns if c not in ("node", "win", "y", "rec")]
        res[mode] = {}
        for m in MODELS:
            t0 = time.time()
            P = blocked_cv(W[mode], m, feats)
            res[mode][m] = evaluate(W[mode], P, online=(mode == "online"))
            res[mode][m]["seconds"] = round(time.time() - t0, 1)
            print(f"   C{tag} {mode:7s} {m:8s} macroF1={res[mode][m]['window']['macro_f1_5class']}", flush=True)
    res["n_windows"] = {k: int(len(v)) for k, v in W.items()}
    res["windows_per_class"] = W["online"]["y"].value_counts().to_dict()
    res["features"] = [c for c in W["online"].columns if c not in ("node", "win", "y", "rec")]
    return res


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--skip-a", action="store_true")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    git = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                         capture_output=True, text=True).stdout.strip()
    dirty = bool(subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain", "--", "*.py"],
                                capture_output=True, text=True).stdout.strip())
    fec = subprocess.run(["git", "-C", str(SESS.parents[1]), "rev-parse", "--short", "HEAD"],
                         capture_output=True, text=True).stdout.strip()
    R_ = {"provenance": {"pipeline_commit": git, "modified_py_files": dirty,
                         "testbed_repo_commit": fec, "machine": "Claude container, not AWS",
                         "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}}
    if not a.skip_a:
        print("Part A", flush=True)
        R_["A_reproduction"] = {"published_f1_rf_svm": PUBLISHED,
                                "with_DM1": part_a("DM1"), "with_DM2": part_a("DM2")}
        (out / "results_realdata.json").write_text(json.dumps(R_, indent=1, default=str))
    print("load + DQ + contract", flush=True)
    data = {k: load(k) for k in ["BASE"] + list(RECS)}
    R_["D_contract"] = {k: {"rows": int(len(d)), "rows_with_contract_error": int((d["contract_errors"] > 0).sum()),
                            "rows_dq_quarantined": int(d["dq_quarantined"].sum())} for k, d in data.items()}
    print("Part B", flush=True)
    R_["B_regression"], pred_off, pred_on = part_b(data)
    print("Part C", flush=True)
    R_["C_classification_noDQ"] = part_c(data, pred_off, pred_on, "none", "-noDQ")
    R_["C_classification_DQfeat"] = part_c(data, pred_off, pred_on, "feat", "-DQ")
    (out / "results_realdata.json").write_text(json.dumps(R_, indent=1, default=str))
    print("Part D fault", flush=True)
    fd = {k: load(k, fault="trust_corrupt") for k in ["BASE"] + list(RECS)}
    R_["D_fault"] = {"fault": "trust_corrupt", "rate": 0.05, "seed": 7,
                     "per_recording": {k: {"faulted_rows": int(d["is_fault"].sum()),
                                           "faulted_quarantined": int((d["is_fault"] & d["dq_quarantined"]).sum()),
                                           "faulted_contract_error": int((d["is_fault"] & (d["contract_errors"] > 0)).sum()),
                                           "clean_quarantined": int((~d["is_fault"] & d["dq_quarantined"]).sum())}
                                       for k, d in fd.items()}}
    _b, fo, fn = part_b(fd)
    R_["D_fault"]["dq_off"] = part_c(fd, fo, fn, "none", "-fault-DQoff")
    R_["D_fault"]["dq_on"] = part_c(fd, fo, fn, "quar", "-fault-DQon")
    R_["provenance"]["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    (out / "results_realdata.json").write_text(json.dumps(R_, indent=1, default=str))
    print("done", flush=True)


if __name__ == "__main__":
    main()
