"""
tools/twin_eval.py
==================
Evaluation in the format of Trial by Twin (Iqbal, Bangui, Rossi, CoopIS 2025),
plus paired statistical tests. Reads results_predictions.json
(tools/export_predictions.py) and the recorded sessions; trains nothing.

1. Per attack recording x method: malicious vs trustworthy windows,
   accuracy, precision, recall, F1, support (malicious / trustworthy) and the
   2x2 confusion matrix (seed 0, as in every other thesis table).
2. Paired tests on the same windows (Dietterich 1998; Demsar 2006):
   * exact McNemar test on per-window correctness (right class or not),
     per method pair, overall and per attack recording, Holm-corrected
     within each family;
   * Friedman test over the five time blocks (macro F1 per block), then
     Wilcoxon signed-rank per pair. With five blocks the smallest possible
     two-sided Wilcoxon p is 0.0625, so this test cannot reach 0.05.
3. Behaviour over time per attack recording (as Fig. 2 of Trial by Twin):
   coordination rate (Trust_CR_mean) and the signal the rule checks, mean of
   the attacked drone(s) and mean of the trusted drones per 30 s of flight.

Writes results_twin_eval.json.
"""
from __future__ import annotations

import itertools
import json
import sys
from pathlib import Path

import numpy as np
from scipy.stats import binomtest, friedmanchisquare, wilcoxon

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config as C        # noqa: E402
import train_ml as T      # noqa: E402

NORMAL = "normal"
SESSIONS = list(C.ATTACK_SESSIONS)
TABLE_METHODS = ("rules", "ml", "svm", "cnn", "cascade")
FAMILIES = {
    "rules_ml_cascade": ("rules", "ml", "cascade"),
    "models": ("rf", "svm", "cnn", "rf_seq", "svm_seq"),
}
BIN = 30.0   # seconds per point of the behaviour plot
SIGNAL = {"CriticalNode": "unanswered_rate", "MITM": "unanswered_rate",
          "DataManipulation": "DT_RotorAvgSpeed_mean",
          "DataManipulation2": "DT_RotorAvgSpeed_mean", "Sybil": "unanswered_rate"}


def binary_row(y, p):
    yb, pb = y != NORMAL, p != NORMAL
    tp = int((yb & pb).sum()); fn = int((yb & ~pb).sum())
    fp = int((~yb & pb).sum()); tn = int((~yb & ~pb).sum())
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    return {"accuracy": round((tp + tn) / len(y), 3), "precision": round(prec, 3),
            "recall": round(rec, 3), "f1": round(f1, 3),
            "support_malicious": tp + fn, "support_trustworthy": fp + tn,
            "tp": tp, "fn": fn, "fp": fp, "tn": tn}


def mcnemar(y, a, b):
    ca, cb = a == y, b == y
    n01 = int((ca & ~cb).sum())   # a right, b wrong
    n10 = int((~ca & cb).sum())   # a wrong, b right
    n = n01 + n10
    p = 1.0 if n == 0 else binomtest(n01, n, 0.5).pvalue
    return {"a_right_b_wrong": n01, "a_wrong_b_right": n10, "p": p}


def holm(tests):
    order = sorted(range(len(tests)), key=lambda i: tests[i]["p"])
    m, run = len(tests), 0.0
    for rank, i in enumerate(order):
        run = max(run, min(1.0, (m - rank) * tests[i]["p"]))
        tests[i]["p_holm"] = run
    for t in tests:
        t["p"] = round(t["p"], 6); t["p_holm"] = round(t["p_holm"], 6)
    return tests


def main() -> None:
    d = json.loads((ROOT / "results_predictions.json").read_text())
    y = np.array(d["truth"])
    sess = np.array([w["session"] for w in d["windows"]])
    block = np.array([w["block"] for w in d["windows"]])
    pred = {m: np.array(runs[0]) for m, runs in d["predictions"].items()}
    out = {"what": "Trial by Twin format per attack recording, paired tests, behaviour over time",
           "source": "results_predictions.json, seed 0", "per_attack": {}, "mcnemar": {},
           "friedman": {}, "behaviour": {}}

    for s in SESSIONS + ["_heldout"]:
        m = sess == s
        out["per_attack"][s] = {meth: binary_row(y[m], pred[meth][m]) for meth in TABLE_METHODS}

    for fam, meths in FAMILIES.items():
        pairs = list(itertools.combinations(meths, 2))
        scopes = {"all": np.ones(len(y), bool)} | {s: sess == s for s in SESSIONS}
        out["mcnemar"][fam] = {}
        for scope, m in scopes.items():
            tests = [{"a": a, "b": b} | mcnemar(y[m], pred[a][m], pred[b][m]) for a, b in pairs]
            out["mcnemar"][fam][scope] = holm(tests)
        # Friedman / Wilcoxon over the five time blocks (held-out flight excluded)
        f1 = {meth: [T.multiclass_metrics(y[block == b], pred[meth][block == b])["macro_f1"]
                     for b in range(5)] for meth in meths}
        stat, p = friedmanchisquare(*[f1[k] for k in meths])
        wil = []
        for a, b in pairs:
            diff = np.subtract(f1[a], f1[b])
            pw = 1.0 if not np.any(diff) else wilcoxon(f1[a], f1[b], zero_method="zsplit").pvalue
            wil.append({"a": a, "b": b, "p": float(pw)})
        out["friedman"][fam] = {"macro_f1_per_block": {k: [round(v, 3) for v in f1[k]] for k in meths},
                                "chi2": round(float(stat), 3), "p": round(float(p), 4),
                                "wilcoxon": holm(wil)}

    data = T.load_all()
    for s in SESSIONS:
        ws = data[s]
        lab = T._yc(ws)
        bad = sorted({w.subject for (w, _), l in zip(ws, lab) if l != NORMAL})
        on = float(ws[0][0].onset)
        edges = np.arange(np.floor((min(w.start for w, _ in ws) - on) / BIN) * BIN,
                          max(w.start for w, _ in ws) - on + BIN, BIN)
        ser = {"onset": on, "attacked": bad, "signal": SIGNAL[s], "bin_s": BIN,
               "t": [float(e + BIN / 2) for e in edges[:-1]]}
        for feat in ("Trust_CR_mean", SIGNAL[s]):
            att, hon = [], []
            for lo in edges[:-1]:
                inb = [(w, w.features[feat]) for w, _ in ws if lo <= w.start - on < lo + BIN]
                a = [v for w, v in inb if w.subject in bad]
                h = [v for w, v in inb if w.subject not in bad]
                att.append(round(float(np.nanmean(a)), 3) if a else None)
                hon.append(round(float(np.nanmean(h)), 3) if h else None)
            ser[feat] = {"attacked_mean": att, "trusted_mean": hon}
        out["behaviour"][s] = ser

    (ROOT / "results_twin_eval.json").write_text(json.dumps(out, indent=1))
    for s, rows in out["per_attack"].items():
        print(s, {k: (v["precision"], v["recall"], v["f1"]) for k, v in rows.items()})
    for fam in FAMILIES:
        print(fam, "Friedman", out["friedman"][fam]["chi2"], out["friedman"][fam]["p"])
        for t in out["mcnemar"][fam]["all"]:
            print("   McNemar", t)
        for t in out["friedman"][fam]["wilcoxon"]:
            print("   Wilcoxon", t)
        print("   per block", out["friedman"][fam]["macro_f1_per_block"])


if __name__ == "__main__":
    main()
