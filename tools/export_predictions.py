"""
tools/export_predictions.py
===========================
Stores the prediction of every method for every evaluation window, so that
paired statistical tests (tools/stats_tests.py) can compare methods on the
same windows.

It repeats, unchanged, the two known-attack-type evaluations that produced
the thesis numbers:
  * train_ml.evaluate_cascade: rules, Random Forest ("ml") and cascade,
    blocked 5-fold CV over time, seeds 0..4 (results_ml.json);
  * tools/compare_models.py: rf, svm, rf_seq, svm_seq, cnn on the same
    blocks, seeds 0..2, SVMs deterministic so one seed (results_model_comparison.json).
Same data, same splits, same seeds, same settings. Nothing is selected here.
As a check, the macro F1 of seed 0 of every method is printed next to the
value stored in the two results files; they must match.

Writes results_predictions.json.

Usage: python tools/export_predictions.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import config as C            # noqa: E402
import train_ml as T          # noqa: E402
import compare_models as CM   # noqa: E402


def main() -> None:
    data = T.load_all()
    names = sorted(next(iter(data.values()))[0][0].features)
    attacks = list(C.ATTACK_SESSIONS)
    base = T._pre(data[attacks[0]])
    held = T._pre(data["_heldout"])
    post = {a: T._post(data[a]) for a in attacks}
    blk = {a: T._blocks(post[a], 5) for a in attacks}
    test = sum((post[a] for a in attacks), []) + held
    y = T._yc(test)
    windows = [{"session": a, "block": int(b), "drone": w.subject, "start": float(w.start)}
               for a in attacks for (w, _), b in zip(post[a], blk[a])]
    windows += [{"session": "_heldout", "block": -1, "drone": w.subject, "start": float(w.start)}
                for w, _ in held]
    out = {"what": "per-window predictions of every method, known attack types, blocked 5-fold CV",
           "classes": list(T.M.CLASSES), "truth": [str(v) for v in y], "windows": windows,
           "predictions": {}, "check_macro_f1_seed0": {}}

    # ---- rules, forest, cascade: as train_ml.evaluate_cascade -------------
    args = SimpleNamespace(folds=5, seeds=5, rf_threshold=0.5)
    for seed in range(args.seeds):
        pred = {a: np.empty(len(post[a]), dtype=object) for a in attacks}
        for b in range(args.folds):
            train = base + [x for a in attacks for x, bi in zip(post[a], blk[a]) if bi != b]
            rf, _ = T.fit_rf(train, names, seed)
            for a in attacks:
                m = blk[a] == b
                if m.any():
                    rows = [x for x, keep in zip(post[a], m) if keep]
                    pred[a][m] = T._ml_labels(rf, T._X(rows, names), args.rf_threshold)
        rf_all, _ = T.fit_rf(base + sum(post.values(), []), names, seed)
        ml_pred = np.concatenate([pred[a] for a in attacks]
                                 + [T._ml_labels(rf_all, T._X(held, names), args.rf_threshold)]).astype(str)
        three = T._three_way(test, ml_pred)
        for meth in T.METHODS:
            out["predictions"].setdefault(meth, []).append([str(v) for v in three[meth]])
        print(f"  cascade seed {seed} done", flush=True)

    # ---- rf, svm, rf_seq, svm_seq, cnn: as tools/compare_models.py --------
    idx = {s: CM.session_index(data[s], names) for s in attacks}
    idx["_heldout"] = CM.session_index(data["_heldout"], names)
    idx["_base"] = idx[attacks[0]]

    def tensors(rows, sess):
        return T._X(rows, names), CM.seq_tensor(rows, names, idx[sess])

    Xb, Sb = tensors(base, "_base")
    yb = T._yc(base)
    P = {s: tensors(post[s], s) for s in attacks}
    Ph = tensors(held, "_heldout")
    for model in CM.SUPERVISED:
        for seed in range(3 if model not in ("svm", "svm_seq") else 1):
            pred = {s: np.empty(len(post[s]), dtype=object) for s in attacks}
            for b in range(5):
                trX, trY = [CM.inputs(model, Xb, Sb)], [yb]
                for s in attacks:
                    m = blk[s] != b
                    trX.append(CM.inputs(model, *P[s])[m])
                    trY.append(T._yc(post[s])[m])
                tr_X, tr_y = np.concatenate(trX), np.concatenate(trY)
                for s in attacks:
                    m = blk[s] == b
                    if m.any():
                        _, p, _ = CM.fit_predict(model, seed, tr_X, tr_y, CM.inputs(model, *P[s])[m])
                        pred[s][m] = p
            allX = np.concatenate([CM.inputs(model, Xb, Sb)] + [CM.inputs(model, *P[s]) for s in attacks])
            allY = np.concatenate([yb] + [T._yc(post[s]) for s in attacks])
            _, ph, _ = CM.fit_predict(model, seed, allX, allY, CM.inputs(model, *Ph))
            full = np.concatenate([pred[s] for s in attacks] + [ph]).astype(str)
            out["predictions"].setdefault(model, []).append([str(v) for v in full])
            print(f"  {model} seed {seed} done", flush=True)

    stored_ml = json.loads((ROOT / "results_ml.json").read_text())["cascade"]["known_attack_types"]
    stored_cmp = json.loads((ROOT / "results_model_comparison.json").read_text())["known_attack_types"]
    for meth, runs in out["predictions"].items():
        f1 = T.multiclass_metrics(y, np.array(runs[0]))["macro_f1"]
        ref = (stored_ml if meth in T.METHODS else stored_cmp)[meth]["macro_f1"]
        out["check_macro_f1_seed0"][meth] = {"now": round(f1, 4), "stored": round(ref, 4)}
        print(f"  check {meth:<8} macro F1 seed 0: {f1:.4f}  stored {ref:.4f}")
    (ROOT / "results_predictions.json").write_text(json.dumps(out))
    print("  saved results_predictions.json")


if __name__ == "__main__":
    main()
