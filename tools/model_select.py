"""
tools/model_select.py
=====================
Model comparison and selection for the ML-first design
(ML_FIRST_ARCHITECTURE.md sections 5 and 6), offline on synthetic sessions.

PROTOCOL (fixed before the run)
  select   S26 (synth.py --seed 2026) only. 5-fold StratifiedGroupKFold by
           session (stratified by scenario), so no session is in training
           and validation at once. Every candidate model runs the full
           stage 5 to 8 chain on the held-out folds.
  test     every candidate retrained on all of S26, run once on S27
           (synth.py --seed 2027), which no choice was made on.
  loao     the winner, retrained on S26 without one attack type, run on the
           S27 sessions of that type (attack it never saw).

TWO MODES ON THE SAME DATA AND THE SAME MODEL
  online   the streaming decision of the pipeline: SPRT + CUSUM per node,
           decided while the session runs (train_mlfirst.run_session)
  offline  post-hoc, after the session has been collected (as the testbed's
           evaluation): every window of the node at once; MALICIOUS if the
           summed log-likelihood ratio reaches the same upper limit, or if
           the CUSUM over the whole session reaches h; decided at the end
           of the session
  Both also report window-level classification (Fecak's unit of
  evaluation): the classifier's class per 15 s window.

SELECTION RULE (on S26 folds, online mode)
  1. safety: fewest false isolations of trustworthy and Interference nodes
  2. node-level macro-F1 over normal + the four attacks (ML type, no rule label)
  3. tie (exact McNemar on paired per-window correctness, p >= 0.05):
     lower median detection delay, then lower Brier score, then simpler model
     (order: lr, knn, svm, rf, et, hgb)

Writes results_mlfirst_compare.json.
Usage:  python tools/model_select.py --s26 cache_s26.pkl --s27 cache_s27.pkl
"""

from __future__ import annotations

import argparse
import json
import math
import sys
import time
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import mlfirst as F            # noqa: E402
import train_mlfirst as T      # noqa: E402

CLASSES = [F.NORMAL] + T.KNOWN
SIMPLE_ORDER = ["lr", "knn", "svm", "rf", "xgb"]


# ---------------------------------------------------------------------
# offline (post-hoc) decision of one session
# ---------------------------------------------------------------------
def offline_session(b: F.Bundle, rec: dict, readings: list) -> dict:
    a = math.log((1 - b.beta) / b.alpha)
    end = int(rec["start"].max()) + 15 if len(rec["start"]) else 0
    per = defaultdict(list)
    order = np.argsort(rec["start"], kind="stable")
    for i in order:
        per[rec["subject"][i]].append(readings[i])
    bad = T.attacked(rec)
    out = {}
    for n in set(rec["subject"]) | set(rec["rule_labels"]):
        rs = per.get(n, [])
        llr = sum(r["L"] for r in rs)
        G = gmax = 0.0
        for r in rs:
            G = max(0.0, G + r["s"] - b.kappa)
            gmax = max(gmax, G)
        S = {c: sum(math.log(max(r["p"].get(c, 0.0), 1e-6)) for r in rs) for c in T.KNOWN}
        ml_type = None
        if rs and llr >= a:
            m = max(S.values())
            w = {c: math.exp(x - m) for c, x in S.items()}
            best = max(w, key=w.get)
            ml_type = best if w[best] / sum(w.values()) >= b.tau_type else F.UNKNOWN
        elif rs and gmax >= b.h:
            ml_type = F.UNKNOWN
        mal = ml_type is not None
        lab = rec["rule_labels"].get(n, (None, None, None))[1]
        out[n] = {"attacked": n in bad, "state": "MALICIOUS" if mal else "TRUSTWORTHY",
                  "decided_t": end if mal else None, "first_monitor_t": None,
                  "ml_type": ml_type, "rule_label": lab,
                  "type": (lab or ml_type) if mal else None,
                  "false_isolation": mal and n not in bad}
    return out


# ---------------------------------------------------------------------
# metrics
# ---------------------------------------------------------------------
def truth(rec, node) -> str:
    sc = T.scenario(rec)
    if node in T.attacked(rec):
        return sc if sc in T.KNOWN else "novel"
    return F.NORMAL


def pred_class(o) -> str:
    if o["state"] != "MALICIOUS":
        return F.NORMAL
    t = o["ml_type"]
    return t if t in T.KNOWN else "unknown"


def f1_table(pairs, classes=CLASSES) -> dict:
    out = {}
    for c in classes:
        tp = sum(1 for t, p in pairs if t == c and p == c)
        fp = sum(1 for t, p in pairs if t != c and p == c)
        fn = sum(1 for t, p in pairs if t == c and p != c)
        pr = tp / (tp + fp) if tp + fp else 0.0
        rc = tp / (tp + fn) if tp + fn else 0.0
        out[c] = {"precision": round(pr, 4), "recall": round(rc, 4),
                  "f1": round(2 * pr * rc / (pr + rc), 4) if pr + rc else 0.0,
                  "support": tp + fn}
    out["macro_f1"] = round(float(np.mean([out[c]["f1"] for c in classes])), 4)
    return out


def node_metrics(recs, outcomes) -> dict:
    """outcomes: name -> node -> outcome. Node-level metrics."""
    pairs, pairs_final = [], []
    delays = defaultdict(list)
    det = defaultdict(lambda: [0, 0])
    fi = defaultdict(lambda: [0, 0])          # scenario -> [false isolations, honest nodes]
    novel = {"n": 0, "isolated": 0, "as_unknown": 0}
    mon_honest = 0
    for r in recs:
        sc, onset = T.scenario(r), r["onset"]
        for node, o in outcomes[r["name"]].items():
            t = truth(r, node)
            if t == "novel":
                novel["n"] += 1
                novel["isolated"] += o["state"] == "MALICIOUS"
                novel["as_unknown"] += o["state"] == "MALICIOUS" and o["ml_type"] == F.UNKNOWN
            else:
                p = pred_class(o)
                pairs.append((t, p))
                fin = (o["type"] if o["type"] in T.KNOWN else "unknown") \
                    if o["state"] == "MALICIOUS" else F.NORMAL
                pairs_final.append((t, fin))
            if t != F.NORMAL:
                det[sc][1] += 1
                if o["state"] == "MALICIOUS":
                    det[sc][0] += 1
                    if onset is not None and o["decided_t"] is not None:
                        delays[sc].append(o["decided_t"] - onset)
            else:
                fi[sc][1] += 1
                fi[sc][0] += o["state"] == "MALICIOUS"
                mon_honest += o.get("first_monitor_t") is not None
    allD = [d for v in delays.values() for d in v]
    return {
        "per_class_ml_type": f1_table(pairs),
        "per_class_final_type": f1_table(pairs_final),
        "detection_rate": {s: {"detected": a, "attacked": n, "rate": round(a / n, 4) if n else None}
                           for s, (a, n) in sorted(det.items())},
        "delay_s": {s: {"median": float(np.median(v)), "p90": float(np.percentile(v, 90)),
                        "n": len(v)} for s, v in sorted(delays.items()) if v},
        "delay_s_all": ({"median": float(np.median(allD)), "p90": float(np.percentile(allD, 90)),
                         "n": len(allD)} if allD else None),
        "false_isolations": {s: {"isolated": a, "honest_nodes": n} for s, (a, n) in sorted(fi.items())},
        "false_isolations_total": int(sum(a for a, _ in fi.values())),
        "honest_nodes_total": int(sum(n for _, n in fi.values())),
        "honest_nodes_monitor": int(mon_honest),
        "novel": novel,
    }


def window_eval(recs, reads) -> dict:
    """Window-level classification (the testbed's unit): ml_class vs label."""
    pairs, brier, correct = [], [], []
    for r in recs:
        lab = T.window_labels(r)
        for l, rd in zip(lab, reads[r["name"]]):
            if l is None or l not in CLASSES:
                continue
            p = rd["ml_class"]
            pairs.append((l, p))
            correct.append(int(l == p))
            brier.append(sum((rd["p"].get(c, 0.0) - (1.0 if c == l else 0.0)) ** 2
                             for c in CLASSES))
    out = f1_table(pairs)
    out["brier"] = round(float(np.mean(brier)), 5) if brier else None
    return out, np.array(correct)


def mcnemar_exact(a: np.ndarray, b: np.ndarray) -> float:
    from scipy.stats import binomtest
    n01 = int(((a == 1) & (b == 0)).sum())
    n10 = int(((a == 0) & (b == 1)).sum())
    if n01 + n10 == 0:
        return 1.0
    return float(binomtest(n01, n01 + n10, 0.5).pvalue)


# ---------------------------------------------------------------------
# one evaluation of a bundle on a set of sessions, both modes
# ---------------------------------------------------------------------
def evaluate(b: F.Bundle, recs) -> dict:
    reads, on, off = {}, {}, {}
    t_read = t_on = t_off = 0.0
    n_win = 0
    for r in recs:
        t0 = time.perf_counter()
        reads[r["name"]] = b.readings(r["X"], r["pagerank"]) if len(r["X"]) else []
        t1 = time.perf_counter()
        on[r["name"]] = T.run_session(b, r, reads[r["name"]])
        t2 = time.perf_counter()
        off[r["name"]] = offline_session(b, r, reads[r["name"]])
        t3 = time.perf_counter()
        t_read += t1 - t0; t_on += t2 - t1; t_off += t3 - t2
        n_win += len(r["X"])
    win, correct = window_eval(recs, reads)
    return {"online": node_metrics(recs, on), "offline": node_metrics(recs, off),
            "window": win, "_correct": correct, "_on": on, "_off": off, "_reads": reads,
            "cost": {"windows": n_win,
                     "score_ms_per_window": round(1000 * t_read / max(n_win, 1), 4),
                     "decision_ms_per_window_online": round(1000 * t_on / max(n_win, 1), 4),
                     "decision_ms_per_window_offline": round(1000 * t_off / max(n_win, 1), 4)}}


def strip(ev):
    return {k: v for k, v in ev.items() if not k.startswith("_")}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--s26", required=True)
    ap.add_argument("--s27", required=True)
    ap.add_argument("--models", nargs="+", default=list(T.MODELS))
    ap.add_argument("--folds", type=int, default=5)
    ap.add_argument("--out", default="results_mlfirst_compare.json")
    ap.add_argument("--save-bundle", default=str(F.MODEL_PATH),
                    help="write the winner's S26 bundle here")
    ap.add_argument("--save-all", default=None, metavar="DIR",
                    help="also write every model's S26 bundle as DIR/<model>.joblib "
                         "(the live runs use them)")
    ap.add_argument("--test-name", default="S27", help="name of the --s27 test set in the output")
    ap.add_argument("--no-loao", action="store_true",
                    help="skip leave-one-attack-out (the unknown-attack test; off in the "
                         "4-known-attack design)")
    a = ap.parse_args()
    from sklearn.model_selection import StratifiedGroupKFold
    import provenance as PV
    t_start = time.monotonic()
    s26 = [r for r in T.load_cache(a.s26) if T.scenario(r) in T.TRAIN_SCENARIOS]
    s27 = T.load_cache(a.s27)
    out = {"what": "ML-first model comparison: online (streaming) vs offline (post-hoc), "
                   "synthetic sessions, offline harness (not a Kafka run)",
           "protocol": {"select": f"S26, {a.folds}-fold StratifiedGroupKFold by session",
                        "test": f"{a.test_name}, every model retrained on all of S26",
                        "loao": ("skipped" if a.no_loao else
                                 f"winner, S26 minus one attack type -> {a.test_name} sessions of it")},
           "sessions": {"s26_used": len(s26), "test": len(s27), "test_name": a.test_name},
           "select": {}, "test": {}, "loao": {}}

    # ---- select (S26 folds) ---------------------------------------------
    y_sess = [T.scenario(r) for r in s26]
    folds = list(StratifiedGroupKFold(a.folds, shuffle=True, random_state=0)
                 .split(np.zeros(len(s26)), y_sess, groups=list(range(len(s26)))))
    correct = {}
    for m in a.models:
        evs = []
        cor = []
        for k, (tr, va) in enumerate(folds):
            b = T.fit_bundle([s26[i] for i in tr], m, seed=k)
            ev = evaluate(b, [s26[i] for i in va])
            evs.append(ev)
            cor.append(ev["_correct"])
            print(f"  select {m} fold {k}: online macro-F1 "
                  f"{ev['online']['per_class_ml_type']['macro_f1']:.3f}, "
                  f"false isolations {ev['online']['false_isolations_total']}", flush=True)
        correct[m] = np.concatenate(cor)
        va_all = [s26[i] for _, va in folds for i in va]
        on_all = {k_: v for ev in evs for k_, v in ev["_on"].items()}
        off_all = {k_: v for ev in evs for k_, v in ev["_off"].items()}
        win_f1 = [ev["window"]["macro_f1"] for ev in evs]
        out["select"][m] = {"online": node_metrics(va_all, on_all),
                            "offline": node_metrics(va_all, off_all),
                            "window_macro_f1_folds": win_f1,
                            "brier_folds": [ev["window"]["brier"] for ev in evs]}

    def key(m):
        s = out["select"][m]["online"]
        return (s["false_isolations_total"], -s["per_class_ml_type"]["macro_f1"])
    ranked = sorted(a.models, key=key)
    best = ranked[0]
    decisions = []
    for m in ranked[1:]:
        if key(m)[0] != key(best)[0]:
            break
        p = mcnemar_exact(correct[best], correct[m])
        decisions.append({"vs": m, "mcnemar_p": round(p, 5)})
        if p >= 0.05:      # tie: delay, then Brier, then simplicity
            def tb(x):
                d = out["select"][x]["online"]["delay_s_all"]
                return ((d or {}).get("median", 1e9),
                        float(np.mean(out["select"][x]["brier_folds"])),
                        SIMPLE_ORDER.index(x))
            if tb(m) < tb(best):
                best = m
    out["selection"] = {"ranking_by_safety_then_macro_f1": ranked, "winner": best,
                        "tie_tests": decisions}
    print(f"  winner: {best}", flush=True)

    # ---- test (S27) -------------------------------------------------------
    for m in a.models:
        b = T.fit_bundle(s26, m, seed=0)
        ev = evaluate(b, s27)
        out["test"][m] = {**strip(ev), "bundle": b.info,
                          "constants": {"kappa": b.kappa, "h": b.h, "l_max": b.l_max}}
        if a.save_all:
            F.save(b, Path(a.save_all) / f"{m}.joblib")
        if m == best:
            F.save(b, a.save_bundle)
            out["deployed_bundle"] = {"path": a.save_bundle, "model": m}
        print(f"  test {m}: online macro-F1 {ev['online']['per_class_ml_type']['macro_f1']:.3f}"
              f", offline {ev['offline']['per_class_ml_type']['macro_f1']:.3f}", flush=True)

    # ---- leave one attack out (S27 sessions of the left-out type) -----------
    for k in ([] if a.no_loao else T.KNOWN):
        b = T.fit_bundle(s26, best, seed=0, exclude=[k])
        recs = [r for r in s27 if T.scenario(r) == k]
        ev = evaluate(b, recs)
        res = defaultdict(int)
        for r in recs:
            for node, o in ev["_on"][r["name"]].items():
                if not o["attacked"]:
                    continue
                res["attacked"] += 1
                if o["state"] == "MALICIOUS":
                    res["isolated"] += 1
                    res["ml_type_unknown" if o["ml_type"] == F.UNKNOWN else
                        "ml_type_wrong_known"] += 1
                    res["final_type_correct_via_rule"] += o["type"] == k
        out["loao"][k] = {"online": dict(res),
                          "false_isolations": ev["online"]["false_isolations_total"]}
        print(f"  loao {k}: {dict(res)}", flush=True)

    out["seconds"] = round(time.monotonic() - t_start, 1)
    out["provenance"] = PV.provenance()
    Path(a.out).write_text(json.dumps(out, indent=1, default=float))
    print(f"  saved {a.out}")


if __name__ == "__main__":
    main()
