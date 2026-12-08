"""
tools/confidence.py
===================
95% confidence intervals for the reported metrics, computed from the
committed results files. Nothing is re-trained and no setting changes: this
script only reads results_*.json and writes results_confidence.json.

Which interval for which number, and why:

* A share of a few trials (detected / 8 injected runs, recall of 6 attacked
  windows, ...): the Wilson score interval [Wilson 1927]. It stays inside
  [0, 1] and keeps close to its nominal coverage at small n, where the
  textbook "p +- 1.96 sqrt(p(1-p)/n)" interval fails [Brown, Cai & DasGupta
  2001].
* Zero events in n trials (no false alarm in any run): the exact
  Clopper-Pearson upper bound [Clopper & Pearson 1934], about 3/n (the
  "rule of three" [Hanley & Lippman-Hand 1983]).
* Accuracy and F1 of the cascade comparison: the percentile bootstrap
  [Efron & Tibshirani 1993], resampling the scored windows from the stored
  confusion matrix (B = 2000, fixed seed). Windows of one drone are
  correlated in time, so these intervals are narrower than they should be:
  treat them as a lower bound on the uncertainty.
* Mean detection over a whole injection test: bootstrap that resamples the
  8 runs inside every sweep point (each run is detected or not), then
  averages over the points.
* Throughput over the repetitions (3 in the first runs, 5 in the final
  AWS run): Student's t interval [Student 1908]. With so few repetitions
  the interval is wide, which is the honest statement.

Run:  python tools/confidence.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
from scipy import stats

ROOT = Path(__file__).resolve().parents[1]
B = 2000
SEED = 0
Z = 1.959963984540054


def wilson(k: int, n: int) -> list[float]:
    if n == 0:
        return [float("nan"), float("nan")]
    p = k / n
    d = 1 + Z**2 / n
    c = (p + Z**2 / (2 * n)) / d
    h = Z * np.sqrt(p * (1 - p) / n + Z**2 / (4 * n**2)) / d
    return [round(max(0.0, c - h), 4), round(min(1.0, c + h), 4)]


def cp_upper(n: int) -> float:
    """Exact 95% upper bound for a rate when 0 of n trials had the event."""
    return round(1 - 0.025 ** (1 / n), 4) if n else float("nan")


def t_interval(xs) -> list[float]:
    xs = np.asarray(xs, float)
    if len(xs) < 2:
        return [float("nan"), float("nan")]
    m, se = xs.mean(), xs.std(ddof=1) / np.sqrt(len(xs))
    h = stats.t.ppf(0.975, len(xs) - 1) * se
    return [round(m - h, 1), round(m + h, 1)]


def _scores(cm: np.ndarray) -> tuple[float, float, list[float]]:
    tp = np.diag(cm).astype(float)
    pred, true = cm.sum(0), cm.sum(1)
    prec = np.divide(tp, pred, out=np.zeros_like(tp), where=pred > 0)
    rec = np.divide(tp, true, out=np.zeros_like(tp), where=true > 0)
    f1 = np.divide(2 * prec * rec, prec + rec, out=np.zeros_like(tp), where=(prec + rec) > 0)
    return tp.sum() / cm.sum(), f1.mean(), f1.tolist()


def bootstrap_cm(cm: list[list[int]], rng) -> dict:
    cm = np.asarray(cm)
    k = cm.shape[0]
    cells = cm.ravel()
    n = cells.sum()
    acc, mf1, pc = [], [], []
    for _ in range(B):
        s = rng.multinomial(n, cells / n).reshape(k, k)
        a, f, per = _scores(s)
        acc.append(a), mf1.append(f), pc.append(per)
    pc = np.array(pc)
    q = lambda x: [round(float(np.quantile(x, 0.025)), 4), round(float(np.quantile(x, 0.975)), 4)]
    a0, f0, per0 = _scores(cm)
    return {"accuracy": round(a0, 4), "accuracy_ci": q(acc),
            "macro_f1": round(f0, 4), "macro_f1_ci": q(mf1),
            "per_class_f1": [round(v, 4) for v in per0],
            "per_class_f1_ci": [q(pc[:, i]) for i in range(k)]}


def cascade_cis(rng) -> dict:
    d = json.loads((ROOT / "results_ml.json").read_text())
    cas = d["cascade"]
    out = {"known_attack_types": {}, "unseen_attack_type": {}}
    for m in ("rules", "ml", "cascade"):
        cm = cas["known_attack_types"][m]["confusion_matrix"]
        r = bootstrap_cm(cm["rows_true_cols_predicted"], rng)
        r["labels"] = cm["labels"]
        out["known_attack_types"][m] = r
    for attack, by in cas["unseen_attack_type"].items():
        out["unseen_attack_type"][attack] = {}
        for m, v in by.items():
            tp, fn, fp, tn = v["tp"], v["fn"], v["fp"], v["tn"]
            out["unseen_attack_type"][attack][m] = {
                "recall": round(tp / (tp + fn), 4) if tp + fn else None,
                "recall_ci": wilson(tp, tp + fn),
                "false_positive_rate": round(fp / (fp + tn), 4) if fp + tn else None,
                "false_positive_rate_ci": wilson(fp, fp + tn),
                "attacked_windows": tp + fn}
    return out


def injection_cis(path: Path, rng) -> dict:
    d = json.loads(path.read_text())
    n = d["seeds_per_setting"]
    methods = list(d["sweeps"][0]["points"][0]["methods"])
    out = {"runs_per_point": n, "points": [], "mean_detection": {}, "false_alarms": {}}
    counts = {m: [] for m in methods}
    runs_with_fa = {m: 0 for m in methods}
    total_runs = 0
    for s in d["sweeps"]:
        for p in s["points"]:
            total_runs += n
            row = {"attack": s["attack"], "axis": s["axis"], "x": p["x"]}
            for m in methods:
                k = int(round(p["methods"][m]["detected"] * n))
                counts[m].append(k)
                row[m] = {"detected": p["methods"][m]["detected"], "ci": wilson(k, n)}
                if p["methods"][m]["false_alarms_per_run"]:
                    runs_with_fa[m] += 1
            out["points"].append(row)
    for m in methods:
        ks = np.array(counts[m])
        boot = rng.binomial(n, ks / n, size=(B, len(ks))).mean(1) / n
        out["mean_detection"][m] = {
            "mean": round(float(ks.mean() / n), 3),
            "ci": [round(float(np.quantile(boot, 0.025)), 3), round(float(np.quantile(boot, 0.975)), 3)]}
        fa = [p["methods"][m]["false_alarms_per_run"] for s in d["sweeps"] for p in s["points"]]
        out["false_alarms"][m] = {
            "mean_honest_flagged_per_run": round(float(np.mean(fa)), 2),
            "runs": total_runs,
            "upper_95_share_of_runs_with_a_false_alarm":
                cp_upper(total_runs) if max(fa) == 0 else None}
    return out


def scaling_cis() -> dict:
    out = {}
    for name, key in (("results_scaling_consumers.json", "consumers"),
                      ("results_scaling_swarm.json", "copies"),
                      ("results_scaling_swarm_ml.json", "copies")):
        p = ROOT / name
        if not p.exists():
            continue
        d = json.loads(p.read_text())
        by: dict = {}
        for r in d["runs"]:
            by.setdefault(r[key], []).append(r["msg_per_s"])
        out[name] = {str(k): {"reps": len(v), "mean_msg_per_s": round(float(np.mean(v)), 1),
                              "ci": t_interval(v)} for k, v in sorted(by.items())}
    return out


def main() -> None:
    rng = np.random.default_rng(SEED)
    res = {"method": {
        "proportions": "Wilson score interval (Wilson 1927; Brown, Cai & DasGupta 2001)",
        "zero_events": "Clopper-Pearson exact upper bound (Clopper & Pearson 1934)",
        "accuracy_f1": f"percentile bootstrap over windows, B={B}, seed {SEED} (Efron & Tibshirani 1993); "
                       "windows are time-correlated, so these are lower bounds on the uncertainty",
        "mean_detection": f"bootstrap of the runs inside each sweep point, B={B}",
        "throughput": "Student's t interval over repetitions (Student 1908)"},
        "cascade": cascade_cis(rng)}
    for f in ("results_injection.json", "results_injection_thin.json"):
        if (ROOT / f).exists():
            res[f.removesuffix(".json")] = injection_cis(ROOT / f, rng)
    res["scaling"] = scaling_cis()
    (ROOT / "results_confidence.json").write_text(json.dumps(res, indent=2))

    k = res["cascade"]["known_attack_types"]
    print("cascade comparison (known attack types), 95% CI:")
    for m in ("rules", "ml", "cascade"):
        print(f"  {m:8s} accuracy {k[m]['accuracy']:.4f} {k[m]['accuracy_ci']}  "
              f"macro F1 {k[m]['macro_f1']:.4f} {k[m]['macro_f1_ci']}")
    for f in ("results_injection", "results_injection_thin"):
        if f in res:
            print(f"{f}: mean detection, 95% CI (false alarms per run)")
            for m, v in res[f]["mean_detection"].items():
                fa = res[f]["false_alarms"][m]
                print(f"  {m:14s} {v['mean']:.2f} {v['ci']}  ({fa['mean_honest_flagged_per_run']}"
                      + (f"; runs with any false alarm <= {fa['upper_95_share_of_runs_with_a_false_alarm']:.1%}"
                         if fa["upper_95_share_of_runs_with_a_false_alarm"] is not None else "") + ")")
    for f, by in res["scaling"].items():
        print(f, {k2: (v["mean_msg_per_s"], v["ci"]) for k2, v in by.items()})
    print("wrote results_confidence.json")


if __name__ == "__main__":
    sys.exit(main())
