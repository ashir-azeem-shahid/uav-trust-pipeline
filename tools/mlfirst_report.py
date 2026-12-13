"""
tools/mlfirst_report.py
=======================
Table and figure of the ML-first comparison: every model, offline (post-hoc)
vs online (streaming decision) on the S27 test sessions, and the live Kafka
runs where they exist (results_mlfirst_live_<model>_<set>.json).

Writes <out>.md (tables) and <out>.pdf / .svg / .png (figure, 300 DPI).
Usage: python tools/mlfirst_report.py --results DIR --out DIR/report
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

ORDER = ["rf", "xgb", "svm", "knn", "lr", "et", "hgb"]
NAMES = {"rf": "Random Forest", "et": "Extra Trees", "hgb": "Hist. Gradient Boosting",
         "lr": "Logistic Regression", "svm": "RBF SVM", "knn": "k-NN", "xgb": "XGBoost"}
SHORT = {"rf": "RF", "et": "ET", "hgb": "HGB", "lr": "LR", "svm": "SVM", "knn": "kNN", "xgb": "XGBoost"}
KNOWN = ["CriticalNode", "DataManipulation", "MITM", "Sybil"]
# Okabe-Ito
COL = {"offline": "#E69F00", "online": "#0072B2", "live": "#009E73"}


def _row(m, mode, x):
    pc = x["per_class_ml_type"]
    d = x.get("delay_s_all") or {}
    return (f"| {SHORT[m]} | {mode} | {pc['macro_f1']:.3f} | "
            + " | ".join(f"{pc[c]['f1']:.2f}" for c in KNOWN)
            + f" | {d.get('median', float('nan')):.0f} | {x['false_isolations_total']} / "
              f"{x['honest_nodes_total']} | {x['novel']['isolated']} / {x['novel']['n']} |")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    cmp_ = json.loads((a.results / "results_mlfirst_compare.json").read_text())
    models = [m for m in ORDER if m in cmp_["test"]]
    tn = cmp_.get("sessions", {}).get("test_name", "S27")
    live = {}
    for f in sorted(a.results.glob("results_mlfirst_live_*_*.json")):
        _, _, _, m, ds = f.stem.split("_")
        live[(m, ds)] = json.loads(f.read_text())

    hdr = ("| Model | Mode | Macro-F1 | F1 CN | F1 DM | F1 MITM | F1 Sybil | Median delay (s) "
           "| False isolations / trustworthy nodes | Novel isolated / novel |\n"
           "|---|---|---|---|---|---|---|---|---|---|")
    lines = ["# ML-first comparison", "",
             f"Winner on the S26 selection folds: **{SHORT[cmp_['selection']['winner']]}** "
             f"(ranking by fewest false isolations, then macro-F1: "
             f"{', '.join(SHORT[m] for m in cmp_['selection']['ranking_by_safety_then_macro_f1'])}).",
             "", "## Selection folds (S26, 5-fold by session)", "", hdr]
    for m in models:
        s = cmp_["select"][m]
        lines += [_row(m, "offline", s["offline"]), _row(m, "online", s["online"])]
    lines += ["", f"## Test ({tn}, models retrained on all of S26)", "", hdr]
    for m in models:
        t = cmp_["test"][m]
        lines += [_row(m, "offline", t["offline"]), _row(m, "online", t["online"])]
    lines += ["", f"Window level (the testbed's unit), {tn}:", "",
              "| Model | Window macro-F1 | Brier | Scoring ms per window |", "|---|---|---|---|"]
    for m in models:
        t = cmp_["test"][m]
        lines.append(f"| {SHORT[m]} | {t['window']['macro_f1']:.3f} | {t['window']['brier']:.4f} "
                     f"| {t['cost']['score_ms_per_window']:.3f} |")
    lines += ["", f"## Leave one attack type out (winner, {tn} sessions of the left-out type)", "",
              "| Left out | Attacked nodes | Isolated | ML type unknown | ML type wrong known "
              "| Final type right via rule label |", "|---|---|---|---|---|---|"]
    for k, v in cmp_["loao"].items():
        o = v["online"]
        lines.append(f"| {k} | {o.get('attacked', 0)} | {o.get('isolated', 0)} | "
                     f"{o.get('ml_type_unknown', 0)} | {o.get('ml_type_wrong_known', 0)} | "
                     f"{o.get('final_type_correct_via_rule', 0)} |")
    if live:
        lines += ["", "## Live Kafka runs (same sessions: live, online-simulated, offline)", "", hdr]
        for (m, ds), r in sorted(live.items(), key=lambda kv: (ORDER.index(kv[0][0]), kv[0][1])):
            lines += [_row(m, f"live {ds}", r["live"]), _row(m, f"online {ds}", r["online_simulated"]),
                      _row(m, f"offline {ds}", r["offline"])]
            run = r.get("run", {})
            if run:
                lines.append(f"|  | throughput {run.get('producer', {}).get('msg_per_s', '?')} msg/s, "
                             f"detector p99 {run.get('detector_p99_ms_per_message_max_over_flights', '?')} "
                             f"ms/message |  |  |  |  |  |  |  |  |")
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.with_suffix(".md").write_text("\n".join(lines) + "\n")
    figure(cmp_, live, models, a.out, tn.lower())
    print(f"  wrote {a.out.with_suffix('.md')} and the figure")


def figure(cmp_, live, models, out: Path, syn: str = "s27") -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import numpy as np
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 9,
                         "pdf.fonttype": 42, "svg.fonttype": "none"})
    modes = ["offline", "online"] + (["live"] if any(ds == syn for _, ds in live) else [])

    def get(m, mode):
        if mode == "live":
            r = live.get((m, syn))
            return r["live"] if r else None
        return cmp_["test"][m][mode]

    panels = [("Node macro-F1\n(higher is better)", lambda x: x["per_class_ml_type"]["macro_f1"], (0, 1)),
              ("Median detection delay, s\n(lower is better)",
               lambda x: (x.get("delay_s_all") or {}).get("median", np.nan), None),
              ("False isolations\n(lower is better)", lambda x: x["false_isolations_total"], None)]
    fig, axes = plt.subplots(1, 3, figsize=(7.2, 3.1))
    x = np.arange(len(models))
    w = 0.8 / len(modes)
    for ax, (title, fn, lim) in zip(axes, panels):
        for i, mode in enumerate(modes):
            vals = [fn(get(m, mode)) if get(m, mode) else np.nan for m in models]
            bars = ax.bar(x + (i - (len(modes) - 1) / 2) * w, vals, w * 0.92, color=COL[mode],
                          label=mode, edgecolor="white", linewidth=0.5)
            if title.startswith("False"):
                ax.bar_label(bars, labels=[f"{v:.0f}" for v in vals], padding=1.5, fontsize=6.5)
        ax.set_xticks(x, [SHORT[m] for m in models], rotation=30, ha="right", rotation_mode="anchor")
        ax.set_title(title, fontsize=8.6, pad=6)
        if lim:
            ax.set_ylim(*lim)
        ax.spines[["top", "right"]].set_visible(False)
        ax.grid(axis="y", color="#dddddd", linewidth=0.6)
        ax.set_axisbelow(True)
        ax.tick_params(labelsize=8)
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, [{"offline": "offline (post-hoc)", "online": "online (streaming decision)",
                    "live": "live (Kafka)"}[k] for k in l],
               loc="lower center", ncol=len(modes), frameon=False, fontsize=8.4,
               bbox_to_anchor=(0.5, 0.0))
    fig.tight_layout(rect=(0, 0.09, 1, 1), w_pad=1.6)
    for ext in ("pdf", "svg"):
        fig.savefig(out.with_suffix(f".{ext}"))
    fig.savefig(out.with_suffix(".png"), dpi=300)


if __name__ == "__main__":
    main()
