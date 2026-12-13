"""Example-style grid (Ashir's reference: results_offline_20261212/grid), 5 models.
usage: grid5.py RESULTS.json OUTDIR PREFIX "data description" """
import json, sys
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
d = json.load(open(sys.argv[1])); outdir, prefix, desc = sys.argv[2], sys.argv[3], sys.argv[4]
import os; os.makedirs(outdir, exist_ok=True)
R = d.get("test") or d["models"]
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "pdf.fonttype": 42, "svg.fonttype": "none"})
M = [("rf", "RF", "Random Forest", "#0072B2", "o"), ("xgb", "XGBoost", "XGBoost", "#E69F00", "s"),
     ("svm", "SVM", "Support Vector Machine", "#CC79A7", "D"), ("knn", "kNN", "k-Nearest Neighbours", "#D55E00", "v"),
     ("lr", "LR", "Logistic Regression", "#555555", "P")]
A = [("CriticalNode", "Critical Node", "Critical\nNode"), ("DataManipulation", "Data Manipulation", "Data\nManip."),
     ("MITM", "MITM", "MITM"), ("Sybil", "Sybil", "Sybil")]
def rr(m, mode, a): return R[m][mode]["detection_rate"][a]
def rate(m, mode, a): r = rr(m, mode, a); return r["detected"] / r["attacked"]
def labels(ax, ys):
    for k, v in enumerate(ys):
        lo = ys[k - 1] if k else None; hi = ys[k + 1] if k + 1 < len(ys) else None
        low = v <= 0.15
        valley = all(n is None or n > v + 1e-9 for n in (lo, hi)) and not low
        dx = 0 if valley or low or lo is None or hi is None else (14 if lo > v > hi else (-14 if lo < v < hi else 0))
        ax.annotate(f"{v:.2f}", (k, v), textcoords="offset points", xytext=(dx, -9 if low else (-11 if valley else 7)),
                    ha="center", va="top" if (valley or low) else "bottom", fontsize=8.5, color="#222222",
                    bbox=dict(boxstyle="round,pad=0.1", fc="white", ec="none"))
def style(ax, xt):
    ax.set_xticks(range(len(xt)), xt, fontsize=8.8); ax.set_xlim(-0.45, len(xt) - 0.55)
    ax.set_ylim(-0.3, 1.2); ax.set_yticks([0, .2, .4, .6, .8, 1.0]); ax.tick_params(axis="y", labelsize=8.8)
    ax.grid(axis="y", color="#e2e2e2", lw=0.7); ax.set_axisbelow(True); ax.spines[["top", "right"]].set_visible(False)
TR = R["rf"]["online"]["honest_nodes_total"]
for mode, mtitle in (("online", "Online (streaming decision)"), ("offline", "Offline (post-hoc)")):
    fig, axes = plt.subplots(3, 4, figsize=(13.5, 10.2))
    for ax, (a, an, _) in zip(axes[0], A):
        ys = [rate(m, mode, a) for m, *_ in M]
        ax.plot(range(5), ys, color="#9a9a9a", lw=1.4, zorder=1)
        for k, (m, s, full, c, mk) in enumerate(M):
            ax.plot(k, ys[k], marker=mk, color=c, ms=8, ls="none", zorder=3)
        labels(ax, ys); style(ax, [s for _, s, *_ in M]); ax.set_xticklabels([s for _, s, *_ in M], fontsize=8.4)
        ax.set_title(f"{an}: all models", fontsize=10.5, pad=18, fontweight="bold")
        ax.text(0.5, 1.0, f"attacked nodes: {rr('rf', mode, a)['attacked']}", transform=ax.transAxes, ha="center",
                va="bottom", fontsize=8.3, color="#444444")
        ax.set_ylabel("Detection rate" if a == "CriticalNode" else "", fontsize=9.5)
    slots = list(axes[1]) + list(axes[2])
    for ax, (m, s, full, c, mk) in zip(slots, M):
        ys = [rate(m, mode, a) for a, *_ in A]
        fi = R[m][mode]["false_isolations_total"]
        ax.plot(range(4), ys, color=c, marker=mk, lw=2.2, ms=8)
        labels(ax, ys); style(ax, [x for *_, x in A])
        ax.text(0.5, 1.0, f"false isolations: {fi:,} of {TR:,} trustworthy nodes", transform=ax.transAxes, ha="center",
                va="bottom", fontsize=8.3, color="#444444")
        ax.set_title(f"{full} ({s})" if s != full else full, fontsize=10.5, pad=15, fontweight="bold")
    for ax in (axes[1][0], axes[2][0]): ax.set_ylabel("Detection rate", fontsize=9.5)
    for ax in slots[len(M):]: ax.axis("off")
    handles = [Line2D([0], [0], color=c, marker=mk, lw=2.2, ms=8, label=(f"{s}: {full}" if s != full else full)) for _, s, full, c, mk in M]
    fig.legend(handles=handles, loc="center", frameon=True, edgecolor="#cccccc", fontsize=10.5, title="ML model (line colour and marker)",
               title_fontsize=11, bbox_to_anchor=(0.635, 0.2), ncol=1, handlelength=2.8, borderpad=1.0)
    fig.suptitle(f"{mtitle}: detection rate per attack and per ML model ({desc};\n"
                 f"detection rate = attacked nodes isolated / attacked nodes)", fontsize=11.5, y=0.997)
    fig.subplots_adjust(left=0.05, right=0.985, top=0.9, bottom=0.06, hspace=0.55, wspace=0.22)
    for ext in ("pdf", "svg"): fig.savefig(f"{outdir}/{prefix}_{mode}_grid.{ext}")
    fig.savefig(f"{outdir}/{prefix}_{mode}_grid.png", dpi=300); plt.close(fig)
