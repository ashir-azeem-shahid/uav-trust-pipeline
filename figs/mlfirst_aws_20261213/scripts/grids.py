import json, sys
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from style import *
from matplotlib.lines import Line2D
def labels(ax, ys, kn, top=False):
    wide = top and max((x[1] if isinstance(x, tuple) else 0) for x in kn) >= 100
    for k, v in enumerate(ys):
        lo = ys[k - 1] if k else None; hi = ys[k + 1] if k + 1 < len(ys) else None
        low = v <= 0.15
        valley = all(n is None or n > v + 1e-9 for n in (lo, hi)) and not low
        dx = 0 if valley or low or lo is None or hi is None else (16 if lo > v > hi else (-16 if lo < v < hi else 0))
        up = not (valley or low) and not (wide and k % 2)
        ax.annotate((f"{v:.2f}\n({kn[k][0]}/{kn[k][1]})" if isinstance(kn[k], tuple) else f"{v:.2f}\n{kn[k]}"), (k, v), textcoords="offset points",
                    xytext=(dx, 8 if up else (-10 if low else -12)), ha="center", va="bottom" if up else "top",
                    fontsize=7.6, color="#222222", linespacing=0.95, zorder=2.4,
                    bbox=dict(boxstyle="round,pad=0.08", fc="white", ec="none", alpha=0.9))
def style(ax, xt):
    ax.set_xticks(range(len(xt)), xt, fontsize=8.6); ax.set_xlim(-0.5, len(xt) - 0.5)
    ax.set_ylim(-0.42, 1.32); ax.set_yticks([0, .2, .4, .6, .8, 1.0]); ax.tick_params(axis="y", labelsize=8.6)
    ax.grid(axis="y", color="#e2e2e2", lw=0.7); ax.set_axisbelow(True); ax.spines[["top", "right"]].set_visible(False)
def grid(R, mode, title, desc, src, name, metric=None, ylab="Detection rate", subtitle=None):
    rr = lambda m, a: R[m][mode]["detection_rate"][a]
    kn = lambda m, a: (rr(m, a)["detected"], rr(m, a)["attacked"])
    rate = lambda m, a: rr(m, a)["detected"] / rr(m, a)["attacked"]
    if metric: rate, kn = metric
    TR = R["rf"][mode]["honest_nodes_total"]
    fig, axes = plt.subplots(3, 4, figsize=(13.5, 10.6))
    for ax, (a, an, _) in zip(axes[0], A):
        ys = [rate(m, a) for m, *_ in M]
        ax.plot(range(5), ys, color="#9a9a9a", lw=1.4, zorder=1)
        for k, (m, s, full, c, mk) in enumerate(M):
            ax.plot(k, ys[k], marker=mk, color=c, ms=8, ls="none", zorder=3)
        labels(ax, ys, [kn(m, a) for m, *_ in M], top=True); style(ax, [s for _, s, *_ in M])
        ax.set_title(f"{an}: all models", fontsize=10.5, pad=18, fontweight="bold")
        ax.text(0.5, 1.0, f"attacked nodes: {R['rf'][mode]['detection_rate'][a]['attacked']}", transform=ax.transAxes, ha="center",
                va="bottom", fontsize=8.3, color="#444444")
        ax.set_ylabel(ylab if a == "CriticalNode" else "", fontsize=9.5)
    slots = list(axes[1]) + list(axes[2])
    for ax, (m, s, full, c, mk) in zip(slots, M):
        ys = [rate(m, a) for a, *_ in A]
        fi = R[m][mode]["false_isolations_total"]
        ax.plot(range(4), ys, color=c, marker=mk, lw=2.2, ms=8)
        labels(ax, ys, [kn(m, a) for a, *_ in A]); style(ax, [x for *_, x in A])
        ax.text(0.5, 1.0, f"false isolations: {fi:,} of {TR:,} trustworthy nodes", transform=ax.transAxes, ha="center",
                va="bottom", fontsize=8.3, color="#444444")
        ax.set_title(f"{full} ({s})" if s != full else full, fontsize=10.5, pad=15, fontweight="bold")
    for ax in (axes[1][0], axes[2][0]): ax.set_ylabel(ylab, fontsize=9.5)
    for ax in slots[len(M):]: ax.axis("off")
    handles = [Line2D([0], [0], color=c, marker=mk, lw=2.2, ms=8, label=(f"{s}: {full}" if s != full else full)) for _, s, full, c, mk in M]
    fig.legend(handles=handles, loc="center", frameon=True, edgecolor="#cccccc", fontsize=10.5, title="ML model (line colour and marker)",
               title_fontsize=11, bbox_to_anchor=(0.635, 0.2), ncol=1, handlelength=2.8, borderpad=1.0)
    fig.suptitle(subtitle or (f"{title}: detection rate per attack and per ML model ({desc};\n"
                 f"detection rate = attacked nodes isolated / attacked nodes, label = rate (isolated/attacked))"),
                 fontsize=11.5, y=0.997)
    fig.subplots_adjust(left=0.05, right=0.985, top=0.895, bottom=0.075, hspace=0.6, wspace=0.22)
    footer(fig, src); save(fig, name)
if __name__ == "__main__":
    MS = ["rf", "xgb", "svm", "knn", "lr"]
    # G1/G2 recorded flights, live and offline
    for ds, dname, nm in (("rec", "5 recorded testbed flights streamed live at 1x", "G1G2_recorded"),
                          ("s28", "S28 live subset: 30 synthetic sessions streamed live at 5x", "G5_s28_live")):
        R = {m: json.load(open(f"{RES}/results_mlfirst_live_{m}_{ds}.json")) for m in MS}
        grid(R, "live", "Live (Kafka, streaming decision)", dname, f"results_mlfirst_live_<model>_{ds}.json, 'live'", f"{nm}_live_grid")
        grid(R, "offline", "Offline (post-hoc, same sessions)", dname, f"results_mlfirst_live_<model>_{ds}.json, 'offline'", f"{nm}_offline_grid")
    # G3/G4 full S28 test, offline harness
    for feat, fname, nm in (("all", "47 features", "G3_s28_47feat"), ("behaviour", "19 behaviour features", "G4_s28_19feat")):
        R = json.load(open(f"{RES}/results_s28_{feat}.json"))["models"]
        for mode, t in (("online", "Online (streaming decision, simulated)"), ("offline", "Offline (post-hoc)")):
            grid(R, mode, t, f"S28 test, 240 synthetic sessions, {fname}, run on EC2 by the offline harness",
                 f"final_s28/results_s28_{feat}.json, '{mode}'", f"{nm}_{mode}_grid")
    