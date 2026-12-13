import json, sys
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from style import *
import numpy as np
from matplotlib.lines import Line2D
MS = [m for m, *_ in M]; SH = {m: s for m, s, *_ in M}; COL = {m: c for m, _, _, c, _ in M}; MK = {m: k for m, *_, k in M}
J = lambda f: json.load(open(f"{RES}/{f}"))
live = {(m, ds): J(f"results_mlfirst_live_{m}_{ds}.json") for m in MS for ds in ("rec", "s28", "recfault")}
def tot(sec):
    k = sum(v["detected"] for v in sec["detection_rate"].values()); n = sum(v["attacked"] for v in sec["detection_rate"].values())
    return k, n
def ax0(ax):
    ax.grid(axis="y", color="#e2e2e2", lw=0.7); ax.set_axisbelow(True); ax.spines[["top", "right"]].set_visible(False)
def barlab(ax, b, txt, fs=8, rot=0):
    for r, t in zip(b, txt):
        ax.annotate(t, (r.get_x() + r.get_width() / 2, r.get_height()), xytext=(0, 2), textcoords="offset points",
                    ha="center", va="bottom", fontsize=fs, rotation=rot)
# ---------- C1: live vs online-simulated vs offline
MODES = [("live", "Live (Kafka)", "#009E73", ""), ("online_simulated", "Online, simulated (same sessions)", "#56B4E9", "//"),
         ("offline", "Offline (post-hoc)", "#999999", "..")]
fig, axes = plt.subplots(2, 2, figsize=(12.5, 8.2))
for col, (ds, dname) in enumerate((("rec", "5 recorded flights, live at 1x"), ("s28", "S28 live subset, 30 sessions at 5x"))):
    x = np.arange(5); w = 0.26
    for j, (md, lab, c, h) in enumerate(MODES):
        kn = [tot(live[(m, ds)][md]) for m in MS]
        b = axes[0, col].bar(x + (j - 1) * w, [k / n for k, n in kn], w, color=c, hatch=h, edgecolor="white", label=lab)
        barlab(axes[0, col], b, [f"{k}/{n}" for k, n in kn], 7.6, 90)
        fi = [live[(m, ds)][md]["false_isolations_total"] for m in MS]; tr = live[("rf", ds)][md]["honest_nodes_total"]
        b = axes[1, col].bar(x + (j - 1) * w, fi, w, color=c, hatch=h, edgecolor="white", label=lab)
        barlab(axes[1, col], b, [str(v) for v in fi], 7.6)
    axes[0, col].set_title(dname, fontsize=11, fontweight="bold", pad=8)
    axes[0, col].set_ylim(0, 1.25); axes[0, col].set_yticks([0, .2, .4, .6, .8, 1.0]); axes[0, col].set_ylabel("Attacked nodes isolated (share)", fontsize=9.5)
    axes[1, col].set_ylabel(f"False isolations (of {tr:,} trustworthy nodes)", fontsize=9.5)
    axes[1, col].set_ylim(0, max(max(live[(m, ds)][md]["false_isolations_total"] for m in MS for md, *_ in MODES) * 1.18, 5))
    for a in axes[:, col]: a.set_xticks(x, [SH[m] for m in MS]); ax0(a)
h, l = axes[0, 0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=3, frameon=False, fontsize=10, bbox_to_anchor=(0.5, 0.035))
fig.suptitle("C1. Same sessions, three decision modes: live Kafka run vs online simulation vs offline (post-hoc)\n"
             "(bar label: isolated/attacked for detection, count for false isolations)", fontsize=11.5)
fig.tight_layout(rect=(0, 0.08, 1, 0.95)); footer(fig, "results_mlfirst_live_<model>_{rec,s28}.json"); save(fig, "C1_live_online_offline")
# ---------- C2: synthetic vs real
s28 = J("results_s28_all.json")["models"]
fig, axes = plt.subplots(1, 2, figsize=(12, 4.9))
sets = [("Synthetic S28 test, 240 sessions (offline harness, online decision)", lambda m: s28[m]["online"], "#56B4E9", "//"),
        ("Real recorded flights, 5 (live Kafka, 1x)", lambda m: live[(m, "rec")]["live"], "#D55E00", "")]
x = np.arange(5); w = 0.38
for j, (lab, g, c, h) in enumerate(sets):
    kn = [tot(g(m)) for m in MS]
    b = axes[0].bar(x + (j - .5) * w, [k / n for k, n in kn], w, color=c, hatch=h, edgecolor="white", label=lab)
    barlab(axes[0], b, [f"{k}/{n}" for k, n in kn], 7.8, 90)
    fr = [(g(m)["false_isolations_total"], g(m)["honest_nodes_total"]) for m in MS]
    b = axes[1].bar(x + (j - .5) * w, [100 * f / t for f, t in fr], w, color=c, hatch=h, edgecolor="white", label=lab)
    barlab(axes[1], b, [f"{100 * f / t:.2f}% ({f}/{t:,})" for f, t in fr], 7.6, 90)
axes[0].set_ylim(0, 1.3); axes[0].set_yticks([0, .2, .4, .6, .8, 1.0]); axes[0].set_ylabel("Attacked nodes isolated (share)"); axes[0].set_title("Detection (all 4 attacks pooled)", fontweight="bold", fontsize=10.5)
axes[1].set_ylabel("False isolations, % of trustworthy nodes"); axes[1].set_title("False isolations (label: % and count / trustworthy nodes)", fontweight="bold", fontsize=10.5)
axes[1].set_ylim(0, 72); axes[1].set_yticks(range(0, 50, 10))
for a in axes: a.set_xticks(x, [SH[m] for m in MS]); ax0(a)
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=2, frameon=False, fontsize=9.5, bbox_to_anchor=(0.5, 0.055))
fig.suptitle("C2. Synthetic test data vs real recorded flights, same 5 models trained once on S26 synthetic data, 47 features", fontsize=11.5)
fig.tight_layout(rect=(0, 0.12, 1, 0.95)); footer(fig, "final_s28/results_s28_all.json ('online'); results_mlfirst_live_<model>_rec.json ('live')")
save(fig, "C2_synthetic_vs_real")
# ---------- C3: clean vs fault
fig, axes = plt.subplots(1, 2, figsize=(12, 4.9))
sets = [("Clean recorded stream", "rec", "#0072B2", ""), ("Same stream with 5% trust_corrupt faults (seed 7)", "recfault", "#E69F00", "//")]
for j, (lab, ds, c, h) in enumerate(sets):
    kn = [tot(live[(m, ds)]["live"]) for m in MS]
    b = axes[0].bar(x + (j - .5) * w, [k / n for k, n in kn], w, color=c, hatch=h, edgecolor="white", label=lab)
    barlab(axes[0], b, [f"{k}/{n}" for k, n in kn], 7.6)
    fi = [live[(m, ds)]["live"]["false_isolations_total"] for m in MS]
    b = axes[1].bar(x + (j - .5) * w, fi, w, color=c, hatch=h, edgecolor="white", label=lab)
    barlab(axes[1], b, [str(v) for v in fi], 7.8)
q = live[("rf", "recfault")]["live_quarantined_records"]
axes[0].set_ylim(0, 1.15); axes[0].set_ylabel("Attacked nodes isolated (share)"); axes[0].set_title("Detection (12 attacked nodes)", fontweight="bold", fontsize=10.5)
axes[1].set_ylabel("False isolations (of 266 trustworthy nodes)"); axes[1].set_title("False isolations", fontweight="bold", fontsize=10.5); axes[1].set_ylim(0, 130)
axes[1].text(0.98, 0.97, f"faulted run: {q['CONTRACT']:,} records quarantined\nby the data contract stage, {q['DQ']} by DQ",
             transform=axes[1].transAxes, ha="right", va="top", fontsize=8.6, color="#333333")
for a in axes: a.set_xticks(x, [SH[m] for m in MS]); ax0(a)
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=2, frameon=False, fontsize=9.5, bbox_to_anchor=(0.5, 0.055))
fig.suptitle("C3. Clean vs faulted telemetry stream: 5 recorded flights streamed live at 1x through Kafka", fontsize=11.5)
fig.tight_layout(rect=(0, 0.12, 1, 0.95)); footer(fig, "results_mlfirst_live_<model>_{rec,recfault}.json ('live', 'live_quarantined_records')")
save(fig, "C3_clean_vs_fault")
# ---------- C4: held-out clean flight
hc = J("results_mlfirst_heldout_clean.json")
fig, ax = plt.subplots(figsize=(8.2, 4.4)); w = 0.38
fi = [hc["lanes"][m]["false_isolations"] for m in MS]; mon = [hc["lanes"][m]["ever_monitor"] for m in MS]
b1 = ax.bar(x - w / 2, mon, w, color="#56B4E9", hatch="//", edgecolor="white", label="Nodes ever put on MONITOR")
b2 = ax.bar(x + w / 2, fi, w, color="#D55E00", edgecolor="white", label="Nodes isolated (all false)")
barlab(ax, b1, [str(v) for v in mon]); barlab(ax, b2, [str(v) for v in fi])
ax.set_xticks(x, [SH[m] for m in MS]); ax0(ax); ax.set_ylabel(f"Nodes (of {hc['nodes']} in the flight)"); ax.set_ylim(0, 32)
ax.legend(frameon=False, fontsize=9, loc="upper left")
ax.set_title(f"C4. Held-out clean recorded flight (no attacker) streamed live at 1x\n{hc['records_archived']:,} records, "
             f"{hc['lanes']['rf']['ml_windows']} ML windows per model, 0 records quarantined, 0 false rule labels", fontsize=10.5, pad=10)
fig.tight_layout(rect=(0, 0.05, 1, 1)); footer(fig, "results_mlfirst_heldout_clean.json"); save(fig, "C4_heldout_clean")
# ---------- C5: 47 vs 19 features
s19 = J("results_s28_behaviour.json")["models"]
fig, axes = plt.subplots(1, 5, figsize=(15, 4.6))
for ax, (a, an, _) in zip(axes, A):
    for j, (R, lab, mk, ls) in enumerate(((s28, "47 features", "o", "-"), (s19, "19 behaviour features", "s", "--"))):
        ys = [R[m]["online"]["detection_rate"][a]["detected"] / R[m]["online"]["detection_rate"][a]["attacked"] for m in MS]
        ax.plot(x, ys, color="#0072B2" if j == 0 else "#E69F00", marker=mk, ls=ls, lw=1.8, ms=6, label=lab)
    ax.set_title(f"{an}\n(attacked nodes: {s28['rf']['online']['detection_rate'][a]['attacked']})", fontsize=10, fontweight="bold")
    ax.set_ylim(-0.04, 1.08); ax.set_xticks(x, [SH[m] for m in MS], fontsize=8.5); ax0(ax)
axes[0].set_ylabel("Detection rate (online)")
ax = axes[4]
for j, (R, lab, mk, ls) in enumerate(((s28, "47 features", "o", "-"), (s19, "19 behaviour features", "s", "--"))):
    fi = [R[m]["online"]["false_isolations_total"] for m in MS]
    ax.plot(x, fi, color="#0072B2" if j == 0 else "#E69F00", marker=mk, ls=ls, lw=1.8, ms=6)
    for k, v in enumerate(fi): ax.text(k, 78 - 6 * j, str(v), ha="center", va="center", fontsize=8.2, color="#0072B2" if j == 0 else "#A06C00", fontweight="bold")
ax.set_title(f"False isolations of {s28['rf']['online']['honest_nodes_total']:,}\n(blue: 47, brown: 19 features)", fontsize=10, fontweight="bold")
ax.set_xticks(x, [SH[m] for m in MS], fontsize=8.5); ax0(ax); ax.set_ylim(-4, 84); ax.set_yticks(range(0, 61, 10)); ax.set_xlim(-0.6, 4.6); ax.axhline(66, color="#cccccc", lw=0.6)
h, l = axes[0].get_legend_handles_labels()
fig.legend(h, l, loc="lower center", ncol=2, frameon=False, fontsize=9.5, bbox_to_anchor=(0.5, 0.06))
fig.suptitle("C5. Feature set: 47 features vs 19 behaviour-only features (no trust scores), S28 test, 240 synthetic sessions, online decision", fontsize=11.5)
fig.tight_layout(rect=(0, 0.13, 1, 0.94)); footer(fig, "final_s28/results_s28_{all,behaviour}.json ('online')"); save(fig, "C5_47_vs_19_features")
# ---------- C6: scaling
c = J("results_scaling_consumers_mlfirst.json"); l = J("results_scaling_latency_mlfirst.json"); t = J("results_train_scale_mlfirst.json")
fig, axes = plt.subplots(1, 3, figsize=(15, 4.9))
ax = axes[0]; S = c["summary"]
cs = [s["consumers"] for s in S]; mu = [s["msg_per_s"]["mean"] for s in S]; sd = [s["msg_per_s"]["std"] for s in S]
ax.errorbar(cs, mu, yerr=sd, color="#0072B2", marker="o", lw=2, capsize=4, label="measured (mean ± sd, 3 reps)")
ax.plot(cs, [mu[0] * k for k in cs], color="#999999", ls=":", lw=1.5, label="ideal linear")
for k, m_, s in zip(cs, mu, S): ax.annotate(f"{m_:,.0f}\n(x{s['speedup']:.2f})", (k, m_), xytext=(8, -16), textcoords="offset points", fontsize=8)
ax.set_xticks(cs); ax.set_xlabel("Detector consumers (4 partitions)"); ax.set_ylabel("Throughput (messages/s)")
ax.set_title(f"Throughput vs consumers\n({c['drones']:,} UAV nodes, {c['runs'][0]['messages']:,} messages, kNN bundle)", fontsize=10, fontweight="bold")
ax.set_ylim(0, 52000); ax.legend(frameon=False, fontsize=8.3, loc="upper left"); ax0(ax)
ax = axes[1]; R = l["runs"]; off = [r["offered_msg_per_s"] for r in R]
for p, cc, mk in (("p50", "#009E73", "o"), ("p95", "#E69F00", "s"), ("p99", "#D55E00", "D")):
    ax.plot(off, [r["ms"][p] for r in R], color=cc, marker=mk, lw=2, label=p)
ax.set_xscale("log"); ax.set_yscale("log"); ax.axvline(S[0]["msg_per_s"]["mean"], color="#555555", ls="--", lw=1)
ax.text(S[0]["msg_per_s"]["mean"] * 1.06, 0.5 * 1.0, "1-consumer\nthroughput\n12,419 msg/s", fontsize=8, va="bottom")
ax.set_xticks(off, [f"{o:,}" for o in off]); ax.set_xlabel("Offered rate (messages/s, log scale)"); ax.set_ylabel("End-to-end latency (ms, log scale)")
ax.set_title("Latency vs offered rate (1 consumer)", fontsize=10, fontweight="bold"); ax.legend(frameon=False, fontsize=8.5, loc="upper left"); ax0(ax)
ax.set_ylim(0.4, 1e5)
ax = axes[2]
for m in MS:
    rs = [r for r in t["rows"] if r["model"] == m]
    ax.plot([r["factor"] for r in rs], [r["fit_seconds"] for r in rs], color=COL[m], marker=MK[m], lw=2, label=SH[m])
ax.set_xscale("log", base=2); ax.set_xticks(t["factors"], [f"{f}x\n{f * 58000:,}" for f in t["factors"]])
ax.set_xlabel("Training data factor and training windows"); ax.set_ylabel("Fit time (s)")
ax.set_title("Training time vs data size\n(accuracy columns not used: copies leak into tuning)", fontsize=10, fontweight="bold")
ax.legend(frameon=False, fontsize=8.5, loc="upper left"); ax0(ax)
fig.suptitle("C6. Scaling of the ML-first pipeline on one EC2 c7i.2xlarge (8 vCPU)", fontsize=11.5)
fig.tight_layout(rect=(0, 0.04, 1, 0.95)); footer(fig, "results_scaling_{consumers,latency}_mlfirst.json, results_train_scale_mlfirst.json"); save(fig, "C6_scaling")
# ---------- C7: fault tolerance table
ft = J("results_mlfirst_fault_tolerance.json"); r_ = ft["records"]; w_ = ft["ml_windows"]; d_ = ft["decisions"]
ev = [e for e in ft["chaos"] if e != "redpanda"]
rows = [["Chaos events (UTC, seconds into flight)" if i == 0 else "", e] for i, e in enumerate(ev)] + [
        ["Records expected / archived", f"{r_['expected']:,} / {r_['archived']:,}"],
        ["Records lost", f"{r_['lost']}"], ["Records duplicated in the archive", f"{r_['duplicated']} (at-least-once delivery)"],
        ["ML windows expected / published", f"{w_['expected']} / {w_['published']}"],
        ["ML windows missing (detector down)", f"{w_['missing']}"], ["ML windows published twice or more", f"{w_['published_twice_or_more']}"],
        ["Attacker isolated: live / simulated", f"{', '.join(d_['attackers_isolated_live'])} / {', '.join(d_['attackers_isolated_simulated'])}"],
        ["False isolations: live / simulated", f"{d_['false_isolations_live']} / {d_['false_isolations_simulated']}"]]
for i, k in enumerate(ft["known_limits"]): rows.append(["Known limit" if i == 0 else "", k])
fig, ax = plt.subplots(figsize=(11, 5.6)); ax.axis("off")
tb = ax.table(cellText=rows, colLabels=["Measure", "Value"], loc="center", cellLoc="left", colWidths=[0.3, 0.7])
tb.auto_set_font_size(False); tb.set_fontsize(9); tb.scale(1, 1.42)
for (i, j), cell in tb.get_celld().items():
    cell.set_edgecolor("#cccccc")
    if i == 0: cell.set_facecolor("#e8eef5"); cell.set_text_props(fontweight="bold")
ax.set_title(f"C7. Fault tolerance during one recorded flight ({ft['recording']}, kNN lane, live at 1x):\n"
             "detector killed with SIGKILL and restarted, then broker restarted", fontsize=11)
fig.tight_layout(rect=(0, 0.04, 1, 1)); footer(fig, "results_mlfirst_fault_tolerance.json"); save(fig, "C7_fault_tolerance")
