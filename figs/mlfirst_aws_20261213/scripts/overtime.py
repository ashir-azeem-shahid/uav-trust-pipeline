import pickle, sys, json
import os
_S = os.path.dirname(os.path.abspath(__file__)); _ROOT = os.path.abspath(os.path.join(_S, "..", "..", ".."))
sys.path[:0] = [_S, _ROOT, os.path.join(_ROOT, "tools")]
from style import *
import numpy as np, train_mlfirst as T
G = os.environ.get("UAV_G6_WORK", "g6_work")   # holds the pickles written by verify_dec.py / offline_rec.py and the caches
L = pickle.load(open(f"{G}/live_outcomes.pkl", "rb")); OFF = pickle.load(open(f"{G}/offline_outcomes.pkl", "rb"))
rows = []
for ds, cache in (("rec", "cache_rec.pkl"), ("s28", "cache_live_s28.pkl")):
    recs = T.load_cache(f"{G}/{cache}")
    for (mode, SRC) in (("live", L), ("offline", OFF)):
      for m, *_ in M:
        live = SRC[f"{ds}/{m}"]
        for r in recs:
            sc = T.scenario(r)
            for n in T.attacked(r):
                o = live[r["name"]].get(n)
                d = o["decided_t"] - r["onset"] if o and o["state"] == "MALICIOUS" else None
                rows.append(dict(mode=mode, ds=ds, model=m, attack=sc, session=r["name"], node=n, delay=d))
json.dump(rows, open(f"{OUT}/G6_delays.json", "w"), indent=0)
MT = {"live": "Live (Kafka, streaming decision)", "offline": "Offline (post-hoc, decided at session end)"}
for ds, title, fnb in (("rec", "5 recorded testbed flights, 1x", "G6_recorded"),
                       ("s28", "S28 live subset, 30 synthetic sessions, 5x", "G6_s28")):
  ds_ = [r["delay"] for r in rows if r["ds"] == ds and r["delay"] is not None]
  for mode in ("live", "offline"):
    R = [r for r in rows if r["ds"] == ds and r["mode"] == mode]; fn = f"{fnb}_{mode}_over_time"
    lo = min(0, int(np.floor(min(ds_) / 30) * 30)); hi = int(np.ceil((max(ds_) + 10) / 30) * 30)
    t = np.linspace(lo, hi, 800)
    fig, axes = plt.subplots(2, 2, figsize=(10.5, 7.6), sharex=True, sharey=True)
    for ax, (a, an, _) in zip(axes.flat, A):
        n = None; kk = []
        for i, (m, s, full, c, mk) in enumerate(M):
            rs = [r for r in R if r["model"] == m and r["attack"] == a]; n = len(rs)
            d = np.array([r["delay"] if r["delay"] is not None else np.inf for r in rs])
            y = np.array([(d <= x).mean() for x in t])
            k = int(np.isfinite(d).sum())
            off = (i - 2) * 0.012; kk.append(f"{s} {int(np.isfinite(d).sum())}/{len(rs)}")
            ax.step(t, y + off, where="post", color=c, lw=2.0, ls="-" if i < 3 else "--", zorder=3 + (5 - i) * 0.1,
                    label=f"{s}: {k}/{n}")
            ev = np.sort(d[np.isfinite(d)])
            if len(ev): ax.plot(ev, [(d <= x).mean() + off for x in ev], marker=mk, color=c, ms=5.5, ls="none", zorder=4)
        ax.axvline(0, color="#888888", lw=1, ls=":"); 
        ax.set_xlim(lo, hi); ax.set_ylim(-0.03, 1.06); ax.set_yticks([0, .2, .4, .6, .8, 1.0])
        step = 30 if hi - lo <= 360 else 60
        ax.set_xticks(range(lo, hi + 1, step))
        ax.set_title(f"{an}  (attacked nodes: {n})", fontsize=10.5, fontweight="bold", pad=20)
        ax.text(0.5, 1.01, "isolated / attacked:  " + ",  ".join(kk), transform=ax.transAxes, ha="center", va="bottom",
                fontsize=8.2, color="#444444")
        ax.grid(color="#e4e4e4", lw=0.6); ax.set_axisbelow(True); ax.spines[["top", "right"]].set_visible(False)
    for ax in axes[1]: ax.set_xlabel("Seconds since attack onset (flight time; dotted line = onset)", fontsize=9)
    for ax in axes[:, 0]: ax.set_ylabel("Share of attacked nodes isolated", fontsize=9)
    fig.suptitle(f"{MT[mode]}: share of attacked nodes isolated over time\n({title}; "
                 "lines are offset slightly in height so equal curves stay visible)",
                 fontsize=11.5, y=0.995)
    from matplotlib.lines import Line2D
    h = [Line2D([0], [0], color=c, marker=mk, lw=2, ls="-" if i < 3 else "--", label=f"{s}: {full}" if s != full else full)
         for i, (_, s, full, c, mk) in enumerate(M)]
    fig.legend(handles=h, loc="lower center", ncol=5, frameon=False, fontsize=9, bbox_to_anchor=(0.5, 0.045))
    fig.tight_layout(rect=(0, 0.1, 1, 0.95), h_pad=1.6, w_pad=1.4)
    cache_ = "cache_rec.pkl" if ds == "rec" else "cache_live_s28.pkl"
    footer(fig, ("_decisions Parquet (decisions_20261213.tar)" if mode == "live" else
                 "offline_session (tools/model_select.py) with the run's bundles (bundles_20261213.tar, SHA-256 checked)")
           + f";\nonsets from {cache_} (SHA-256 checked); counts equal results_mlfirst_live_<model>_{ds}.json '{mode}'")
    save(fig, fn)
    print(ds, mode, "delay range", lo, hi, "negatives", sum(1 for x in ds_ if x < 0))
