"""
tools/synth_fidelity.py
=======================
How close are CLEAN synthetic flights (synth.py) to the clean recordings?

The noise settings in synth.py were set against baseline.csv (the clean
training flight) only. This script reports that comparison and the same
comparison against the held-out clean flight 20260510_123058_Baseline.csv,
which played no part in setting them. No attack recording and no detector
output is read.

Per exchange type: rows per drone per minute, and quartiles of the trust
metrics, speed and distance; plus the two-sample Kolmogorov-Smirnov
statistic D (0 = same distribution, 1 = disjoint) between the pooled
synthetic rows and each recording.

Usage
-----
  python tools/synth_fidelity.py --flights 10 --seed 7
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config as C      # noqa: E402
import synth            # noqa: E402

COLS = ["Trust_RI", "Trust_SM", "Trust_CDM", "Trust_BA", "Trust_CR", "Trust_Score",
        "DT_Speed_mps", "Distance_m"]


def _secs(s):
    h, m, x = (int(p) for p in str(s).split(":"))
    return h * 3600 + m * 60 + x


def profile(d: pd.DataFrame) -> dict:
    t = d["Timestamp"].map(_secs)
    dur = int(t.max() - t.min() + 1)
    n = pd.concat([d["Requester"], d["ContactedDrone"]]).nunique()
    out = {"duration_s": dur, "drones": int(n)}
    for et in ("inter", "intra", "timeout"):
        g = d[d["Exchange_Type"] == et]
        out[f"{et}_rows_per_drone_min"] = round(60 * len(g) / dur / n, 2)
        for c in (COLS if et != "timeout" else ["Trust_RI", "Trust_CR", "Distance_m"]):
            q = g[c].dropna().quantile([.25, .5, .75]).round(3).tolist()
            out[f"{et}.{c}"] = q
    return out


def ks(a: np.ndarray, b: np.ndarray) -> float:
    a, b = np.sort(a[~np.isnan(a)]), np.sort(b[~np.isnan(b)])
    if not len(a) or not len(b):
        return float("nan")
    x = np.concatenate([a, b])
    fa = np.searchsorted(a, x, side="right") / len(a)
    fb = np.searchsorted(b, x, side="right") / len(b)
    return round(float(np.max(np.abs(fa - fb))), 3)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--flights", type=int, default=10)
    ap.add_argument("--seed", type=int, default=7,
                    help="development seed (the test set uses 2026)")
    ap.add_argument("--out", default=str(ROOT / "results_synthetic_fidelity.json"))
    args = ap.parse_args()

    ref = {"baseline (calibration)": pd.read_csv(C.BASELINE),
           "held-out baseline (check)": pd.read_csv(C.BASELINE_HELD_OUT)}
    syn = []
    for i in range(args.flights):
        rows, _ = synth.make_flight("Clean", 0, args.seed * 1000 + i)
        syn.append(pd.DataFrame(rows))
    profiles = {k: profile(v) for k, v in ref.items()}
    sp = [profile(s) for s in syn]
    profiles["synthetic (median of flights)"] = {
        k: (float(np.median([p[k] for p in sp])) if not isinstance(sp[0][k], list)
            else np.median([p[k] for p in sp], axis=0).round(3).tolist())
        for k in sp[0]}
    pooled = pd.concat(syn)
    dist = {}
    for name, d in ref.items():
        for et in ("inter", "intra"):
            for c in COLS:
                a = pooled.loc[pooled["Exchange_Type"] == et, c].astype(float).to_numpy()
                b = d.loc[d["Exchange_Type"] == et, c].astype(float).to_numpy()
                dist.setdefault(name, {})[f"{et}.{c}"] = ks(a, b)
    # the two recordings against each other: how far apart two REAL flights are
    a, b = ref.values()
    dist["recording vs recording"] = {
        f"{et}.{c}": ks(a.loc[a["Exchange_Type"] == et, c].astype(float).to_numpy(),
                        b.loc[b["Exchange_Type"] == et, c].astype(float).to_numpy())
        for et in ("inter", "intra") for c in COLS}
    res = {"what": "clean synthetic flights vs the clean recordings",
           "synthetic_flights": args.flights, "seed": args.seed,
           "profiles": profiles, "ks_statistic": dist}
    Path(args.out).write_text(json.dumps(res, indent=2))

    keys = list(profiles["synthetic (median of flights)"])
    print(f"{'':34}" + "".join(f"{k[:24]:>26}" for k in profiles))
    for k in keys:
        print(f"{k:34}" + "".join(f"{str(profiles[p].get(k)):>26}" for p in profiles))
    print("\nKS statistic D (synthetic vs recording; last column = the two recordings)")
    names = list(dist)
    for k in dist[names[0]]:
        print(f"{k:34}" + "".join(f"{dist[n][k]:>12}" for n in names))
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
