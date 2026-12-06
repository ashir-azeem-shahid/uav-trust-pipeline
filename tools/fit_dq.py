"""
tools/fit_dq.py
===============
Re-derives the statistics behind the data quality constants in dq.py from
the clean baseline flight (baseline.csv), so every DQ threshold can be
traced to a measurement:

  validity envelopes   p1 / p99 and observed min / max of each field
  completeness         share of rows with each payload field missing,
                       per exchange type (why completeness is conditional)
  timeliness           gaps between consecutive reports of one drone
  consistency          implied speed between consecutive position reports

It prints the table and writes results_dq_fit.json. dq.py's constants are
the envelopes widened to round numbers around the observed range (so a
legitimate extreme never scores as invalid); compare the two side by side.

Usage:  python tools/fit_dq.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config as C  # noqa: E402
import dq  # noqa: E402
import replay as R  # noqa: E402


def main() -> None:
    df, _victim = R._session_rows(C.BASELINE)
    out = {"source": C.BASELINE.name, "rows": int(len(df)), "envelopes": {},
           "completeness_missing_share": {}, "timeliness_gap_s": {},
           "consistency_implied_speed_mps": {}}

    answered = df[df[C.C_EXCHANGE] != C.TIMEOUT]
    print(f"\n  {C.BASELINE.name}: {len(df):,} rows, {len(answered):,} answered\n")
    print(f"  {'field':<24} {'min':>9} {'p1':>9} {'p99':>9} {'max':>9}   dq.py envelope")
    for f, env in dq.ENVELOPE.items():
        x = answered[f].dropna().astype(float).to_numpy()
        st = {"min": float(x.min()), "p1": float(np.percentile(x, 1)),
              "p99": float(np.percentile(x, 99)), "max": float(x.max()),
              "dq_envelope": list(env),
              "inside_envelope_share": float(((x >= env[0]) & (x <= env[1])).mean())}
        out["envelopes"][f] = st
        print(f"  {f:<24} {st['min']:>9.2f} {st['p1']:>9.2f} {st['p99']:>9.2f} "
              f"{st['max']:>9.2f}   {env}  ({st['inside_envelope_share']:.1%} inside)")

    print("\n  share of rows missing each field, by exchange type")
    for ex, g in df.groupby(C.C_EXCHANGE):
        miss = {f: round(float(g[f].isna().mean()), 4) for f in C.DT_COLS}
        out["completeness_missing_share"][str(ex)] = miss
        print(f"  {ex:<8} " + "  ".join(f"{f.replace('DT_', '')} {v:.0%}"
                                       for f, v in miss.items() if v > 0) or "none")

    # timeliness: gaps between consecutive answered reports of one drone
    gaps, speeds = [], []
    for _d, g in answered.sort_values("_t").groupby(C.C_RES):
        t = g["_t"].to_numpy(dtype=float)
        gaps += list(np.diff(t))
        xyz = g[["DT_Pos_X", "DT_Pos_Y", "DT_Pos_Z"]].to_numpy(dtype=float)
        for i in range(1, len(t)):
            dt = t[i] - t[i - 1]
            if dt <= 0 or np.isnan(xyz[i]).any() or np.isnan(xyz[i - 1]).any():
                continue
            speeds.append(float(np.linalg.norm(xyz[i] - xyz[i - 1]) / dt))
    for name, vals, dst in (("gap_s", gaps, "timeliness_gap_s"),
                            ("implied_speed", speeds, "consistency_implied_speed_mps")):
        v = np.array(vals)
        st = {q: float(np.percentile(v, int(q[1:]))) for q in ("p50", "p95", "p99")}
        st["max"] = float(v.max())
        out[dst] = st
        print(f"\n  {name}: " + "  ".join(f"{k} {val:.2f}" for k, val in st.items()))
    print(f"\n  dq.py: GAP_WARN_S {dq.GAP_WARN_S}, GAP_FAIL_S {dq.GAP_FAIL_S}, "
          f"MAX_IMPLIED_SPEED {dq.MAX_IMPLIED_SPEED}, "
          f"SPEED_DISAGREE_TOL {dq.SPEED_DISAGREE_TOL}")
    Path(ROOT / "results_dq_fit.json").write_text(json.dumps(out, indent=2))
    print("\n  -> results_dq_fit.json\n")


if __name__ == "__main__":
    main()
