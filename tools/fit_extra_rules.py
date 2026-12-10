"""
tools/fit_extra_rules.py
========================
Fit the constants of rules_extra.py on TRAINING DATA ONLY and check that no
honest training drone fires (docs/design_rationale.md, section 22).

Training data = the recordings the approved pipeline already trains on:
baseline.csv on its own, and every recorded attack session replayed after
it (replay.replay_with_onset), honest drones only (not the Attack_Target,
not a ghost). The held-out flight and every synthetic flight are NOT read.

Stated fitting rules (fixed before looking at any test result):
  residual references (POS_K, DRIFT_SPEED_K)  honest 99th percentile
  DRIFT_ROTOR_MIN                             honest minimum
  CUSUM limits (POS_H, DRIFT_*_H)             the highest honest peak over the
                                              whole stream, rounded up to the
                                              next 5
  SIL_D, LINK_F                               the highest honest value over the
                                              whole stream, rounded up to the
                                              next 0.05
  LINK_RTT_S                                  the highest honest rolling median,
                                              rounded up to the next 0.1 s
So by construction no honest training drone fires; the test is whether the
rules still catch anything, and stay quiet, on data they never saw.

Usage:  python tools/fit_extra_rules.py [--out results_extra_rules_fit.json]
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config as C          # noqa: E402
import replay as R          # noqa: E402
import rules                # noqa: E402
import rules_extra as X     # noqa: E402


def streams():
    """(name, message iterator, attacked identities) for every training stream."""
    base = R._session_rows(C.BASELINE)[0]
    def only_base():
        seq = 0
        for _, row in base.iterrows():
            for key, msg in R._messages_for_row(row, seq, 0, None):
                yield key, msg
            seq += 2
    yield "baseline", only_base(), set()
    for name in C.ATTACK_SESSIONS:
        _, victim = R._session_rows(C.ATTACK_SESSIONS[name])
        yield name, (m[:2] for m in R.replay_with_onset(name)), {victim}


def is_honest(drone: str, attacked: set) -> bool:
    return drone not in attacked and "ghost" not in drone.lower()


def collect():
    reg = rules.load_registry()
    res = defaultdict(list)
    shares = defaultdict(list)
    for name, it, attacked in streams():
        ex = X.ExtraRules(reg)
        to_n, to_k, fr_n, fr_k = (defaultdict(int) for _ in range(4))
        for _k, msg in it:
            about, role = msg["about"], msg["role"]
            timeout = msg["exchange_type"] == C.TIMEOUT
            dt = msg.get("dt") or {}
            # raw residuals, as ExtraRules computes them
            if role == "target":
                to_n[about] += 1
                to_k[about] += timeout
                if not timeout and is_honest(about, attacked):
                    r = X._num(dt.get("DT_RotorAvgSpeed"))
                    if r is not None:
                        res["rotor"].append(r)
                    prev = ex.kin.get(about)
                    pos = tuple(X._num(dt.get(k)) for k in ("DT_Pos_X", "DT_Pos_Y", "DT_Pos_Z"))
                    sp = X._num(dt.get("DT_Speed_mps"))
                    if prev and sp is not None and None not in pos and msg["t_session"] > prev[0]:
                        res["speed"].append(abs(math.dist(pos, prev[1]) / (msg["t_session"] - prev[0]) - sp))
            elif rules._registered(msg["contacted"], reg):
                fr_n[about] += 1
                fr_k[about] += timeout
                other = msg["contacted"]
                if not timeout and about in ex.own and is_honest(other, attacked):
                    t0, p0, v0 = ex.own[about]
                    px = tuple(X._num(dt.get(k)) for k in ("DT_Pos_X", "DT_Pos_Y", "DT_Pos_Z"))
                    meas = X._num(msg.get("distance_m"))
                    if msg["t_session"] - t0 <= X.POS_MAX_AGE_S and None not in px and meas is not None:
                        me = tuple(p + v * (msg["t_session"] - t0) for p, v in zip(p0, v0))
                        res["position"].append(abs(math.dist(px, me) - meas))
            ex.handle(msg)
        for d in to_n:
            if is_honest(d, attacked) and to_n[d] >= 20:
                shares["to"].append(to_k[d] / to_n[d])
            if is_honest(d, attacked) and fr_n[d] >= 20:
                shares["from"].append(fr_k[d] / fr_n[d])
    return res, shares


def peaks():
    """Highest honest value of each rule's statistic, with the module's constants."""
    reg = rules.load_registry()
    out = defaultdict(float)
    who = {}
    fired = []
    for name, it, attacked in streams():
        ex = X.ExtraRules(reg)
        rtt_peak = {}
        for _k, msg in it:
            r, why, d = ex.handle(msg)
            if r and is_honest(d, attacked):
                fired.append((name, r, d, msg["t_session"]))
            q = ex.rtt.get(msg["about"])
            if q and len(q) >= 3:
                med = sorted(q)[len(q) // 2]
                rtt_peak[msg["about"]] = max(rtt_peak.get(msg["about"], 0), med)
        # an honest PAIR: honest observer, honest subject (an attacker that
        # lies about its own position makes everyone it asks look wrong)
        stats = [("position", d, c.peak) for (o, d), c in ex.pos.items()
                 if is_honest(o, attacked)]
        stats += [("speed", d, c.peak) for d, c in ex.spd.items()]
        stats += [("rotor", d, c.peak) for d, c in ex.rot.items()]
        stats += [("silence", d, v) for (r, d), v in ex.peak.items() if r == "SILENCE"]
        stats += [("link_share", d, v) for (r, d), v in ex.peak.items() if r == "LINK"]
        stats += [("link_rtt", d, v) for d, v in rtt_peak.items()]
        for key, d, v in stats:
            if is_honest(d, attacked) and v > out[key]:
                out[key], who[key] = v, (name, d)
    return dict(out), who, sorted(set(fired))


def up5(x):
    return float(5 * math.ceil((x + 1e-9) / 5))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default=str(ROOT / "results_extra_rules_fit.json"))
    args = ap.parse_args()
    res, shares = collect()
    fit = {
        "POS_K": round(float(np.percentile(res["position"], 99)), 2),
        "DRIFT_SPEED_K": round(float(np.percentile(res["speed"], 99)), 2),
        "DRIFT_ROTOR_MIN": round(float(np.min(res["rotor"])), 1),
    }
    for k, v in fit.items():
        setattr(X, k, v)
    pk, who, _ = peaks()
    fit["POS_H"] = up5(pk.get("position", 0))
    fit["DRIFT_SPEED_H"] = up5(pk.get("speed", 0))
    fit["DRIFT_ROTOR_H"] = up5(pk.get("rotor", 0))
    fit["SIL_D"] = min(1.0, math.ceil((pk.get("silence", 0) + 1e-9) * 20) / 20)
    fit["LINK_F"] = min(1.0, math.ceil((pk.get("link_share", 0) + 1e-9) * 20) / 20)
    fit["LINK_RTT_S"] = math.ceil((pk.get("link_rtt", 0) + 1e-9) * 10) / 10
    for k, v in fit.items():
        setattr(X, k, v)
    pk2, who2, fired = peaks()
    report = {
        "what": "rules_extra.py constants fitted on training data only (baseline.csv + "
                "honest drones of the recorded attack sessions)",
        "fitted": fit,
        "honest_samples": {k: len(v) for k, v in res.items()},
        "honest_quantiles": {k: [round(float(q), 3) for q in np.percentile(v, [50, 95, 99, 100])]
                             for k, v in res.items()},
        "honest_peaks_with_fitted_constants": {k: round(v, 2) for k, v in pk2.items()},
        "highest_honest_peak_from": {k: list(v) for k, v in who2.items()},
        "honest_fired_on_training": fired,
    }
    Path(args.out).write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
