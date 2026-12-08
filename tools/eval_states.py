"""
tools/eval_states.py
====================
How well the automatic trust states work: TRUSTWORTHY / MONITOR / MALICIOUS
with the SPRT and the 15 s override window (trust_state.py), with no
operator clicking -- every number here is the fully automatic path.

Two tests, nothing selected on either:

  A. Recorded sessions, attack type held out. For each attack type the
     forest and the SPRT's p0 / p1 are trained WITHOUT that type; the
     One-Class SVM, Isolation Forest and PageRank floors only ever see the
     clean baseline flight. The session is replayed through the live
     pipeline, the verdicts drive the state machine on session time.
     Plus the held-out clean flight (all types trained): every isolation
     there is a false one.
  B. Injection on the held-out clean flight (inject.py, the recorded
     strength, --seeds runs per attack, random target and onset). The
     models are trained on the recorded sessions only. This is the hard
     case: the rules rarely fire here.

Compared with the baseline policy "isolate on a rule alert or on a forest
alert in 3 of the last 4 windows" (the alert validated in PR 3).

Per run: attacked drone isolated?, delay from onset to isolation (15 s
window included), named type, honest drones isolated (false isolations),
honest drones that entered MONITOR. Per drone, the worst state it reached
after the onset gives a 2 x 3 table (truth x state), and Fecak's own
two-state Trust_Label (a cut at Trust_Score 0.5) is tabulated next to it.

Writes results_states.json.

Usage
-----
  python tools/eval_states.py               # A and B, 8 injected runs each
  python tools/eval_states.py --seeds 3     # quicker
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config as C              # noqa: E402
import inject as I              # noqa: E402
import ml as M                  # noqa: E402
import replay as R              # noqa: E402
import train_ml as T            # noqa: E402
import trust_state as TS        # noqa: E402
from detect import Pipeline     # noqa: E402

RECORDED_STRENGTH = {
    "MITM": {"loss": 0.4, "delay": 1.5},
    "CriticalNode": {"q": 1.0},
    "DataManipulation": {"s": 1.0, "variant": "full"},
    "Sybil": {"ghosts": 8, "answer": 0.0},
}
MIN_REQUESTS = 20
STATE_RANK = {TS.TRUSTWORTHY: 0, TS.MONITOR: 1, TS.MALICIOUS: 2}


def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    if n == 0:
        return [float("nan")] * 2
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(c - h, 3), round(c + h, 3)]


# ---------------------------------------------------------------------
# models
# ---------------------------------------------------------------------
def build_bundle(data, names, train_sessions, args, seed=0) -> dict:
    """Forest on base + the given sessions; unsupervised on base only;
    SPRT p0/p1 from the given sessions with out-of-fold forest calls."""
    attacks = list(C.ATTACK_SESSIONS)
    base = T._pre(data[attacks[0]])
    iso, if_thr, _ = T.fit_iforest(base, names, args.alpha, seed)
    sessions = {a: T._post(data[a]) for a in train_sessions}
    rf, _ = T.fit_rf(base + sum(sessions.values(), []), names, seed)
    b = T._bundle(names, iso, if_thr, rf, args.rf_threshold, 2)
    b["rf_k"], b["rf_n"] = 3, 4                 # the baseline policy's alert
    b.update(T.fit_unsupervised(base, names, args.alpha))
    b["sprt"] = TS.fit_sprt(b, sessions, T.rf_oof_flags(base, sessions, names, args)).to_dict()
    return b


# ---------------------------------------------------------------------
# one replay through pipeline + both policies
# ---------------------------------------------------------------------
def run_stream(stream, bundle, attacked: set[str], onset: int) -> dict:
    pipe = Pipeline()
    pipe.windower = M.SubjectWindower()
    pipe.scorer = M.MLScorer(bundle=bundle)
    states = TS.TrustStates(TS.SPRT.from_dict(bundle["sprt"]))
    base_iso: dict[str, tuple[float, str]] = {}      # baseline policy
    worst: dict[str, str] = {}
    fecak = defaultdict(lambda: [0, 0])               # drone -> [rows, MALICIOUS rows]
    seen = set()

    def feed(v, now):
        out = states.on_verdict(v, now)
        if v.get("track") in ("A", "B-RF") and v["drone"] not in base_iso:
            base_iso[v["drone"]] = (now + TS.DECISION_S,
                                    v.get("attack_type") or "?")
        return out

    for _k, msg, _o in stream:
        now = msg["t_session"]
        if now >= onset and msg["role"] == "target":
            seen.add(msg["contacted"])
            f = fecak[msg["contacted"]]
            f[0] += 1
            f[1] += int(msg["_gt"].get("trust_label_csv") == "MALICIOUS")
        v = pipe.handle(msg)
        if v:
            feed(v, now)
        for mv in pipe.drain_ml():
            feed(mv, now)
        states.tick(now)
        for d, st in states.snapshot().items():
            if now >= onset and STATE_RANK[st] > STATE_RANK.get(worst.get(d), -1):
                worst[d] = st
    pipe.finish()
    end = max(onset, max((v["at"] for v in states.log), default=onset))
    for mv in pipe.drain_ml():
        feed(mv, end)
    states.tick(end + TS.DECISION_S)

    iso = {}
    for a in states.log:
        if a["action"] == "ISOLATED" and a["drone"] not in iso:
            iso[a["drone"]] = (a["at"], states.drones[a["drone"]].attack_type,
                               states.drones[a["drone"]].type_source)
    monitored = {a["drone"] for a in states.log
                 if a["action"] == "MONITOR" and a["at"] >= onset}
    # only drones that were asked after the onset are "in" the run
    drones = seen | attacked
    out = {"attacked": sorted(attacked), "onset": onset}
    for name, isol in (("states", {d: (t, ty) for d, (t, ty, _s) in iso.items()}),
                       ("baseline", base_iso)):
        hits = [d for d in attacked if d in isol and isol[d][0] >= onset]
        out[name] = {
            "detected": bool(hits),
            "delay_s": (min(isol[d][0] for d in hits) - onset) if hits else None,
            "types": sorted({str(isol[d][1]) for d in hits}),
            "false_isolations": sorted(d for d in isol
                                       if d not in attacked and isol[d][0] >= onset
                                       and d in drones)}
    out["states"]["type_sources"] = sorted({str(iso[d][2]) for d in attacked if d in iso})
    out["states"]["honest_monitored"] = sorted(d for d in monitored
                                               if d not in attacked and d in drones)
    out["table"] = {"attacked": defaultdict(int), "honest": defaultdict(int)}
    out["fecak"] = {"attacked": defaultdict(int), "honest": defaultdict(int)}
    for d in drones:
        truth = "attacked" if d in attacked else "honest"
        out["table"][truth][worst.get(d, TS.TRUSTWORTHY)] += 1
        n, mal = fecak.get(d, (0, 0))
        out["fecak"][truth]["MALICIOUS" if n and mal / n > 0.5 else "TRUSTED"] += 1
    return out


def aggregate(runs: list[dict]) -> dict:
    agg = {}
    for pol in ("states", "baseline"):
        det = sum(r[pol]["detected"] for r in runs)
        delays = [r[pol]["delay_s"] for r in runs if r[pol]["delay_s"] is not None]
        fa = [len(r[pol]["false_isolations"]) for r in runs]
        agg[pol] = {"runs": len(runs), "detected": det,
                    "detection_rate": round(det / len(runs), 3) if runs else None,
                    "detection_ci95_wilson": wilson(det, len(runs)),
                    "median_delay_s": sorted(delays)[len(delays) // 2] if delays else None,
                    "false_isolations_total": sum(fa),
                    "false_isolations_per_run": round(sum(fa) / len(runs), 2) if runs else None}
    agg["states"]["honest_monitored_per_run"] = round(
        sum(len(r["states"]["honest_monitored"]) for r in runs) / max(len(runs), 1), 2)
    tab = {"attacked": defaultdict(int), "honest": defaultdict(int)}
    fec = {"attacked": defaultdict(int), "honest": defaultdict(int)}
    for r in runs:
        for t in ("attacked", "honest"):
            for k, v in r["table"][t].items():
                tab[t][k] += v
            for k, v in r["fecak"][t].items():
                fec[t][k] += v
    agg["worst_state_after_onset"] = {t: {s: tab[t].get(s, 0) for s in TS.STATES} for t in tab}
    agg["fecak_trust_label"] = {t: {s: fec[t].get(s, 0) for s in ("TRUSTED", "MALICIOUS")}
                                for t in fec}
    return agg


def _clean(o):
    if isinstance(o, dict):
        return {k: _clean(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_clean(v) for v in o]
    if isinstance(o, set):
        return sorted(o)
    return o


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--seeds", type=int, default=8)
    ap.add_argument("--out", default="results_states.json")
    a = ap.parse_args()
    args = SimpleNamespace(alpha=0.01, rf_threshold=0.5, folds=5)
    t0 = time.monotonic()
    data = T.load_all()
    names = sorted(next(iter(data.values()))[0][0].features)
    attacks = list(C.ATTACK_SESSIONS)
    res = {"policy": {"alpha": TS.ALPHA, "beta": TS.BETA,
                      "max_windows": TS.MAX_WINDOWS, "decision_s": TS.DECISION_S,
                      "baseline": "isolate on a rule alert or a forest alert in "
                                  "3 of the last 4 windows, after the same 15 s"},
           "recorded_type_held_out": {}, "injected_heldout_flight": {}}

    # ---- A. recorded sessions, attack type held out ---------------------
    print("\n  A. recorded sessions, attack type held out (states / baseline)")
    for atk in attacks:
        cls = M.session_class(atk)
        others = [b for b in attacks if M.session_class(b) != cls]
        bundle = build_bundle(data, names, others, args)
        onset = R.summarise(atk)["onset_second"]
        victim = R.summarise(atk)["victim"]
        if cls == "Sybil":
            attacked = {w.subject for w, l in data[atk] if l}
        else:
            attacked = {victim}
        r = run_stream(R.replay_with_onset(atk), bundle, attacked, onset)
        r["sprt"] = bundle["sprt"]
        res["recorded_type_held_out"][atk] = r
        print(f"    {atk:<18} states: {'caught' if r['states']['detected'] else 'missed':<6} "
              f"delay {r['states']['delay_s']}s types {r['states']['types']} "
              f"FI {len(r['states']['false_isolations'])} monitored "
              f"{len(r['states']['honest_monitored'])} | baseline: "
              f"{'caught' if r['baseline']['detected'] else 'missed':<6} "
              f"FI {len(r['baseline']['false_isolations'])}")
    full = build_bundle(data, names, attacks, args)
    rows_h = I.load_flight(C.BASELINE_HELD_OUT)
    r = run_stream(I.stream(rows_h, 0), full, set(), 0)
    res["recorded_type_held_out"]["_heldout_clean"] = r
    print(f"    {'held-out clean':<18} states FI {len(r['states']['false_isolations'])} "
          f"monitored {len(r['states']['honest_monitored'])} | baseline FI "
          f"{len(r['baseline']['false_isolations'])}")
    res["recorded_summary"] = aggregate(
        [v for k, v in res["recorded_type_held_out"].items() if k != "_heldout_clean"])

    # ---- B. injection on the held-out flight ----------------------------
    print(f"\n  B. injected into the held-out flight, recorded strength, {a.seeds} runs each")
    all_runs = []
    for atk, params in RECORDED_STRENGTH.items():
        runs = []
        for s in range(a.seeds):
            rng = random.Random(s)
            end = max(x["_t"] for x in rows_h)
            onset = int(end * rng.uniform(0.20, 0.35))
            counts = defaultdict(int)
            for x in rows_h:
                if x["_t"] >= onset:
                    counts[x[C.C_RES]] += 1
            target = rng.choice(sorted(d for d, n in counts.items() if n >= MIN_REQUESTS))
            inj = I.inject(rows_h, atk, target, onset, rng, **params)
            attacked = ({f"Ghost{i + 1}" for i in range(params["ghosts"])}
                        if atk == "Sybil" else {target})
            runs.append(run_stream(I.stream(inj, onset), full, attacked, onset))
        ag = aggregate(runs)
        res["injected_heldout_flight"][atk] = {"params": params, "summary": ag,
                                               "runs": runs}
        all_runs += runs
        print(f"    {atk:<18} states {ag['states']['detected']}/{len(runs)} "
              f"FI/run {ag['states']['false_isolations_per_run']} "
              f"monitored/run {ag['states']['honest_monitored_per_run']} | "
              f"baseline {ag['baseline']['detected']}/{len(runs)} "
              f"FI/run {ag['baseline']['false_isolations_per_run']}")
    res["injected_summary"] = aggregate(all_runs)
    s = res["injected_summary"]
    print(f"\n    all injected runs: states {s['states']['detection_rate']} "
          f"{s['states']['detection_ci95_wilson']} FI/run "
          f"{s['states']['false_isolations_per_run']} | baseline "
          f"{s['baseline']['detection_rate']} {s['baseline']['detection_ci95_wilson']} "
          f"FI/run {s['baseline']['false_isolations_per_run']}")
    res["seconds"] = round(time.monotonic() - t0, 1)
    Path(a.out).write_text(json.dumps(_clean(res), indent=2, default=str))
    print(f"  saved {a.out} ({res['seconds']} s)")


if __name__ == "__main__":
    main()
