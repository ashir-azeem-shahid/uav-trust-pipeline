"""Adversarial telemetry injection into the held-out clean testbed recording,
scored by the ML-first bundles (assignment item "adversarial telemetry
injection scenarios"; Ashir 2026-12-13).

Each of the 4 known attacks is injected (inject.py) into the clean recording
20260510_123058_Baseline.csv at 3 strengths (light, medium, full = the
recorded attack's parameters), each repeated over --seeds runs with a random
target (a node asked for data at least 20 times after the onset) and a random
onset (20-35 % of the flight), exactly as tools/inject_test.py picks them.
Every injected flight goes through the live detector code (detect.Pipeline,
rules label only, data contract on) and is scored by every bundle, online
(streaming SPRT) and offline (post-hoc), with model_select.evaluate.

No bundle saw this recording or inject.py output in training (trained on
synth.py sessions, which do not import inject.py). Both generators follow the
testbed's attack descriptions, so "unseen" means another generator, not a new
attack behaviour. The drones do not react to an injected attack (inject.py).

--export DIR also writes the full-strength flight of seed 0 for each attack as
a CSV (produce.py --synthetic DIR streams them in sorted order) and the cache
of exactly those CSVs (DIR/cache_inject_live.pkl) for tools/mlfirst_live_eval.py.

Usage:
  python tools/mlfirst_inject_eval.py --flight bsc-reference/simulation/sessions/20260510_123058_Baseline.csv \\
      --bundles BUN --models rf xgb svm knn lr --seeds 8 --out results_mlfirst_inject.json --export data/inject_live
"""
from __future__ import annotations

import argparse
import json
import pickle
import random
import sys
import time
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import config as C            # noqa: E402
import inject as I            # noqa: E402

MIN_REQUESTS = 20             # as tools/inject_test.py
# light / medium / full; full = the recorded attack (inject.py docstring)
SETTINGS = {
    "CriticalNode": [("light", {"q": 0.5}), ("medium", {"q": 0.75}), ("full", {"q": 1.0})],
    "DataManipulation": [("light", {"s": 0.25, "variant": "full"}),
                         ("medium", {"s": 0.5, "variant": "full"}),
                         ("full", {"s": 1.0, "variant": "full"})],
    "MITM": [("light", {"loss": 0.1, "delay": 1.5}), ("medium", {"loss": 0.2, "delay": 1.5}),
             ("full", {"loss": 0.4, "delay": 1.5})],
    "Sybil": [("light", {"ghosts": 2, "answer": 0.0}), ("medium", {"ghosts": 5, "answer": 0.0}),
              ("full", {"ghosts": 8, "answer": 0.0})],
}


def pick(rows, seed):
    rng = random.Random(seed)
    end = max(r["_t"] for r in rows)
    onset = int(end * rng.uniform(0.20, 0.35))
    counts = {}
    for r in rows:
        if r["_t"] >= onset:
            counts[r[C.C_RES]] = counts.get(r[C.C_RES], 0) + 1
    target = rng.choice(sorted(d for d, n in counts.items() if n >= MIN_REQUESTS))
    return rng, onset, target


def first_attack_t(rows, onset):
    """The recording has seconds without rows, so the first attacked row can
    come after the drawn onset. The stream's onset is that row, as
    replay.replay_files sets it for a CSV, so offline and live runs agree."""
    ts = [r["_t"] for r in rows if isinstance(r.get(C.C_ATK_TGT), str)]
    return min(ts) if ts else onset


def manifest(attack, target, params, onset):
    return {"scenario": attack, "kind": "known", "target": target,
            "ghosts": [f"Ghost{i + 1}" for i in range(params["ghosts"])] if attack == "Sybil" else [],
            "recording": "injected", "onset_s": onset}


def one(job):
    flight, attack, level, params, seed = job
    import train_mlfirst as T
    from rules import load_registry
    rows = I.load_flight(Path(flight))
    rng, onset, target = pick(rows, seed)
    inj = I.inject(rows, attack, target, onset, rng, **params)
    onset = first_attack_t(inj, onset)
    rec = T._record(f"inj-{attack}-{level}-s{seed}", I.stream(inj, onset),
                    manifest(attack, target, params, onset), load_registry(), contract=True)
    rec["inject"] = {"attack": attack, "level": level, "params": params, "seed": seed,
                     "target": target, "onset": onset}
    return rec


def to_csv(rows, path: Path, columns):
    """Rows back to a testbed CSV. The timestamp is rewritten from _t so the
    fabricated rows (inject.py stamps a ghost row with the target's last
    report time) keep their place in the stream."""
    import pandas as pd
    import replay as R
    base = None
    for r in rows:
        try:
            s = R._to_seconds(r[C.C_TIME])
        except Exception:                        # noqa: BLE001
            continue
        if s == s:
            base = s - r["_t"] if base is None else min(base, s - r["_t"])
    out = []
    for r in sorted(rows, key=lambda x: x["_t"]):
        t = int(base + r["_t"]) % 86400
        d = {c: r.get(c) for c in columns}
        d[C.C_TIME] = f"{t // 3600:02d}:{t % 3600 // 60:02d}:{t % 60:02d}"
        out.append(d)
    pd.DataFrame(out, columns=columns).to_csv(path, index=False)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--flight", required=True, help="clean held-out recording")
    ap.add_argument("--bundles", required=True, help="folder with <model>.joblib")
    ap.add_argument("--models", nargs="+", default=["rf", "xgb", "svm", "knn", "lr"])
    ap.add_argument("--seeds", type=int, default=8)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--out", required=True)
    ap.add_argument("--export", default=None, help="write the 4 full-strength seed-0 flights + cache here")
    a = ap.parse_args()
    import mlfirst as MF
    import model_select as S
    import provenance as PV
    t0 = time.monotonic()
    jobs = [(a.flight, atk, lvl, prm, s) for atk, lv in SETTINGS.items()
            for lvl, prm in lv for s in range(a.seeds)]
    with Pool(a.jobs) as pool:
        recs = pool.map(one, jobs, chunksize=1)
    print(f"  {len(recs)} injected flights, {sum(len(r['X']) for r in recs):,} windows "
          f"in {time.monotonic() - t0:.0f}s")
    groups = {}
    for r in recs:
        groups.setdefault((r["inject"]["attack"], r["inject"]["level"]), []).append(r)
    res = {"what": "attacks injected (inject.py) into the held-out clean testbed recording; "
                   "ML-first bundles, offline harness (detect.Pipeline, contract on), online and offline",
           "flight": Path(a.flight).name, "seeds": a.seeds, "settings": SETTINGS,
           "runs": [r["inject"] | {"windows": int(len(r["X"])), "stats": r["stats"],
                                   "rule_labels": {d: list(v) for d, v in r["rule_labels"].items()}}
                    for r in recs],
           "models": {}}
    for m in a.models:
        b = MF.load(str(Path(a.bundles) / f"{m}.joblib"))
        per = {}
        for (atk, lvl), rs in sorted(groups.items()):
            ev = S.evaluate(b, rs)
            per[f"{atk}/{lvl}"] = {mode: {k: ev[mode][k] for k in
                                          ("detection_rate", "delay_s", "false_isolations_total",
                                           "honest_nodes_total", "per_class_ml_type")}
                                   for mode in ("online", "offline")}
            per[f"{atk}/{lvl}"]["window_macro_f1"] = ev["window"]["macro_f1"]
        res["models"][m] = per
        on = sum(v["online"]["false_isolations_total"] for v in per.values())
        print(f"  {m}: " + "  ".join(
            f"{k} {v['online']['detection_rate'].get(k.split('/')[0], {}).get('detected', 0)}/"
            f"{v['online']['detection_rate'].get(k.split('/')[0], {}).get('attacked', 0)}"
            for k, v in per.items()) + f"  | online FI {on}", flush=True)
    res["seconds"] = round(time.monotonic() - t0, 1)
    res["provenance"] = PV.provenance()
    Path(a.out).write_text(json.dumps(res, indent=1, default=str))
    print(f"  -> {a.out}")

    if a.export:
        import pandas as pd
        import train_mlfirst as T
        import replay as R
        from rules import load_registry
        ex = Path(a.export)
        ex.mkdir(parents=True, exist_ok=True)
        cols = list(pd.read_csv(a.flight, nrows=0).columns)
        rows = I.load_flight(Path(a.flight))
        live = []
        for n, atk in enumerate(sorted(SETTINGS), 1):
            lvl, prm = SETTINGS[atk][-1]
            rng, onset, target = pick(rows, 0)
            inj = I.inject(rows, atk, target, onset, rng, **prm)
            onset = first_attack_t(inj, onset)
            p = ex / f"synth_inj_{n}_{atk}.csv"
            to_csv(inj, p, cols)
            rec = T._record(f"inj-live-{atk}", R.replay_files([p]),
                            manifest(atk, target, prm, onset), load_registry(), contract=True)
            live.append(rec)
            print(f"  export {p.name}: target {target}, onset {onset}, record onset {rec['onset']}")
        (ex / "cache_inject_live.pkl").write_bytes(pickle.dumps(live))


if __name__ == "__main__":
    main()
