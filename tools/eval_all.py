"""Fit every model once on S26 (per feature set) and evaluate the same
bundle on S27 synthetic and on recorded-flight caches (clean and the
5 % trust_corrupt quality-gate variants). Offline harness, container,
not AWS. Usage: python tools/eval_all.py --s26 ... --s27 ... --rec-dir DIR --out DIR"""
import argparse, json, pickle, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tools"))
import model_select as S        # noqa: E402
import train_mlfirst as T       # noqa: E402
import recorded_eval as RE      # noqa: E402
ap = argparse.ArgumentParser()
for k in ("--s26", "--s27", "--rec-dir", "--out"): ap.add_argument(k, required=True)
ap.add_argument("--features", nargs="+", default=["all", "behaviour"])
a = ap.parse_args()
import provenance as PV
rd, out = Path(a.rec_dir), Path(a.out); out.mkdir(parents=True, exist_ok=True)
s26a = [r for r in T.load_cache(a.s26) if T.scenario(r) in T.TRAIN_SCENARIOS]
s27a = [r for r in T.load_cache(a.s27) if T.scenario(r) in T.TRAIN_SCENARIOS]
sets = {"recorded_clean_contract_dq": "cache_recorded_contract.pkl",
        "recorded_fault5_contract_dq": "cache_recorded_trust_corrupt_0.05_contract+dq.pkl",
        "recorded_fault5_dq_only": "cache_recorded_trust_corrupt_0.05_dq.pkl",
        "recorded_fault5_no_gate": "cache_recorded_trust_corrupt_0.05_none.pkl"}
recs_all = {k: pickle.loads((rd / f).read_bytes()) for k, f in sets.items()}
prov = PV.provenance()
for fs in a.features:
    sub = RE.subset if fs == "behaviour" else (lambda x: x)
    s26, data = sub(s26a), {"s27": sub(s27a), **{k: sub(v) for k, v in recs_all.items()}}
    res = {k: {"what": f"ML-first, {k}, features {fs}, bundles fitted once on S26, open set off; "
                       "offline harness, container, not AWS", "features": fs, "models": {},
               "provenance": prov} for k in data}
    for k, v in data.items():
        if k != "s27":
            res[k]["pipeline_stats"] = [r["stats"] for r in v]
    for m in T.MODELS:
        t0 = time.monotonic()
        b = T.fit_bundle(s26, m, seed=0)
        for k, recs in data.items():
            ev = S.evaluate(b, recs)
            res[k]["models"][m] = {**S.strip(ev), "window_eval": RE.window_confusion(recs, ev["_reads"]),
                                   "bundle": b.info}
            on = ev["online"]
            print(fs, m, k, {x: f"{y['detected']}/{y['attacked']}" for x, y in on["detection_rate"].items()},
                  "FI on", on["false_isolations_total"], "off", ev["offline"]["false_isolations_total"],
                  "winF1", res[k]["models"][m]["window_eval"]["macro_f1"], flush=True)
        print(f"  {fs} {m} {time.monotonic() - t0:.0f}s", flush=True)
        for k in data:
            (out / f"results_{k}_{fs}.json").write_text(json.dumps(res[k], indent=1, default=str))
