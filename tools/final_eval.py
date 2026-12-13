"""One-shot final test: fit every model once on S26 (per feature set), exactly
as in eval_all.py, and evaluate on ONE untouched synthetic test cache (seed 2028).
No tuning. Offline harness, container, not AWS.
Usage: python tools/final_eval.py --s26 CACHE --test CACHE --name s28 --out DIR"""
import argparse, json, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tools"))
import model_select as S        # noqa: E402
import train_mlfirst as T       # noqa: E402
import recorded_eval as RE      # noqa: E402
import provenance as PV         # noqa: E402
ap = argparse.ArgumentParser()
for k in ("--s26", "--test", "--name", "--out"): ap.add_argument(k, required=True)
ap.add_argument("--features", nargs="+", default=["all", "behaviour"])
a = ap.parse_args()
out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
s26a = [r for r in T.load_cache(a.s26) if T.scenario(r) in T.TRAIN_SCENARIOS]
testa = [r for r in T.load_cache(a.test) if T.scenario(r) in T.TRAIN_SCENARIOS]
print("train flights", len(s26a), "test flights", len(testa), flush=True)
prov = PV.provenance()
for fs in a.features:
    sub = RE.subset if fs == "behaviour" else (lambda x: x)
    s26, test = sub(s26a), sub(testa)
    res = {"what": f"ML-first final test on {a.name}, features {fs}, bundles fitted once on S26, "
                   "open set off, no tuning; offline harness, container, not AWS",
           "features": fs, "test_flights": len(test), "models": {}, "provenance": prov}
    for m in T.MODELS:
        t0 = time.monotonic()
        b = T.fit_bundle(s26, m, seed=0)
        ev = S.evaluate(b, test)
        res["models"][m] = {**S.strip(ev), "window_eval": RE.window_confusion(test, ev["_reads"]),
                            "bundle": b.info}
        on = ev["online"]
        print(fs, m, {x: f"{y['detected']}/{y['attacked']}" for x, y in on["detection_rate"].items()},
              "FI on", on["false_isolations_total"], "off", ev["offline"]["false_isolations_total"],
              "winF1", res["models"][m]["window_eval"]["macro_f1"],
              f"{time.monotonic() - t0:.0f}s", flush=True)
        (out / f"results_{a.name}_{fs}.json").write_text(json.dumps(res, indent=1, default=str))
