"""S27 synthetic test of the ML-first pipeline with the current model set
(train_mlfirst.MODELS), open set off: every model fitted on all of S26,
run once on the S27 sessions of the known scenarios plus Clean and
Interference. Offline harness, container, not AWS.
Usage: python tools/s27_eval.py --s26 cache_s26.pkl --s27 cache_s27.pkl --out FILE"""
import argparse, json, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tools"))
import model_select as S        # noqa: E402
import train_mlfirst as T       # noqa: E402
import recorded_eval as RE      # noqa: E402
ap = argparse.ArgumentParser()
ap.add_argument("--s26", required=True); ap.add_argument("--s27", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--features", choices=["all", "behaviour"], default="all")
a = ap.parse_args()
import provenance as PV
s26 = [r for r in T.load_cache(a.s26) if T.scenario(r) in T.TRAIN_SCENARIOS]
s27 = [r for r in T.load_cache(a.s27) if T.scenario(r) in T.TRAIN_SCENARIOS]
if a.features == "behaviour":
    s26, s27 = RE.subset(s26), RE.subset(s27)
out = {"what": "ML-first S27 test, open set off, offline harness, container, not AWS",
       "features": a.features, "sessions": {"s26": len(s26), "s27": len(s27)}, "test": {}}
for m in T.MODELS:
    t0 = time.monotonic()
    b = T.fit_bundle(s26, m, seed=0)
    ev = S.evaluate(b, s27)
    out["test"][m] = {**S.strip(ev), "window_eval": RE.window_confusion(s27, ev["_reads"]),
                      "bundle": b.info, "seconds": round(time.monotonic() - t0, 1)}
    print(m, {k: f"{v['detected']}/{v['attacked']}" for k, v in ev["online"]["detection_rate"].items()},
          ev["online"]["false_isolations_total"], ev["offline"]["false_isolations_total"], flush=True)
out["provenance"] = PV.provenance()
Path(a.out).write_text(json.dumps(out, indent=1, default=str))
