"""RQ3, training: how does ML-first model training scale on replicated data?

Each S26 training session is copied k times (k = 1, 2, 4, 8 ...); a copy is
the same windows under a new session id, as tools/train_scale.py grows the
swarm for the old models. For every model and k, one child process fits the
bundle exactly as the pipeline does (train_mlfirst.fit_bundle) and reports
wall time and peak memory (ru_maxrss of the child). A fit that passes the
--cap is stopped and reported as "capped": that is a scaling limit, not a
failure of the run. Accuracy is measured on the SAME original-size test
sessions for every k (online node macro-F1, false isolations), so a copy can
only show cost, never a fake gain. Offline harness (no Kafka); on EC2 when the
runbook runs it.

Usage: python tools/train_scale_mlfirst.py --train cache_s26.pkl --test cache_live_s28.pkl \
           --factors 1 2 4 8 --models rf xgb svm knn lr --cap 1200 --out results.json
"""
from __future__ import annotations

import argparse
import copy
import json
import multiprocessing as mp
import resource
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))


def replicate(recs, k: int):
    out = []
    for c in range(k):
        for r in recs:
            r2 = copy.copy(r)
            r2["name"] = f"{r['name']}~c{c}" if c else r["name"]
            out.append(r2)
    return out


def _child(train_path, test_path, model, k, q):
    try:
        import model_select as S
        import train_mlfirst as T
        tr = [r for r in T.load_cache(train_path) if T.scenario(r) in T.TRAIN_SCENARIOS]
        te = [r for r in T.load_cache(test_path) if T.scenario(r) in T.TRAIN_SCENARIOS]
        data = replicate(tr, k)
        n_win = int(sum(len(r["X"]) for r in data))
        rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        t0 = time.perf_counter()
        b = T.fit_bundle(data, model, seed=0)
        fit_s = time.perf_counter() - t0
        rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        ev = S.evaluate(b, te)
        q.put({"model": model, "factor": k, "status": "ok", "train_sessions": len(data),
               "train_windows": n_win, "fit_seconds": round(fit_s, 2),
               "peak_rss_mb": round(rss1 / 1024, 1), "rss_before_fit_mb": round(rss0 / 1024, 1),
               "test_online_macro_f1": ev["online"]["per_class_ml_type"]["macro_f1"],
               "test_online_false_isolations": ev["online"]["false_isolations_total"],
               "score_ms_per_window": ev["cost"]["score_ms_per_window"]})
    except Exception as e:                       # noqa: BLE001
        q.put({"model": model, "factor": k, "status": f"error: {type(e).__name__}: {e}"})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", required=True)
    ap.add_argument("--test", required=True, help="original-size test sessions (same for every k)")
    ap.add_argument("--factors", type=int, nargs="+", default=[1, 2, 4, 8])
    ap.add_argument("--models", nargs="+", default=["rf", "xgb", "svm", "knn", "lr"])
    ap.add_argument("--cap", type=float, default=1200, help="seconds per fit + test before stopping it")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    import platform
    import provenance as PV
    ctx = mp.get_context("spawn")
    rows = []
    for m in a.models:
        capped = False
        for k in sorted(a.factors):
            if capped:                       # a larger copy of a capped fit is capped too
                rows.append({"model": m, "factor": k, "status": "skipped (smaller factor capped)"})
                continue
            q = ctx.Queue()
            p = ctx.Process(target=_child, args=(a.train, a.test, m, k, q))
            t0 = time.monotonic()
            p.start()
            p.join(a.cap)
            if p.is_alive():
                p.kill(); p.join()
                capped = True
                r = {"model": m, "factor": k, "status": f"capped at {a.cap:.0f} s"}
            else:
                r = q.get() if not q.empty() else {"model": m, "factor": k, "status": "no result"}
            r["wall_seconds_child"] = round(time.monotonic() - t0, 1)
            rows.append(r)
            print("  ", {x: r.get(x) for x in ("model", "factor", "status", "train_windows",
                                                 "fit_seconds", "peak_rss_mb",
                                                 "test_online_macro_f1")}, flush=True)
            Path(a.out).write_text(json.dumps(
                {"what": "ML-first training time and memory on replicated S26 training data; "
                         "accuracy on the same original-size test sessions; offline harness",
                 "factors": a.factors, "cap_s": a.cap, "machine": platform.node(),
                 "rows": rows, "provenance": PV.provenance()}, indent=1, default=float))


if __name__ == "__main__":
    main()
