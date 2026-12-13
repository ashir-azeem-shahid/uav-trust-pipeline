import json, sys
import os
_S = os.path.dirname(os.path.abspath(__file__)); _ROOT = os.path.abspath(os.path.join(_S, "..", "..", ".."))
sys.path[:0] = [_S, _ROOT, os.path.join(_ROOT, "tools")]
import pandas as pd
import mlfirst_live_eval as LE, model_select as MS, train_mlfirst as T
DEC = os.environ["UAV_DECISIONS"]   # extracted decisions_20261213 tar (dec_20261213/), see ../PROVENANCE.md
G = os.environ.get("UAV_G6_WORK", "g6_work")
RES = os.environ.get("UAV_FIG_RES", os.path.join(_ROOT, "results_mlfirst_aws"))
sets = {"s28": ("live-s28", "cache_live_s28.pkl"), "rec": ("live-rec", "cache_rec.pkl"),
        "recfault": ("live-recfault", "cache_recfault.pkl")}
allok = True; out = {}
for ds, (name, cache) in sets.items():
    recs = T.load_cache(f"{G}/{cache}")
    for m in ["rf", "xgb", "svm", "knn", "lr"]:
        live = {}
        for n, rec in enumerate(recs, 1):
            df = pd.read_parquet(f"{DEC}/session={name}-flight-{n}/part-00000.parquet")
            live[rec["name"]] = LE.live_outcomes(df, rec, m)
        mine = json.loads(json.dumps(MS.node_metrics(recs, live), default=float))
        aws = json.load(open(f"{RES}/results_mlfirst_live_{m}_{ds}.json"))["live"]
        ok = mine == aws; allok &= ok
        out[f"{ds}/{m}"] = live
        print(ds, m, "MATCH" if ok else "DIFF", aws["false_isolations_total"],
              {k: v["detected"] for k, v in aws["detection_rate"].items()})
        if not ok:
            for k in aws:
                if mine.get(k) != aws[k]: print("   ", k, str(mine.get(k))[:200], "|", str(aws[k])[:200])
import pickle; pickle.dump(out, open(f"{G}/live_outcomes.pkl", "wb"))
print("ALL MATCH" if allok else "SOME DIFF")
