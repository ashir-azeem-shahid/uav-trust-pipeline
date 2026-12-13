import json, sys, pickle
import os
_S = os.path.dirname(os.path.abspath(__file__)); _ROOT = os.path.abspath(os.path.join(_S, "..", "..", ".."))
sys.path[:0] = [_S, _ROOT, os.path.join(_ROOT, "tools")]
import model_select as MS, train_mlfirst as T, mlfirst as F
B = os.environ["UAV_BUNDLES"]   # extracted bundles_20261213 tar (.../bundles), see ../PROVENANCE.md
G = os.environ.get("UAV_G6_WORK", "g6_work")
RES = os.environ.get("UAV_FIG_RES", os.path.join(_ROOT, "results_mlfirst_aws"))
out = {}; ok = True
for ds, cache in (("rec", "cache_rec.pkl"), ("s28", "cache_live_s28.pkl")):
    recs = T.load_cache(f"{G}/{cache}")
    for m in ["rf", "xgb", "svm", "knn", "lr"]:
        ev = MS.evaluate(F.load(f"{B}/{m}.joblib"), recs)
        aws = json.load(open(f"{RES}/results_mlfirst_live_{m}_{ds}.json"))
        for mine, theirs in (("online", "online_simulated"), ("offline", "offline")):
            a = json.loads(json.dumps(ev[mine], default=float)); same = a == aws[theirs]; ok &= same
            print(ds, m, mine, "MATCH" if same else "DIFF")
        out[f"{ds}/{m}"] = ev["_off"]
pickle.dump(out, open(f"{G}/offline_outcomes.pkl", "wb")); print("ALL MATCH" if ok else "SOME DIFF")
