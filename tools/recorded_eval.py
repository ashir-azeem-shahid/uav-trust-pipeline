"""
tools/recorded_eval.py
======================
The ML-first pipeline on the testbed's recorded flights (Fecak 2026 session
CSVs, streamed as produce.py does: clean baseline, then the attack
recording). Each flight goes through detect.Pipeline with the data contract
ON, DQ (stage 1), the 8 rules in label mode, and the 15 s ML windows; then
every model's bundle (trained on S26 synthetic sessions, open set off) makes
the online (SPRT, streaming) and offline (post-hoc) decision with the same
code as tools/model_select.py.

Container run of the offline harness, not a Kafka or AWS run.
Usage: python tools/recorded_eval.py --s26 cache_s26.pkl --out DIR
"""
from __future__ import annotations

import argparse
import json
import pickle
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "tools"))
import mlfirst as F            # noqa: E402
import model_select as S       # noqa: E402
import train_mlfirst as T      # noqa: E402


def subset(recs):
    keep = [i for i, n in enumerate(recs[0]["names"]) if not n.startswith("Trust_")]
    return [{**r, "X": r["X"][:, keep], "names": [r["names"][i] for i in keep]} for r in recs]


def window_confusion(recs, reads) -> dict:
    """Window-level (15 s) classification of every node: 5-class confusion
    matrix over all flights, and per attack the binary detection of that
    flight's windows (attack windows vs normal windows)."""
    import numpy as np
    from sklearn.metrics import confusion_matrix, f1_score
    cls = S.CLASSES
    yt, yp, fl = [], [], []
    for r in recs:
        for l, rd in zip(T.window_labels(r), reads[r["name"]]):
            if l is None:
                continue
            yt.append(l); yp.append(rd["ml_class"]); fl.append(T.scenario(r))
    yt, yp, fl = map(np.array, (yt, yp, fl))
    out = {"classes": cls, "confusion": confusion_matrix(yt, yp, labels=cls).tolist(),
           "macro_f1": round(float(f1_score(yt, yp, labels=cls, average="macro", zero_division=0)), 4),
           "per_class_f1": {c: round(float(f1_score(yt == c, yp == c, zero_division=0)), 4) for c in cls},
           "per_attack": {}}
    for a in T.KNOWN:
        mk = fl == a
        t, p = yt[mk] != "normal", yp[mk] != "normal"
        att = yt[mk] == a
        out["per_attack"][a] = {
            "attack_windows": int(att.sum()), "normal_windows": int((~t).sum()),
            "detect_f1": round(float(f1_score(t, p, zero_division=0)), 4),
            "detect_recall": round(float((p & t).sum() / max(t.sum(), 1)), 4),
            "false_alarm_rate": round(float((p & ~t).sum() / max((~t).sum(), 1)), 4),
            "type_correct_of_attack_windows": round(float((yp[mk][att] == a).mean()), 4) if att.any() else None}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--s26", required=True)
    ap.add_argument("--labels", default=str(ROOT / "labels/recorded.json"))
    ap.add_argument("--models", nargs="+", default=list(T.MODELS))
    ap.add_argument("--out", required=True)
    ap.add_argument("--fault", default=None, help="faults.py fault type, e.g. trust_corrupt")
    ap.add_argument("--rate", type=float, default=0.05)
    ap.add_argument("--gate", choices=["contract+dq", "dq", "none"], default="contract+dq",
                    help="quality gate: contract and DQ quarantine, DQ quarantine only, or neither")
    ap.add_argument("--tag", default="")
    ap.add_argument("--features", choices=["all", "behaviour"], default="all",
                    help="behaviour: drop the 28 Trust_* score statistics; keep communication, "
                         "flight payload and DQ features")
    a = ap.parse_args()
    import provenance as PV
    out_dir = Path(a.out); out_dir.mkdir(parents=True, exist_ok=True)
    labels = json.loads(Path(a.labels).read_text())
    t0 = time.monotonic()
    cache = out_dir / ("cache_recorded_contract.pkl" if not a.fault and a.gate == "contract+dq"
                       else f"cache_recorded_{a.fault}_{a.rate}_{a.gate}.pkl")
    if cache.exists():
        recs = pickle.loads(cache.read_bytes())
    else:
        recs = [T.recorded_record(int(k), labels, contract=a.gate == "contract+dq",
                                  dq_quarantine=a.gate != "none", fault=a.fault, rate=a.rate)
                for k in sorted(labels["flights"], key=int)]
        cache.write_bytes(pickle.dumps(recs))
    res = {"what": "ML-first pipeline on the testbed recordings (contract on, DQ, rules label "
                   "only, ML isolates); bundles trained on S26 synthetic; offline harness, "
                   "container, not AWS",
           "flights": {}, "models": {}}
    for r in recs:
        res["flights"][r["name"]] = {
            "recording": r["manifest"]["recording"], "scenario": r["manifest"]["scenario"],
            "attackers": sorted(T.attacked(r)), "onset_s": r["onset"],
            "windows": int(len(r["X"])), "nodes": len(set(r["subject"])),
            "pipeline_stats": r["stats"],
            "rule_labels": {d: {"rule": x[0], "type": x[1], "t": x[2]}
                            for d, (x) in r["rule_labels"].items()}}
    s26 = [r for r in T.load_cache(a.s26) if T.scenario(r) in T.TRAIN_SCENARIOS]
    if a.features == "behaviour":
        recs, s26 = subset(recs), subset(s26)
    res["features"] = {"set": a.features, "names": recs[0]["names"]}
    res["quality_gate"] = {"gate": a.gate, "fault": a.fault, "rate": a.rate if a.fault else 0, "seed": 7}
    for m in a.models:
        tm = time.monotonic()
        b = T.fit_bundle(s26, m, seed=0)
        ev = S.evaluate(b, recs)
        res["models"][m] = {**S.strip(ev), "bundle": b.info,
                            "constants": {"kappa": b.kappa, "h": None if b.h == float("inf") else b.h,
                                          "l_max": b.l_max, "tau_type": b.tau_type},
                            "nodes_online": {n: {nd: {k: o.get(k) for k in ("attacked", "state", "decided_t", "ml_type", "rule_label", "type")}
                                                 for nd, o in ev["_on"][n].items()
                                                 if o["attacked"] or o["state"] == "MALICIOUS"} for n in ev["_on"]},
                            "nodes_offline": {n: {nd: {k: o.get(k) for k in ("attacked", "state", "decided_t", "ml_type", "rule_label", "type")}
                                                  for nd, o in ev["_off"][n].items()
                                                  if o["attacked"] or o["state"] == "MALICIOUS"} for n in ev["_off"]},
                            "seconds": round(time.monotonic() - tm, 1)}
        res["models"][m]["window_eval"] = window_confusion(recs, ev["_reads"])
        on, off = ev["online"], ev["offline"]
        print(f"  {m}: online det {{{', '.join(f'{k}:{v['detected']}/{v['attacked']}' for k, v in on['detection_rate'].items())}}} "
              f"FI {on['false_isolations_total']}/{on['honest_nodes_total']} | offline det "
              f"{{{', '.join(f'{k}:{v['detected']}/{v['attacked']}' for k, v in off['detection_rate'].items())}}} "
              f"FI {off['false_isolations_total']}", flush=True)
    res["seconds"] = round(time.monotonic() - t0, 1)
    res["provenance"] = PV.provenance()
    (out_dir / f"results_recorded_mlfirst{'' if a.features == 'all' else '_' + a.features}{a.tag}.json").write_text(json.dumps(res, indent=1, default=str))
    print("  saved")


if __name__ == "__main__":
    main()
