"""What the pipeline made of each recorded flight, over time (thesis Fig. 7.1, lower rows).

Reads the archive a live run wrote (sink.py --events --decisions) and the
labels of the recorded flights, and writes, per flight and per 30 s of
flight time from the attack onset, for the attacked node(s) and the trusted
nodes:
  dq      mean data quality score of the records about the node
          (the node as the contacted peer, after the contract and DQ stage)
  state   mean trust state published by respond.py on uav.action
          (Trustworthy 0, Monitor 0.5, Malicious 1), at the end of the bin

Usage: python tools/after_pipeline.py <archive> --runs live-flight --out results_after_pipeline.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

BIN = 30
LEVEL = {"MONITOR": 0.5, "ISOLATE_PENDING": 1.0, "ISOLATED": 1.0,
         "CLEARED": 0.0, "OVERRULED": 0.0, "RELEASED": 0.0}


def flight(archive: Path, name: str, lab: dict) -> dict:
    rec = pd.read_parquet(archive / f"session={name}")
    dec = pd.read_parquet(archive / "_decisions" / f"session={name}")
    onset = lab["onset_s"]
    bad = set(lab["attackers"])
    rec = rec[rec["contacted"].notna()]
    rec = rec.assign(rel=rec["t_session"] - onset, bad=rec["contacted"].isin(bad))
    nodes = sorted(set(rec["contacted"]) | set(rec["requester"].dropna()))
    honest = [n for n in nodes if n not in bad]
    act = dec[(dec["topic"] == "uav.action") & dec["action"].isin(list(LEVEL))]
    act = act.assign(rel=act["t_flight"] - onset).sort_values("rel")
    lo = int(np.floor(rec["rel"].min() / BIN) * BIN)
    hi = int(np.ceil(rec["rel"].max() / BIN) * BIN)
    edges = list(range(lo, hi + 1, BIN))
    out = {"t": [], "dq": {"attacked": [], "trusted": []},
           "state": {"attacked": [], "trusted": []}}
    for a, b in zip(edges[:-1], edges[1:]):
        out["t"].append(a + BIN / 2)
        w = rec[(rec["rel"] >= a) & (rec["rel"] < b)]
        for key, m in (("attacked", w["bad"]), ("trusted", ~w["bad"])):
            v = w.loc[m, "dq_score"].dropna()
            out["dq"][key].append(round(float(v.mean()), 4) if len(v) else None)
        upto = act[act["rel"] < b]
        last = upto.groupby("drone")["action"].last().map(LEVEL).to_dict()
        out["state"]["attacked"].append(float(np.mean([last.get(n, 0.0) for n in bad])))
        out["state"]["trusted"].append(round(float(np.mean([last.get(n, 0.0) for n in honest])), 4))
    isolated = act[act["action"] == "ISOLATED"]
    return {"session": name, "recording": lab["recording"], "attack_type": lab["attack_type"],
            "attackers": sorted(bad), "onset_s": onset, "trusted_nodes": len(honest),
            "isolated_at_s": {d: float(r) for d, r in isolated.groupby("drone")["rel"].min().items()},
            "monitor_honest": sorted(set(act[(act["action"] == "MONITOR") & ~act["drone"].isin(bad)]["drone"])),
            **out}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("archive")
    ap.add_argument("--runs", default="live-flight", help="flight name prefix, e.g. live-flight")
    ap.add_argument("--labels", default=str(ROOT / "labels" / "recorded.json"))
    ap.add_argument("--out", default="results_after_pipeline.json")
    a = ap.parse_args()
    labels = json.loads(Path(a.labels).read_text())["flights"]
    arc = Path(a.archive)
    res = {"what": "per flight and 30 s bin from the onset: mean DQ score and mean trust state "
                   "(Trustworthy 0, Monitor 0.5, Malicious 1) of attacked and trusted nodes, "
                   "from the archive of a live run",
           "archive": str(a.archive), "bin_s": BIN, "flights": {}}
    for f, lab in sorted(labels.items(), key=lambda x: int(x[0])):
        name = f"{a.runs}-{f}"
        if (arc / f"session={name}").exists():
            res["flights"][f] = flight(arc, name, lab)
    Path(a.out).write_text(json.dumps(res, indent=1))
    for f, r in res["flights"].items():
        print(f, r["attack_type"], "isolated", r["isolated_at_s"], "honest in Monitor", len(r["monitor_honest"]))


if __name__ == "__main__":
    main()
