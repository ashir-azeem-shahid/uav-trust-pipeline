"""Fault tolerance of the live ML-first pipeline (RQ3 stability, cloud side).

One recorded flight is streamed at 1x through one model lane while the
runbook kills the detector process (SIGKILL) and restarts it, and later
restarts the broker (docker restart). This script reports, from what was
actually published and archived:

  records   every CSV row must be archived exactly once by the sink:
            lost = expected - archived, duplicated = archived - expected
            (multiset of requester, contacted, timestamp, exchange type)
  windows   the 15 s ML readings the detector should publish (the same
            pipeline run offline on the same file): missing, duplicated
            (published twice after the restart re-read committed offsets)
  decisions isolations on the live lane vs the undisturbed online simulation
            of the same bundle on the same file

Honest limits it does not hide: topics have replication factor 1 (one
broker), the detector commits offsets automatically, and per-drone window and
SPRT state live in process memory, so a restart loses that state.
Usage: python tools/mlfirst_ft_eval.py --archive A --name live-ft --lane knn \
           --csv data/ft/synth_ft.csv --bundle bundles/knn.joblib --attack MITM --out r.json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import config as C              # noqa: E402
import mlfirst as F             # noqa: E402
import model_select as MS       # noqa: E402
import train_mlfirst as T       # noqa: E402
from mlfirst_live_eval import live_outcomes   # noqa: E402


def main() -> None:
    import pandas as pd
    import replay as R
    from rules import load_registry
    ap = argparse.ArgumentParser()
    ap.add_argument("--archive", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--lane", required=True)
    ap.add_argument("--csv", required=True)
    ap.add_argument("--bundle", required=True)
    ap.add_argument("--attack", required=True, help="attack type of the recording (labels file)")
    ap.add_argument("--labels", default="labels/recorded.json")
    ap.add_argument("--chaos", default=None, help="the runbook's chaos log (times of kills/restarts)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    import provenance as PV
    arch = a.archive.rstrip("/")
    sess = f"{a.name}-flight-1"

    # ---- records: every CSV row archived exactly once --------------------
    src = pd.read_csv(a.csv)
    key = lambda r, q, ts, ex: (str(r), str(q), str(ts), str(ex))        # noqa: E731
    exp = Counter(key(r, q, ts, ex) for r, q, ts, ex in
                  zip(src[C.C_REQ], src[C.C_RES], src[C.C_TIME], src[C.C_EXCHANGE]))
    got_df = pd.read_parquet(f"{arch}/session={sess}")
    got = Counter(key(r, q, ts, ex) for r, q, ts, ex in
                  zip(got_df["requester"], got_df["contacted"], got_df["ts_original"],
                      got_df["exchange_type"]))
    lost, dup = exp - got, got - exp

    # ---- reference: the same pipeline offline on the same file ------------
    lab = next(v for v in json.loads(Path(a.labels).read_text())["flights"].values()
               if v["attack_type"] == a.attack and Path(a.csv).name != "x")
    man = {"scenario": a.attack, "kind": "known", "target": lab["attack_target"],
           "ghosts": lab["attackers"] if a.attack == "Sybil" else [], "onset_s": 0,
           "recording": Path(a.csv).name}
    rec = T._record(sess, R.replay_files([a.csv]), man, load_registry(), contract=True)
    rec["name"] = sess
    i_req = rec["names"].index("n_requests")
    exp_w = Counter((s, int(st) + C.WINDOW_SECONDS) for s, st, x in
                    zip(rec["subject"], rec["start"], rec["X"]) if x[i_req] > 0)

    dec = pd.read_parquet(f"{arch}/_decisions/session={sess}/part-00000.parquet")
    sc = dec[(dec["topic"] == f"uav.verdict.{a.lane}") & (dec["verdict"] == "SCORE")]
    got_w = Counter((d, int(t)) for d, t in zip(sc["drone"], sc["t_session"]))
    b = F.load(a.bundle)
    ev = MS.evaluate(b, [rec])
    sim = ev["_on"][sess]
    live = live_outcomes(dec, rec, a.lane)
    bad = T.attacked(rec)

    def iso(o):
        return sorted(n for n, x in o.items() if x["state"] == "MALICIOUS")

    out = {
        "what": "fault tolerance: detector SIGKILL + restart and broker restart during one "
                "recorded flight at 1x, one ML-first lane",
        "session": sess, "lane": a.lane, "recording": Path(a.csv).name,
        "chaos": Path(a.chaos).read_text().splitlines() if a.chaos and Path(a.chaos).exists() else None,
        "records": {"expected": sum(exp.values()), "archived": sum(got.values()),
                    "lost": sum(lost.values()), "duplicated": sum(dup.values())},
        "ml_windows": {"expected": sum(exp_w.values()), "published": sum(got_w.values()),
                       "missing": sum((exp_w - got_w).values()),
                       "published_twice_or_more": sum((got_w - exp_w).values()),
                       "extra_not_in_reference": sum(1 for k in got_w if k not in exp_w)},
        "decisions": {"attacked": sorted(bad),
                      "live_isolated": iso(live), "simulated_isolated": iso(sim),
                      "attackers_isolated_live": sorted(set(iso(live)) & bad),
                      "attackers_isolated_simulated": sorted(set(iso(sim)) & bad),
                      "false_isolations_live": len(set(iso(live)) - bad),
                      "false_isolations_simulated": len(set(iso(sim)) - bad)},
        "known_limits": ["replication factor 1: a broker loss loses unflushed data",
                         "detector auto-commits offsets: a restart can re-read or skip messages",
                         "window and SPRT state are in memory: a restart starts them empty"],
        "provenance": PV.provenance(),
    }
    Path(a.out).write_text(json.dumps(out, indent=1, default=str))
    print(json.dumps({k: out[k] for k in ("records", "ml_windows", "decisions")}, indent=1))


if __name__ == "__main__":
    main()
