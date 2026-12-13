"""
sink.py
=======
The storage tier. Reads verdicts and enriched telemetry off Kafka and
writes them to Parquet, locally or straight to S3.

This is the "storage" clause of the thesis topic, and it is deliberately
small -- about forty lines of real work -- because the contribution is the
detection, not the archive.

WHY PARQUET AND NOT CSV
-----------------------
Parquet is columnar: it stores each column together instead of each row.
Reading one column out of thirty touches only that column's bytes. For an
archive that gets queried by attack type or by drone, that is the
difference between scanning gigabytes and scanning megabytes. It also
compresses far better, because a column holds values of one type.

PARTITIONING
------------
Files are written under session=<name>/ so a query for one attack reads
only that directory. This is the same partition-pruning idea as Kafka
partitioning, applied to storage rather than to streams.

QUARANTINE ZONE (--quarantine)
------------------------------
Records the pipeline quarantined (a data contract break or a data quality
score too low to trust) are also written, with the reason, under
quarantine/session=<name>/ next to the archive. They stay in the main
archive too; the separate zone is where someone looks to find out why data
was rejected, and what can be replayed once the cause is fixed -- the
"quarantine table" pattern of data quality tools. Off by default, so the
approved archive layout is unchanged.

SESSION EVENTS AND RUN CARD (--events)
--------------------------------------
For the end-of-session report (tools/session_report.py). Also writes the
ML alerts, trust-state changes and contract warnings of the run under
_events/session=<name>/, and the run card (code commit, contract and model
versions, settings, pipeline stats, DQ scorecard) as
_runs/session=<name>/run.json. The ML models are loaded only for this
(models/ml.joblib, or --models); the archived rows are the same as without
the flag. The leading underscore keeps both out of a plain read of the
archive root. Off by default. See session_events.py.

--fault/--fault-rate/--fault-seed replay with the benign faults of
faults.py, as produce.py does, so a report can show quarantine at work.
Off by default.

Usage
-----
  python sink.py --local out/                 write Parquet locally
  python sink.py --local out/ --from-replay all --quarantine
  python sink.py --s3 s3://my-bucket/uav/     write to S3
  python sink.py --local out/ --from-replay CriticalNode
                                              no broker; archive a replay
  python sink.py --local out/ --from-replay DataManipulation --contract \
      --quarantine --events --fault trust_corrupt
                                              ... plus what the session
                                              report needs
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import config as C

BATCH = 5000


QUARANTINE = False      # set by --quarantine
CONTRACT = False        # set by --contract: stage 0 runs in the archived pipeline
EVENTS = False          # set by --events: also write _events/ and _runs/ (session report)
MODELS = None           # --models: bundle for --events (default models/ml.joblib)
DECISIONS = False       # --decisions: also archive uav.verdict and uav.action
LANES: list = []        # --lanes rf,et,...: archive uav.verdict.<lane> and uav.action.<lane>
FAULT = None            # --fault: (name, rate, seed) for a replay with benign faults
EXTRA = False           # --extra-rules: also run rules_extra.py (section 22)


def _models_path():
    from ml import MODEL_PATH
    p = Path(MODELS) if MODELS else MODEL_PATH
    return p if p.exists() else None


def _settings(mode: str) -> dict:
    return {"mode": mode,
            "input": (f"Kafka topic {C.TOPIC_TELEMETRY} at {C.BOOTSTRAP}" if mode == "kafka"
                      else f"replay of {C.SESSIONS_DIR}"), "contract_stage": CONTRACT, "quarantine_zone": QUARANTINE,
            "fault": ({"name": FAULT[0], "rate": FAULT[1], "seed": FAULT[2]}
                      if FAULT else None),
            "ml": _models_path() is not None, "extra_rules": EXTRA}


def _recorder(session: str, mode: str):
    """(pipeline, recorder) for --events; (pipeline, None) otherwise."""
    from detect import Pipeline
    if not EVENTS:
        return Pipeline(contract=CONTRACT, extra_rules=EXTRA), None
    from session_events import SessionRecorder
    mp = _models_path()
    pipe = Pipeline(contract=CONTRACT, ml=str(mp) if mp else None, extra_rules=EXTRA)
    return pipe, SessionRecorder(session, mode, mp, _settings(mode))


def _record(rec, pipe, msg: dict, v: dict | None) -> None:
    if rec is None:
        return
    now = msg.get("t_session") or 0
    rec.verdict(v, now)
    for mv in pipe.drain_ml():
        rec.verdict(mv, now)
    rec.tick(now)


def _close(rec, pipe, dest: str, session: str, use_s3: bool) -> list[str]:
    if rec is None:
        return []
    import session_events as SE
    import trust_state as TS
    pipe.finish()
    end = rec.t_max
    for mv in pipe.drain_ml():
        rec.verdict(mv, end)
    rec.tick(end + TS.DECISION_S)        # let a pending isolation apply, as eval_states.py
    return SE.write(dest, session, use_s3, rec.events, rec.manifest(pipe.stats()))


# Columns that can be empty for a whole batch (no verdict in 5,000 rows, as
# in a calm stretch of a live flight). Without a declared type such a batch
# is written with the Parquet "null" type, and the parts of one session can
# then no longer be read together. Declaring the type changes no value.
_STR_COLS = ("verdict", "verdict_track", "verdict_reason", "verdict_attack_type",
             "verdict_stage", "gt_attack_type", "gt_attack_target")
_FLOAT_COLS = ("detection_delay_s", "dq_score")


def _typed(df):
    df = df.copy()
    for c in _STR_COLS:
        if c in df:
            df[c] = df[c].astype("string")
    for c in _FLOAT_COLS:
        if c in df:
            df[c] = df[c].astype("float64")
    return df


def _flush(records: list[dict], dest: str, session: str, part: int,
           use_s3: bool) -> str:
    import pandas as pd

    df = pd.DataFrame(records)
    name = f"part-{part:05d}.parquet"
    if QUARANTINE and "verdict" in df:
        q = _typed(df[df["verdict"] == "QUARANTINE"])
        if len(q):
            qdest = f"{dest.rstrip('/')}/quarantine"
            if use_s3:
                q.to_parquet(f"{qdest}/session={session}/{name}", index=False,
                             compression="snappy")
            else:
                qf = Path(qdest) / f"session={session}"
                qf.mkdir(parents=True, exist_ok=True)
                q.to_parquet(str(qf / name), index=False, compression="snappy")

    df = _typed(df)
    if use_s3:
        # s3fs is picked up by pandas via the s3:// prefix; boto3 credentials
        # come from the environment or the EC2 instance role.
        path = f"{dest.rstrip('/')}/session={session}/{name}"
        df.to_parquet(path, index=False, compression="snappy")
    else:
        folder = Path(dest) / f"session={session}"
        folder.mkdir(parents=True, exist_ok=True)
        path = str(folder / name)
        df.to_parquet(path, index=False, compression="snappy")
    return path


def _flatten(msg: dict, verdict: dict | None, dq_score: float | None) -> dict:
    """One flat row per exchange: telemetry + trust + DQ + verdict."""
    row = {
        "t_session": msg.get("t_session"),
        "ts_original": msg.get("ts_original"),
        "requester": msg.get("requester"),
        "contacted": msg.get("contacted"),
        "swarm": msg.get("swarm"),
        "exchange_type": msg.get("exchange_type"),
        "distance_m": msg.get("distance_m"),
        "dq_score": dq_score,
        "verdict": verdict["verdict"] if verdict else None,
        "verdict_track": verdict["track"] if verdict else None,
        "verdict_reason": verdict["reason"] if verdict else None,
        "verdict_attack_type": verdict.get("attack_type") if verdict else None,
        "verdict_stage": verdict.get("stage") if verdict else None,
        "detection_delay_s": verdict.get("detection_delay_s") if verdict else None,
    }
    for k, v in (msg.get("trust") or {}).items():
        row[k] = v
    for k, v in (msg.get("dt") or {}).items():
        row[k] = v
    # Ground truth is archived for evaluation, clearly prefixed so it can
    # never be mistaken for a feature.
    gt = msg.get("_gt") or {}
    row["gt_attack_type"] = gt.get("attack_type")
    row["gt_attack_target"] = gt.get("attack_target")
    row["gt_malicious"] = gt.get("malicious")
    return row


def from_replay(attack: str, dest: str, use_s3: bool,
                quiet: bool = False) -> dict:
    """Archive one replayed session. Returns the files written and row counts."""
    import replay as R

    pipe, rec = _recorder(attack, "replay")
    buf: list[dict] = []
    part = 0

    written = []
    rows = 0
    verdicts = 0

    stream = R.replay_with_onset(attack)
    if FAULT:
        import faults as F
        stream = (x[:3] for x in F.inject(stream, *FAULT))
    for _k, msg, _o in stream:
        if rec is not None:
            rec.observe(msg)
        v = pipe.handle(msg)
        _record(rec, pipe, msg, v)
        if msg["role"] != "target":
            continue
        dq = pipe.dq_scores[-1] if pipe.dq_scores else None
        buf.append(_flatten(msg, v, dq))
        rows += 1
        verdicts += v is not None
        if len(buf) >= BATCH:
            written.append(_flush(buf, dest, attack, part, use_s3))
            buf, part = [], part + 1

    if buf:
        written.append(_flush(buf, dest, attack, part, use_s3))
    extra = _close(rec, pipe, dest, attack, use_s3)

    result = {"session": attack, "files": written, "rows": rows,
              "verdict_rows": verdicts}
    if extra:
        result["events_files"] = extra
    if quiet:
        return result

    total = sum(os.path.getsize(p) for p in written if not use_s3
                and os.path.exists(p))
    print(f"  {attack}: wrote {len(written)} file(s)"
          + (f", {total/1024:,.0f} KB" if not use_s3 else ""))
    for p in written + extra:
        print(f"    {p}")
    return result


def from_synthetic(folder: str, dest: str, use_s3: bool, name: str = "synth") -> list[dict]:
    """
    No broker: archive the synthetic flights of synth.py exactly as from_kafka
    would (one pipeline, one session=<name>-flight-<n> per flight). For a
    quick offline check and the tests; the thesis numbers come from Kafka.
    """
    import replay as R
    files = sorted(Path(folder).glob("synth_*.csv"))
    out, cur = [], None
    state = {}

    def close():
        if not state:
            return
        if state["buf"]:
            _flush(state["buf"], dest, state["session"], state["part"], use_s3)
        _close(state["rec"], state["pipe"], dest, state["session"], use_s3)
        out.append({"session": state["session"], "rows": state["rows"]})

    for _k, msg, _o in R.replay_files(files):
        if msg["flight"] != cur:
            close()
            cur = msg["flight"]
            session = f"{name}-flight-{cur}"
            pipe, rec = _recorder(session, "synthetic")
            if rec is not None:
                rec.settings["flight"] = cur
            state = {"session": session, "pipe": pipe, "rec": rec, "buf": [], "part": 0, "rows": 0}
        if state["rec"] is not None:
            state["rec"].observe(msg)
        v = state["pipe"].handle(msg)
        _record(state["rec"], state["pipe"], msg, v)
        if msg["role"] != "target":
            continue
        dq = state["pipe"].dq_scores[-1] if state["pipe"].dq_scores else None
        state["buf"].append(_flatten(msg, v, dq))
        state["rows"] += 1
        if len(state["buf"]) >= BATCH:
            _flush(state["buf"], dest, state["session"], state["part"], use_s3)
            state["buf"], state["part"] = [], state["part"] + 1
    close()
    return out


DECISION_COLS = ["topic", "wall", "t_flight", "drone", "t_session", "verdict", "track",
                 "stage", "attack_type", "action", "state", "by", "type_source", "llr",
                 "reason", "ml_type", "path"]


def _decision(topic: str, m: dict, t_flight) -> dict:
    """One published verdict or action, flat. wall = when it arrived here;
    t_flight = the newest flight time this sink had seen on uav.telemetry."""
    return {"topic": topic, "wall": time.time(),
            "t_flight": float(t_flight) if t_flight is not None else None,
            "drone": m.get("drone"),
            "t_session": float(m["t_session"]) if m.get("t_session") is not None else None,
            "verdict": m.get("verdict"), "track": m.get("track"), "stage": m.get("stage"),
            "attack_type": m.get("attack_type"), "action": m.get("action"),
            "state": m.get("state"), "by": m.get("by"), "type_source": m.get("type_source"),
            "llr": (m.get("evidence") or {}).get("llr"), "reason": m.get("reason"),
            # ML-first actions (mlfirst.MLFirstStates): the ML-only type and
            # which test isolated (sprt or cusum); None for every other row
            "ml_type": m.get("ml_type"), "path": m.get("path")}


def _write_decisions(rows: list[dict], dest: str, session: str, use_s3: bool) -> str:
    import pandas as pd
    df = pd.DataFrame(rows, columns=DECISION_COLS)
    path = f"{dest.rstrip('/')}/_decisions/session={session}/part-00000.parquet"
    if not use_s3:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(path, index=False, compression="snappy")
    return path


def from_kafka(dest: str, use_s3: bool, seconds: int = 60, name: str = "live",
               group: str = "uav-sink") -> None:
    from confluent_kafka import Consumer

    consumer = Consumer({
        "bootstrap.servers": C.BOOTSTRAP,
        "group.id": group,
        "auto.offset.reset": "earliest",
        "enable.auto.commit": True,
    })
    # --decisions: the detector's verdicts and the responder's actions are
    # archived as they were published, with the flight clock at arrival, so
    # a live run is scored from what the deployed processes decided
    # (tools/live_eval.py --decisions), not only from this sink's own copy
    # of the pipeline (audit 2026-12-09, decision 1).
    if LANES:
        dec = [C.lane_topic(t, ln) for ln in LANES for t in ("uav.verdict", "uav.action")]
    else:
        dec = ["uav.verdict", "uav.action"]
    topics = [C.TOPIC_TELEMETRY] + (dec if DECISIONS else [])
    consumer.subscribe(topics)
    decided: dict = {}          # flight -> decision rows
    clock: dict = {}            # flight -> latest t_session seen on uav.telemetry

    # one pipeline and one session folder per flight (produce.py tags each
    # recorded flight with a neutral number): session=live-flight-1, ...
    # Without a flight number everything goes to session=live, as before.
    # --name replaces the "live" prefix. With --events each flight also gets
    # its own events and run card, so each flight gets its own report.
    # As in detect.PerFlight, the two most recent flights stay open (Kafka
    # orders within a partition only); an older one is closed and written.
    def session_of(f):
        return name if f is None else f"{name}-flight-{f}"

    class Flight:
        def __init__(self, f):
            self.session = session_of(f)
            self.pipe, self.rec = _recorder(self.session, "kafka")
            if self.rec is not None and f is not None:
                self.rec.settings["flight"] = f
            self.buf: list[dict] = []
            self.part = 0

        def flush(self):
            if self.buf:
                print("   ", _flush(self.buf, dest, self.session, self.part, use_s3))
                self.buf, self.part = [], self.part + 1

        def close(self):
            self.flush()
            for p in _close(self.rec, self.pipe, dest, self.session, use_s3):
                print("   ", p)

    flights: dict = {}
    late = 0                                  # messages of an already closed flight
    deadline = time.time() + seconds
    print(f"  archiving for {seconds}s from {C.TOPIC_TELEMETRY} …")

    try:
        while time.time() < deadline:
            rec = consumer.poll(1.0)
            if rec is None:
                continue
            if rec.error():
                continue
            msg = json.loads(rec.value())
            f = msg.get("flight")
            if rec.topic() != C.TOPIC_TELEMETRY:
                decided.setdefault(f, []).append(_decision(rec.topic(), msg, clock.get(f)))
                continue
            if (f is not None and f not in flights
                    and len([k for k in flights if k is not None]) >= 2
                    and f < min(k for k in flights if k is not None)):
                # a flight older than both open ones: it was already closed and
                # written (or is left over on a topic that was not reset).
                # Opening it again would evict itself at once (KeyError).
                late += 1
                continue
            clock[f] = max(clock.get(f, 0), msg.get("t_session") or 0)
            if f not in flights:
                flights[f] = Flight(f)
                nums = sorted(k for k in flights if k is not None)
                while len(nums) > 2:
                    flights.pop(nums.pop(0)).close()
            fl = flights[f]
            if fl.rec is not None:
                fl.rec.observe(msg)
            v = fl.pipe.handle(msg, rec.partition())
            _record(fl.rec, fl.pipe, msg, v)
            if msg.get("role") != "target":
                continue
            dq = fl.pipe.dq_scores[-1] if fl.pipe.dq_scores else None
            fl.buf.append(_flatten(msg, v, dq))
            if len(fl.buf) >= BATCH:
                fl.flush()
    except KeyboardInterrupt:
        pass
    finally:
        if late:
            print(f"  skipped {late} late message(s) of already closed flights")
        for fl in flights.values():
            fl.close()
        consumer.close()
        for f, rows in decided.items():
            print("   ", _write_decisions(rows, dest, session_of(f), use_s3))


def _stop_on_term() -> None:
    """SIGTERM ends the run like Ctrl+C: every open flight is closed and
    written. A background job does not receive SIGINT, so scripts stop the
    sink with SIGTERM."""
    import signal

    def _raise(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _raise)


def main() -> None:
    _stop_on_term()
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--local", metavar="DIR", help="write Parquet to this folder")
    g.add_argument("--s3", metavar="S3_URI",
                   help="write Parquet to S3, e.g. s3://bucket/uav/")
    ap.add_argument("--from-replay", metavar="ATTACK",
                    help="archive a replayed session instead of reading Kafka")
    ap.add_argument("--from-synthetic", metavar="DIR",
                    help="archive the synthetic flights in DIR (synth.py) without a "
                         "broker, one session <name>-flight-<n> each; --name sets the prefix")
    ap.add_argument("--group", default="uav-sink",
                    help="Kafka consumer group (a second sink, e.g. with --extra-rules, "
                         "reads the same stream in its own group)")
    ap.add_argument("--seconds", type=int, default=60,
                    help="how long to consume in Kafka mode")
    ap.add_argument("--name", default="live",
                    help="Kafka mode: session name in the archive (session=<name>/); "
                         "give each live run its own, e.g. live-$(date +%%Y%%m%%d-%%H%%M)")
    ap.add_argument("--contract", action="store_true",
                    help="run the data contract stage (contract.py) in the archived pipeline")
    ap.add_argument("--quarantine", action="store_true",
                    help="also write quarantined records, with the reason, "
                         "under quarantine/ (the quarantine zone)")
    ap.add_argument("--events", action="store_true",
                    help="also write ML alerts, trust-state changes, contract "
                         "warnings (_events/) and the run card (_runs/) for "
                         "tools/session_report.py")
    ap.add_argument("--lanes", default="",
                    help="comma-separated UAV_LANE names whose verdict and action "
                         "topics --decisions archives (topic column keeps the suffix)")
    ap.add_argument("--decisions", action="store_true",
                    help="Kafka mode: also archive the detector's verdicts and the "
                         "responder's actions (_decisions/), for tools/live_eval.py "
                         "--decisions")
    ap.add_argument("--models", default=None,
                    help="model bundle for --events (default models/ml.joblib)")
    ap.add_argument("--extra-rules", action="store_true",
                    help="also run the weak-attack rules of rules_extra.py "
                         "(design_rationale.md section 22); default: off")
    ap.add_argument("--fault", default=None,
                    help="replay mode: inject this benign fault (faults.py)")
    ap.add_argument("--fault-rate", type=float, default=0.05)
    ap.add_argument("--fault-seed", type=int, default=7)
    args = ap.parse_args()
    global QUARANTINE, CONTRACT, EVENTS, MODELS, FAULT, EXTRA, DECISIONS, LANES
    QUARANTINE, CONTRACT = args.quarantine, args.contract
    EXTRA = args.extra_rules
    EVENTS, MODELS = args.events, args.models
    DECISIONS = args.decisions
    LANES = [x for x in args.lanes.split(",") if x]
    if args.fault:
        import faults as F
        if args.fault not in F.FAULTS:
            ap.error(f"--fault must be one of {sorted(F.FAULTS)}")
        FAULT = (args.fault, args.fault_rate, args.fault_seed)

    dest = args.s3 or args.local
    use_s3 = bool(args.s3)

    if args.from_synthetic:
        for r in from_synthetic(args.from_synthetic, dest, use_s3,
                                name=args.name if args.name != "live" else "synth"):
            print(f"  {r['session']}: {r['rows']:,} rows")
        return
    if args.from_replay:
        sessions = ([args.from_replay] if args.from_replay != "all"
                    else list(C.ATTACK_SESSIONS))
        for s in sessions:
            from_replay(s, dest, use_s3)
    else:
        from_kafka(dest, use_s3, args.seconds, args.name, args.group)


if __name__ == "__main__":
    main()
