"""
detect.py
=========
The consumer. Reads uav.telemetry, runs every stage per message, writes
uav.verdict.

  stage 1  data quality        -> dq.py      QUARANTINE verdicts
  stage 3  rules (Track A)     -> rules.py   one cheap rule per attack type:
                                             SYBIL, SUPPRESSION (Critical Node),
                                             DATA_MANIPULATION, MITM
  stage 4  machine learning    -> ml.py      ANOMALY and ML_COMPROMISED
                                             verdicts (Track B), once per
                                             drone per 15 s window -- ONLY for
                                             drones no rule has flagged

The cascade: rules are cheap and explainable, so they go first. A drone a
rule has already named is not sent to the models (its windows are counted
in ml_gated instead). The models only see what the rules have not caught.
Every alert carries attack_type and the stage that caught it.

Usage
-----
  python detect.py                      # consume from Kafka, rule + DQ
  python detect.py --ml                 # ... plus both ML models
  python detect.py --offline Sybil --ml # replay straight through, no broker
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

import config as C
from dq import DQValidator
from rules import RULE_ATTACK_TYPE, RULE_STRIDE, RuleEngine


class Pipeline:
    """
    One pipeline instance per consumer process.

    State is per-drone and lives only for the drones this consumer is
    assigned -- which is the point of keying by the drone under evaluation.
    """

    def __init__(self, streak: int = None, ml=None,
                 collect_windows: bool = False, contract: bool = False,
                 extra_rules=None, rule_mode: str = "isolate",
                 registry=None, scorer=None, dq_quarantine: bool = True) -> None:
        """
        ml: None/False = rule and DQ only. True = also score with the trained
            models in models/ml.joblib (or pass a path).
        collect_windows: keep every closed ML window (train_ml.py uses this
            to build training data through this exact code path).
        rule_mode: "isolate" (the frozen design: a rule verdict is track A
            and isolates; a caught drone is no longer scored by ML) or
            "label" (ML-first design, mlfirst.py): a rule only emits a
            RULE_LABEL naming the attack type; it never isolates, and every
            drone keeps being scored by ML (no cascade gate).
        registry: the fleet identities (rules.load_registry() by default).
        scorer: an already built window scorer (mlfirst.MLFirstScorer);
            overrides `ml`.
        """
        if rule_mode not in ("isolate", "label"):
            raise ValueError(f"rule_mode must be 'isolate' or 'label', got {rule_mode!r}")
        self.rule_mode = rule_mode
        # ablation switch (tools/recorded_eval.py --fault): False keeps the DQ
        # scores and window features but lets records that fail DQ through
        self.dq_quarantine = dq_quarantine
        self.rule_labels: dict[str, tuple[str, str, int]] = {}
        self.rules = RuleEngine(
            streak if streak is not None else __import__("rules").DEFAULT_STREAK,
            registry)
        # the Critical Node rule's per-drone state: the ML windows and the
        # dashboard read streaks from it
        self.suppression = self.rules.suppression
        # rules_extra.py (--extra-rules): off by default. True = all of
        # rules_extra.ON, or a list of rule names.
        self.extra = None
        if extra_rules:
            import rules_extra as RX
            self.extra = RX.ExtraRules(self.rules.registry,
                                       RX.ON if extra_rules is True else extra_rules)
        self.dq = DQValidator()
        self.verdicts_emitted = 0
        self.messages_seen = 0
        self.quarantined = 0
        self.dq_scores: list[float] = []
        self.last_dq = None          # most recent DQResult, for features.py
        self.already_flagged: set[str] = set()
        # drone -> (verdict, attack_type, t_session) of the rule that caught it
        self.rule_hits: dict[str, tuple[str, str, int]] = {}
        self.ml_gated = 0            # windows not scored: a rule already caught the drone
        self.latencies: list[float] = []
        # ---- Track B state ----
        from ml import MODEL_PATH, MLScorer, SubjectWindower
        self.windower = (SubjectWindower()
                         if (ml or collect_windows or scorer is not None) else None)
        self.scorer = (scorer if scorer is not None else
                       MLScorer(MODEL_PATH if ml is True else ml) if ml else None)
        self.windows: list | None = [] if collect_windows else None
        self.ml_pending: list[dict] = []
        self._held: dict[int, list] = {}   # window start -> closed windows waiting for the graph
        # ---- stage 0 (optional): data contract + feed observability ----
        if contract:
            import contract as K
            import observability as O
            self.contract = K.Contract()
            self.feed = O.FeedMonitor(self.contract)
        else:
            self.contract = self.feed = None
        self.contract_rejected = 0

    def handle(self, msg: dict, partition: int | None = None) -> dict | None:
        """
        Process one message. Returns a verdict dict, or None if nothing to say.

        Reads only the operational fields. msg['_gt'] is ground truth and is
        never consulted here -- tests/test_leakage.py asserts that.

        partition: the Kafka partition the message came from, if any. Only
        the ML windows use it (they keep time per partition).
        """
        t_in = time.perf_counter()
        self.messages_seen += 1

        # ---- stage 0: data contract (optional, --contract) ------------
        # The record must be in the agreed format at all; feed-level
        # findings (freshness, volume, schema) queue as OBS verdicts and
        # come out of drain_ml() with the ML verdicts.
        if self.contract is not None and msg["role"] == "target":
            self.ml_pending.extend(self.feed.observe(msg))
            import contract as K
            errs = K.errors(self.contract.check(msg))
            if errs:
                self.contract_rejected += 1
                self.quarantined += 1
                self.latencies.append((time.perf_counter() - t_in) * 1000)
                return {
                    "drone": msg["contacted"],
                    "t_session": msg["t_session"],
                    "verdict": "QUARANTINE",
                    "track": "CONTRACT",
                    "reason": "; ".join(f"{c}: {d}" for c, _s, d in errs),
                    "dq_score": 0.0,
                }

        # ---- stage 1: DQ validation -------------------------------
        # Scored once per exchange, on the 'target' copy -- the initiator
        # copy carries the same payload and would double-count.
        dq_res = None
        if msg["role"] == "target":
            dq_res = self.dq.evaluate(msg)
            self.last_dq = dq_res
            self.dq_scores.append(dq_res.score)
            if dq_res.quarantine and self.dq_quarantine:
                self.quarantined += 1
                self._ml(msg, dq_res, partition)
                self.latencies.append((time.perf_counter() - t_in) * 1000)
                return {
                    "drone": msg["contacted"],
                    "t_session": msg["t_session"],
                    "verdict": "QUARANTINE",
                    "track": "DQ",
                    "reason": "; ".join(dq_res.failed_rules),
                    "dq_score": round(dq_res.score, 4),
                }

        # ---- stage 2: trust ingest --------------------------------
        # trust = trust.validate(msg["trust"])

        # ---- stage 3: rules (Track A) ------------------------------
        fired, reason = self.rules.handle(msg)
        drone = msg["about"]
        if self.extra is not None:
            x_fired, x_reason, x_drone = self.extra.handle(msg)
            if not fired and x_fired and x_drone not in self.already_flagged:
                fired, reason, drone = x_fired, x_reason, x_drone

        # ---- stage 4: ML (Track B) -------------------------------
        # Adds this message to its drone's 15 s window. When the stream
        # clock passes a window's end, the window is scored by both models;
        # any resulting verdicts wait in ml_pending for drain_ml().
        self._ml(msg, dq_res, partition)

        self.latencies.append((time.perf_counter() - t_in) * 1000)

        if fired and self.rule_mode == "label":
            # ML-first: the rule names the attack type once per drone and
            # does nothing else. The ML decision (mlfirst.MLFirstStates)
            # uses the label as the type if it isolates the drone.
            if drone in self.rule_labels:
                return None
            from rules_extra import EXTRA_ATTACK_TYPE, EXTRA_STRIDE
            atype = RULE_ATTACK_TYPE.get(fired) or EXTRA_ATTACK_TYPE[fired]
            stride = RULE_STRIDE.get(fired) or EXTRA_STRIDE[fired]
            self.rule_labels[drone] = (fired, atype, msg["t_session"])
            self.verdicts_emitted += 1
            return {
                "drone": drone,
                "t_session": msg["t_session"],
                "verdict": "RULE_LABEL",
                "track": "A-LABEL",
                "rule": fired,
                "attack_type": atype,
                "threat_category": stride[0],
                "stage": "rule",
                "reason": reason,
            }

        if fired and drone not in self.already_flagged:
            from rules_extra import EXTRA_ATTACK_TYPE, EXTRA_STRIDE
            atype = RULE_ATTACK_TYPE.get(fired) or EXTRA_ATTACK_TYPE[fired]
            stride = RULE_STRIDE.get(fired) or EXTRA_STRIDE[fired]
            self.already_flagged.add(drone)
            self.rule_hits[drone] = (fired, atype, msg["t_session"])
            self.verdicts_emitted += 1
            return {
                "drone": drone,
                "t_session": msg["t_session"],
                "verdict": fired,
                "track": "A",
                "attack_type": atype,
                "threat_category": stride[0],
                "stage": "rule",
                "reason": reason,
                "onset": msg.get("onset"),
                "detection_delay_s": (msg["t_session"] - msg["onset"])
                                     if msg.get("onset") is not None else None,
            }
        return None

    def _ml(self, msg: dict, dq_res, partition=None) -> None:
        if self.windower is None:
            return
        closed = self.windower.observe(
            msg, dq_res, self.suppression.drones.get(msg["about"]), partition)
        self._take(closed)

    def _take(self, closed: list, final: bool = False) -> None:
        """
        Score closed windows. The cascade gate is applied when a window
        closes: a drone a rule already caught is not scored.

        The communication graph (graph.py) needs every drone's window of the
        same 15 s, so the windows wait until every partition this consumer
        reads has closed that window, and are then scored together. Kafka
        closes windows per partition (ml.SubjectWindower), so without this
        wait the graph of the live detector was built from one partition's
        drones only, while training and the offline path use the whole
        swarm (audit 2026-12-09: the graph flag differed on 144 of 2,458
        windows). With several detector processes each still sees only its
        own partitions; that limit is stated in the thesis.
        """
        if closed and self.windows is not None:
            self.windows.extend(closed)
        if self.scorer is None:
            return
        todo = [w for w in closed if w.subject not in self.already_flagged]
        self.ml_gated += len(closed) - len(todo)
        if getattr(self.scorer, "graph", None) is None:
            if todo:
                self.ml_pending.extend(self.scorer.verdicts(todo))
            return
        for w in todo:
            self._held.setdefault(w.start, []).append(w)
        ready = sorted(self._held) if final else [
            s for s in sorted(self._held) if self._all_closed(s)]
        for s in ready:
            self.ml_pending.extend(self.scorer.verdicts(self._held.pop(s)))

    def _all_closed(self, start: int) -> bool:
        """Has every partition seen so far closed the window that starts at
        `start`? A partition that has gone quiet for 3 windows past it does
        not hold the others back."""
        from ml import WINDOW
        wd = self.windower
        bucket = start // WINDOW
        newest = max(wd.clock.values(), default=0)
        for p, below in wd.closed_below.items():
            if below <= bucket and wd.clock.get(p, 0) > newest - 3 * WINDOW:
                return False
        return True

    def drain_ml(self) -> list[dict]:
        """ML verdicts produced since the last call (Track B)."""
        out, self.ml_pending = self.ml_pending, []
        return out

    def finish(self) -> None:
        """End of stream: close and score the windows still open."""
        if self.windower is not None:
            self._take(self.windower.flush(), final=True)

    def stats(self) -> dict:
        lat = sorted(self.latencies)
        def pct(p):
            return lat[int(len(lat) * p)] if lat else float("nan")
        return {
            "messages": self.messages_seen,
            "verdicts": self.verdicts_emitted,
            "quarantined": self.quarantined,
            "ml_windows_gated": self.ml_gated,
            "dq_mean": (sum(self.dq_scores) / len(self.dq_scores))
                       if self.dq_scores else float("nan"),
            "per_msg_ms_p50": pct(0.50),
            "per_msg_ms_p95": pct(0.95),
            "per_msg_ms_p99": pct(0.99),
        }


class PerFlight:
    """
    One Pipeline per flight (mission) number.

    produce.py sends every recorded flight in turn, each message tagged with
    a neutral 'flight' number (replay.replay_all). A new flight is a new
    mission, so it gets a fresh pipeline -- the same as the dashboard's "All
    flights" replay. The number says which mission a message belongs to,
    never what happens in it. Messages without a flight number (one
    recording sent on its own, the earlier behaviour) all share one
    pipeline, exactly as before.

    Kafka keeps order within a partition only, so the last messages of one
    flight can arrive after the first of the next: the two most recent
    flights stay open, an older one is finished and dropped.
    """

    def __init__(self, make, keep: int = 2) -> None:
        self.make, self.keep = make, keep
        self.pipes: dict = {}
        self.done: list = []          # finished pipelines, for the final stats
        self.late = 0                 # messages of flights already finished

    def get(self, flight) -> tuple["Pipeline", list["Pipeline"]]:
        """The flight's pipeline, and any older ones closed to make room."""
        closed = []
        nums = [k for k in self.pipes if k is not None]
        if (flight is not None and flight not in self.pipes
                and len(nums) >= self.keep and flight < min(nums)):
            # older than every open flight: already finished (or left over on a
            # topic that was not reset). Reopening it would evict it at once.
            self.late += 1
            return None, []
        if flight not in self.pipes:
            self.pipes[flight] = self.make()
            self.pipes[flight].flight = flight
            nums = sorted(k for k in self.pipes if k is not None)
            while len(nums) > self.keep:
                old = self.pipes.pop(nums.pop(0))
                old.finish()
                closed.append(old)
                self.done.append(old)
        return self.pipes[flight], closed

    def all(self) -> list["Pipeline"]:
        return self.done + list(self.pipes.values())


# ---------------------------------------------------------------------
# offline mode -- no broker, straight from the replay
# ---------------------------------------------------------------------
def run_offline(attack: str, use_ml: bool = False, use_contract: bool = False,
                extra_rules: bool = False) -> None:
    import replay as R

    pipe = Pipeline(ml=use_ml, contract=use_contract, extra_rules=extra_rules)
    victim = attack_type = None

    def show(v):
        if v["verdict"] in ("QUARANTINE", "SCORE"):
            return
        if v.get("track") == "OBS":
            print(f"  [FEED] {v['verdict']} ({v['severity']}) at t={v['t_session']}s: "
                  f"{v['reason']}")
            return
        # Sybil's malicious identities are the fabricated Ghost drones
        bad = ("ghost" in v["drone"].lower()
               if (attack_type or "").lower() == "sybil" else v["drone"] == victim)
        mark = "CORRECT" if bad else "FALSE POSITIVE"
        print(f"  [{mark}] {v['verdict']:<17} {v['drone']} as "
              f"{v.get('attack_type') or '?'} ({v.get('stage', 'ml')}) at "
              f"t={v['t_session']}s  delay={v['detection_delay_s']}s")
        print(f"           {v['reason']}")

    for _key, msg, _onset in R.replay_with_onset(attack):
        if msg["_gt"]["attack_target"]:
            victim = msg["_gt"]["attack_target"]
            attack_type = msg["_gt"]["attack_type"]
        v = pipe.handle(msg)
        if v:
            show(v)
        for mv in pipe.drain_ml():
            show(mv)
    pipe.finish()
    for mv in pipe.drain_ml():
        show(mv)

    s = pipe.stats()
    print(f"\n  ground-truth victim : {victim}")
    print(f"  messages processed  : {s['messages']:,}")
    print(f"  verdicts emitted    : {s['verdicts']}")
    print(f"  mean dq_score       : {s['dq_mean']:.4f}  "
          f"(quarantined {s['quarantined']})")
    print(f"  per-message latency : p50 {s['per_msg_ms_p50']:.3f}ms  "
          f"p95 {s['per_msg_ms_p95']:.3f}ms  p99 {s['per_msg_ms_p99']:.3f}ms")


# ---------------------------------------------------------------------
# Kafka mode
# ---------------------------------------------------------------------
def run_kafka(use_ml: bool = False, use_contract: bool = False,
              extra_rules: bool = False, ml_first: str | None = None,
              registry_from: str | None = None) -> None:
    try:
        from confluent_kafka import Consumer, Producer
    except ImportError:
        sys.exit("confluent-kafka not installed. pip install -r requirements.txt\n"
                 "Or use: python detect.py --offline CriticalNode")

    consumer = Consumer({
        "bootstrap.servers": C.BOOTSTRAP,
        "group.id": C.lane_group("uav-detect"),
        "auto.offset.reset": "earliest",
        "enable.auto.commit": True,
    })
    producer = Producer({"bootstrap.servers": C.BOOTSTRAP})
    consumer.subscribe([C.TOPIC_TELEMETRY])

    if ml_first:
        # ML-first (mlfirst.py): rules label only, every drone scored, the
        # responder's MLFirstStates is the only isolator
        import mlfirst as MF
        bundle = MF.load(ml_first)
        reg = None
        if registry_from == "fleet":
            import train_mlfirst as TM
            reg = TM.fleet_registry()       # same as UAV_REGISTRY=fleet
        flights = PerFlight(lambda: Pipeline(contract=use_contract, extra_rules=extra_rules,
                                             rule_mode="label", registry=reg,
                                             scorer=MF.MLFirstScorer(bundle)))
    else:
        flights = PerFlight(lambda: Pipeline(ml=use_ml, contract=use_contract,
                                             extra_rules=extra_rules))
    partition_of: dict[str, int] = {}     # drone -> its partition, for ML verdicts
    print(f"consuming {C.TOPIC_TELEMETRY}, writing {C.TOPIC_VERDICT}"
          f"{' (ML-first: rules label, ML decides)' if ml_first else ' (rule + DQ + ML)' if use_ml else ' (rule + DQ)'}. Ctrl-C to stop.")

    def publish(v: dict) -> None:
        producer.produce(C.TOPIC_VERDICT, key=v["drone"].encode(),
                         value=json.dumps(v).encode())
        producer.poll(0)
        if v["verdict"] in ("SCORE", "RULE_LABEL") and v.get("track") != "A":
            if v["verdict"] == "RULE_LABEL":
                print(f"  RULE_LABEL {v['drone']} {v['attack_type']}  t={v['t_session']}s")
            return                  # per-window ML reading: published, not printed
        if v["verdict"] == "QUARANTINE":
            # Data quality, not an attack: a record too broken to use.
            # (No detection delay -- there is no attack to time.)
            print(f"  QUARANTINE {v['drone']}  t={v['t_session']}s  "
                  f"dq={v.get('dq_score')}  (partition {v['partition']})")
        else:
            # no onset on the wire (live), so no delay to print there
            d = v.get("detection_delay_s")
            print(f"  {v['verdict']} {v['drone']}  t={v['t_session']}s  "
                  + (f"delay={d}s  " if d is not None else "")
                  + f"(partition {v['partition']})")
        print(f"          {v['reason']}")

    try:
        while True:
            rec = consumer.poll(1.0)
            if rec is None:
                continue
            if rec.error():
                print("  kafka error:", rec.error(), file=sys.stderr)
                continue

            msg = json.loads(rec.value())
            flight = msg.get("flight")
            pipe, closed = flights.get(flight)
            if pipe is None:                   # late message of a finished flight
                continue
            if flight is not None and not pipe.messages_seen:
                print(f"  flight {flight}: new mission, fresh per-drone state")
            for old in closed:                 # an older flight ended: its last ML windows
                for mv in old.drain_ml():
                    mv["partition"] = partition_of.get(mv["drone"])
                    if getattr(old, "flight", None) is not None:
                        mv["flight"] = old.flight
                    publish(mv)
            partition_of[msg["about"]] = rec.partition()
            v = pipe.handle(msg, rec.partition())
            if v:
                v["partition"] = rec.partition()
                if flight is not None:
                    v["flight"] = flight
                publish(v)
            for mv in pipe.drain_ml():
                mv["partition"] = partition_of.get(mv["drone"])
                if flight is not None:
                    mv["flight"] = flight
                publish(mv)
    except KeyboardInterrupt:
        pass
    finally:
        producer.flush(10)
        consumer.close()
        for pipe in flights.all():
            s = pipe.stats()
            ml_txt = (f", {pipe.scorer.windows_scored:,} ML windows scored "
                      f"({pipe.windower.late} late messages)" if pipe.scorer else "")
            print(f"\n  {s['messages']:,} messages, {s['verdicts']} verdicts, "
                  f"{s['quarantined']} quarantined{ml_txt}, "
                  f"p99 per-message {s['per_msg_ms_p99']:.3f}ms")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", metavar="ATTACK", choices=list(C.ATTACK_SESSIONS),
                    help="replay this session directly instead of reading Kafka")
    ap.add_argument("--ml", action="store_true",
                    help="also run the Track B models (train_ml.py writes them)")
    ap.add_argument("--contract", action="store_true",
                    help="stage 0: check every record against the data contract "
                         "(contracts/uav_telemetry.odcs.yaml) and watch the feed "
                         "(freshness, volume, schema drift)")
    ap.add_argument("--source", default=None, metavar="S3_URI_OR_DIR",
                    help="read the raw CSVs from here, e.g. s3://bucket/uav/raw/ "
                         "(sources.py); default: the local reference folder")
    ap.add_argument("--extra-rules", action="store_true",
                    help="also run the weak-attack rules of rules_extra.py "
                         "(design_rationale.md section 22); default: off")
    ap.add_argument("--ml-first", nargs="?", const=str(Path("models") / "mlfirst.joblib"),
                    default=None, metavar="BUNDLE",
                    help="ML-first design: rules only label the attack type, the "
                         "ML bundle (train_mlfirst.py) scores every drone and the "
                         "responder's SPRT + CUSUM is the only isolator")
    ap.add_argument("--registry", choices=("baseline", "fleet"), default="baseline",
                    help="fleet identities for the rules: the clean baseline "
                         "recording (default) or synth.FLEET (synthetic sessions)")
    args = ap.parse_args()
    C.set_source(args.source)

    if args.offline:
        run_offline(args.offline, args.ml, args.contract, args.extra_rules)
    else:
        run_kafka(args.ml, args.contract, args.extra_rules, args.ml_first, args.registry)
