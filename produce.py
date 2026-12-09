"""
produce.py
==========
Replay -> Kafka. The ingestion end of the pipeline.

Each CSV row becomes two messages, keyed by the drone each one is about
(see replay.py for why). Key choice is the whole reason the detection
logic works, so it is asserted here rather than assumed.

Nothing that only scores a run is sent: the ground-truth block and the
attack onset are stripped (replay.wire, replay.OFF_WIRE). A message carries
what a drone would report, plus a neutral flight number. The labels live
in a separate file for the evaluators (tools/make_labels.py).

Usage
-----
  # the normal run: every recorded flight, one after another, at 10x speed.
  # No attack is named: the producer stands in for the drones, and the
  # pipeline has to find out by itself what (if anything) happens.
  python produce.py --speed 10
  # the thesis live run is at real speed: python produce.py --speed 1

  # no broker needed -- prints what it would send, useful first check
  python produce.py --dry-run --limit 6

  # debugging only: one recording on its own (named by its file)
  python produce.py CriticalNode --dry-run --limit 6

  # real run, replays as fast as possible
  python produce.py CriticalNode

  # real run at 10x wall-clock speed (1 simulated second = 0.1s)
  python produce.py CriticalNode --speed 10

  # pick the raw CSVs up from the S3 raw zone (tools/upload_raw.py puts them there)
  python produce.py CriticalNode --source s3://my-bucket/uav/raw/

  # the synthetic flights of synth.py instead of the recordings
  python produce.py --synthetic synth_out/

  # same, with 5% of records carrying a benign fault (see faults.py) --
  # the live demo of the DQ layer working while detection carries on
  python produce.py CriticalNode --speed 10 --fault trust_corrupt
"""

from __future__ import annotations

import argparse
import json
import sys
import time

import config as C
import faults as F
import replay as R


def make_producer():
    """Imported lazily so --dry-run works without confluent-kafka installed."""
    try:
        from confluent_kafka import Producer
    except ImportError:
        sys.exit("confluent-kafka not installed.\n"
                 "  pip install -r requirements.txt\n"
                 "Or use --dry-run to test without a broker.")
    return Producer({
        "bootstrap.servers": C.BOOTSTRAP,
        "linger.ms": 5,
        "compression.type": "lz4",
        # keep ordering guarantees per key
        "enable.idempotence": True,
    })


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("attack", nargs="?", choices=list(C.ATTACK_SESSIONS), default=None,
                    help="debugging only: send this one recording. Default: every "
                         "recorded flight in turn, each tagged with a neutral flight "
                         "number, never with what it contains")
    ap.add_argument("--dry-run", action="store_true",
                    help="print messages instead of sending; no broker needed")
    ap.add_argument("--limit", type=int, default=0,
                    help="stop after N messages (0 = all)")
    ap.add_argument("--speed", type=float, default=0.0,
                    help="replay speed multiplier; 0 = as fast as possible, "
                         "1 = real time, 10 = ten times real time")
    ap.add_argument("--fault", choices=list(F.FAULTS), default=None,
                    help="inject this benign fault into a share of records")
    ap.add_argument("--fault-rate", type=float, default=0.05,
                    help="share of payload-carrying records to corrupt")
    ap.add_argument("--fault-seed", type=int, default=7)
    ap.add_argument("--source", default=None, metavar="S3_URI_OR_DIR",
                    help="read the raw CSVs from here, e.g. s3://bucket/uav/raw/ "
                         "(sources.py); default: the local reference folder")
    ap.add_argument("--synthetic", default=None, metavar="DIR",
                    help="stream the synthetic flights synth.py wrote to DIR (synth_*.csv), "
                         "one after another, instead of the recordings; default: off")
    args = ap.parse_args()
    C.set_source(args.source)

    if args.synthetic:
        from pathlib import Path
        files = sorted(Path(args.synthetic).glob("synth_*.csv"))
        if not files:
            sys.exit(f"no synth_*.csv in {args.synthetic}")
        print(f"sending {len(files)} synthetic flights, one after another", file=sys.stderr)
        source = R.replay_files(files)
    elif args.attack:
        print(json.dumps(R.summarise(args.attack), indent=2), file=sys.stderr)
        source = R.replay_with_onset(args.attack)
    else:
        print(f"sending all {len(C.ATTACK_SESSIONS)} recorded flights, one after another",
              file=sys.stderr)
        source = R.replay_all()
    print(f"\nproducing to {C.TOPIC_TELEMETRY} at {C.BOOTSTRAP}"
          f"{'  [DRY RUN]' if args.dry_run else ''}"
          + (f"  [fault: {args.fault} on {args.fault_rate:.0%} of records]"
             if args.fault else "") + "\n", file=sys.stderr)

    producer = None if args.dry_run else make_producer()

    sent = 0
    faulty = 0
    t0 = time.time()
    sim_start = None

    stream = F.inject(source, args.fault, args.fault_rate, args.fault_seed)
    flight = None
    pace0 = t0
    for key, msg, _onset, is_fault in stream:
        faulty += is_fault
        # The partition key must be the drone the message is about. If this
        # ever drifts to requester/contacted, the suppression rule silently
        # stops firing -- so fail loudly instead.
        assert key == msg["about"], "partition key must equal msg['about']"

        if msg.get("flight") != flight:          # all flights: a new mission
            flight = msg.get("flight")
            sim_start, pace0 = None, time.time()   # pace each flight from its start
            if flight is not None:
                print(f"flight {flight} ...", file=sys.stderr)

        if args.speed > 0:
            if sim_start is None:
                sim_start = msg["t_session"]
            target = (msg["t_session"] - sim_start) / args.speed
            behind = target - (time.time() - pace0)
            if behind > 0:
                time.sleep(behind)

        if args.dry_run:
            print(f"key={key:<10} role={msg['role']:<9} t={msg['t_session']:>4} "
                  f"{msg['requester']}->{msg['contacted']} "
                  f"[{msg['exchange_type']}]")
        else:
            producer.produce(
                C.TOPIC_TELEMETRY,
                key=key.encode(),
                value=json.dumps(R.wire(msg)).encode(),   # no labels, no onset
            )
            if sent % 1000 == 0:
                producer.poll(0)

        sent += 1
        if args.limit and sent >= args.limit:
            break

    if producer is not None:
        producer.flush(30)

    elapsed = time.time() - t0
    print(f"\nsent {sent:,} messages in {elapsed:.1f}s "
          f"({sent / max(elapsed, 1e-9):,.0f} msg/s)"
          + (f", {faulty:,} with fault {args.fault}" if args.fault else ""),
          file=sys.stderr)


if __name__ == "__main__":
    main()
