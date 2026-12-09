#!/usr/bin/env bash
# The synthetic-flight test (docs/design_rationale.md, section 21), in one go.
# Runs anywhere with Docker and the pinned .venv: a Codespace, EC2, or a
# cloud sandbox. Nothing in it trains, tunes or selects anything.
#
#   1  model     models/ml.joblib trained once on the RECORDINGS (the deployed
#                recipe); its SHA-256 is written down before any test flight
#   2  generate  synth.py --seed 2026 --per-scenario 40 (320 flights)
#   3  fidelity  tools/synth_fidelity.py (clean synthetic vs clean recordings)
#   4  broker    Redpanda in Docker
#   5  live      produce.py --synthetic -> Kafka -> detector + responder, and
#                sink.py --events runs the pipeline on the topic and archives
#                it, one session a flight (synth-flight-<n>)
#   6  eval      tools/synth_eval.py --expect-sha <step 1> -> results_synthetic.json
#
# Usage (from the repo root):
#   bash tools/synth_run.sh /tmp/synth_archive            # local archive
#   bash tools/synth_run.sh s3://<bucket>                  # archive to S3
#   PER=5 bash tools/synth_run.sh /tmp/a                   # small smoke run
#   PHASES="eval" ARCHIVE=/tmp/a/... bash tools/synth_run.sh /tmp/a
#   SEED=2027 EXTRA=both RESULT=results_synthetic_2027.json FLIGHTS=synth_out_2027 \
#     LOGS=docs/synthetic/logs_2027 bash tools/synth_run.sh /tmp/a   # section 22
set -euo pipefail
cd "$(dirname "$0")/.."

DEST="${1:-}"
[ -n "$DEST" ] || { echo "usage: bash tools/synth_run.sh <local folder | s3://bucket>"; exit 2; }
PHASES="${PHASES:-model generate fidelity broker live eval}"
PER="${PER:-40}"
SEED="${SEED:-2026}"
SPEED="${SPEED:-20}"       # x real time; flights must follow one another (the consumers keep two flights open)
JOBS="${JOBS:-$(nproc)}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
ARCHIVE="${ARCHIVE:-${DEST%/}/uav-synth/${STAMP}}"
FLIGHTS="${FLIGHTS:-synth_out}"
EXTRA="${EXTRA:-0}"        # 1: also run the optional extra rules (rules_extra.py, section 22)
                           # both: one stream, two sinks (without and with), scored apart
RESULT="${RESULT:-results_synthetic.json}"
RESULT_X="${RESULT_X:-${RESULT%.json}_extra.json}"
ARCHIVE_X="${ARCHIVE_X:-${ARCHIVE%/}-extra}"
OUT="docs/synthetic"
LOGS="${LOGS:-${OUT}/logs}"
XR=(); [ "$EXTRA" = 1 ] && XR=(--extra-rules)
[[ "$EXTRA" == both && "$ARCHIVE_X" != s3://* ]] && mkdir -p "$ARCHIVE_X"
[[ "$ARCHIVE" == s3://* ]] || mkdir -p "$ARCHIVE"
mkdir -p "$LOGS"
exec > >(tee -a "${LOGS}/run_${STAMP}.log") 2>&1

# shellcheck disable=SC1091
source .venv/bin/activate
has() { [[ " $PHASES " == *" $1 "* ]]; }
step() { echo; echo "== $(date -u +%H:%M:%S) UTC  $*"; }
[ -d bsc-reference/simulation/sessions ] || { echo "bsc-reference/ missing (git clone the bachelor repo, see docs/aws_final_run.md)"; exit 1; }

echo "Synthetic-flight test ${STAMP}"
echo "  commit   $(git rev-parse --short HEAD)   archive ${ARCHIVE}"
echo "  flights  ${PER} per scenario, seed ${SEED}, producer speed ${SPEED}, extra rules ${EXTRA}"
[ "$PER" != 40 ] && echo "  PER=${PER}: smoke run, NOT the thesis numbers"

if has model; then
    step "1 model bundle, trained once on the recordings"
    [ -f models/ml.joblib ] || python train_ml.py --no-eval --states --out "${LOGS}/train_bundle.json" | tail -1
fi
SHA=$(sha256sum models/ml.joblib | cut -d' ' -f1)
echo "  models/ml.joblib sha256 ${SHA}"
echo "$SHA" > "${LOGS}/model_sha256.txt"

if has generate; then
    step "2 generate ${PER} flights per scenario (seed ${SEED})"
    rm -rf "$FLIGHTS"
    python synth.py --out "$FLIGHTS" --per-scenario "$PER" --seed "$SEED" --jobs "$JOBS" \
        > "${LOGS}/generate.log"
    tail -3 "${LOGS}/generate.log"
    ls "$FLIGHTS"/synth_*.csv | wc -l | xargs echo "  flights:"
fi

if has fidelity; then
    step "3 fidelity: clean synthetic flights vs the clean recordings"
    python tools/synth_fidelity.py --flights 10 --seed 7 | tail -18
fi

TOPICS="uav.telemetry uav.verdict uav.operator uav.action"
if has broker; then
    step "4 broker"
    docker compose up -d
    for _ in $(seq 1 45); do
        docker compose ps redpanda | grep -q "(healthy)" && break; sleep 2
    done
    docker compose ps redpanda | grep -q "(healthy)" || { echo "Broker not healthy"; exit 1; }
    sleep 8     # redpanda-init creates the topics right after start; let it finish
fi

if has live; then
    step "5 live Kafka run: every synthetic flight, no attack named"
    # shellcheck disable=SC2086
    docker exec redpanda rpk topic delete ${TOPICS} >/dev/null 2>&1 || true
    # a second run on the same broker starts clean: no offsets left from the first
    docker exec redpanda rpk group delete uav-detect uav-sink uav-sink-extra uav-respond >/dev/null 2>&1 || true
    sleep 1
    docker exec redpanda rpk topic create uav.telemetry -p 4 -r 1 >/dev/null || true
    docker exec redpanda rpk topic create uav.verdict -p 4 -r 1 >/dev/null || true
    docker exec redpanda rpk topic create uav.operator -p 1 -r 1 >/dev/null || true
    docker exec redpanda rpk topic create uav.action -p 1 -r 1 >/dev/null || true
    docker exec redpanda rpk topic list | grep -q uav.telemetry || { echo "topic missing"; exit 1; }
    set -m
    python detect.py --ml --contract "${XR[@]}" > "${LOGS}/detector.log" 2>&1 &
    p_det=$!
    python respond.py --decision-window 15 > "${LOGS}/responder.log" 2>&1 &
    p_resp=$!
    sink_dest=(--local "$ARCHIVE")
    [[ "$ARCHIVE" == s3://* ]] && sink_dest=(--s3 "$ARCHIVE")
    python sink.py "${sink_dest[@]}" --name synth --seconds 36000 \
        --contract --quarantine --events "${XR[@]}" > "${LOGS}/sink.log" 2>&1 &
    p_sink=$!
    p_sinkx=
    if [ "$EXTRA" = both ]; then
        sx_dest=(--local "$ARCHIVE_X")
        [[ "$ARCHIVE_X" == s3://* ]] && sx_dest=(--s3 "$ARCHIVE_X")
        python sink.py "${sx_dest[@]}" --name synth --seconds 36000 --group uav-sink-extra \
            --contract --quarantine --events --extra-rules > "${LOGS}/sink_extra.log" 2>&1 &
        p_sinkx=$!
    fi
    sleep 8
    python produce.py --synthetic "$FLIGHTS" --speed "$SPEED" 2>&1 \
        | tee "${LOGS}/producer.log" | grep -E "^(sent|sending)"
    # wait until the sink has caught up with the topic, then stop it
    for g in uav-sink ${p_sinkx:+uav-sink-extra}; do
      for _ in $(seq 1 720); do
        lag=$(docker exec redpanda rpk group describe "$g" 2>/dev/null \
              | awk '$1=="uav.telemetry"{s+=$6}END{print s+0}')
        [ "${lag:-1}" = 0 ] && break
        kill -0 "$p_sink" $p_sinkx 2>/dev/null || { echo "sink stopped early: see ${LOGS}/sink*.log"; break; }
        sleep 5
      done
    done
    sleep 10
    kill -INT "$p_sink" $p_sinkx; wait "$p_sink" $p_sinkx || true
    kill -INT "$p_det" "$p_resp" 2>/dev/null || true; sleep 3
    kill -TERM "$p_det" "$p_resp" 2>/dev/null || true
    wait "$p_det" "$p_resp" 2>/dev/null || true
    set +m
fi

if has eval; then
    step "6 score (models must be unchanged: ${SHA:0:12})"
    python tools/synth_eval.py --archive "$ARCHIVE" --flights "$FLIGHTS" --name synth \
        --expect-sha "$SHA" --mode "live Kafka (Redpanda), producer speed ${SPEED}" \
        --out "$RESULT"
    if [ "$EXTRA" = both ]; then
        python tools/synth_eval.py --archive "$ARCHIVE_X" --flights "$FLIGHTS" --name synth \
            --expect-sha "$SHA" --mode "live Kafka (Redpanda), producer speed ${SPEED}, --extra-rules" \
            --out "$RESULT_X"
    fi
fi
echo; echo "done: ${RESULT}, results_synthetic_fidelity.json, logs in ${LOGS}"
