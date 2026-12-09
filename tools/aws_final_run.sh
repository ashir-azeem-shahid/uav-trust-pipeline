#!/usr/bin/env bash
# The final thesis results, in one go, on the EC2 instance.
#
#   1  tests                 pytest, all must pass
#   2  model bundle          models/ml.joblib with the SPRT trust states
#   3  broker                Redpanda in Docker, 2 cores, 4 GB
#   4  live run, clean       produce.py streams every recorded flight (no
#                            attack named) -> Kafka -> detector + responder,
#                            and sink.py --events runs the pipeline on the
#                            topic and archives it to S3, one session a flight
#   5  live run, faults      the same with 5% of records carrying a benign
#                            fault (trust_corrupt), to show quarantine at work
#   6  live results          tools/live_eval.py on the S3 archive:
#                            results_live.json (detection, type, false
#                            isolations, delays, storage read-back)
#   7  session reports       one page per flight from S3, docs/aws_final/reports/
#   8  scaling               tools/scale_test.py, 5 repetitions
#   9  training scaling      tools/train_scale.py
#  10  confidence intervals  tools/confidence.py -> results_confidence.json
#  11  bundle                results + logs -> results.tar.gz, copied to S3
#
# Usage (on the instance, from the repo root, inside tmux):
#   bash tools/aws_final_run.sh s3://<bucket>
#   PHASES="live eval reports" bash tools/aws_final_run.sh s3://<bucket>   # only some
#   QUICK=1 bash tools/aws_final_run.sh /tmp/archive     # smoke test, local, minutes
#
# Phase names: tests model broker live eval reports scaling train confidence bundle
# Without an s3:// argument the archive goes to that local folder instead.
set -euo pipefail
cd "$(dirname "$0")/.."

DEST="${1:-}"
[ -n "$DEST" ] || { echo "usage: bash tools/aws_final_run.sh s3://<bucket>   (or a local folder)"; exit 2; }
PHASES="${PHASES:-tests model broker live eval reports scaling train confidence bundle}"
QUICK="${QUICK:-0}"
# Real time (1x) since 2026-12-09: the responder's 15 s override window runs on
# the wall clock, so only at 1x is a published isolation time also a flight
# time (audit 2026-12-09). 5 flights take about 47 minutes per live run.
SPEED="${SPEED:-1}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
# ARCHIVE=<earlier archive> reuses an earlier run's folder, e.g. to redo
# only "eval reports" on it; otherwise every run gets its own folder.
ARCHIVE="${ARCHIVE:-${DEST%/}/uav-final/${STAMP}}"
[[ "$ARCHIVE" == s3://* ]] || mkdir -p "$ARCHIVE"
OUT="docs/aws_final"
LOGS="${OUT}/logs"
mkdir -p "$LOGS"
LOG="${LOGS}/run_${STAMP}.log"
LOG_START="${LOGS}/.started_${STAMP}"; touch "$LOG_START"
exec > >(tee -a "$LOG") 2>&1

# shellcheck disable=SC1091
source .venv/bin/activate
has() { [[ " $PHASES " == *" $1 "* ]]; }
step() { echo; echo "=================================================================="; \
         echo "== $(date -u +%H:%M:%S) UTC  $*"; \
         echo "=================================================================="; }
TOPICS="uav.telemetry uav.verdict uav.operator uav.action"

echo "Final run ${STAMP}"
echo "  commit   $(git rev-parse --short HEAD) on $(git rev-parse --abbrev-ref HEAD)"
echo "  archive  ${ARCHIVE}"
echo "  phases   ${PHASES}"
[ "$QUICK" = 1 ] && echo "  QUICK=1: smoke test, the numbers are NOT the thesis numbers"
TOKEN=$(curl -s -m 2 -X PUT http://169.254.169.254/latest/api/token \
        -H "X-aws-ec2-metadata-token-ttl-seconds: 60" || true)
ITYPE=$(curl -s -m 2 -H "X-aws-ec2-metadata-token: ${TOKEN}" \
        http://169.254.169.254/latest/meta-data/instance-type || true)
echo "  machine  ${ITYPE:-not EC2} · $(nproc) CPUs · $(free -g | awk '/Mem:/{print $2}') GB"
[ -d bsc-reference/simulation/sessions ] || { echo "bsc-reference/ missing: clone it first (see docs/aws_final_run.md)"; exit 1; }
if [[ "$DEST" == s3://* ]]; then
    aws sts get-caller-identity --query Arn --output text \
        || { echo "No AWS identity: attach the IAM role to the instance"; exit 1; }
fi

reset_topics() {
    # shellcheck disable=SC2086
    docker exec redpanda rpk topic delete ${TOPICS} >/dev/null 2>&1 || true
    sleep 1
    docker exec redpanda rpk topic create uav.telemetry -p 4 -r 1 >/dev/null
    docker exec redpanda rpk topic create uav.verdict   -p 4 -r 1 >/dev/null
    docker exec redpanda rpk topic create uav.operator  -p 1 -r 1 >/dev/null
    docker exec redpanda rpk topic create uav.action    -p 1 -r 1 >/dev/null
}

live_run() {   # $1 = session name prefix, $2 = fault (empty = none)
    local name="$1" fault="${2:-}"
    reset_topics
    set -m      # own process groups, so the consumers receive Ctrl+C (SIGINT) below
    python detect.py --ml --contract > "${LOGS}/${name}_detector.log" 2>&1 &
    local p_det=$!
    python respond.py --decision-window 15 > "${LOGS}/${name}_responder.log" 2>&1 &
    local p_resp=$!
    local sink_dest=(--local "$ARCHIVE")
    [[ "$ARCHIVE" == s3://* ]] && sink_dest=(--s3 "$ARCHIVE")
    python sink.py "${sink_dest[@]}" --name "$name" --seconds 7200 \
        --contract --quarantine --events --decisions > "${LOGS}/${name}_sink.log" 2>&1 &
    local p_sink=$!
    sleep 8                         # let the consumers join the topic
    local args=(--speed "$SPEED")
    [ -n "$fault" ] && args+=(--fault "$fault")
    [ "$QUICK" = 1 ] && args=(--speed 0 ${fault:+--fault "$fault"})
    python produce.py "${args[@]}" 2>&1 | tee "${LOGS}/${name}_producer.log" | grep -E "^(flight|sent|sending)"
    echo "  producer done; letting the consumers drain ..."
    sleep 25
    kill -TERM "$p_sink"; wait "$p_sink" || true      # closes and writes every flight (sink.py treats TERM as Ctrl+C)
    kill -INT "$p_det" "$p_resp" 2>/dev/null || true
    sleep 3
    kill -TERM "$p_det" "$p_resp" 2>/dev/null || true
    wait "$p_det" "$p_resp" 2>/dev/null || true
    set +m
    local n_act
    n_act=$(docker exec redpanda rpk topic describe uav.action -p 2>/dev/null \
            | awk 'NR>1{s+=$NF}END{print s+0}')
    echo "  responder actions on uav.action: ${n_act}"
    echo "{\"session_prefix\": \"${name}\", \"fault\": \"${fault:-none}\", \"speed\": ${SPEED}, \"responder_actions\": ${n_act:-0}}" \
        > "${LOGS}/${name}_run.json"
    grep -cE "session=${name}-flight-" "${LOGS}/${name}_sink.log" | xargs echo "  archive files written:"
}

if has tests; then
    step "1 tests"
    python -m pytest tests/ -q
fi

if has model; then
    step "2 model bundle (rules + ML + SPRT trust states)"
    # --out keeps the committed results_ml.json untouched: only the model is needed
    python train_ml.py --no-eval --states --out "${LOGS}/train_bundle.json" | tail -3
    ls -l models/ml.joblib
fi

if has broker; then
    step "3 broker"
    REDPANDA_SMP=2 REDPANDA_MEMORY=4G docker compose up -d
    for _ in $(seq 1 45); do
        docker compose ps redpanda | grep -q "(healthy)" && break
        sleep 2
    done
    docker compose ps redpanda | grep -q "(healthy)" || { echo "Broker not healthy"; exit 1; }
    sleep 3
    docker compose ps
fi

if has live; then
    [ -f models/ml.joblib ] || python train_ml.py --no-eval --states --out "${LOGS}/train_bundle.json" | tail -1
    step "4 live run, clean: every recorded flight, no attack named, ${SPEED}x"
    live_run live ""
    step "5 live run, 5% benign faults (trust_corrupt)"
    live_run live-fault trust_corrupt
fi

if has eval; then
    step "6 live results from the archive"
    python tools/make_labels.py                # ground truth, kept off the topic
    python tools/live_eval.py --archive "$ARCHIVE" --name live --name live-fault \
        --labels labels/recorded.json --decisions --out results_live.json
fi

if has reports; then
    step "7 session reports"
    python tools/session_report.py --archive "$ARCHIVE" --out "${OUT}/reports" --format html,md,json \
        --labels labels/recorded.json \
        | tail -15
fi

if has scaling; then
    step "8 scaling through Kafka (5 repetitions)"
    if [ "$QUICK" = 1 ]; then
        python tools/scale_test.py consumers --copies 2 --consumers 1 2 --reps 1 --out "${LOGS}/quick_consumers.json"
        python tools/scale_test.py swarm --copies 1 2 --reps 1 --out "${LOGS}/quick_swarm.json"
        python tools/scale_test.py swarm --copies 1 --reps 1 --ml --out "${LOGS}/quick_swarm_ml.json"
        python tools/scale_test.py latency --rates 1000 --seconds 3 --out "${LOGS}/quick_latency.json"
    else
        python tools/scale_test.py consumers --copies 64 --consumers 1 2 4 --reps 5
        python tools/scale_test.py swarm --copies 1 2 4 8 16 32 64 --reps 5
        python tools/scale_test.py swarm --copies 1 8 32 --reps 5 --ml --out results_scaling_swarm_ml.json
        python tools/scale_test.py latency
    fi
fi

if has train; then
    step "9 training scaling"
    if [ "$QUICK" = 1 ]; then
        python tools/train_scale.py --factors 1 --out "${LOGS}/quick_train_scale.json"
    else
        python tools/train_scale.py
    fi
fi

if has confidence; then
    step "10 confidence intervals"
    python tools/confidence.py
fi

if has bundle; then
    step "11 bundle"
    cp -f "$LOG" "${LOGS}/latest.log" 2>/dev/null || true
    FILES=(results_live.json results_scaling_consumers.json results_scaling_swarm.json
           results_scaling_swarm_ml.json results_scaling_latency.json
           results_train_scale.json results_confidence.json "${OUT}")
    EXIST=()
    for f in "${FILES[@]}"; do [ -e "$f" ] && EXIST+=("$f"); done
    # commit + machine only on files this run rewrote (newer than its log):
    # a file left from an earlier run keeps its own provenance
    NEW=(); for f in "${EXIST[@]}"; do [[ "$f" == results_*.json && "$f" != results_live.json && "$f" -nt "$LOG_START" ]] && NEW+=("$f"); done
    [ ${#NEW[@]} -gt 0 ] && python tools/stamp_results.py "${NEW[@]}"
    tar czf results.tar.gz "${EXIST[@]}"
    ls -lh results.tar.gz
    if [[ "$ARCHIVE" == s3://* ]]; then
        aws s3 cp results.tar.gz "${ARCHIVE}/results.tar.gz"
        echo
        echo "Results are at ${ARCHIVE}/results.tar.gz"
        echo "Download: S3 console -> your bucket -> uav-final/${STAMP}/ -> results.tar.gz -> Download"
    fi
fi

step "done"
echo "Archive: ${ARCHIVE}"
echo "Log:     ${LOG}"
echo "Now: docker compose down, then STOP the instance in the EC2 console."
