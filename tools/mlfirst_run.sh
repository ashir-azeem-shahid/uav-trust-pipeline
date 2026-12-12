#!/usr/bin/env bash
# ML-first runbook: model selection offline, then every model live through
# Kafka, then live vs online vs offline on the same sessions.
# Design: ML_FIRST_ARCHITECTURE.md (project files). Branch claude/project-thread-d7pxam.
#
# Usage (inside tmux, from any folder):
#   bash tools/mlfirst_run.sh s3://<bucket>          # EC2: archive to S3
#   bash tools/mlfirst_run.sh /tmp/mlf               # local folder
# Settings (environment):
#   MODELS="rf et hgb lr svm knn"   models to run live (all by default)
#   PER_LIVE=5                     S27 sessions per scenario streamed live (8 scenarios)
#   SPEED_SYN=5                    producer speed for synthetic sessions
#   RECORDED=auto                  also stream the 5 recorded flights (needs bsc-reference/)
#   SPEED_REC=1                    producer speed for the recorded flights
#   PHASES="gate data select live eval report"
# Time: synthetic sessions last about 250 s, so PER_LIVE=5 (40 sessions) at
# 5x is about 35 min per model; the recorded flights at 1x are about 47 min
# per model (2,838 s in the Dec 9 run). Six models: about 8 h.
set -euo pipefail

REPO="${REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
DEST="${1:?usage: bash tools/mlfirst_run.sh <s3://bucket | folder>}"
MODELS="${MODELS:-rf et hgb lr svm knn}"
PER_LIVE="${PER_LIVE:-5}"
SPEED_SYN="${SPEED_SYN:-5}"
SPEED_REC="${SPEED_REC:-1}"
RECORDED="${RECORDED:-auto}"
PHASES="${PHASES:-gate data select live eval report}"
STAMP="${STAMP:-$(date -u +%Y%m%dT%H%M%SZ)}"
WORK="${WORK:-$HOME/mlfirst_${STAMP}}"
if [[ "$DEST" == s3://* ]]; then ARCHIVE="${DEST%/}/uav-mlfirst/${STAMP}"; SINK_DEST=(--s3 "$ARCHIVE")
else ARCHIVE="${DEST%/}/uav-mlfirst/${STAMP}"; mkdir -p "$ARCHIVE"; SINK_DEST=(--local "$ARCHIVE"); fi
LOGS="${WORK}/logs"; DATA="${WORK}/data"; BUN="${WORK}/bundles"; RES="${WORK}/results"
mkdir -p "$LOGS" "$DATA" "$BUN" "$RES"
exec > >(tee -a "${WORK}/run.log") 2>&1
cd "$REPO"
has() { [[ " $PHASES " == *" $1 "* ]]; }
[ "$RECORDED" = auto ] && { [ -d bsc-reference/simulation/sessions ] && RECORDED=1 || RECORDED=0; }
[ -f .venv/bin/activate ] && source .venv/bin/activate   # shellcheck disable=SC1091

echo "== ML-first run ${STAMP}"
echo "  archive ${ARCHIVE}   work ${WORK}"
echo "  models ${MODELS}   live S27 ${PER_LIVE}/scenario at ${SPEED_SYN}x   recorded ${RECORDED} at ${SPEED_REC}x"

# ---- 1 provenance gate: clean tracked tree, record the commit -------------
if has gate; then
    if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
        echo "Tracked files are modified. Stop:"; git status --porcelain --untracked-files=no; exit 1
    fi
    { git rev-parse HEAD; git rev-parse --abbrev-ref HEAD; git status --porcelain; } > "${WORK}/git_state.txt"
    echo "  commit $(git rev-parse HEAD)"
    if [[ "$DEST" == s3://* ]]; then aws sts get-caller-identity --query Arn --output text || { echo "No AWS identity. Stop."; exit 1; }; fi
fi

# ---- 2 data: S26 (training), S27 (test), live subset, recorded ------------
if has data; then
    python synth.py --out "${DATA}/s26" --per-scenario 40 --seed 2026 --jobs 4 | tail -1
    python synth.py --out "${DATA}/s27" --per-scenario 40 --seed 2027 --jobs 4 | tail -1
    (cd "${DATA}" && sha256sum s26/*.csv s27/*.csv > sha256_synthetic.txt)
    python train_mlfirst.py cache --flights "${DATA}/s26" --out "${DATA}/cache_s26.pkl"
    python train_mlfirst.py cache --flights "${DATA}/s27" --out "${DATA}/cache_s27.pkl"
    # live subset: the first PER_LIVE sessions of every scenario, in S27 order
    mkdir -p "${DATA}/live_s27"
    python - "$DATA" "$PER_LIVE" <<'PY'
import json, shutil, sys
from collections import defaultdict
from pathlib import Path
data, per = Path(sys.argv[1]), int(sys.argv[2])
seen = defaultdict(int)
for j in sorted((data / "s27").glob("synth_*.json")):
    sc = json.loads(j.read_text())["scenario"]
    if seen[sc] < per:
        seen[sc] += 1
        for ext in (".csv", ".json"):
            shutil.copy(j.with_suffix(ext), data / "live_s27" / j.with_suffix(ext).name)
print("  live subset:", dict(seen))
PY
    python train_mlfirst.py cache --flights "${DATA}/live_s27" --out "${DATA}/cache_live_s27.pkl"
    if [ "$RECORDED" = 1 ]; then
        python train_mlfirst.py cache-recorded --out "${DATA}/cache_rec.pkl"
    fi
fi

# ---- 3 offline model selection (S26 folds) and S27 test, all models -------
if has select; then
    python tools/model_select.py --s26 "${DATA}/cache_s26.pkl" --s27 "${DATA}/cache_s27.pkl" \
        --models ${MODELS} --save-all "$BUN" --save-bundle "${BUN}/winner.joblib" \
        --out "${RES}/results_mlfirst_compare.json" 2>&1 | tee "${LOGS}/select.log" | grep -E "winner|test |loao"
fi

# ---- 4 live runs through Kafka, one per model and data set ---------------
reset_topics() {
    docker exec redpanda rpk topic delete uav.telemetry uav.verdict uav.operator uav.action >/dev/null 2>&1 || true
    sleep 1
    docker exec redpanda rpk topic create uav.telemetry -p 4 -r 1 >/dev/null
    docker exec redpanda rpk topic create uav.verdict   -p 4 -r 1 >/dev/null
    docker exec redpanda rpk topic create uav.operator  -p 1 -r 1 >/dev/null
    docker exec redpanda rpk topic create uav.action    -p 1 -r 1 >/dev/null
}
live_run() {   # $1 session name, $2 bundle, $3 registry (fleet|baseline), $4.. producer args
    local name="$1" bundle="$2" reg="$3"; shift 3
    echo; echo "== $(date -u +%H:%M:%S) UTC  live ${name}"
    reset_topics
    set -m
    UAV_REGISTRY="$([ "$reg" = fleet ] && echo fleet || echo '')" \
        python detect.py --ml-first "$bundle" --registry "$reg" > "${LOGS}/${name}_detector.log" 2>&1 &
    local p_det=$!
    python respond.py --model "$bundle" --decision-window 15 > "${LOGS}/${name}_responder.log" 2>&1 &
    local p_resp=$!
    UAV_REGISTRY="$([ "$reg" = fleet ] && echo fleet || echo '')" \
        python sink.py "${SINK_DEST[@]}" --name "$name" --seconds 36000 --decisions \
        > "${LOGS}/${name}_sink.log" 2>&1 &
    local p_sink=$!
    sleep 8
    python produce.py "$@" 2>&1 | tee "${LOGS}/${name}_producer.log" | { grep -E "^(sent|sending)" || true; }
    echo "  producer done; draining 30 s"
    sleep 30
    kill -TERM "$p_sink"; wait "$p_sink" || true
    kill -INT "$p_det" "$p_resp" 2>/dev/null || true
    sleep 3
    kill -TERM "$p_det" "$p_resp" 2>/dev/null || true
    wait "$p_det" "$p_resp" 2>/dev/null || true
    set +m
}
if has live; then
    REDPANDA_SMP=2 REDPANDA_MEMORY=2G docker compose up -d redpanda
    for _ in $(seq 1 60); do docker compose ps redpanda | grep -q "(healthy)" && break; sleep 2; done
    docker compose ps redpanda | grep -q "(healthy)" || { echo "Broker not healthy. Stop."; exit 1; }
    for m in ${MODELS}; do
        live_run "live-${m}-s27" "${BUN}/${m}.joblib" fleet --synthetic "${DATA}/live_s27" --speed "$SPEED_SYN"
        if [ "$RECORDED" = 1 ]; then
            live_run "live-${m}-rec" "${BUN}/${m}.joblib" baseline --speed "$SPEED_REC"
        fi
    done
fi

# ---- 5 evaluation: live vs online vs offline, same sessions ---------------
if has eval; then
    for m in ${MODELS}; do
        python tools/mlfirst_live_eval.py --archive "$ARCHIVE" --name "live-${m}-s27" \
            --cache "${DATA}/cache_live_s27.pkl" --bundle "${BUN}/${m}.joblib" --logs "$LOGS" \
            --out "${RES}/results_mlfirst_live_${m}_s27.json"
        if [ "$RECORDED" = 1 ]; then
            python tools/mlfirst_live_eval.py --archive "$ARCHIVE" --name "live-${m}-rec" \
                --cache "${DATA}/cache_rec.pkl" --bundle "${BUN}/${m}.joblib" --logs "$LOGS" \
                --out "${RES}/results_mlfirst_live_${m}_rec.json"
        fi
    done
fi

# ---- 6 table and figure ---------------------------------------------------
if has report; then
    python tools/mlfirst_report.py --results "$RES" --out "${RES}/report"
fi

{ echo "-- after run"; git rev-parse HEAD; git status --porcelain --untracked-files=no; } >> "${WORK}/git_state.txt"
tar czf "${WORK}.tar.gz" -C "$(dirname "$WORK")" --exclude='data/s2*' "$(basename "$WORK")"
if [[ "$DEST" == s3://* ]]; then aws s3 cp "${WORK}.tar.gz" "${ARCHIVE}/mlfirst_results.tar.gz"; fi
echo; echo "Done. Bundle: ${WORK}.tar.gz"
