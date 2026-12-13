#!/usr/bin/env bash
# ML-first runbook (the thesis pipeline from 2026-12-13): train the 5 models on
# synthetic seed 2026, test once on the untouched seed 2028, stream through Kafka
# (all 5 models as lanes on ONE shared stream), measure ML-first scaling, and
# save every input, model, threshold, command, log and result to S3 as proof.
# Branch claude/project-thread-d7pxam. Main and 27a31c3 are not touched.
#
# Usage (inside tmux, from the repo root, .venv with requirements.txt):
#   bash tools/mlfirst_run.sh s3://<bucket>          # EC2: everything under s3://<bucket>/uav-mlfirst/<stamp>/
#   bash tools/mlfirst_run.sh /tmp/mlf               # local folder (smoke test)
# Settings (environment):
#   MODELS="rf xgb svm knn lr"     models (one Kafka lane each)
#   PRIMARY=knn                     model the dashboard shows and the scaling test uses
#   TRAIN_SEED=2026 TEST_SEED=2028  synthetic seeds; the test seed is never used for fitting
#   SCENARIOS="Clean CriticalNode MITM DataManipulation Sybil Interference"
#   PER=40                          synthetic sessions per scenario
#   PER_LIVE=5                      test sessions per scenario streamed live
#   SPEED_SYN=5  SPEED_REC=1        producer speed: synthetic, recorded flights
#   RECORDED=auto                   stream Fečák's 5 recorded flights (needs bsc-reference/)
#   FAULT=trust_corrupt FAULT_RATE=0.05 FAULT_SEED=7   second recorded run with a benign fault ("" = skip)
#   SCALE_COPIES="1 8 32" SCALE_CONSUMERS="1 2 4" SCALE_REPS=3
#   TRAIN_FACTORS="1 2 4 8" TRAIN_CAP=1200   training-time scaling: copies of S26, cap per fit (s)
#   FT=1 FT_ATTACK=MITM FT_SPEED=1 FT_KILL_AT=120 FT_DOWN_S=20 FT_BROKER_AT=280
#                                   fault tolerance: kill -9 + restart the PRIMARY detector, then
#                                   restart the broker, while one recording streams (seconds after start)
#   PHASES="gate env data select test live eval ft scale trainscale report"
#   PREV=<work folder of a full run> with PHASES="gate env reuse inject anomaly":
#                                   extra run on that run's bundles (hash-checked, not refitted):
#                                   attacks injected into the held-out clean recording
#                                   (INJ_SEEDS=8 per setting, offline + 4 flights live) and the
#                                   anomaly detectors on their own
#   PHASES="gate env soda" SODA_ARCHIVE=s3://<bucket>/uav-mlfirst/<run time>:
#                                   Soda Core + our contract on that run's archived recorded
#                                   flights (SODA_GROUPS="live-rec-flight live-recfault-flight")
#   QUICK=1                         smoke test: PER=5, PER_LIVE=1, short scaling (NOT thesis numbers)
# Dashboard during the recorded run (second tmux window, optional):
#   UAV_LANE=$PRIMARY UAV_COMPARE_LANES=rf,xgb,svm,knn,lr streamlit run app.py --server.port 8501
#   save screenshots into ~/mlfirst_<stamp>/screens/ ; they are uploaded with the rest.
# Proof: after EVERY phase the work folder is synced to <archive>/run/ and a
# MANIFEST.json (SHA-256 of every file) is written; an exit trap does the same
# if the run stops early, so nothing stays only on the instance.
set -euo pipefail

REPO="${REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
DEST="${1:?usage: bash tools/mlfirst_run.sh <s3://bucket | folder>}"
QUICK="${QUICK:-0}"
MODELS="${MODELS:-rf xgb svm knn lr}"
PRIMARY="${PRIMARY:-knn}"
TRAIN_SEED="${TRAIN_SEED:-2026}"
TEST_SEED="${TEST_SEED:-2028}"
SCENARIOS="${SCENARIOS:-Clean CriticalNode MITM DataManipulation Sybil Interference}"
PER="${PER:-40}"
PER_LIVE="${PER_LIVE:-5}"
SPEED_SYN="${SPEED_SYN:-5}"
SPEED_REC="${SPEED_REC:-1}"
RECORDED="${RECORDED:-auto}"
FAULT="${FAULT-trust_corrupt}"
FAULT_RATE="${FAULT_RATE:-0.05}"
FAULT_SEED="${FAULT_SEED:-7}"
SCALE_COPIES="${SCALE_COPIES:-1 8 32}"
SCALE_CONSUMERS="${SCALE_CONSUMERS:-1 2 4}"
SCALE_REPS="${SCALE_REPS:-3}"
TRAIN_FACTORS="${TRAIN_FACTORS:-1 2 4 8}"
TRAIN_CAP="${TRAIN_CAP:-1200}"
FT="${FT:-1}"
FT_ATTACK="${FT_ATTACK:-MITM}"
FT_SPEED="${FT_SPEED:-1}"
FT_KILL_AT="${FT_KILL_AT:-120}"
FT_DOWN_S="${FT_DOWN_S:-20}"
FT_BROKER_AT="${FT_BROKER_AT:-280}"
PHASES="${PHASES:-gate env data select test live eval ft scale trainscale report}"
if [ "$QUICK" = 1 ]; then
    INJ_SEEDS=1
    PER=5; PER_LIVE=1; SCALE_COPIES="1 2"; SCALE_CONSUMERS="1 2"; SCALE_REPS=1
    SPEED_SYN=20; SPEED_REC=20; TRAIN_FACTORS="1 2"; TRAIN_CAP=300
    FT_SPEED=2; FT_KILL_AT=60; FT_BROKER_AT=140
fi
TS="s$((TEST_SEED % 100))"                  # s28: names of the test set
STAMP="${STAMP:-$(date -u +%Y%m%dT%H%M%SZ)}"
WORK="${WORK:-$HOME/mlfirst_${STAMP}}"
if [[ "$DEST" == s3://* ]]; then ARCHIVE="${DEST%/}/uav-mlfirst/${STAMP}"; SINK_DEST=(--s3 "$ARCHIVE")
else ARCHIVE="${DEST%/}/uav-mlfirst/${STAMP}"; mkdir -p "$ARCHIVE"; SINK_DEST=(--local "$ARCHIVE"); fi
LOGS="${WORK}/logs"; DATA="${WORK}/data"; BUN="${WORK}/bundles"; RES="${WORK}/results"
# PREV=<work folder of an earlier full run>: reuse its bundles and caches,
# read only, for the extra phases (reuse inject anomaly). Nothing is refitted.
PREV="${PREV:-}"
if [ -n "$PREV" ]; then BUN="${PREV%/}/bundles"; PDATA="${PREV%/}/data"; else PDATA="$DATA"; fi
INJ_SEEDS="${INJ_SEEDS:-8}"
mkdir -p "$LOGS" "$DATA" "$BUN" "$RES" "${WORK}/screens" "${WORK}/env"
exec > >(tee -a "${WORK}/run.log") 2>&1
cd "$REPO"
has() { [[ " $PHASES " == *" $1 "* ]]; }
[ "$RECORDED" = auto ] && { [ -d bsc-reference/simulation/sessions ] && RECORDED=1 || RECORDED=0; }
if [[ "$DEST" == s3://* ]] && [ "$RECORDED" = 0 ] && [ "${ALLOW_NO_RECORDED:-0}" != 1 ]; then
    echo "bsc-reference/simulation/sessions is missing: the recorded flights would be skipped. Clone it first (or ALLOW_NO_RECORDED=1). Stop."; exit 1
fi
[ -f .venv/bin/activate ] && source .venv/bin/activate   # shellcheck disable=SC1091

# every command that produces a number is logged before it runs
log_cmd() { printf '%s  %s\n' "$(date -u +%H:%M:%SZ)" "$*" >> "${WORK}/commands.txt"; }
run() { log_cmd "$@"; "$@"; }
manifest() {
    python - "$WORK" <<'PY'
import hashlib, json, sys, time
from pathlib import Path
w = Path(sys.argv[1])
files = {}
for p in sorted(w.rglob("*")):
    if p.is_file() and p.name != "MANIFEST.json":
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        files[str(p.relative_to(w))] = {"bytes": p.stat().st_size, "sha256": h.hexdigest()}
(w / "MANIFEST.json").write_text(json.dumps(
    {"written_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "files": files}, indent=1))
PY
}
push() {   # $1 phase that just ended
    echo "$(date -u +%H:%M:%SZ) phase ${1} done" >> "${WORK}/phases.txt"
    manifest || true
    if [[ "$DEST" == s3://* ]]; then
        aws s3 sync "$WORK" "${ARCHIVE}/run/" --only-show-errors || echo "  WARNING: S3 sync failed after ${1}"
    else
        mkdir -p "${ARCHIVE}/run"; cp -a "$WORK/." "${ARCHIVE}/run/"
    fi
    echo "  saved after ${1}: ${ARCHIVE}/run/"
}
finish() {
    local rc=$?
    { echo "-- after run (exit ${rc})"; git -C "$REPO" rev-parse HEAD
      git -C "$REPO" status --porcelain --untracked-files=no; } >> "${WORK}/git_state.txt" 2>&1 || true
    push "exit-${rc}"
}
trap finish EXIT

echo "== ML-first run ${STAMP}$([ "$QUICK" = 1 ] && echo '  QUICK SMOKE TEST, NOT thesis numbers')"
echo "  archive ${ARCHIVE}   work ${WORK}"
echo "  models ${MODELS} (primary ${PRIMARY})   train seed ${TRAIN_SEED}   test seed ${TEST_SEED} (${TS})"
echo "  live ${TS}: ${PER_LIVE}/scenario at ${SPEED_SYN}x   recorded ${RECORDED} at ${SPEED_REC}x   fault '${FAULT}'"
{ for v in QUICK MODELS PRIMARY TRAIN_SEED TEST_SEED SCENARIOS PER PER_LIVE SPEED_SYN SPEED_REC \
          RECORDED FAULT FAULT_RATE FAULT_SEED SCALE_COPIES SCALE_CONSUMERS SCALE_REPS \
          TRAIN_FACTORS TRAIN_CAP FT FT_ATTACK FT_SPEED FT_KILL_AT FT_DOWN_S FT_BROKER_AT PHASES STAMP ARCHIVE \
          PREV INJ_SEEDS; do
      printf '%s=%q\n' "$v" "${!v}"; done; } > "${WORK}/settings.env"

# ---- 1 provenance gate: clean tracked tree, record the commit -------------
if has gate; then
    if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
        echo "Tracked files are modified. Stop:"; git status --porcelain --untracked-files=no; exit 1
    fi
    { git rev-parse HEAD; git rev-parse --abbrev-ref HEAD; git status --porcelain; } > "${WORK}/git_state.txt"
    git show -s --format='%H %ci %s' HEAD >> "${WORK}/git_state.txt"
    echo "  commit $(git rev-parse HEAD)"
    if [[ "$DEST" == s3://* ]]; then aws sts get-caller-identity --query Arn --output text > /dev/null \
        || { echo "No AWS identity. Stop."; exit 1; }; fi
    push gate
fi

# ---- 2 environment: versions, machine, broker image, input data hashes ----
if has env; then
    E="${WORK}/env"
    python -V > "${E}/python.txt" 2>&1
    pip freeze > "${E}/pip_freeze.txt"
    { uname -a; nproc; free -g || true; df -h "$HOME" || true; } > "${E}/machine.txt" 2>&1
    TOKEN=$(curl -sf -m 2 -X PUT http://169.254.169.254/latest/api/token \
            -H "X-aws-ec2-metadata-token-ttl-seconds: 60" || true)
    if [ -n "$TOKEN" ]; then
        for k in instance-type placement/region ami-id; do
            printf '%s: %s\n' "$k" "$(curl -sf -m 2 -H "X-aws-ec2-metadata-token: $TOKEN" \
                http://169.254.169.254/latest/meta-data/$k)"; done > "${E}/ec2.txt"
    else echo "not on EC2 (no instance metadata)" > "${E}/ec2.txt"; fi
    { docker --version; grep -n "image:" docker-compose.yml; } > "${E}/broker.txt" 2>&1 || true
    if [ "$RECORDED" = 1 ]; then
        { echo "bsc-reference commit: $(git -C bsc-reference rev-parse HEAD 2>/dev/null || echo unknown)"
          (cd bsc-reference/simulation/sessions && sha256sum *.csv); sha256sum labels/recorded.json; } \
            > "${E}/recorded_inputs_sha256.txt"
    fi
    cp contracts/uav_telemetry.odcs.yaml "${E}/" 2>/dev/null || true
    push env
fi

# ---- 3 data: S26 (training), S28 (test), live subset, recorded flights ------
if has data; then
    run python synth.py --out "${DATA}/s26" --per-scenario "$PER" --seed "$TRAIN_SEED" --jobs 4 --only $SCENARIOS | tail -1
    run python synth.py --out "${DATA}/${TS}" --per-scenario "$PER" --seed "$TEST_SEED" --jobs 4 --only $SCENARIOS | tail -1
    (cd "${DATA}" && sha256sum s26/*.csv "${TS}"/*.csv > sha256_synthetic.txt)
    run python train_mlfirst.py cache --flights "${DATA}/s26" --out "${DATA}/cache_s26.pkl"
    run python train_mlfirst.py cache --flights "${DATA}/${TS}" --out "${DATA}/cache_${TS}.pkl"
    # live subset: the first PER_LIVE sessions of every scenario, in test-set order
    mkdir -p "${DATA}/live_${TS}"
    python - "$DATA" "$PER_LIVE" "$TS" <<'PY'
import json, shutil, sys
from collections import defaultdict
from pathlib import Path
data, per, ts = Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
seen = defaultdict(int)
for j in sorted((data / ts).glob("synth_*.json")):
    sc = json.loads(j.read_text())["scenario"]
    if seen[sc] < per:
        seen[sc] += 1
        for ext in (".csv", ".json"):
            shutil.copy(j.with_suffix(ext), data / f"live_{ts}" / j.with_suffix(ext).name)
print("  live subset:", dict(seen))
PY
    run python train_mlfirst.py cache --flights "${DATA}/live_${TS}" --out "${DATA}/cache_live_${TS}.pkl"
    if [ "$RECORDED" = 1 ]; then
        run python train_mlfirst.py cache-recorded --out "${DATA}/cache_rec.pkl"
        # held-out clean recording (never used for fitting) and the fault-tolerance
        # recording, as one-file folders produce.py --synthetic can stream
        mkdir -p "${DATA}/heldout" "${DATA}/ft"
        cp bsc-reference/simulation/sessions/20260510_123058_Baseline.csv "${DATA}/heldout/synth_heldout.csv"
        FT_FILE=$(python -c "import config as C; print(C.ATTACK_SESSIONS['${FT_ATTACK}'])")
        cp "$FT_FILE" "${DATA}/ft/synth_ft.csv"
        if [ -n "$FAULT" ]; then
            run python train_mlfirst.py cache-recorded --fault "$FAULT" --fault-rate "$FAULT_RATE" \
                --fault-seed "$FAULT_SEED" --out "${DATA}/cache_recfault.pkl"
        fi
    fi
    push data
fi

# ---- 4 train on S26 only (5-fold selection), save bundles + thresholds ------
# Fitting and model choice read S26 only. model_select then scores every model
# once on the test seed (same fit as phase 5); nothing is tuned on it.
if has select; then
    run python tools/model_select.py --s26 "${DATA}/cache_s26.pkl" --s27 "${DATA}/cache_${TS}.pkl" \
        --test-name "${TS^^}" --no-loao --models ${MODELS} --save-all "$BUN" \
        --save-bundle "${BUN}/winner.joblib" --out "${RES}/results_mlfirst_compare.json" \
        2>&1 | tee "${LOGS}/select.log" | grep -E "winner|test |saved"
    (cd "$BUN" && sha256sum *.joblib > SHA256SUMS)
    run python tools/export_thresholds.py "${BUN}"/*.joblib --out "${BUN}/thresholds"
    push select
fi

# ---- 5 one-shot test on the full untouched test seed (no tuning) ---------
if has test; then
    run python tools/final_eval.py --s26 "${DATA}/cache_s26.pkl" --test "${DATA}/cache_${TS}.pkl" \
        --name "$TS" --out "${RES}/final_${TS}" 2>&1 | tee "${LOGS}/final_eval.log"
    for fs in all behaviour; do
        n=47; [ "$fs" = behaviour ] && n=19
        run python tools/grid5.py "${RES}/final_${TS}/results_${TS}_${fs}.json" "${RES}/final_${TS}/grids" \
            "${TS}_${fs}" "${TS^^} synthetic test (seed ${TEST_SEED}, untouched), ${n} features"
    done
    push test
fi

# ---- 6 live runs through Kafka: ONE stream per data set, all models -------
# Every model runs as its own lane (UAV_LANE=<model>): a detector + responder
# pair with its own consumer groups and topics uav.verdict.<model> and
# uav.action.<model>, all reading the same uav.telemetry stream. One sink
# archives the telemetry once and every lane's decisions (_decisions/).
reset_topics() {
    local all="uav.telemetry uav.operator"
    for m in ${MODELS}; do all="$all uav.verdict.${m} uav.action.${m} uav.operator.${m}"; done
    docker exec redpanda rpk topic delete $all >/dev/null 2>&1 || true
    sleep 1
    docker exec redpanda rpk topic create uav.telemetry -p 4 -r 1 >/dev/null
    docker exec redpanda rpk topic create uav.operator  -p 1 -r 1 >/dev/null
    for m in ${MODELS}; do
        docker exec redpanda rpk topic create "uav.verdict.${m}" -p 4 -r 1 >/dev/null
        docker exec redpanda rpk topic create "uav.action.${m}"  -p 1 -r 1 >/dev/null
        docker exec redpanda rpk topic create "uav.operator.${m}" -p 1 -r 1 >/dev/null
    done
    docker exec redpanda rpk topic list > "${LOGS}/topics_$(date -u +%H%M%S).txt" 2>&1 || true
}
live_run() {   # $1 session name, $2 registry (fleet|baseline), $3.. producer args
    local name="$1" reg="$2"; shift 2
    local regenv; regenv="$([ "$reg" = fleet ] && echo fleet || echo '')"
    echo; echo "== $(date -u +%H:%M:%S) UTC  live ${name}  (lanes: ${MODELS})"
    reset_topics
    set -m
    local pids=()
    for m in ${MODELS}; do
        log_cmd UAV_LANE="$m" UAV_REGISTRY="$regenv" python detect.py --contract \
            --ml-first "${BUN}/${m}.joblib" --registry "$reg"
        UAV_LANE="$m" UAV_REGISTRY="$regenv" \
            python detect.py --contract --ml-first "${BUN}/${m}.joblib" --registry "$reg" \
            > "${LOGS}/${name}_${m}_detector.log" 2>&1 &
        pids+=($!)
        log_cmd UAV_LANE="$m" python respond.py --model "${BUN}/${m}.joblib" --decision-window 15
        UAV_LANE="$m" python respond.py --model "${BUN}/${m}.joblib" --decision-window 15 \
            > "${LOGS}/${name}_${m}_responder.log" 2>&1 &
        pids+=($!)
    done
    log_cmd UAV_REGISTRY="$regenv" python sink.py "${SINK_DEST[@]}" --name "$name" --seconds 36000 \
        --decisions --lanes "$(echo ${MODELS} | tr ' ' ',')"
    UAV_REGISTRY="$regenv" \
        python sink.py "${SINK_DEST[@]}" --name "$name" --seconds 36000 --decisions \
        --lanes "$(echo ${MODELS} | tr ' ' ',')" > "${LOGS}/${name}_sink.log" 2>&1 &
    local p_sink=$!
    sleep 15
    run python produce.py "$@" 2>&1 | tee "${LOGS}/${name}_producer.log" | { grep -E "^(sent|sending)" || true; }
    echo "  producer done; draining 45 s"
    sleep 45
    kill -TERM "$p_sink"; wait "$p_sink" || true
    kill -INT "${pids[@]}" 2>/dev/null || true
    sleep 3
    kill -TERM "${pids[@]}" 2>/dev/null || true
    wait "${pids[@]}" 2>/dev/null || true
    set +m
    push "live-${name}"
}
broker_up() {
    REDPANDA_SMP=2 REDPANDA_MEMORY=2G docker compose up -d redpanda
    for _ in $(seq 1 60); do docker compose ps redpanda | grep -q "(healthy)" && break; sleep 2; done
    docker compose ps redpanda | grep -q "(healthy)" || { echo "Broker not healthy. Stop."; exit 1; }
}
if has live; then
    broker_up
    live_run "live-${TS}" fleet --synthetic "${DATA}/live_${TS}" --speed "$SPEED_SYN"
    if [ "$RECORDED" = 1 ]; then
        live_run "live-rec" baseline --speed "$SPEED_REC"
        if [ -n "$FAULT" ]; then
            live_run "live-recfault" baseline --speed "$SPEED_REC" \
                --fault "$FAULT" --fault-rate "$FAULT_RATE" --fault-seed "$FAULT_SEED"
        fi
        live_run "live-heldout" baseline --synthetic "${DATA}/heldout" --speed "$SPEED_REC"
    fi
fi

# ---- 7 evaluation: live vs online vs offline, same sessions ---------------
if has eval; then
    sets=("${TS}:live-${TS}:cache_live_${TS}.pkl")
    [ "$RECORDED" = 1 ] && sets+=("rec:live-rec:cache_rec.pkl")
    [ "$RECORDED" = 1 ] && [ -n "$FAULT" ] && sets+=("recfault:live-recfault:cache_recfault.pkl")
    for m in ${MODELS}; do
        for s in "${sets[@]}"; do
            IFS=: read -r ds name cache <<< "$s"
            run python tools/mlfirst_live_eval.py --archive "$ARCHIVE" --name "$name" --lane "$m" \
                --cache "${DATA}/${cache}" --bundle "${BUN}/${m}.joblib" --logs "$LOGS" \
                --out "${RES}/results_mlfirst_live_${m}_${ds}.json"
        done
    done
    if [ "$RECORDED" = 1 ]; then
        run python tools/mlfirst_clean_eval.py --archive "$ARCHIVE" --name live-heldout \
            --lanes ${MODELS} --out "${RES}/results_mlfirst_heldout_clean.json"
    fi
    push eval
fi

# ---- 7c reuse: the bundles of an earlier run (PREV), hash-checked -------
if has reuse; then
    [ -n "$PREV" ] || { echo "reuse needs PREV=<earlier work folder>. Stop."; exit 1; }
    (cd "$BUN" && sha256sum -c SHA256SUMS) | tee "${WORK}/env/prev_bundles_check.txt"
    mkdir -p "${WORK}/prev_ref"
    cp "${BUN}/SHA256SUMS" "${WORK}/prev_ref/bundles_SHA256SUMS"
    cp -r "${BUN}/thresholds" "${WORK}/prev_ref/" 2>/dev/null || true
    for f in git_state.txt settings.env MANIFEST.json; do cp "${PREV%/}/$f" "${WORK}/prev_ref/" 2>/dev/null || true; done
    (cd "$PDATA" && sha256sum cache_*.pkl) > "${WORK}/prev_ref/prev_caches_sha256.txt"
    push reuse
fi

# ---- 7d adversarial injection into the held-out clean recording ----------
# 4 attacks x 3 strengths x INJ_SEEDS runs, every bundle, online and offline
# (offline harness), then the 4 full-strength flights live through Kafka.
if has inject && [ "$RECORDED" = 1 ]; then
    run python tools/mlfirst_inject_eval.py \
        --flight bsc-reference/simulation/sessions/20260510_123058_Baseline.csv \
        --bundles "$BUN" --models ${MODELS} --seeds "$INJ_SEEDS" \
        --out "${RES}/results_mlfirst_inject.json" --export "${DATA}/inject_live" \
        2>&1 | tee "${LOGS}/inject_eval.log" | { grep -v Warning || true; }
    (cd "${DATA}/inject_live" && sha256sum *.csv *.pkl) > "${DATA}/inject_live_sha256.txt"
    push inject-offline
    broker_up
    live_run "live-inject" baseline --synthetic "${DATA}/inject_live" --speed "$SPEED_REC"
    for m in ${MODELS}; do
        run python tools/mlfirst_live_eval.py --archive "$ARCHIVE" --name live-inject --lane "$m" \
            --cache "${DATA}/inject_live/cache_inject_live.pkl" --bundle "${BUN}/${m}.joblib" \
            --logs "$LOGS" --out "${RES}/results_mlfirst_live_${m}_inject.json"
    done
    push inject
fi

# ---- 7e anomaly detectors on their own (offline harness) -----------------
if has anomaly; then
    caches=(--cache "${TS^^}=${PDATA}/cache_${TS}.pkl")
    [ -f "${PDATA}/cache_rec.pkl" ] && caches+=(--cache "REC=${PDATA}/cache_rec.pkl")
    [ -f "${DATA}/inject_live/cache_inject_live.pkl" ] && \
        caches+=(--cache "INJECT_FULL=${DATA}/inject_live/cache_inject_live.pkl")
    run python tools/mlfirst_anomaly_eval.py --bundles "$BUN" --models ${MODELS} "${caches[@]}" \
        --out "${RES}/results_mlfirst_anomaly.json" 2>&1 | tee "${LOGS}/anomaly_eval.log" | { grep -v Warning || true; }
    push anomaly
fi

# ---- 7b fault tolerance: kill the PRIMARY detector, then the broker -------
# One recording at FT_SPEED through the PRIMARY lane only. At FT_KILL_AT s the
# detector gets SIGKILL and is restarted FT_DOWN_S s later (same consumer
# group: it resumes from its last committed offset); at FT_BROKER_AT s the
# broker container is restarted. tools/mlfirst_ft_eval.py then counts lost and
# duplicated records, missing and repeated ML windows, and compares the
# isolations with the undisturbed simulation of the same file.
if has ft && [ "$FT" = 1 ] && [ "$RECORDED" = 1 ]; then
    broker_up
    reset_topics
    name="live-ft"; m="$PRIMARY"; CH="${LOGS}/${name}_chaos.txt"; : > "$CH"
    det_cmd=(python detect.py --contract --ml-first "${BUN}/${m}.joblib" --registry baseline)
    log_cmd UAV_LANE="$m" "${det_cmd[@]}"
    UAV_LANE="$m" "${det_cmd[@]}" > "${LOGS}/${name}_${m}_detector.log" 2>&1 &
    p_det=$!
    log_cmd UAV_LANE="$m" python respond.py --model "${BUN}/${m}.joblib" --decision-window 15
    UAV_LANE="$m" python respond.py --model "${BUN}/${m}.joblib" --decision-window 15 \
        > "${LOGS}/${name}_${m}_responder.log" 2>&1 &
    p_resp=$!
    log_cmd python sink.py "${SINK_DEST[@]}" --name "$name" --seconds 36000 --decisions --lanes "$m"
    python sink.py "${SINK_DEST[@]}" --name "$name" --seconds 36000 --decisions --lanes "$m" \
        > "${LOGS}/${name}_sink.log" 2>&1 &
    p_sink=$!
    sleep 15
    (   # the chaos schedule, relative to the producer start
        sleep "$FT_KILL_AT"
        echo "$(date -u +%H:%M:%S) +${FT_KILL_AT}s SIGKILL detector pid ${p_det}" >> "$CH"
        kill -9 "$p_det" 2>/dev/null || true
        sleep "$FT_DOWN_S"
        UAV_LANE="$m" "${det_cmd[@]}" >> "${LOGS}/${name}_${m}_detector.log" 2>&1 &
        echo $! > "${LOGS}/${name}_det2.pid"
        echo "$(date -u +%H:%M:%S) +$((FT_KILL_AT + FT_DOWN_S))s detector restarted pid $!" >> "$CH"
        sleep $((FT_BROKER_AT - FT_KILL_AT - FT_DOWN_S))
        echo "$(date -u +%H:%M:%S) +${FT_BROKER_AT}s docker restart redpanda" >> "$CH"
        docker restart redpanda >> "$CH" 2>&1
        echo "$(date -u +%H:%M:%S) broker back" >> "$CH"
    ) &
    p_chaos=$!
    log_cmd python produce.py --synthetic "${DATA}/ft" --speed "$FT_SPEED"
    python produce.py --synthetic "${DATA}/ft" --speed "$FT_SPEED" 2>&1 \
        | tee "${LOGS}/${name}_producer.log" | { grep -E "^(sent|sending)" || true; }
    wait "$p_chaos" || true
    echo "  producer done; draining 60 s"; sleep 60
    kill -TERM "$p_sink"; wait "$p_sink" || true
    kill -INT "$p_resp" "$(cat "${LOGS}/${name}_det2.pid" 2>/dev/null)" 2>/dev/null || true
    sleep 3
    kill -TERM "$p_resp" "$(cat "${LOGS}/${name}_det2.pid" 2>/dev/null)" 2>/dev/null || true
    run python tools/mlfirst_ft_eval.py --archive "$ARCHIVE" --name "$name" --lane "$m" \
        --csv "${DATA}/ft/synth_ft.csv" --bundle "${BUN}/${m}.joblib" --attack "$FT_ATTACK" \
        --chaos "$CH" --out "${RES}/results_mlfirst_fault_tolerance.json"
    push ft
fi

# ---- 8 ML-first scaling through Kafka (primary model) --------------------
if has scale; then
    broker_up
    SB="${BUN}/${PRIMARY}.joblib"
    run python tools/scale_test.py consumers --copies "${SCALE_COPIES##* }" --consumers $SCALE_CONSUMERS \
        --reps "$SCALE_REPS" --ml-first "$SB" --out "${RES}/results_scaling_consumers_mlfirst.json"
    run python tools/scale_test.py swarm --copies $SCALE_COPIES --reps "$SCALE_REPS" \
        --ml-first "$SB" --out "${RES}/results_scaling_swarm_mlfirst.json"
    if [ "$QUICK" = 1 ]; then
        run python tools/scale_test.py latency --rates 1000 --seconds 3 --ml-first "$SB" \
            --out "${RES}/results_scaling_latency_mlfirst.json"
    else
        run python tools/scale_test.py latency --ml-first "$SB" --out "${RES}/results_scaling_latency_mlfirst.json"
    fi
    push scale
fi

# ---- 8b training-time scaling: the 5 models on S26 copied k times ---------
if has trainscale; then
    run python tools/train_scale_mlfirst.py --train "${DATA}/cache_s26.pkl" \
        --test "${DATA}/cache_live_${TS}.pkl" --factors $TRAIN_FACTORS --models ${MODELS} \
        --cap "$TRAIN_CAP" --out "${RES}/results_train_scale_mlfirst.json"
    push trainscale
fi

# ---- 8c Soda Core cross-check of the archived records ---------------------
# Our contract and Soda Core on the same archived Parquet of the recorded
# flights (clean and with faults). SODA_ARCHIVE=<archive of an earlier run>
# checks that run (default: this run's archive). Soda lives in .venv-soda.
if has soda; then
    if [ ! -x .venv-soda/bin/python ]; then
        run python -m venv .venv-soda
        run .venv-soda/bin/pip install -q -r requirements-soda.txt
    fi
    .venv-soda/bin/pip freeze > "${WORK}/env/pip_freeze_soda.txt" 2>&1 || true
    run env UAV_SODA_PYTHON=.venv-soda/bin/python python tools/mlfirst_soda.py \
        --archive "${SODA_ARCHIVE:-$ARCHIVE}" --groups ${SODA_GROUPS:-live-rec-flight live-recfault-flight} \
        --out-dir "${RES}"
    cp -a results_soda_runs "${WORK}/soda_runs" 2>/dev/null || true
    push soda
fi

# ---- 9 table and figure ---------------------------------------------------
if has report; then
    run python tools/mlfirst_report.py --results "$RES" --out "${RES}/report"
    push report
fi

tar czf "${WORK}.tar.gz" -C "$(dirname "$WORK")" "$(basename "$WORK")"
if [[ "$DEST" == s3://* ]]; then aws s3 cp "${WORK}.tar.gz" "${ARCHIVE}/mlfirst_results.tar.gz" --only-show-errors; fi
echo; echo "Done. Everything is in ${ARCHIVE}/ (run/ = work folder with MANIFEST.json; Parquet archive and _decisions alongside)."
