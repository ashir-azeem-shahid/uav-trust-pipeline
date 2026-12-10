#!/usr/bin/env bash
# The pipeline end to end, live and autonomous:
#   producer -> Kafka -> detector (DQ + rule + ML) -> uav.verdict
#            -> responder (auto-isolation) -> uav.action -> dashboard
#
# Starts the broker if needed, trains the ML models if they are missing, runs
# the detector, the responder and the dashboard in the background (tmux
# session "uav"), waits for you to connect the dashboard, then sends every
# recorded flight at 10x speed, one after another. No attack is named: the
# sender stands in for the drones and the pipeline finds out by itself.
#
# Usage (from the repo root, venv created):
#   bash tools/live_demo.sh                    # every recorded flight in turn
#   bash tools/live_demo.sh trust_corrupt      # same, with a benign fault on 5%
#                                              # of records (see faults.py)
#   SPEED=5 SESSION=Sybil bash tools/live_demo.sh   # debugging: one recording only
#   GRACE=20 bash tools/live_demo.sh           # longer override countdown
#
# Afterwards:  tmux attach -t uav   to see the detector's output
#              (Ctrl+B then D to leave it running, Ctrl+B then & to close a window)
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck disable=SC1091
source .venv/bin/activate

FAULT="${1:-}"
SPEED="${SPEED:-10}"
SESSION="${SESSION:-}"          # empty = all recorded flights
GRACE="${GRACE:-10}"
TOPICS="uav.telemetry uav.verdict uav.operator uav.action"

if [ ! -f models/ml.joblib ]; then
    echo "Training the ML models (first run only, about a minute)..."
    # --out elsewhere: --no-eval would overwrite the committed results_ml.json
    # (the Evaluation step reads it) with one that has no evaluation in it.
    python train_ml.py --no-eval --states --out /tmp/ml_train.json >/dev/null
fi

# Soda Core, for the dashboard's "Re-run Soda" (Data quality step). It lives in
# its own environment so its packages cannot move the pipeline's pinned ones.
if [ ! -x .venv-soda/bin/python ]; then
    echo "Installing Soda Core in its own environment (first run only, about a minute)..."
    { python -m venv .venv-soda && .venv-soda/bin/pip install -q -r requirements-soda.txt >/dev/null; } \
        || echo "  Soda Core could not be installed; the dashboard's Re-run Soda stays off."
fi

if ! command -v tmux >/dev/null; then
    echo "Installing tmux..."
    # A fresh Codespace has no package lists yet, so install alone fails with
    # "has no installation candidate".
    sudo apt-get update -qq >/dev/null
    sudo apt-get install -y -qq tmux >/dev/null
fi

echo "Starting the broker..."
docker compose up -d >/dev/null
for _ in $(seq 1 30); do
    if docker compose ps redpanda | grep -q "(healthy)"; then break; fi
    sleep 2
done
docker compose ps redpanda | grep -q "(healthy)" || { echo "Broker not healthy"; exit 1; }

# Fresh topics every run. Otherwise messages and verdicts left over from an
# earlier run would be processed first and appear in the demo as a second,
# stale alert. Deleting a topic also clears the consumer offsets on it.
echo "Resetting topics for a clean run..."
sleep 3   # let the compose init job finish its own topic creation first
# shellcheck disable=SC2086
docker exec redpanda rpk topic delete ${TOPICS} >/dev/null 2>&1 || true
sleep 1
docker exec redpanda rpk topic create uav.telemetry -p 4 -r 1 >/dev/null 2>&1 || true
docker exec redpanda rpk topic create uav.verdict   -p 4 -r 1 >/dev/null 2>&1 || true
docker exec redpanda rpk topic create uav.operator  -p 1 -r 1 >/dev/null 2>&1 || true
docker exec redpanda rpk topic create uav.action    -p 1 -r 1 >/dev/null 2>&1 || true
for t in ${TOPICS}; do
    docker exec redpanda rpk topic list | grep -qE "(^|[[:space:]])${t}([[:space:]]|$)" \
        || { echo "Topic ${t} missing after reset"; exit 1; }
done

# Where to open the dashboard. In a Codespace, its forwarded URL. On EC2, the
# public address from the instance metadata (IMDSv2). Otherwise localhost.
# The metadata answer is only used if it is an IPv4 address: elsewhere the
# request can come back as an HTML error page, which must not be printed.
if [ -n "${CODESPACE_NAME:-}" ]; then
    DOMAIN="${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-app.github.dev}"
    URL="https://${CODESPACE_NAME}-8501.${DOMAIN}  (or: Ports tab -> 8501 -> globe icon)"
else
    TOKEN=$(curl -s -f -m 2 -X PUT http://169.254.169.254/latest/api/token \
            -H "X-aws-ec2-metadata-token-ttl-seconds: 60" 2>/dev/null || true)
    HOST=$(curl -s -f -m 2 -H "X-aws-ec2-metadata-token: ${TOKEN}" \
           http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null || true)
    [[ "${HOST}" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || HOST=localhost
    URL="http://${HOST}:8501"
fi

tmux kill-session -t uav 2>/dev/null || true
tmux new-session -d -s uav -n detector \
    "source .venv/bin/activate && python detect.py --ml --contract; bash"
tmux new-window -t uav -n responder \
    "source .venv/bin/activate && python respond.py --decision-window 15; bash"
tmux new-window -t uav -n sink \
    "source .venv/bin/activate && python sink.py --local out/ --seconds 3600 --contract --quarantine --events --decisions; bash"
tmux new-window -t uav -n dashboard \
    "source .venv/bin/activate && UAV_ARCHIVE=out streamlit run app.py --server.address 0.0.0.0 \
     --server.port 8501 --server.headless true; bash"
# the simpler dashboard, next to the full one, to compare the two (port 8502)
tmux new-window -t uav -n simple \
    "source .venv/bin/activate && streamlit run app_simple.py --server.address 0.0.0.0 \
     --server.port 8502 --server.headless true; bash"
sleep 3

echo
echo "Detector (rule + DQ + ML), responder (trust states, 15 s override window) and dashboard are running."
echo
echo "  1. Open  ${URL}"
echo "     The simpler dashboard is on port 8502 (same data, fewer pages)."
echo "  2. Left panel (Live is the default): Start from: New messages only -> Connect"
echo "  3. Wait about 5 seconds after it says it is waiting for messages"
echo "     (the dashboard needs a moment to join the topics)"
echo
read -r -p "  Then press Enter here to start the sender... "

echo
echo "Sending ${SESSION:-all recorded flights} at ${SPEED}x${FAULT:+ with fault: ${FAULT}}. Watch the dashboard."
python produce.py ${SESSION:+"${SESSION}"} --speed "${SPEED}" ${FAULT:+--fault "${FAULT}"}

echo
echo "Sender finished. The detector, responder and dashboard keep running."
echo "  Their output:     tmux attach -t uav   (Ctrl+B then N for the next window)"
echo "  Actions taken:    docker exec redpanda rpk topic consume uav.action -o start -n 20"
echo "  Stop everything:  tmux kill-session -t uav"
