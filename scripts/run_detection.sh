#!/bin/bash
# run_detection.sh — Start the full HumanEntropy detection system.
#
# Usage:
#   sudo bash scripts/run_detection.sh [interface]
#   sudo bash scripts/run_detection.sh eth0
#   sudo bash scripts/run_detection.sh wlan0
#
# What it starts:
#   1. Flask dashboard          → http://localhost:5000
#   2. Live feature stream      → JSON features on stdout
#   3. Python pipeline          → 3-layer detection, alerts to dashboard
#
# Stop everything: Ctrl+C

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
MODEL="$REPO_ROOT/models/classifier.pt"
SCALER="$REPO_ROOT/models/scaler.pkl"
DASHBOARD_URL="http://localhost:5000"
DASHBOARD_PORT=5000
COLLECTOR="$REPO_ROOT/src/capture/collector"
LIVE_STREAM="$REPO_ROOT/scripts/live_feature_stream.py"
VENV="$REPO_ROOT/venv/bin/python"
USE_C_COLLECTOR=${USE_C_COLLECTOR:-0}

# --- NN threshold: auto-load from training if available ---
THRESHOLD_FILE="$REPO_ROOT/models/threshold.json"
if [ -f "$THRESHOLD_FILE" ]; then
    NN_THRESHOLD=$(python3 -c "import json; print(json.load(open('$THRESHOLD_FILE'))['threshold'])" 2>/dev/null || echo "0.5")
    echo "[run] Loaded threshold=$NN_THRESHOLD from $THRESHOLD_FILE"
else
    NN_THRESHOLD=0.5
    echo "[run] No threshold.json found, using default=$NN_THRESHOLD"
fi

# --- Interface: auto-detect Docker bridge if running, else use arg or default ---
auto_detect_interface() {
    # 1. Explicit argument takes priority
    if [ -n "${1:-}" ]; then
        echo "$1"
        return
    fi

    # 2. Try to find the Docker bridge for humanentropy compose network
    local docker_bridge
    docker_bridge=$(docker network inspect he_net \
        --format '{{.Options}}' 2>/dev/null \
        | grep -oP 'com\.docker\.network\.bridge\.name:\K[^\s\]]+' 2>/dev/null || true)

    if [ -z "$docker_bridge" ]; then
        # Fallback: find any br-* bridge that's UP
        docker_bridge=$(ip -o link show type bridge 2>/dev/null \
            | grep 'br-' | awk -F': ' '{print $2}' | head -1 || true)
    fi

    if [ -n "$docker_bridge" ] && ip link show "$docker_bridge" &>/dev/null; then
        echo "$docker_bridge"
        return
    fi

    # 3. Fallback: default route interface
    ip route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1); exit}'
}

IFACE=$(auto_detect_interface "${1:-}")
LAB_FLAG=""
if [[ "$IFACE" == br-* ]]; then
    LAB_FLAG="--lab"
    echo "[run] Docker bridge detected — using --lab mode for low latency"
fi

# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
if [ "$EUID" -ne 0 ]; then
    echo "[run] ERROR: Must run as root (needs pcap privileges)."
    echo "  sudo bash scripts/run_detection.sh $IFACE"
    exit 1
fi

if [ -z "$IFACE" ]; then
    echo "[run] ERROR: Could not detect network interface. Pass it explicitly:"
    echo "  sudo bash scripts/run_detection.sh wlan0"
    exit 1
fi

if ! ip link show "$IFACE" &>/dev/null; then
    echo "[run] ERROR: Interface '$IFACE' not found."
    echo "  Available interfaces:"
    ip -o link show | awk -F': ' '{print "    " $2}'
    exit 1
fi

if [ "$USE_C_COLLECTOR" = "1" ] && [ ! -f "$COLLECTOR" ]; then
    echo "[run] Collector binary not found — building..."
    make -C "$REPO_ROOT/src/capture"
fi

if [ ! -f "$MODEL" ]; then
    echo "[run] WARNING: Model not found at $MODEL — Layer 2 will be disabled."
fi

# ---------------------------------------------------------------------------
# Cleanup on exit
# ---------------------------------------------------------------------------
PIDS=()
cleanup() {
    echo ""
    echo "[run] Shutting down..."
    for pid in "${PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    echo "[run] Stopped."
}
trap cleanup EXIT INT TERM

# ---------------------------------------------------------------------------
# 1. Init dashboard DB and start Flask
# ---------------------------------------------------------------------------
echo "[run] Initialising dashboard database..."
"$VENV" -c "
import sys; sys.path.insert(0, '.')
from src.dashboard.app import init_db, app
init_db()
print('[run] DB ready.')
"

echo "[run] Starting dashboard on http://localhost:$DASHBOARD_PORT ..."
"$VENV" src/dashboard/app.py &
PIDS+=($!)
sleep 2

# Check dashboard is up
if ! curl -sf "$DASHBOARD_URL" >/dev/null 2>&1; then
    echo "[run] WARNING: Dashboard may not have started yet. Continuing anyway..."
fi

echo "[run] Dashboard running at $DASHBOARD_URL"

# ---------------------------------------------------------------------------
# 2. Start live feature stream piped through Python pipeline
# ---------------------------------------------------------------------------
echo "[run] Starting feature stream on interface: $IFACE"
echo "[run] NN threshold: $NN_THRESHOLD  (raise to reduce false positives)"
echo "[run] Press Ctrl+C to stop."
echo ""

if [ "$USE_C_COLLECTOR" = "1" ]; then
    "$COLLECTOR" "$IFACE" 2>/dev/null | \
        "$VENV" -m src.engine.pipeline \
            --model "$MODEL" \
            --scaler "$SCALER" \
            --nn-threshold "$NN_THRESHOLD" \
            --dashboard-url "$DASHBOARD_URL" &
else
    "$VENV" "$LIVE_STREAM" "$IFACE" $LAB_FLAG 2>/dev/null | \
        "$VENV" -m src.engine.pipeline \
            --model "$MODEL" \
            --scaler "$SCALER" \
            --nn-threshold "$NN_THRESHOLD" \
            --dashboard-url "$DASHBOARD_URL" &
fi
PIDS+=($!)

# Wait for pipeline to exit (Ctrl+C will trigger cleanup)
wait "${PIDS[-1]}"
