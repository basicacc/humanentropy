#!/bin/bash
# Usage:
#   bash scripts/capture_traffic.sh [channel] [mode] [duration_seconds] [output_dir]
#
# Examples:
#   bash scripts/capture_traffic.sh doh normal 300
#   bash scripts/capture_traffic.sh websocket burst 180 /tmp/captures
#   bash scripts/capture_traffic.sh all all 300
#
# Captures labeled covert traffic from the Docker lab and saves one pcap
# matching the requested channel/mode scope.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)

CHANNEL=${1:-all}
MODE=${2:-all}
DURATION=${3:-300}
OUTPUT_DIR=${4:-"$REPO_ROOT/data/captures"}

case "$CHANNEL" in
    all|doh|https|websocket|icmp) ;;
    *)
        echo "[capture] ERROR: channel must be one of: all, doh, https, websocket, icmp"
        exit 1
        ;;
esac

case "$MODE" in
    all|normal|jitter|burst|random) ;;
    *)
        echo "[capture] ERROR: mode must be one of: all, normal, jitter, burst, random"
        exit 1
        ;;
esac

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR=$(realpath "$OUTPUT_DIR")

compose() {
    docker compose -f "$REPO_ROOT/docker-compose.yml" "$@"
}

COMPOSE_PROJECT=$(basename "$REPO_ROOT" | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:]')
NETWORK_NAME="${COMPOSE_PROJECT}_covert_net"
CAPTURE_NAME="he_capture"
PCAP_BASENAME="covert_${CHANNEL}_${MODE}_$(date +%Y%m%d_%H%M%S).pcap"
PCAP_FILE="$OUTPUT_DIR/$PCAP_BASENAME"

cleanup() {
    echo "[capture] Stopping capture..."
    docker stop "$CAPTURE_NAME" 2>/dev/null || true

    echo "[capture] Stopping containers..."
    compose down >/dev/null 2>&1 || true
}

trap cleanup EXIT

echo "[capture] Starting docker compose victim..."
compose up -d victim
sleep 3

echo "[capture] Finding bridge interface..."
NETWORK_ID=$(docker network inspect "$NETWORK_NAME" --format '{{.Id}}' 2>/dev/null || true)
if [ -z "$NETWORK_ID" ]; then
    echo "[capture] ERROR: network $NETWORK_NAME not found. Is docker compose running?"
    exit 1
fi
BRIDGE_IF="br-${NETWORK_ID:0:12}"
echo "[capture] Bridge interface: $BRIDGE_IF"

if ! ip link show "$BRIDGE_IF" &>/dev/null; then
    echo "[capture] ERROR: Interface $BRIDGE_IF not found."
    ip link show | grep br- || true
    exit 1
fi

echo "[capture] Capturing on $BRIDGE_IF -> $PCAP_FILE"

docker stop "$CAPTURE_NAME" 2>/dev/null || true
docker rm -f "$CAPTURE_NAME" 2>/dev/null || true

docker run --rm -d --name "$CAPTURE_NAME" \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$OUTPUT_DIR:/output" \
  nicolaka/netshoot \
  tcpdump -i "$BRIDGE_IF" -w "/output/$PCAP_BASENAME" -q

echo "[capture] Starting attacker channel=$CHANNEL mode=$MODE duration=${DURATION}s..."
env CHANNEL_FILTER="$CHANNEL" MODE_FILTER="$MODE" DURATION="$DURATION" \
  docker compose -f "$REPO_ROOT/docker-compose.yml" up --abort-on-container-exit attacker

trap - EXIT
cleanup

echo "[capture] Done. Pcap saved to: $PCAP_FILE"
echo ""
echo "[capture] Next steps — convert pcap to features:"
echo "  source venv/bin/activate.fish"
echo "  python scripts/pcap_to_features.py --pcap $PCAP_FILE \\"
echo "      --label 1 --channel $CHANNEL --mode $MODE \\"
if [ "$CHANNEL" = "doh" ] || [ "$CHANNEL" = "https" ]; then
    echo "      --aggregate-endpoints \\"
fi
echo "      --out data/processed/real.csv --append"
