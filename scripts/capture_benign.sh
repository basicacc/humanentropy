#!/bin/bash
# scripts/capture_benign.sh
# Make executable: chmod +x scripts/capture_benign.sh
#
# Captures benign traffic while benign_traffic.py runs.
# Usage: bash scripts/capture_benign.sh [duration_seconds] [output_dir]
# Requires: nicolaka/netshoot Docker image (for privileged tcpdump without sudo)

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)

DURATION=${1:-3600}
OUTPUT_DIR=${2:-"$REPO_ROOT/data/captures"}
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR=$(realpath "$OUTPUT_DIR")

# Find main outbound network interface
MAIN_IF=$(ip route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1); exit}')
if [ -z "$MAIN_IF" ]; then
    echo "[capture] ERROR: Could not determine main network interface."
    exit 1
fi
echo "[capture] Capturing on $MAIN_IF for ${DURATION}s..."

PCAP_FILE="$OUTPUT_DIR/benign_$(date +%Y%m%d_%H%M%S).pcap"

# Clear any stale capture container from an interrupted earlier run.
docker stop he_benign_capture 2>/dev/null || true
docker rm -f he_benign_capture 2>/dev/null || true

# Start capture in privileged container (avoids sudo tcpdump on host)
docker run --rm -d --name he_benign_capture \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$OUTPUT_DIR:/output" \
  nicolaka/netshoot \
  tcpdump -i "$MAIN_IF" -w "/output/$(basename $PCAP_FILE)" \
    -q not port 22  # exclude SSH to avoid capturing this terminal session

echo "[capture] Starting benign traffic generator for ${DURATION}s..."
source "$REPO_ROOT/venv/bin/activate" 2>/dev/null || true
python "$SCRIPT_DIR/benign_traffic.py" --duration "$DURATION" --verbose &
TRAFFIC_PID=$!

# Wait for duration then clean up
sleep "$DURATION"
kill $TRAFFIC_PID 2>/dev/null || true
wait $TRAFFIC_PID 2>/dev/null || true

docker stop he_benign_capture 2>/dev/null || true
sleep 1

echo "[capture] Done. Pcap saved to: $PCAP_FILE"
echo ""
echo "[capture] Next — convert to features and add to training data:"
echo "  source venv/bin/activate.fish"
echo "  python scripts/pcap_to_features.py --benign-pcap $PCAP_FILE \\"
echo "      --out data/processed/real.csv \\"
echo "      --min-packets 6 --window-size 20 --window-step 10"
echo ""
echo "  # Then retrain:"
echo "  python src/training/train.py --data data/processed/real.csv \\"
echo "      --model-out models/classifier.pt --scaler-out models/scaler.pkl --cv 5"
