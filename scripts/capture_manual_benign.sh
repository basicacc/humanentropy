#!/bin/bash
# Usage:
#   bash scripts/capture_manual_benign.sh [duration_seconds] [output_dir]
#
# Example:
#   bash scripts/capture_manual_benign.sh 3600 data/captures/benign_manual
#
# Captures real host-side benign traffic while you browse/work normally.
# It does not launch benign_traffic.py. Start this, use the machine normally,
# then let it stop automatically after the chosen duration.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)

DURATION=${1:-3600}
OUTPUT_DIR=${2:-"$REPO_ROOT/data/captures/benign_manual"}
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR=$(realpath "$OUTPUT_DIR")

# Find main outbound network interface
MAIN_IF=$(ip route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1); exit}')
if [ -z "$MAIN_IF" ]; then
    echo "[capture] ERROR: Could not determine main network interface."
    exit 1
fi

PCAP_FILE="$OUTPUT_DIR/benign_manual_$(date +%Y%m%d_%H%M%S).pcap"

cleanup() {
    docker stop he_manual_benign_capture 2>/dev/null || true
}

trap cleanup EXIT

echo "[capture] Manual benign capture on $MAIN_IF for ${DURATION}s..."
echo "[capture] Output: $PCAP_FILE"
echo "[capture] Use the host normally during this window: browse, stream, work, search, read docs."
echo "[capture] Avoid running covert lab traffic during this capture."

docker stop he_manual_benign_capture 2>/dev/null || true
docker rm -f he_manual_benign_capture 2>/dev/null || true

docker run --rm -d --name he_manual_benign_capture \
  --network host \
  --cap-add NET_RAW --cap-add NET_ADMIN \
  -v "$OUTPUT_DIR:/output" \
  nicolaka/netshoot \
  tcpdump -i "$MAIN_IF" -w "/output/$(basename "$PCAP_FILE")" -q not port 22

sleep "$DURATION"

trap - EXIT
cleanup

echo "[capture] Done. Pcap saved to: $PCAP_FILE"
echo ""
echo "[capture] Next — convert to benign features:"
echo "  source venv/bin/activate.fish"
echo "  python scripts/pcap_to_features.py --benign-pcap $PCAP_FILE \\"
echo "      --out data/processed/real_benign.csv \\"
echo "      --min-packets 6 --window-size 20 --window-step 10"
