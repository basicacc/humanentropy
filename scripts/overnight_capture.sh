#!/bin/bash
# overnight_capture.sh
# Captures all covert channel variants as individual pcap files.
# Processes them offline into feature CSV + sequence CSV after all captures finish.
#
# All 80 variants: doh(16) + https(20) + websocket(16) + icmp(16) + dns_txt(12)
# Time: 80 variants x DURATION seconds
#   DURATION=120 -> ~2.7 hours
#   DURATION=180 -> ~4 hours
#   DURATION=300 -> ~6.7 hours
#
# Usage:
#   SUDO_PASS="yourpass" bash scripts/overnight_capture.sh
#   SUDO_PASS="yourpass" DURATION=120 bash scripts/overnight_capture.sh

set -e
cd "$(dirname "$0")/.."

DURATION=${DURATION:-120}
INTERVAL=${BEACON_INTERVAL:-2.0}
SUDO_PASS=${SUDO_PASS:?"Set SUDO_PASS env var"}
VENV_PYTHON="$(pwd)/venv/bin/python"
PCAP_DIR="$(pwd)/data/captures_train/covert"
FEATURE_OUT="$(pwd)/data/processed/train/real_covert.csv"
SEQ_OUT="$(pwd)/data/processed/train/sequences_covert.csv"

BR_IFACE=$(ip -o link show | grep 'br-' | awk '{print $2}' | tr -d ':' | head -1)

echo "================================================"
echo " HumanEntropy Overnight Covert Capture"
echo " Interface : $BR_IFACE"
echo " Duration  : ${DURATION}s per variant"
echo " Variants  : 80 total (doh/https/websocket/icmp/dns_txt)"
echo " Estimated : $(( 80 * DURATION / 3600 ))h $(( (80 * DURATION % 3600) / 60 ))m"
echo " Started   : $(date)"
echo "================================================"

if [ -z "$BR_IFACE" ]; then
    echo "[ERROR] No br-* interface found. Is Docker running?"
    exit 1
fi

mkdir -p "$PCAP_DIR"

docker compose up -d victim
sleep 5
echo "[*] Victim is up"

# ============================================================
# Run one variant: start tcpdump, run attacker, stop tcpdump
# ============================================================
run_variant() {
    local channel=$1
    local mode=$2
    local timestamp
    timestamp=$(date +%Y%m%d_%H%M%S)
    local pcap_file="$PCAP_DIR/covert_${channel}_${mode}_${timestamp}.pcap"

    echo "[*] === ${channel^^} / ${mode} ==="

    # Start tcpdump for this variant
    echo "$SUDO_PASS" | sudo -S tcpdump -i "$BR_IFACE" -w "$pcap_file" \
        -q 2>/dev/null &
    local TCPDUMP_PID=$!
    sleep 1

    # Run attacker for this variant
    CHANNEL_FILTER="$channel" MODE_FILTER="$mode" \
    DURATION=$DURATION BEACON_INTERVAL=$INTERVAL \
    docker compose up --abort-on-container-exit attacker 2>/dev/null || true

    # Stop tcpdump
    echo "$SUDO_PASS" | sudo -S kill $TCPDUMP_PID 2>/dev/null || true
    sleep 1
    echo "    Saved: $pcap_file ($(du -sh "$pcap_file" 2>/dev/null | cut -f1))"
}

# DoH — 4 modes
for MODE in normal jitter burst random; do
    run_variant doh $MODE
done

# HTTPS — 4 modes
for MODE in normal jitter burst random; do
    run_variant https $MODE
done

# WebSocket — 4 modes
for MODE in normal jitter burst random; do
    run_variant websocket $MODE
done

# ICMP — 4 modes
for MODE in normal jitter burst random; do
    run_variant icmp $MODE
done

# DNS-TXT — 4 modes
for MODE in normal jitter burst random; do
    run_variant dns_txt $MODE
done

echo ""
echo "================================================"
echo " All captures done at $(date)"
echo " Processing pcaps -> features + sequences..."
echo "================================================"

# Remove old real_covert.csv so we rebuild clean
rm -f "$FEATURE_OUT"
rm -f "$SEQ_OUT"

for pcap in "$PCAP_DIR"/covert_*.pcap; do
    [ -f "$pcap" ] || continue

    fname=$(basename "$pcap" .pcap)
    rest=${fname#covert_}
    channel=${rest%%_*}
    tmp=${rest#${channel}_}
    mode=${tmp%%_2026*}  # strip timestamp suffix

    echo "[process] $channel/$mode — $(basename $pcap)"

    if [ "$channel" = "doh" ] || [ "$channel" = "https" ]; then
        "$VENV_PYTHON" scripts/pcap_to_features.py \
            --pcap "$pcap" --label 1 \
            --channel "$channel" --mode "$mode" \
            --aggregate-endpoints \
            --min-packets 5 --window-size 20 --window-step 10 \
            --out "$FEATURE_OUT" --append \
            --sequence-csv "$SEQ_OUT"
    else
        "$VENV_PYTHON" scripts/pcap_to_features.py \
            --pcap "$pcap" --label 1 \
            --channel "$channel" --mode "$mode" \
            --min-packets 5 --window-size 20 --window-step 10 \
            --out "$FEATURE_OUT" --append \
            --sequence-csv "$SEQ_OUT"
    fi
done

echo ""
echo "================================================"
echo " Done at $(date)"
NFEATS=$(tail -n +2 "$FEATURE_OUT" 2>/dev/null | wc -l || echo 0)
NSEQS=$(tail -n +2 "$SEQ_OUT" 2>/dev/null | wc -l || echo 0)
echo " Feature rows : $NFEATS -> $FEATURE_OUT"
echo " Sequences    : $NSEQS  -> $SEQ_OUT"
echo ""
echo " Next steps:"
echo "   # Merge training data:"
echo "   bash scripts/build_train_dataset.sh"
echo ""
echo "   # Build full sequence dataset for LSTM:"
echo "   bash scripts/build_sequence_dataset.sh"
echo ""
echo "   # Train:"
echo "   venv/bin/python -m src.training.train \\"
echo "     --data data/processed/train/train_full.csv \\"
echo "     --epochs 120 --lr 0.0005 --early-stop 15 --cv 5"
echo "================================================"
