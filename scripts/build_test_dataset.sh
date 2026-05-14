#!/bin/bash
# Build an unseen test dataset from fresh captured pcaps only.
#
# Usage:
#   bash scripts/build_test_dataset.sh
#
# Optional environment overrides:
#   BENIGN_MIN_PACKETS=10
#   COVERT_MIN_PACKETS=5

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

TEST_CAPTURE_ROOT="$REPO_ROOT/data/captures_test"
TEST_PROCESSED_ROOT="$REPO_ROOT/data/processed/test"
mkdir -p "$TEST_PROCESSED_ROOT"

BENIGN_MIN_PACKETS=${BENIGN_MIN_PACKETS:-6}
COVERT_MIN_PACKETS=${COVERT_MIN_PACKETS:-3}
BENIGN_WINDOW_SIZE=${BENIGN_WINDOW_SIZE:-20}
BENIGN_WINDOW_STEP=${BENIGN_WINDOW_STEP:-10}
BENIGN_AGGREGATE_ENDPOINTS=${BENIGN_AGGREGATE_ENDPOINTS:-1}
BENIGN_BURST_GAP=${BENIGN_BURST_GAP:-1.25}
BENIGN_MIN_CONNECTION_BYTES=${BENIGN_MIN_CONNECTION_BYTES:-32}
COVERT_WINDOW_SIZE=${COVERT_WINDOW_SIZE:-20}
COVERT_WINDOW_STEP=${COVERT_WINDOW_STEP:-10}

TEST_BENIGN_CSV="$TEST_PROCESSED_ROOT/test_benign.csv"
TEST_COVERT_CSV="$TEST_PROCESSED_ROOT/test_covert.csv"
TEST_FULL_CSV="$TEST_PROCESSED_ROOT/test_unseen.csv"

rm -f "$TEST_BENIGN_CSV" "$TEST_COVERT_CSV" "$TEST_FULL_CSV"

benign_count=0
covert_count=0

for p in "$TEST_CAPTURE_ROOT"/benign/*.pcap; do
  [ -f "$p" ] || continue
  benign_count=$((benign_count + 1))
  benign_args=(
    "$REPO_ROOT/scripts/pcap_to_features.py"
    --benign-pcap "$p"
    --out "$TEST_BENIGN_CSV"
    --append
    --min-packets "$BENIGN_MIN_PACKETS"
    --window-size "$BENIGN_WINDOW_SIZE"
    --window-step "$BENIGN_WINDOW_STEP"
    --benign-burst-gap "$BENIGN_BURST_GAP"
    --benign-min-connection-bytes "$BENIGN_MIN_CONNECTION_BYTES"
  )
  if [ "$BENIGN_AGGREGATE_ENDPOINTS" = "1" ]; then
    benign_args+=(--aggregate-endpoints)
  fi
  python "${benign_args[@]}"
done

for p in "$TEST_CAPTURE_ROOT"/covert/covert_*.pcap; do
  [ -f "$p" ] || continue

  covert_count=$((covert_count + 1))
  name=$(basename "$p" .pcap)
  rest=${name#covert_}
  channel=${rest%%_*}
  tmp=${rest#${channel}_}
  mode=${tmp%%_*}

  if [ "$channel" = "doh" ] || [ "$channel" = "https" ]; then
    python "$REPO_ROOT/scripts/pcap_to_features.py" \
      --pcap "$p" \
      --label 1 \
      --channel "$channel" \
      --mode "$mode" \
      --aggregate-endpoints \
      --min-packets "$COVERT_MIN_PACKETS" \
      --window-size "$COVERT_WINDOW_SIZE" \
      --window-step "$COVERT_WINDOW_STEP" \
      --out "$TEST_COVERT_CSV" \
      --append
  else
    python "$REPO_ROOT/scripts/pcap_to_features.py" \
      --pcap "$p" \
      --label 1 \
      --channel "$channel" \
      --mode "$mode" \
      --min-packets "$COVERT_MIN_PACKETS" \
      --window-size "$COVERT_WINDOW_SIZE" \
      --window-step "$COVERT_WINDOW_STEP" \
      --out "$TEST_COVERT_CSV" \
      --append
  fi
done

if [ "$benign_count" -eq 0 ] && [ "$covert_count" -eq 0 ]; then
  echo "[build-test] No test pcaps found under:"
  echo "  $TEST_CAPTURE_ROOT/benign"
  echo "  $TEST_CAPTURE_ROOT/covert"
  exit 1
fi

if [ "$benign_count" -eq 0 ]; then
  echo "[build-test] No benign test pcaps found under $TEST_CAPTURE_ROOT/benign"
  exit 1
fi

if [ "$covert_count" -eq 0 ]; then
  echo "[build-test] No covert test pcaps found under $TEST_CAPTURE_ROOT/covert"
  exit 1
fi

awk 'FNR==1 && NR!=1 {next} {print}' \
  "$TEST_BENIGN_CSV" \
  "$TEST_COVERT_CSV" \
  > "$TEST_FULL_CSV"

echo "[build-test] Wrote:"
echo "  $TEST_BENIGN_CSV"
echo "  $TEST_COVERT_CSV"
echo "  $TEST_FULL_CSV"
