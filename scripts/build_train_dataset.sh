#!/bin/bash
# Build the training dataset from captured pcaps + synthetic data.
#
# Usage:
#   bash scripts/build_train_dataset.sh
#
# Optional environment overrides:
#   SYNTH_COVERT=8000
#   SYNTH_BENIGN=12000
#   SYNTH_RANDOM=1
#   BENIGN_MIN_PACKETS=10
#   COVERT_MIN_PACKETS=5

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"
VENV_PYTHON="$REPO_ROOT/venv/bin/python"

TRAIN_CAPTURE_ROOT="$REPO_ROOT/data/captures_train"
TRAIN_PROCESSED_ROOT="$REPO_ROOT/data/processed/train"
mkdir -p "$TRAIN_PROCESSED_ROOT"

SYNTH_COVERT=${SYNTH_COVERT:-8000}
SYNTH_BENIGN=${SYNTH_BENIGN:-12000}
SYNTH_RANDOM=${SYNTH_RANDOM:-1}
BENIGN_MIN_PACKETS=${BENIGN_MIN_PACKETS:-6}
COVERT_MIN_PACKETS=${COVERT_MIN_PACKETS:-3}
BENIGN_WINDOW_SIZE=${BENIGN_WINDOW_SIZE:-20}
BENIGN_WINDOW_STEP=${BENIGN_WINDOW_STEP:-10}
BENIGN_AGGREGATE_ENDPOINTS=${BENIGN_AGGREGATE_ENDPOINTS:-1}
BENIGN_BURST_GAP=${BENIGN_BURST_GAP:-1.25}
BENIGN_MIN_CONNECTION_BYTES=${BENIGN_MIN_CONNECTION_BYTES:-32}
COVERT_WINDOW_SIZE=${COVERT_WINDOW_SIZE:-20}
COVERT_WINDOW_STEP=${COVERT_WINDOW_STEP:-10}

REAL_BENIGN_CSV="$TRAIN_PROCESSED_ROOT/real_benign.csv"
REAL_COVERT_CSV="$TRAIN_PROCESSED_ROOT/real_covert.csv"
HARD_NEGATIVE_CSV="$TRAIN_PROCESSED_ROOT/hard_negatives.csv"
CONFIRMED_COVERT_CSV="$TRAIN_PROCESSED_ROOT/confirmed_covert.csv"
OVERNIGHT_COVERT_CSV="$TRAIN_PROCESSED_ROOT/overnight_covert.csv"
SYNTHETIC_CSV="$TRAIN_PROCESSED_ROOT/synthetic.csv"
TRAIN_FULL_CSV="$TRAIN_PROCESSED_ROOT/train_full.csv"

# REBUILD_REAL=1 — reprocess real CSVs from PCAPs (expensive)
# REBUILD_SYNTH=1 — regenerate synthetic data (default: reuse if exists)
REBUILD_REAL=${REBUILD_REAL:-0}
REBUILD_SYNTH=${REBUILD_SYNTH:-0}

rm -f "$TRAIN_FULL_CSV"
if [ "$REBUILD_REAL" = "1" ]; then
  echo "[build-train] REBUILD_REAL=1 — wiping and reprocessing real CSVs from PCAPs"
  rm -f "$REAL_BENIGN_CSV" "$REAL_COVERT_CSV"
else
  echo "[build-train] Using existing real CSVs (set REBUILD_REAL=1 to reprocess from PCAPs)"
fi

if [ "$REBUILD_SYNTH" = "1" ] || [ ! -f "$SYNTHETIC_CSV" ]; then
  echo "[build-train] Generating synthetic data..."
  rm -f "$SYNTHETIC_CSV"
  SYNTH_ARGS=(
    "$REPO_ROOT/src/training/generate.py"
    --n-covert "$SYNTH_COVERT"
    --n-benign "$SYNTH_BENIGN"
    --out "$SYNTHETIC_CSV"
    --seed 42
  )
  if [ "$SYNTH_RANDOM" = "1" ]; then
    SYNTH_ARGS+=(--include-random)
  fi
  "$VENV_PYTHON" "${SYNTH_ARGS[@]}"
else
  echo "[build-train] Using existing synthetic.csv (set REBUILD_SYNTH=1 to regenerate)"
fi

if [ "$REBUILD_REAL" = "1" ]; then
for p in "$TRAIN_CAPTURE_ROOT"/benign/*.pcap \
         "$TRAIN_CAPTURE_ROOT"/benign/*.pcapng \
         "$TRAIN_CAPTURE_ROOT"/benign_manual/*.pcap \
         "$TRAIN_CAPTURE_ROOT"/benign_manual/*.pcapng \
         "$TRAIN_CAPTURE_ROOT"/benign_scripted/*.pcap \
         "$TRAIN_PROCESSED_ROOT"/chunks/*.pcapng; do
  [ -f "$p" ] || continue
  echo "[build-train] Processing benign: $p"
  benign_args=(
    "$REPO_ROOT/scripts/pcap_to_features.py"
    --benign-pcap "$p"
    --out "$REAL_BENIGN_CSV"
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
  "$VENV_PYTHON" "${benign_args[@]}"
done
fi  # REBUILD_REAL

if [ "$REBUILD_REAL" = "1" ]; then
for p in "$TRAIN_CAPTURE_ROOT"/covert/covert_*.pcap; do
  [ -f "$p" ] || continue

  name=$(basename "$p" .pcap)
  rest=${name#covert_}
  channel=${rest%%_*}
  tmp=${rest#${channel}_}
  mode=${tmp%%_*}

  if [ "$channel" = "doh" ] || [ "$channel" = "https" ]; then
    "$VENV_PYTHON" "$REPO_ROOT/scripts/pcap_to_features.py" \
      --pcap "$p" \
      --label 1 \
      --channel "$channel" \
      --mode "$mode" \
      --aggregate-endpoints \
      --min-packets "$COVERT_MIN_PACKETS" \
      --window-size "$COVERT_WINDOW_SIZE" \
      --window-step "$COVERT_WINDOW_STEP" \
      --out "$REAL_COVERT_CSV" \
      --append
  else
    "$VENV_PYTHON" "$REPO_ROOT/scripts/pcap_to_features.py" \
      --pcap "$p" \
      --label 1 \
      --channel "$channel" \
      --mode "$mode" \
      --min-packets "$COVERT_MIN_PACKETS" \
      --window-size "$COVERT_WINDOW_SIZE" \
      --window-step "$COVERT_WINDOW_STEP" \
      --out "$REAL_COVERT_CSV" \
      --append
  fi
done
fi  # REBUILD_REAL

# Real benign data only makes sense when it is summarized into activity bursts
# so each sample captures user-visible cadence instead of per-packet TCP
# mechanics. That is now the default path for --benign-pcap; keep
# INCLUDE_REAL_BENIGN gated so training stays reproducible if no real captures
# are present.
INCLUDE_REAL_BENIGN=${INCLUDE_REAL_BENIGN:-1}

if [ "$INCLUDE_REAL_BENIGN" = "1" ] && [ -f "$REAL_BENIGN_CSV" ]; then
  merge_inputs=("$SYNTHETIC_CSV" "$REAL_BENIGN_CSV")
  if [ -f "$HARD_NEGATIVE_CSV" ]; then
    merge_inputs+=("$HARD_NEGATIVE_CSV")
  fi
  merge_inputs+=("$REAL_COVERT_CSV")
  if [ -f "$CONFIRMED_COVERT_CSV" ]; then
    merge_inputs+=("$CONFIRMED_COVERT_CSV")
  fi
  if [ -f "$OVERNIGHT_COVERT_CSV" ]; then
    merge_inputs+=("$OVERNIGHT_COVERT_CSV")
  fi
  awk 'FNR==1 && NR!=1 {next} {print}' "${merge_inputs[@]}" > "$TRAIN_FULL_CSV"
  echo "[build-train] Including real benign data from burst-based benign extraction"
else
  merge_inputs=("$SYNTHETIC_CSV")
  if [ -f "$HARD_NEGATIVE_CSV" ]; then
    merge_inputs+=("$HARD_NEGATIVE_CSV")
  fi
  merge_inputs+=("$REAL_COVERT_CSV")
  if [ -f "$CONFIRMED_COVERT_CSV" ]; then
    merge_inputs+=("$CONFIRMED_COVERT_CSV")
  fi
  if [ -f "$OVERNIGHT_COVERT_CSV" ]; then
    merge_inputs+=("$OVERNIGHT_COVERT_CSV")
  fi
  awk 'FNR==1 && NR!=1 {next} {print}' "${merge_inputs[@]}" > "$TRAIN_FULL_CSV"
  if [ "$INCLUDE_REAL_BENIGN" = "1" ]; then
    echo "[build-train] Note: INCLUDE_REAL_BENIGN=1 but $REAL_BENIGN_CSV not found — skipped"
  fi
fi

echo "[build-train] Wrote:"
echo "  $SYNTHETIC_CSV"
[ -f "$REAL_BENIGN_CSV" ] && echo "  $REAL_BENIGN_CSV ($(wc -l < "$REAL_BENIGN_CSV") rows)"
[ -f "$HARD_NEGATIVE_CSV" ] && echo "  $HARD_NEGATIVE_CSV ($(wc -l < "$HARD_NEGATIVE_CSV") rows)"
[ -f "$CONFIRMED_COVERT_CSV" ] && echo "  $CONFIRMED_COVERT_CSV ($(wc -l < "$CONFIRMED_COVERT_CSV") rows)"
echo "  $REAL_COVERT_CSV"
echo "  $TRAIN_FULL_CSV"
