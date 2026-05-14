#!/bin/bash
# Build sequence dataset for LSTM training.
# Extracts real (iat, payload_size) sequences from pcaps + synthesizes from CSVs.
#
# Usage:
#   bash scripts/build_sequence_dataset.sh              # reuse cached pcap sequences, only rebuild synthesis
#   REBUILD_PCAP=1 bash scripts/build_sequence_dataset.sh  # reprocess all pcaps from scratch

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"
VENV_PYTHON="$REPO_ROOT/venv/bin/python"

TRAIN_CAPTURE_ROOT="$REPO_ROOT/data/captures_train"
TRAIN_PROCESSED_ROOT="$REPO_ROOT/data/processed/train"
SEQUENCE_CSV="$TRAIN_PROCESSED_ROOT/sequences.csv"
PCAP_SEQUENCES_CACHE="$TRAIN_PROCESSED_ROOT/sequences_pcap_cache.csv"

WINDOW_SIZE=${WINDOW_SIZE:-20}
WINDOW_STEP=${WINDOW_STEP:-10}
MIN_PACKETS=${MIN_PACKETS:-6}
REBUILD_PCAP=${REBUILD_PCAP:-0}

rm -f "$SEQUENCE_CSV"

# --- Pcap extraction (cached) ---
if [ "$REBUILD_PCAP" = "1" ] || [ ! -f "$PCAP_SEQUENCES_CACHE" ]; then
  rm -f "$PCAP_SEQUENCES_CACHE"

  echo "[build-seq] Extracting sequences from covert pcaps..."
  for p in "$TRAIN_CAPTURE_ROOT"/covert/covert_*.pcap; do
    [ -f "$p" ] || continue

    name=$(basename "$p" .pcap)
    rest=${name#covert_}
    channel=${rest%%_*}
    tmp=${rest#${channel}_}
    mode=${tmp%%_*}

    echo "  [covert] $channel/$mode — $p"

    if [ "$channel" = "doh" ] || [ "$channel" = "https" ]; then
      "$VENV_PYTHON" "$REPO_ROOT/scripts/pcap_to_features.py" \
        --pcap "$p" \
        --label 1 \
        --channel "$channel" \
        --mode "$mode" \
        --aggregate-endpoints \
        --min-packets "$MIN_PACKETS" \
        --window-size "$WINDOW_SIZE" \
        --window-step "$WINDOW_STEP" \
        --out /dev/null \
        --sequence-csv "$PCAP_SEQUENCES_CACHE" \
        --append
    else
      "$VENV_PYTHON" "$REPO_ROOT/scripts/pcap_to_features.py" \
        --pcap "$p" \
        --label 1 \
        --channel "$channel" \
        --mode "$mode" \
        --min-packets "$MIN_PACKETS" \
        --window-size "$WINDOW_SIZE" \
        --window-step "$WINDOW_STEP" \
        --out /dev/null \
        --sequence-csv "$PCAP_SEQUENCES_CACHE" \
        --append
    fi
  done

  echo "[build-seq] Extracting sequences from benign pcaps..."

  # Benign manual captures
  for p in "$TRAIN_CAPTURE_ROOT"/benign_manual/*.pcap; do
    [ -f "$p" ] || continue
    echo "  [benign] $p"
    "$VENV_PYTHON" "$REPO_ROOT/scripts/pcap_to_features.py" \
      --benign-pcap "$p" \
      --min-packets "$MIN_PACKETS" \
      --window-size "$WINDOW_SIZE" \
      --window-step "$WINDOW_STEP" \
      --out /dev/null \
      --sequence-csv "$PCAP_SEQUENCES_CACHE" \
      --append
  done

  # Benign chunks (Chappell + Monday)
  for p in "$TRAIN_PROCESSED_ROOT"/chunks/*.pcapng; do
    [ -f "$p" ] || continue
    echo "  [benign] $(basename $p)"
    "$VENV_PYTHON" "$REPO_ROOT/scripts/pcap_to_features.py" \
      --benign-pcap "$p" \
      --min-packets "$MIN_PACKETS" \
      --window-size "$WINDOW_SIZE" \
      --window-step "$WINDOW_STEP" \
      --out /dev/null \
      --sequence-csv "$PCAP_SEQUENCES_CACHE" \
      --append
  done

  if [ -f "$PCAP_SEQUENCES_CACHE" ]; then
    PCAP_COUNT=$(tail -n +2 "$PCAP_SEQUENCES_CACHE" | wc -l)
    echo "[build-seq] Cached $PCAP_COUNT pcap sequences -> $PCAP_SEQUENCES_CACHE"
  fi
else
  echo "[build-seq] Using cached pcap sequences (set REBUILD_PCAP=1 to reprocess)"
fi

# Copy cached pcap sequences as base, or start with header
if [ -f "$PCAP_SEQUENCES_CACHE" ]; then
  cp "$PCAP_SEQUENCES_CACHE" "$SEQUENCE_CSV"
else
  echo "sequence,label,channel,mode" > "$SEQUENCE_CSV"
fi

# Synthetic data — synthesize sequences from CSV stats
SYNTHETIC_CSV="$TRAIN_PROCESSED_ROOT/synthetic.csv"
if [ -f "$SYNTHETIC_CSV" ]; then
  echo "[build-seq] Synthesizing sequences from synthetic.csv..."
  "$VENV_PYTHON" - <<PYEOF
import csv, json, math, numpy as np
from pathlib import Path

SRC = "$SYNTHETIC_CSV"
OUT = "$SEQUENCE_CSV"
SEQ_LEN = 20
rng = np.random.default_rng(42)

rows_written = 0
with open(SRC, newline='') as f_in, open(OUT, 'a', newline='') as f_out:
    reader = csv.DictReader(f_in)
    writer = csv.DictWriter(f_out, fieldnames=['sequence','label','channel','mode'])
    for row in reader:
        iat_mean = float(row['iat_mean'])
        iat_var  = float(row['iat_var'])
        pvar     = float(row['payload_var'])
        label    = row['label']
        iat_std = math.sqrt(max(0.0, iat_var))
        iats = rng.normal(loc=iat_mean, scale=max(iat_std, 1e-6), size=SEQ_LEN)
        iats = np.clip(iats, 0.0, None)
        pmean = 50.0 if label == '1' else 100.0
        psizes = rng.normal(loc=pmean, scale=max(math.sqrt(max(0.0,pvar)),1.0), size=SEQ_LEN)
        psizes = np.clip(psizes, 0.0, None)
        seq = [[float(iats[i]), float(psizes[i])] for i in range(SEQ_LEN)]
        writer.writerow({'sequence': json.dumps(seq), 'label': label,
                         'channel': row.get('channel','synthetic'), 'mode': row.get('mode','synthetic')})
        rows_written += 1
print(f"[build-seq] synthetic: {rows_written} sequences synthesized")
PYEOF
fi

# Overnight covert data — synthesize sequences from CSV stats
# (no pcap available, use stat-based synthesis)
OVERNIGHT_CSV="$TRAIN_PROCESSED_ROOT/overnight_covert.csv"
if [ -f "$OVERNIGHT_CSV" ]; then
  echo "[build-seq] Synthesizing sequences from overnight_covert.csv..."
  "$VENV_PYTHON" - <<PYEOF
import csv, json, math, numpy as np
from pathlib import Path

SRC = "$OVERNIGHT_CSV"
OUT = "$SEQUENCE_CSV"
SEQ_LEN = 20
rng = np.random.default_rng(99)

rows_written = 0
seq_exists = Path(OUT).exists() and Path(OUT).stat().st_size > 0
with open(SRC, newline='') as f_in, open(OUT, 'a', newline='') as f_out:
    reader = csv.DictReader(f_in)
    writer = csv.DictWriter(f_out, fieldnames=['sequence','label','channel','mode'])
    for row in reader:
        iat_mean = float(row['iat_mean'])
        iat_var  = float(row['iat_var'])
        pvar     = float(row['payload_var'])
        label    = row['label']
        iat_std = math.sqrt(max(0.0, iat_var))
        iats = rng.normal(loc=iat_mean, scale=max(iat_std, 1e-6), size=SEQ_LEN)
        iats = np.clip(iats, 0.0, None)
        psizes = rng.normal(loc=50.0, scale=max(math.sqrt(max(0.0,pvar)),1.0), size=SEQ_LEN)
        psizes = np.clip(psizes, 0.0, None)
        seq = [[float(iats[i]), float(psizes[i])] for i in range(SEQ_LEN)]
        writer.writerow({'sequence': json.dumps(seq), 'label': label,
                         'channel': row.get('channel','live_covert'), 'mode': row.get('mode','overnight')})
        rows_written += 1
print(f"[build-seq] overnight: {rows_written} sequences synthesized")
PYEOF
fi

# Hard negatives (false positives reviewed in web UI)
HARD_NEG_SEQ_CSV="$TRAIN_PROCESSED_ROOT/hard_negatives_sequences.csv"
if [ -f "$HARD_NEG_SEQ_CSV" ]; then
  COUNT=$(tail -n +2 "$HARD_NEG_SEQ_CSV" | wc -l)
  echo "[build-seq] Appending $COUNT hard negative sequences (FPs from UI)..."
  tail -n +2 "$HARD_NEG_SEQ_CSV" >> "$SEQUENCE_CSV"
fi

# Confirmed covert (true positives reviewed in web UI)
CONFIRMED_SEQ_CSV="$TRAIN_PROCESSED_ROOT/confirmed_covert_sequences.csv"
if [ -f "$CONFIRMED_SEQ_CSV" ]; then
  COUNT=$(tail -n +2 "$CONFIRMED_SEQ_CSV" | wc -l)
  echo "[build-seq] Appending $COUNT confirmed covert sequences (TPs from UI)..."
  tail -n +2 "$CONFIRMED_SEQ_CSV" >> "$SEQUENCE_CSV"
fi

if [ -f "$SEQUENCE_CSV" ]; then
  TOTAL=$(tail -n +2 "$SEQUENCE_CSV" | wc -l)
  COVERT=$(grep -c ',1,' "$SEQUENCE_CSV" || true)
  BENIGN=$(grep -c ',0,' "$SEQUENCE_CSV" || true)
  echo ""
  echo "[build-seq] Done: $SEQUENCE_CSV"
  echo "  Total:  $TOTAL sequences"
  echo "  Covert: $COVERT"
  echo "  Benign: $BENIGN"
else
  echo "[build-seq] ERROR: no sequences extracted"
  exit 1
fi

echo ""
echo "Next step:"
echo "  venv/bin/python src/training/train_lstm.py --sequence-csv $SEQUENCE_CSV"
