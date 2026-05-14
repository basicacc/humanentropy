#!/bin/bash
# capture_dns_txt.sh
# Re-captures DNS-TXT channel variants only, after fixing the malformed
# response bug in victim_servers.py.  Appends to overnight_covert.csv.
#
# Usage:
#   SUDO_PASS="yourpass" bash scripts/capture_dns_txt.sh
#   SUDO_PASS="yourpass" DURATION=450 bash scripts/capture_dns_txt.sh
#
set -e
cd "$(dirname "$0")/.."

DURATION=${DURATION:-450}
INTERVAL=${BEACON_INTERVAL:-2.0}
SUDO_PASS=${SUDO_PASS:?"Set SUDO_PASS env var"}
VENV_PYTHON="$(pwd)/venv/bin/python"
STREAM_SCRIPT="$(pwd)/scripts/live_feature_stream.py"
RAW_LOG="$(pwd)/data/processed/train/dns_txt_raw.jsonl"
OUT_CSV="$(pwd)/data/processed/train/overnight_covert.csv"

BR_IFACE=$(ip -o link show | grep 'br-' | awk '{print $2}' | tr -d ':' | head -1)

echo "================================================"
echo " DNS-TXT Re-Capture"
echo " Interface : $BR_IFACE"
echo " Duration  : ${DURATION}s per variant (12 variants)"
echo " Started   : $(date)"
echo "================================================"

if [ -z "$BR_IFACE" ]; then
    echo "[ERROR] No br-* interface found. Is Docker running?"
    exit 1
fi

mkdir -p data/processed/train
: > "$RAW_LOG"

# Restart victim with the fixed DNS response code
echo "[*] Restarting victim with fixed DNS sink..."
docker compose up -d --force-recreate victim
sleep 5
echo "[*] Victim is up"

# Start feature stream
echo "[*] Starting feature stream on $BR_IFACE ..."
echo "$SUDO_PASS" | sudo -S "$VENV_PYTHON" "$STREAM_SCRIPT" "$BR_IFACE" \
    --window-size 10 --window-step 5 --min-packets 4 \
    >> "$RAW_LOG" 2>/dev/null &
STREAM_PID=$!
echo "[*] Feature stream PID: $STREAM_PID"
sleep 3

VICTIM=10.10.0.20

run_for() {
    timeout $DURATION "$@" || true
}

echo "[*] Running DNS-TXT variants..."
for MODE in normal jitter burst random; do
    for ENC in hex b64 b32; do
        echo "[*] dns_txt / $MODE / $ENC"
        run_for "$VENV_PYTHON" src/channels/dns_txt_exfil.py \
            --server $VICTIM --port 5353 \
            --interval $INTERVAL --mode $MODE --encoding $ENC
    done
done

echo ""
echo "[*] Done at $(date). Stopping feature stream..."
kill $STREAM_PID 2>/dev/null || true
sleep 5
kill $STREAM_PID 2>/dev/null || true

echo "[*] Raw log: $(wc -l < "$RAW_LOG") lines"
echo "[*] Exporting to $OUT_CSV (appending)..."

python3 - <<PYEOF
import json, csv, pathlib

RAW  = "$RAW_LOG"
OUT  = "$OUT_CSV"

FEATURES = ["iat_mean","iat_var","cv","payload_entropy",
            "payload_var","second_order_var","dir_ratio","burst_coeff"]

lines = pathlib.Path(RAW).read_text().splitlines()
print(f"[export] {len(lines)} raw lines")

file_exists = pathlib.Path(OUT).exists() and pathlib.Path(OUT).stat().st_size > 0

written = skipped = 0
with open(OUT, "a", newline="") as f:
    cols = FEATURES + ["label", "channel", "mode"]
    w = csv.DictWriter(f, fieldnames=cols)
    if not file_exists:
        w.writeheader()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            skipped += 1
            continue

        flow = d.get("flow", d.get("flow_id", ""))
        # Filter by port 5353 — host appears as 10.10.0.1 on Docker bridge
        if ":5353/" not in flow and not flow.endswith(":5353"):
            skipped += 1
            continue

        feats = {k: d.get(k) for k in FEATURES}
        if any(v is None for v in feats.values()):
            skipped += 1
            continue

        feats["label"]   = 1
        feats["channel"] = "dns_txt"
        feats["mode"]    = "live"
        w.writerow(feats)
        written += 1

print(f"[export] appended {written} dns_txt rows, skipped {skipped}")
print(f"[export] -> {OUT}")
PYEOF

echo ""
echo "================================================"
echo " Done at $(date)"
echo " Total covert samples now: $(tail -n +2 "$OUT_CSV" | wc -l)"
echo ""
echo " Next steps:"
echo "   bash scripts/build_train_dataset.sh"
echo "   # then queue training in the dashboard"
echo "================================================"
