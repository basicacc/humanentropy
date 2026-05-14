#!/bin/bash
# run_evasion_suite.sh — Systematically test detection across all channels and modes.
#
# Usage:
#   bash scripts/run_evasion_suite.sh [--duration 60] [--interval 2.0]
#
# Prerequisites:
#   1. Dashboard running on http://localhost:5000 (with login session)
#   2. Detection started on Docker bridge interface
#   3. Docker victim container running
#
# Output:
#   results/evasion_results.json  — per-variant detection counts
#   results/evasion_summary.txt   — human-readable table

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
cd "$REPO_ROOT"

VENV="$REPO_ROOT/venv/bin/python"
DASHBOARD_URL="http://localhost:5000"
DURATION=60
INTERVAL=2.0
SETTLE_TIME=10   # seconds to wait after attack for pipeline to flush

while [[ $# -gt 0 ]]; do
    case "$1" in
        --duration) DURATION="$2"; shift 2 ;;
        --interval) INTERVAL="$2"; shift 2 ;;
        --settle)   SETTLE_TIME="$2"; shift 2 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

RESULTS_DIR="$REPO_ROOT/results"
mkdir -p "$RESULTS_DIR"
RESULTS_JSON="$RESULTS_DIR/evasion_results.json"
SUMMARY_TXT="$RESULTS_DIR/evasion_summary.txt"

# -----------------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------------

compose() {
    docker compose -f "$REPO_ROOT/docker-compose.yml" "$@"
}

get_alert_count() {
    # Count alerts in the DB since $1 (ISO timestamp)
    local since="$1"
    "$VENV" -c "
import sqlite3, sys
db = sqlite3.connect('$REPO_ROOT/humanentropy.db')
db.row_factory = sqlite3.Row
rows = db.execute(
    'SELECT id, flow_id, layer, confidence, timestamp FROM alerts WHERE timestamp >= ? ORDER BY id',
    ('$since',)
).fetchall()
# Print counts as: total l1 l2 l3
l1 = sum(1 for r in rows if r['layer'] == 1)
l2 = sum(1 for r in rows if r['layer'] == 2)
l3 = sum(1 for r in rows if r['layer'] == 3)
print(f'{len(rows)} {l1} {l2} {l3}')
" 2>/dev/null
}

timestamp_now() {
    python3 -c "from datetime import datetime, timezone; print(datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S'))"
}

# -----------------------------------------------------------------------
# Pre-flight checks
# -----------------------------------------------------------------------

echo "[evasion] Checking prerequisites..."

if ! curl -sf "$DASHBOARD_URL" >/dev/null 2>&1; then
    echo "[evasion] ERROR: Dashboard not reachable at $DASHBOARD_URL"
    echo "  Start it first: $VENV src/dashboard/app.py"
    exit 1
fi

# Ensure victim is up
echo "[evasion] Starting victim container..."
compose up -d victim 2>/dev/null
sleep 3

echo "[evasion] Duration per variant: ${DURATION}s, interval: ${INTERVAL}s"
echo ""

# -----------------------------------------------------------------------
# Define test matrix
# -----------------------------------------------------------------------

CHANNELS=(doh https websocket icmp dns_txt)
MODES=(normal jitter burst random)

# Map channel to one specific sub-variant for clean testing
# (we pick one representative variant per channel, not all sub-variants)
declare -A CHANNEL_CMD
CHANNEL_CMD[doh]="python /channels/doh_c2.py --resolver http://10.10.0.20:8080/dns-query --record-type A --encoding b32"
CHANNEL_CMD[https]="python /channels/https_header_c2.py --target http://10.10.0.20:8080 --method x-header"
CHANNEL_CMD[websocket]="python /channels/websocket_beacon.py --target ws://10.10.0.20:8765 --frame-type text --chunk-size medium"
CHANNEL_CMD[icmp]="python /channels/icmp_channel.py --target 10.10.0.20 --payload-size fixed --icmp-type 8"
CHANNEL_CMD[dns_txt]="python /channels/dns_txt_exfil.py --server 10.10.0.20 --port 5353 --encoding hex"

# -----------------------------------------------------------------------
# Run tests
# -----------------------------------------------------------------------

echo "[" > "$RESULTS_JSON"
FIRST=true

total_variants=${#CHANNELS[@]}*${#MODES[@]}
current=0

for channel in "${CHANNELS[@]}"; do
    for mode in "${MODES[@]}"; do
        current=$((current + 1))
        total=$((${#CHANNELS[@]} * ${#MODES[@]}))
        echo "============================================================"
        echo "[evasion] ($current/$total) $channel / $mode"
        echo "============================================================"

        # Record start timestamp
        start_ts=$(timestamp_now)

        # Run attack variant inside the attacker container
        cmd="${CHANNEL_CMD[$channel]} --interval $INTERVAL --mode $mode"
        echo "[evasion] Running: timeout $DURATION $cmd"

        docker compose -f "$REPO_ROOT/docker-compose.yml" run --rm \
            -e DURATION="$DURATION" \
            attacker \
            timeout "$DURATION" $cmd 2>&1 | tail -5 || true

        # Wait for pipeline to flush remaining windows
        echo "[evasion] Settling for ${SETTLE_TIME}s..."
        sleep "$SETTLE_TIME"

        # Count detections since start_ts
        counts=$(get_alert_count "$start_ts")
        read total_alerts l1_count l2_count l3_count <<< "$counts"

        detected="NO"
        if [ "$total_alerts" -gt 0 ]; then
            detected="YES"
        fi

        echo "[evasion] Result: $channel/$mode -> total=$total_alerts L1=$l1_count L2=$l2_count L3=$l3_count detected=$detected"
        echo ""

        # Append to JSON
        if [ "$FIRST" = true ]; then
            FIRST=false
        else
            echo "," >> "$RESULTS_JSON"
        fi
        cat >> "$RESULTS_JSON" <<JSONEOF
  {
    "channel": "$channel",
    "mode": "$mode",
    "duration_s": $DURATION,
    "interval_s": $INTERVAL,
    "total_alerts": $total_alerts,
    "layer1_alerts": $l1_count,
    "layer2_alerts": $l2_count,
    "layer3_alerts": $l3_count,
    "detected": $( [ "$total_alerts" -gt 0 ] && echo "true" || echo "false" ),
    "start_ts": "$start_ts"
  }
JSONEOF
    done
done

echo "" >> "$RESULTS_JSON"
echo "]" >> "$RESULTS_JSON"

# -----------------------------------------------------------------------
# Generate summary table
# -----------------------------------------------------------------------

echo "[evasion] Generating summary..."

"$VENV" - <<'PYEOF'
import json

with open("results/evasion_results.json") as f:
    results = json.load(f)

channels = ["doh", "https", "websocket", "icmp", "dns_txt"]
modes = ["normal", "jitter", "burst", "random"]

# Build lookup
lookup = {}
for r in results:
    lookup[(r["channel"], r["mode"])] = r

# Header
header = f"{'Channel':<12}" + "".join(f"{'  ' + m:<16}" for m in modes)
sep = "-" * len(header)

lines = [
    "HumanEntropy Evasion Test Results",
    f"Duration per variant: {results[0]['duration_s']}s, interval: {results[0]['interval_s']}s",
    "",
    header,
    sep,
]

for ch in channels:
    row = f"{ch:<12}"
    for mode in modes:
        r = lookup.get((ch, mode))
        if r is None:
            row += f"{'  -':<16}"
        elif r["detected"]:
            l1 = f"L1={r['layer1_alerts']}"
            l2 = f"L2={r['layer2_alerts']}"
            l3 = f"L3={r['layer3_alerts']}"
            row += f"  {l1} {l2} {l3}".ljust(16)
        else:
            row += f"{'  MISSED':<16}"
    lines.append(row)

lines.append(sep)

# Summary stats
total = len(results)
detected = sum(1 for r in results if r["detected"])
lines.append(f"\nDetection rate: {detected}/{total} ({100*detected/total:.0f}%)")
lines.append(f"Missed variants: {total - detected}/{total}")

missed = [r for r in results if not r["detected"]]
if missed:
    lines.append("\nMissed:")
    for r in missed:
        lines.append(f"  - {r['channel']}/{r['mode']}")

summary = "\n".join(lines)
print(summary)

with open("results/evasion_summary.txt", "w") as f:
    f.write(summary + "\n")
PYEOF

echo ""
echo "[evasion] Results saved to:"
echo "  $RESULTS_JSON"
echo "  $SUMMARY_TXT"
