#!/bin/bash
set -e

VICTIM=${VICTIM_IP:-10.10.0.20}
INTERVAL=${BEACON_INTERVAL:-2.0}
DURATION=${DURATION:-900}          # 15 min per variant by default
CHANNEL_FILTER=${CHANNEL_FILTER:-all}
MODE_FILTER=${MODE_FILTER:-all}

run_for() {
    timeout $DURATION "$@" || true
}

should_run() {
    local channel=$1
    local mode=$2
    if [ "$CHANNEL_FILTER" != "all" ] && [ "$CHANNEL_FILTER" != "$channel" ]; then return 1; fi
    if [ "$MODE_FILTER"   != "all" ] && [ "$MODE_FILTER"   != "$mode"    ]; then return 1; fi
    return 0
}

run_variant() {
    local channel=$1
    local mode=$2
    local label=$3
    shift 3
    if ! should_run "$channel" "$mode"; then return 0; fi
    echo "[attacker] === ${channel^^} / ${mode} / ${label} ==="
    run_for "$@"
}

echo "[attacker] Waiting for victim to be ready..."
sleep 5

# ============================================================
# DoH — 4 record types x 4 modes
# ============================================================
for MODE in normal jitter burst random; do
    run_variant doh $MODE "A/b32" \
        python /channels/doh_c2.py --resolver http://${VICTIM}:8080/dns-query \
        --interval $INTERVAL --mode $MODE --record-type A --encoding b32

    run_variant doh $MODE "TXT/hex" \
        python /channels/doh_c2.py --resolver http://${VICTIM}:8080/dns-query \
        --interval $INTERVAL --mode $MODE --record-type TXT --encoding hex

    run_variant doh $MODE "AAAA/b64" \
        python /channels/doh_c2.py --resolver http://${VICTIM}:8080/dns-query \
        --interval $INTERVAL --mode $MODE --record-type AAAA --encoding b64

    run_variant doh $MODE "MX/b32" \
        python /channels/doh_c2.py --resolver http://${VICTIM}:8080/dns-query \
        --interval $INTERVAL --mode $MODE --record-type MX --encoding b32
done

# ============================================================
# HTTPS — 5 methods x 4 modes
# ============================================================
for MODE in normal jitter burst random; do
    run_variant https $MODE "x-header" \
        python /channels/https_header_c2.py --target http://${VICTIM}:8080 \
        --interval $INTERVAL --mode $MODE --method x-header

    run_variant https $MODE "cookie" \
        python /channels/https_header_c2.py --target http://${VICTIM}:8080 \
        --interval $INTERVAL --mode $MODE --method cookie

    run_variant https $MODE "user-agent" \
        python /channels/https_header_c2.py --target http://${VICTIM}:8080 \
        --interval $INTERVAL --mode $MODE --method user-agent

    run_variant https $MODE "path" \
        python /channels/https_header_c2.py --target http://${VICTIM}:8080 \
        --interval $INTERVAL --mode $MODE --method path

    run_variant https $MODE "query" \
        python /channels/https_header_c2.py --target http://${VICTIM}:8080 \
        --interval $INTERVAL --mode $MODE --method query
done

# ============================================================
# WebSocket — 4 frame/size combos x 4 modes
# ============================================================
for MODE in normal jitter burst random; do
    run_variant websocket $MODE "text/medium" \
        python /channels/websocket_beacon.py --target ws://${VICTIM}:8765 \
        --interval $INTERVAL --mode $MODE --frame-type text --chunk-size medium

    run_variant websocket $MODE "binary/large" \
        python /channels/websocket_beacon.py --target ws://${VICTIM}:8765 \
        --interval $INTERVAL --mode $MODE --frame-type binary --chunk-size large

    run_variant websocket $MODE "ping/small" \
        python /channels/websocket_beacon.py --target ws://${VICTIM}:8765 \
        --interval $INTERVAL --mode $MODE --frame-type ping --chunk-size small

    run_variant websocket $MODE "text/variable" \
        python /channels/websocket_beacon.py --target ws://${VICTIM}:8765 \
        --interval $INTERVAL --mode $MODE --frame-type text --chunk-size variable
done

# ============================================================
# ICMP — 4 size/TTL combos x 4 modes
# ============================================================
for MODE in normal jitter burst random; do
    run_variant icmp $MODE "fixed/echo" \
        python /channels/icmp_channel.py --target $VICTIM \
        --interval $INTERVAL --mode $MODE --payload-size fixed --icmp-type 8

    run_variant icmp $MODE "small/ttl-vary" \
        python /channels/icmp_channel.py --target $VICTIM \
        --interval $INTERVAL --mode $MODE --payload-size small --ttl-vary --icmp-type 8

    run_variant icmp $MODE "large/echo" \
        python /channels/icmp_channel.py --target $VICTIM \
        --interval $INTERVAL --mode $MODE --payload-size large --icmp-type 8

    run_variant icmp $MODE "variable/ttl-vary" \
        python /channels/icmp_channel.py --target $VICTIM \
        --interval $INTERVAL --mode $MODE --payload-size variable --ttl-vary --icmp-type 8
done

# ============================================================
# DNS-TXT exfil — 3 encodings x 4 modes (new channel)
# ============================================================
for MODE in normal jitter burst random; do
    run_variant dns_txt $MODE "hex" \
        python /channels/dns_txt_exfil.py --server $VICTIM --port 5353 \
        --interval $INTERVAL --mode $MODE --encoding hex

    run_variant dns_txt $MODE "b64" \
        python /channels/dns_txt_exfil.py --server $VICTIM --port 5353 \
        --interval $INTERVAL --mode $MODE --encoding b64

    run_variant dns_txt $MODE "b32" \
        python /channels/dns_txt_exfil.py --server $VICTIM --port 5353 \
        --interval $INTERVAL --mode $MODE --encoding b32
done

echo "[attacker] All channels and variants complete."
