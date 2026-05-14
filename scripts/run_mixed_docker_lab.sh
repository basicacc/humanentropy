#!/bin/bash
# Usage:
#   bash scripts/run_mixed_docker_lab.sh [channel] [mode] [attack_duration] [benign_duration]
#
# Example:
#   bash scripts/run_mixed_docker_lab.sh icmp random 120 180
#
# Starts the Docker victim plus richer benign bridge traffic, then runs one
# attacker scope in parallel so the dashboard can be labeled against mixed
# normal traffic.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/.." && pwd)

CHANNEL=${1:-icmp}
MODE=${2:-random}
ATTACK_DURATION=${3:-120}
BENIGN_DURATION=${4:-$((ATTACK_DURATION + 60))}

compose() {
  docker compose -f "$REPO_ROOT/docker-compose.yml" "$@"
}

cleanup() {
  compose stop benign attacker >/dev/null 2>&1 || true
}

trap cleanup EXIT

echo "[mixed] Starting victim + benign workload..."
BENIGN_DURATION="$BENIGN_DURATION" compose up -d --build victim benign
sleep 6

echo "[mixed] Running attack channel=$CHANNEL mode=$MODE duration=${ATTACK_DURATION}s..."
CHANNEL_FILTER="$CHANNEL" MODE_FILTER="$MODE" DURATION="$ATTACK_DURATION" \
  compose up --abort-on-container-exit attacker

echo "[mixed] Attack finished. Benign workload will be stopped."
