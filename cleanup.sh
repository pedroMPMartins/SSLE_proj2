#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: Master Incus Infrastructure Cleanup & Teardown
# Stops and deletes all SSLE microservices, exporters, Prometheus, and Wazuh containers.
# ==============================================================================
set -uo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "\n${YELLOW}${BOLD}================================================================================${NC}"
echo -e "${YELLOW}${BOLD}  SSLE Project 2: Complete Incus Infrastructure Teardown${NC}"
echo -e "${YELLOW}${BOLD}================================================================================${NC}\n"

ALL_CONTAINERS=(
    "ssle-registry"
    "ssle-storage" # legacy single-node storage (Project 1 deployments)
    "ssle-ingestion" # legacy fixed gateway (Project 1 deployments)
    "ssle-analytics"
    "ssle-temperature"
    "ssle-exporter"
    "prometheus-container"
    "wazuh-container"
)

# Legacy shared database directory used by Project 1 deployments
SHARED_HOST_DIR="/var/lib/ssle-data"

# Moving Target Defense controller state on the host (key, token, PID, logs)
MTD_STATE_DIR="${MTD_STATE_DIR:-$(pwd)/.mtd_state}"
MTD_PID_FILE="${MTD_STATE_DIR}/mtd_controller.pid"

# Stop the controller first: on SIGTERM it deregisters and stops its ingestion instances
if [ -f "$MTD_PID_FILE" ]; then
    MTD_PID=$(cat "$MTD_PID_FILE")
    if kill -0 "$MTD_PID" 2>/dev/null; then
        echo -e " ${BLUE}[INFO]${NC} Stopping the MTD controller (PID ${MTD_PID})..."
        kill "$MTD_PID" 2>/dev/null || true
        for _ in $(seq 1 20); do
            kill -0 "$MTD_PID" 2>/dev/null || break
            sleep 0.5
        done
        kill -9 "$MTD_PID" 2>/dev/null || true
    fi
fi

if command -v incus &>/dev/null; then
    # BFT storage replicas: remove every ssle-storage-rN container, whatever n was deployed
    while read -r replica; do
        if [ -n "$replica" ]; then
            ALL_CONTAINERS+=("$replica")
        fi
    done < <(incus list --format csv -c n 2>/dev/null | grep -E '^ssle-storage-r[0-9]+$' || true)

    # MTD ingestion pool: remove every ssle-ingestion-pN container, whatever the pool size was
    while read -r member; do
        if [ -n "$member" ]; then
            ALL_CONTAINERS+=("$member")
        fi
    done < <(incus list --format csv -c n 2>/dev/null | grep -E '^ssle-ingestion-p[0-9]+$' || true)

    for c in "${ALL_CONTAINERS[@]}"; do
        if incus info "$c" &>/dev/null; then
            echo -e " ${BLUE}[INFO]${NC} Deleting container '${c}'..."
            incus delete -f "$c" 2>/dev/null || true
        fi
    done
else
    echo -e " ${YELLOW}[WARNING]${NC} Command 'incus' not found; skipping container deletion."
fi

if [ -d "$SHARED_HOST_DIR" ]; then
    echo -e " ${BLUE}[INFO]${NC} Removing shared database directory (${SHARED_HOST_DIR})..."
    sudo rm -rf "$SHARED_HOST_DIR" 2>/dev/null || rm -rf "$SHARED_HOST_DIR" 2>/dev/null || true
fi

if [ -d "$MTD_STATE_DIR" ]; then
    echo -e " ${BLUE}[INFO]${NC} Removing MTD controller state (${MTD_STATE_DIR})..."
    rm -rf "$MTD_STATE_DIR"
fi

echo -e "\n${GREEN}${BOLD}[SUCCESS] Complete SSLE Incus infrastructure has been cleanly torn down.${NC}\n"
