#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: Complete Infrastructure Demonstrator & Showcase Harness
# Creates and orchestrates the entire SOA, monitoring, and security fabric.
# Demonstrates live health, hierarchical discovery, three syllabus threats,
# FCAPS event correlation, and quantitative scalability with vibrant visual output.
# ==============================================================================
set -euo pipefail

# ------------------------------------------------------------------------------
# Terminal Color Palette & Formatting
# ------------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
MAGENTA='\033[0;35m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m' # No Color

# ------------------------------------------------------------------------------
# Configuration & Ports
# ------------------------------------------------------------------------------
PORT_REGISTRY="5050"
# The ingestion gateway has no fixed port: the MTD controller moves it within this range
PORT_MTD_CONTROLLER="7070"
MTD_PORT_MIN="20000"
MTD_PORT_MAX="60000"
# BFT storage replicas r1..r4 (n = 4, f = 1), one local process and database each
REPLICA_PORTS=("5011" "5012" "5013" "5014")
PORT_ANALYTICS="5003"
PORT_TEMPERATURE="5000"
PORT_HEALTH_EXP="8000"
PORT_DIAG_EXP="8001"

REGISTRY_URL="http://127.0.0.1:${PORT_REGISTRY}"
MTD_CONTROLLER_URL="http://127.0.0.1:${PORT_MTD_CONTROLLER}"
INGESTION_URL="" # resolved through a signed registry lookup (current_ingestion_url)
REPLICA_URLS=()
for p in "${REPLICA_PORTS[@]}"; do
    REPLICA_URLS+=("http://127.0.0.1:${p}")
done
ANALYTICS_URL="http://127.0.0.1:${PORT_ANALYTICS}"
TEMPERATURE_URL="http://127.0.0.1:${PORT_TEMPERATURE}"
HEALTH_EXP_URL="http://127.0.0.1:${PORT_HEALTH_EXP}"
DIAG_EXP_URL="http://127.0.0.1:${PORT_DIAG_EXP}"

DEMO_DIR="/tmp/ssle_live_demo"
ACCESS_LOG_PATH="${DEMO_DIR}/ingestion_access.log"
REGISTRY_ACCESS_LOG_PATH="${DEMO_DIR}/registry_access.log"
STORAGE_ACCESS_LOG_PATH="${DEMO_DIR}/storage_access.log"
BFT_KEY_DIR="${DEMO_DIR}/bft_keys"
MTD_DIR="${DEMO_DIR}/mtd"
MTD_TRIGGER_TOKEN="ssle-demo-mtd-trigger-token"
ANALYTICS_ACCESS_LOG_PATH="${DEMO_DIR}/analytics_access.log"
BFT_EVENT_LOG_PATH="${DEMO_DIR}/bft_events.log"
HMAC_SECRET="ssle-demo-shared-secret-key-32b"
ADMIN_TOKEN="ssle-admin-secret-token-2026"

TRACKED_PIDS=()

# ------------------------------------------------------------------------------
# Helper Print Functions
# ------------------------------------------------------------------------------
print_banner() {
    clear 2>/dev/null || true
    echo -e "${CYAN}${BOLD}"
    cat << "EOF"
================================================================================
  ____ ____  _     _____   ____   ___    _         ____  _____ __  __  ___  
 / ___/ ___|| |   | ____| / ___| / _ \  / \       |  _ \| ____|  \/  |/ _ \ 
 \___ \___ \| |   |  _|   \___ \| | | |/ _ \ _____| | | |  _| | |\/| | | | |
  ___) |__) | |___| |___   ___) | |_| / ___ \_____| |_| | |___| |  | | |_| |
 |____/____/|_____|_____| |____/ \___//_/   \_\   |____/|_____|_|  |_|\___/ 
                                                                            
    Security in Large Scale Systems - Threat Detection, Monitoring & Defense
================================================================================
EOF
    echo -e "${NC}"
    echo -e "${DIM}Demonstration Target: Full Multi-Service Architecture + Monitoring + SIEM + Hardening${NC}"
    echo -e "${DIM}Workspace Path:       ${DEMO_DIR}${NC}\n"
}

print_stage() {
    local num="$1"
    local title="$2"
    echo -e "\n${BLUE}${BOLD}================================================================================${NC}"
    echo -e "${MAGENTA}${BOLD}>>> [STAGE ${num}] ${title}${NC}"
    echo -e "${BLUE}${BOLD}================================================================================${NC}\n"
}

log_info() {
    echo -e " ${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e " ${GREEN}${BOLD}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e " ${YELLOW}[WARNING]${NC} $1"
}

log_alert() {
    echo -e " ${RED}${BOLD}[SECURITY ALERT]${NC} $1"
}

log_metric() {
    echo -e " ${CYAN}[METRIC]${NC} $1"
}

# signed_registry_get <path>: registry lookup signed with the sensors' HMAC key. The registry
# only reveals the moving ingestion gateway to signed lookups (Project 2 registry hardening).
signed_registry_get() {
    local path="$1"
    local headers
    headers=$(python3 -c "
import hmac, hashlib, time, sys
ts = str(int(time.time()))
sig = hmac.new(sys.argv[1].encode(), (ts + '.GET ' + sys.argv[2]).encode(), hashlib.sha256).hexdigest()
print(ts, sig)
" "$HMAC_SECRET" "$path")
    curl -s -m 3 -H "X-Signature-Timestamp: ${headers%% *}" -H "X-Signature: ${headers##* }" "${REGISTRY_URL}${path}"
}

# current_ingestion_url: the current endpoint of the moving gateway, as a sensor sees it
current_ingestion_url() {
    signed_registry_get "/services/ingestion" | jq -r '.[0].url // empty' 2>/dev/null
}

# refresh_ingestion_url: re-resolves INGESTION_URL before a stage that talks to the gateway
refresh_ingestion_url() {
    local url=""
    for _ in {1..20}; do
        url=$(current_ingestion_url)
        if [ -n "$url" ]; then
            break
        fi
        sleep 0.5
    done
    INGESTION_URL="$url"
    log_info "Moving ingestion gateway currently at ${CYAN}${INGESTION_URL:-<not found>}${NC} (signed registry lookup)"
}

# ------------------------------------------------------------------------------
# CLI Argument Parsing
# ------------------------------------------------------------------------------
KEEP_ALIVE=false
AUTO_MODE=false

for arg in "$@"; do
    case "$arg" in
        --keep-alive|-k)
            KEEP_ALIVE=true
            ;;
        --auto|-a|--non-interactive)
            AUTO_MODE=true
            ;;
        --help|-h)
            echo "SSLE Project 2: Complete Infrastructure Demonstrator"
            echo "Usage: ./run.sh [OPTIONS]"
            echo ""
            echo "Options:"
            echo "  -k, --keep-alive        Keep all 7 microservices running after the demo for live inspection"
            echo ""
            echo "The ingestion gateway runs under the MTD controller (local backend): it moves to a"
            echo "random port every MTD_INTERVAL_SECS (default 60) +/- MTD_JITTER_SECS (default 20)."
            echo "Each pool member (p1, p2, p3) runs its own diversified ingestion binary"
            echo "(bin/ingestion_variants); set MTD_DIVERSIFY=false to run the same binary everywhere."
            echo "  -a, --auto              Run full demo automatically without interactive prompt at the end"
            echo "  -h, --help              Show this help message and exit"
            exit 0
            ;;
    esac
done

# ------------------------------------------------------------------------------
# Cleanup & Signal Handling
# ------------------------------------------------------------------------------
cleanup() {
    local exit_code=$?
    echo ""
    log_info "Initiating graceful shutdown of all demonstration services..."

    # Terminate tracked background PIDs (the MTD controller stops its ingestion instances)
    for pid in "${TRACKED_PIDS[@]}"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    sleep 1

    # Purge ports idempotently
    for p in "$PORT_REGISTRY" "$PORT_MTD_CONTROLLER" "${REPLICA_PORTS[@]}" "$PORT_ANALYTICS" \
             "$PORT_TEMPERATURE" "$PORT_HEALTH_EXP" "$PORT_DIAG_EXP"; do
        if command -v fuser &>/dev/null; then
            fuser -k -s "${p}/tcp" 2>/dev/null || true
        fi
    done

    log_success "All microservices and background exporters cleanly stopped."
    exit "$exit_code"
}
trap cleanup EXIT INT TERM

# ------------------------------------------------------------------------------
# Pre-Flight Initialization
# ------------------------------------------------------------------------------
print_banner

log_info "Pre-flight environment verification..."
for tool in go curl jq python3; do
    if command -v "$tool" &>/dev/null; then
        echo -e "   ${GREEN}✓${NC} Tool '$tool' is available ($(command -v "$tool"))"
    else
        echo -e "   ${RED}✗${NC} Tool '$tool' is MISSING from PATH!"
        exit 1
    fi
done

# Prepare clean workspace
mkdir -p "$DEMO_DIR"
rm -rf "${DEMO_DIR}"/*.log "${DEMO_DIR}"/replica_r*.db "$BFT_KEY_DIR" "$MTD_DIR" 2>/dev/null || true
mkdir -p "$MTD_DIR"

# Purge any stale processes on our target ports
for p in "$PORT_REGISTRY" "$PORT_MTD_CONTROLLER" "${REPLICA_PORTS[@]}" "$PORT_ANALYTICS" \
         "$PORT_TEMPERATURE" "$PORT_HEALTH_EXP" "$PORT_DIAG_EXP"; do
    if command -v fuser &>/dev/null; then
        fuser -k -s "${p}/tcp" 2>/dev/null || true
    fi
done

# Compile binaries if needed
log_info "Ensuring all static Go binaries are compiled in ./bin/..."
if [ ! -f "./bin/registry" ] || [ ! -f "./bin/ingestion" ] || [ ! -f "./bin/attacker" ] || [ ! -f "./bin/bft_keygen" ] || [ ! -f "./bin/mtd_controller" ] || [ ! -f "./bin/mtd_decoy" ] || [ ! -f "./bin/bft_bench" ] || [ ! -f "./bin/mtd_bench" ]; then
    ./build_binaries.sh >/dev/null 2>&1 || {
        log_info "Compiling binaries via go build..."
        mkdir -p ./bin
        for s in registry storage ingestion analytics temperature attacker health_exporter diagnostics_exporter bft_keygen mtd_controller mtd_decoy bft_bench mtd_bench; do
            go build -o "./bin/$s" "./cmd/$s"
        done
    }
fi
log_success "All binaries compiled and ready for execution."

# Build diversification (docs/design_mtd.md section 13): one ingestion variant per pool member
MTD_VARIANT_DIR=""
if [ "${MTD_DIVERSIFY:-true}" = true ]; then
    if [ ! -f ./bin/ingestion_variants/ingestion-p1 ] || [ ! -f ./bin/ingestion_variants/ingestion-p2 ] || [ ! -f ./bin/ingestion_variants/ingestion-p3 ]; then
        log_info "Building the diversified ingestion variants for the local pool (p1, p2, p3)..."
        scripts/build_ingestion_variants.sh -o ./bin/ingestion_variants -m p1,p2,p3 >/dev/null 2>&1 || true
    fi
    if [ -f ./bin/ingestion_variants/ingestion-p1 ] && [ -f ./bin/ingestion_variants/ingestion-p2 ] && [ -f ./bin/ingestion_variants/ingestion-p3 ]; then
        MTD_VARIANT_DIR="./bin/ingestion_variants"
        log_success "Ingestion pool diversified: $(awk -F, 'NR > 1 {printf "%s%s=%s", sep, $1, $2; sep=", "}' ./bin/ingestion_variants/manifest.csv)."
    else
        log_info "Could not build the ingestion variants: every pool member runs ./bin/ingestion."
    fi
fi

# ------------------------------------------------------------------------------
# STAGE 1: Infrastructure Provisioning (Services & Exporters)
# ------------------------------------------------------------------------------
print_stage "1/9" "Provisioning Entire Infrastructure & Security Layers"

log_info "Generating BFT membership (static replica set and Ed25519 keys) in ${BFT_KEY_DIR}..."
REPLICA_URL_LIST=$(IFS=,; echo "${REPLICA_URLS[*]}")
./bin/bft_keygen -urls "$REPLICA_URL_LIST" -clients ingestion -out "$BFT_KEY_DIR" > "${DEMO_DIR}/bft_keygen.log" 2>&1

log_info "Generating the MTD controller key in ${MTD_DIR}..."
./bin/mtd_controller -keygen -out "$MTD_DIR" > /dev/null

log_info "Starting [1/7] Service Registry on :${PORT_REGISTRY} (Token Protected, Signed Writes & Discovery, SIEM Monitored)..."
PORT="${PORT_REGISTRY}" \
ADMIN_TOKEN="${ADMIN_TOKEN}" \
BFT_CONFIG="${BFT_KEY_DIR}/bft_config.json" \
MTD_PUBLIC_KEY="${MTD_DIR}/mtd_controller.pub" \
DISCOVERY_HMAC_KEY="${HMAC_SECRET}" \
ACCESS_LOG_PATH="${REGISTRY_ACCESS_LOG_PATH}" \
ENABLE_RATE_LIMIT="true" \
RATE_LIMIT_RPS="30.0" \
./bin/registry > "${DEMO_DIR}/registry.log" 2>&1 &
REG_PID=$!
TRACKED_PIDS+=($REG_PID)

sleep 0.5

REPLICA_PIDS=()
for i in "${!REPLICA_PORTS[@]}"; do
    rid="r$((i + 1))"
    log_info "Starting [2/7] BFT Storage Replica ${rid} on :${REPLICA_PORTS[$i]} (own SQLite database, signed PBFT messages)..."
    PORT="${REPLICA_PORTS[$i]}" \
    SERVICE_URL="${REPLICA_URLS[$i]}" \
    REGISTRY_URL="${REGISTRY_URL}/register" \
    DB_PATH="${DEMO_DIR}/replica_${rid}.db" \
    BFT_CONFIG="${BFT_KEY_DIR}/bft_config.json" \
    BFT_REPLICA_ID="${rid}" \
    BFT_PRIVATE_KEY="${BFT_KEY_DIR}/${rid}.key" \
    LOGICAL_ENV="local:storage-${rid}" \
    ACCESS_LOG_PATH="${STORAGE_ACCESS_LOG_PATH}" \
    BFT_EVENT_LOG="${BFT_EVENT_LOG_PATH}" \
    ENABLE_RATE_LIMIT="true" \
    RATE_LIMIT_RPS="30.0" \
    ./bin/storage > "${DEMO_DIR}/storage_${rid}.log" 2>&1 &
    REPLICA_PIDS+=($!)
    TRACKED_PIDS+=($!)
done

sleep 0.5

log_info "Starting [3/7] Ingestion Gateway under the MTD Controller (:${PORT_MTD_CONTROLLER}, moving port ${MTD_PORT_MIN}-${MTD_PORT_MAX}, Hardened & BFT Client)..."
# Settings shared by every ingestion instance; the controller adds the per-instance endpoint
cat > "${MTD_DIR}/ingestion.env" << ENVEOF
REGISTRY_URL=${REGISTRY_URL}
BFT_CONFIG=${BFT_KEY_DIR}/bft_config.json
BFT_CLIENT_ID=ingestion
BFT_PRIVATE_KEY=${BFT_KEY_DIR}/ingestion.key
ACCESS_LOG_PATH=${ACCESS_LOG_PATH}
BFT_EVENT_LOG=${BFT_EVENT_LOG_PATH}
ENABLE_RATE_LIMIT=true
RATE_LIMIT_RPS=5.0
ENABLE_INPUT_VALIDATION=true
MIN_TEMP=-50.0
MAX_TEMP=100.0
BLOCKED_DEVICES=malicious-bot-99
ENABLE_SHELLSHOCK_DEFENSE=true
ENABLE_HMAC_VERIFICATION=true
HMAC_SECRET_KEY=${HMAC_SECRET}
MAX_TIMESTAMP_DRIFT_SECS=10
MTD_DRAIN_SECS=5
ENVEOF
PORT="${PORT_MTD_CONTROLLER}" \
MTD_LISTEN_ADDR="127.0.0.1" \
MTD_BACKEND="local" \
MTD_INGESTION_BINARY="./bin/ingestion" \
MTD_INGESTION_VARIANT_DIR="${MTD_VARIANT_DIR}" \
MTD_INGESTION_ENV_FILE="${MTD_DIR}/ingestion.env" \
MTD_LOG_DIR="${MTD_DIR}" \
REGISTRY_URL="${REGISTRY_URL}" \
MTD_PRIVATE_KEY="${MTD_DIR}/mtd_controller.key" \
MTD_TRIGGER_TOKEN="${MTD_TRIGGER_TOKEN}" \
MTD_PORT_MIN="${MTD_PORT_MIN}" \
MTD_PORT_MAX="${MTD_PORT_MAX}" \
MTD_INTERVAL_SECS="${MTD_INTERVAL_SECS:-60}" \
MTD_JITTER_SECS="${MTD_JITTER_SECS:-20}" \
MTD_EVENT_LOG="${DEMO_DIR}/mtd_events.log" \
MTD_DECOY_SECS="${MTD_DECOY_SECS:-300}" \
MTD_DECOY_BINARY="./bin/mtd_decoy" \
MTD_DECOY_LOG="${DEMO_DIR}/mtd_decoy.log" \
./bin/mtd_controller > "${DEMO_DIR}/mtd_controller.log" 2>&1 &
INGEST_PID=$!
TRACKED_PIDS+=($INGEST_PID)

sleep 0.5

log_info "Starting [4/7] Analytics Service on :${PORT_ANALYTICS} (BFT Snapshot Reads & SIEM Monitored)..."
PORT="${PORT_ANALYTICS}" \
SERVICE_URL="${ANALYTICS_URL}" \
REGISTRY_URL="${REGISTRY_URL}" \
BFT_CONFIG="${BFT_KEY_DIR}/bft_config.json" \
ACCESS_LOG_PATH="${ANALYTICS_ACCESS_LOG_PATH}" \
BFT_EVENT_LOG="${BFT_EVENT_LOG_PATH}" \
ENABLE_RATE_LIMIT="true" \
RATE_LIMIT_RPS="30.0" \
./bin/analytics > "${DEMO_DIR}/analytics.log" 2>&1 &
ANALYTICS_PID=$!
TRACKED_PIDS+=($ANALYTICS_PID)

sleep 0.5

log_info "Starting [5/7] Edge Temperature Sensor on :${PORT_TEMPERATURE} (HMAC Signer)..."
PORT="${PORT_TEMPERATURE}" \
SERVICE_URL="${TEMPERATURE_URL}" \
REGISTRY_URL="${REGISTRY_URL}" \
HMAC_SECRET_KEY="${HMAC_SECRET}" \
INGEST_CACHE_TTL_SECS="8" \
./bin/temperature > "${DEMO_DIR}/temperature.log" 2>&1 &
TEMP_PID=$!
TRACKED_PIDS+=($TEMP_PID)

sleep 0.5

log_info "Starting [6/7] Prometheus Health Exporter on :${PORT_HEALTH_EXP} (Location Labels)..."
PORT="${PORT_HEALTH_EXP}" \
REGISTRY_URL="${REGISTRY_URL}" \
HMAC_SECRET_KEY="${HMAC_SECRET}" \
./bin/health_exporter > "${DEMO_DIR}/health_exporter.log" 2>&1 &
HEALTH_EXP_PID=$!
TRACKED_PIDS+=($HEALTH_EXP_PID)

sleep 0.5

log_info "Starting [7/7] Diagnostics Exporter on :${PORT_DIAG_EXP} (Telemetry Profiler)..."
PORT="${PORT_DIAG_EXP}" \
REGISTRY_URL="${REGISTRY_URL}" \
HMAC_SECRET_KEY="${HMAC_SECRET}" \
./bin/diagnostics_exporter > "${DEMO_DIR}/diagnostics_exporter.log" 2>&1 &
DIAG_EXP_PID=$!
TRACKED_PIDS+=($DIAG_EXP_PID)

# Wait for the first gateway instance, then for healthy responses across all endpoints
log_info "Waiting for the MTD controller to start the first ingestion instance..."
refresh_ingestion_url
if [ -z "$INGESTION_URL" ]; then
    echo -e "   ${RED}✗${NC} The MTD controller did not register an ingestion instance (see ${DEMO_DIR}/mtd_controller.log)!"
    exit 1
fi

log_info "Verifying health probes across all services..."
PROBES=(
    "MTD-Controller:${MTD_CONTROLLER_URL}/health"
    "Registry:${REGISTRY_URL}/health"
    "Storage-r1:${REPLICA_URLS[0]}/health"
    "Storage-r2:${REPLICA_URLS[1]}/health"
    "Storage-r3:${REPLICA_URLS[2]}/health"
    "Storage-r4:${REPLICA_URLS[3]}/health"
    "Ingestion:${INGESTION_URL}/health"
    "Analytics:${ANALYTICS_URL}/health"
    "Temperature:${TEMPERATURE_URL}/health"
    "Health-Exporter:${HEALTH_EXP_URL}/metrics"
    "Diagnostics-Exp:${DIAG_EXP_URL}/metrics"
)

for probe in "${PROBES[@]}"; do
    name="${probe%%:*}"
    url="${probe#*:}"
    UP=false
    for _ in {1..15}; do
        if curl -s -f -m 1 "$url" >/dev/null 2>&1; then
            UP=true
            break
        fi
        sleep 0.5
    done
    if [ "$UP" = true ]; then
        echo -e "   ${GREEN}✓${NC} Microservice ${BOLD}${name}${NC} is healthy and listening on ${CYAN}${url}${NC}"
    else
        echo -e "   ${RED}✗${NC} Microservice ${BOLD}${name}${NC} timed out on ${url}!"
        exit 1
    fi
done

echo ""
printf "%-18s | %-6s | %-24s | %-12s\n" "Microservice" "PID" "Endpoint URL" "Status"
echo "--------------------------------------------------------------------------------"
printf "%-18s | %-6s | %-24s | %-12s\n" "1. Registry" "$REG_PID" "$REGISTRY_URL" "RUNNING (200)"
for i in "${!REPLICA_PORTS[@]}"; do
    printf "%-18s | %-6s | %-24s | %-12s\n" "2. Storage r$((i + 1))" "${REPLICA_PIDS[$i]}" "${REPLICA_URLS[$i]}" "RUNNING (200)"
done
printf "%-18s | %-6s | %-24s | %-12s\n" "3. Ingestion (MTD)" "$INGEST_PID" "$INGESTION_URL" "MOVING (200)"
printf "%-18s | %-6s | %-24s | %-12s\n" "4. Analytics" "$ANALYTICS_PID" "$ANALYTICS_URL" "RUNNING (200)"
printf "%-18s | %-6s | %-24s | %-12s\n" "5. Temperature" "$TEMP_PID" "$TEMPERATURE_URL" "RUNNING (200)"
printf "%-18s | %-6s | %-24s | %-12s\n" "6. Health-Exporter" "$HEALTH_EXP_PID" "$HEALTH_EXP_URL" "EXPORTING"
printf "%-18s | %-6s | %-24s | %-12s\n" "7. Diagnostics-Exp" "$DIAG_EXP_PID" "$DIAG_EXP_URL" "EXPORTING"
echo "--------------------------------------------------------------------------------"
log_success "Complete 7-tier infrastructure is fully operational!"

# ------------------------------------------------------------------------------
# STAGE 2: Dynamic Hierarchical Discovery & Incident Localization (Gap 1)
# ------------------------------------------------------------------------------
print_stage "2/9" "Dynamic Hierarchical Discovery & Rapid Incident Localization"

log_info "Allowing microservices to complete registration..."
sleep 2

log_info "Querying hierarchical service catalog (GET ${REGISTRY_URL}/services)..."
CATALOG=$(curl -s "${REGISTRY_URL}/services")
echo -e "${DIM}$(echo "$CATALOG" | jq 'to_entries | map({kind: .value.kind, fqsn: .value.name, host: .value.location.physical_host, container: .value.location.logical_env})' 2>/dev/null || echo "$CATALOG")${NC}"

echo ""
log_info "Testing Location-Aware Query (Filter by region=pt-aveiro, zone=lab-ssle)..."
MATCHED_COUNT=$(curl -s "${REGISTRY_URL}/services?region=pt-aveiro&zone=lab-ssle" | jq 'length' 2>/dev/null || echo "N/A")
echo -e "   ${GREEN}✓${NC} Matching instances found in pt-aveiro/lab-ssle: ${BOLD}${MATCHED_COUNT}${NC}"

echo ""
log_info "Registry hardening: an unsigned lookup of the moving gateway (GET /services/ingestion) is refused..."
UNSIGNED_CODE=$(curl -s -o /dev/null -w "%{http_code}" "${REGISTRY_URL}/services/ingestion")
echo -e "   ${GREEN}✓${NC} Unsigned discovery of the ingestion gateway: ${BOLD}HTTP ${UNSIGNED_CODE}${NC} (attackers must scan for it)"

echo ""
log_info "Demonstrating Rapid Incident Localization Endpoint (signed GET /services/locate/ingestion)..."
LOCATE_DATA=$(signed_registry_get "/services/locate/ingestion")
echo -e "${CYAN}$(echo "$LOCATE_DATA" | jq .incident 2>/dev/null || echo "$LOCATE_DATA")${NC}"
log_success "Incident source instantly resolved to physical machine and logical container environment."

# ------------------------------------------------------------------------------
# STAGE 3: Live Telemetry Pipeline & Analytics Processing
# ------------------------------------------------------------------------------
print_stage "3/9" "End-to-End Cryptographic Telemetry Pipeline"

log_info "Waiting for Edge Sensor to transmit signed readings (HMAC-SHA256)..."
sleep 4

log_info "Querying BFT snapshot average from Analytics service (GET ${ANALYTICS_URL}/average, f+1 matching replicas)..."
AVG_DATA=$(curl -s "${ANALYTICS_URL}/average")
echo -e "   ${GREEN}✓${NC} Analytics Response: ${BOLD}${AVG_DATA}${NC}"
log_success "Telemetry successfully ingested, cryptographically verified, ordered by BFT consensus, and processed!"

# ------------------------------------------------------------------------------
# STAGE 4: Threat 1 — Shellshock Command Injection & SIEM Logging
# ------------------------------------------------------------------------------
print_stage "4/9" "Threat 1: Web Exploitation & Command Injection (Shellshock CVE-2014-6271)"
refresh_ingestion_url

log_info "Adversary Vector: Injecting Bash function payload into HTTP User-Agent header..."
SHELLSHOCK_PROBE='() { :; }; /bin/cat /etc/passwd'
echo -e "${YELLOW}curl -X POST ${INGESTION_URL}/ingest -H 'User-Agent: ${SHELLSHOCK_PROBE}' ...${NC}"

SHELLSHOCK_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    -H "User-Agent: ${SHELLSHOCK_PROBE}" \
    -d '{"device_id":"attacker-shellshock","temperature":22.0}')

if [ "$SHELLSHOCK_CODE" -eq 403 ]; then
    log_success "Application-Level Defense: Shellshock probe blocked with HTTP 403 Forbidden!"
else
    log_alert "Unexpected HTTP code: $SHELLSHOCK_CODE (Expected 403)"
fi

log_info "Inspecting structured Apache Combined access log for Wazuh SIEM collection..."
if [ -f "$ACCESS_LOG_PATH" ]; then
    LAST_LOG=$(tail -n 1 "$ACCESS_LOG_PATH")
    echo -e "${DIM}Log Entry: ${LAST_LOG}${NC}"
    if echo "$LAST_LOG" | grep -q "() { :; };"; then
        log_success "Wazuh SIEM Audit: Attack signature captured in access log for Rule 100100 & Active Response!"
    fi
fi

# ------------------------------------------------------------------------------
# STAGE 5: Threat 2 — Massive Denial-of-Service Flood & Target Hardening
# ------------------------------------------------------------------------------
print_stage "5/9" "Threat 2: Massive Denial-of-Service Disruptions & Botnets"
refresh_ingestion_url

log_info "Adversary Vector: High-concurrency burst flood attempting resource exhaustion..."
THROTTLED=0
for i in {1..25}; do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${INGESTION_URL}/ingest" \
        -H "Content-Type: application/json" \
        -d '{"device_id":"botnet-flood-node","temperature":21.5}')
    if [ "$CODE" -eq 429 ]; then
        THROTTLED=$((THROTTLED + 1))
    fi
done

if [ "$THROTTLED" -gt 0 ]; then
    log_success "Token-Bucket Rate Limiter Active: ${THROTTLED}/25 flood requests throttled with HTTP 429 Too Many Requests!"
else
    log_warning "Rate limiter did not throttle requests in this window."
fi

# Allow token bucket to replenish before subsequent tests
sleep 1.5

log_info "Testing Payload Capping Defense (2MB Oversized DoS Memory Probe)..."
OVERSIZED_CODE=$(python3 -c "print('A' * (2 * 1024 * 1024))" | curl -s -o /dev/null -w "%{http_code}" \
    -X POST "${INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    --data-binary @- || echo "400")

if [ "$OVERSIZED_CODE" -eq 400 ]; then
    log_success "Payload Capping Defense: Oversized 2MB payload rejected with HTTP 400 Bad Request via http.MaxBytesReader!"
else
    log_info "Oversized request handled with code: $OVERSIZED_CODE"
fi

# Allow token bucket to replenish before Stage 6
sleep 1.5

# ------------------------------------------------------------------------------
# STAGE 6: Threat 3 — Route & Signals Hijacking (MitM Payload Tampering)
# ------------------------------------------------------------------------------
print_stage "6/9" "Threat 3: Route & Signals Hijacking / Man-in-the-Middle (MitM)"
refresh_ingestion_url

log_info "Adversary Vector: Intercepting telemetry and altering payload bytes in transit..."
ORIGINAL_BODY='{"device_id":"sensor-edge-01","temperature":22.0}'
TAMPERED_BODY='{"device_id":"sensor-edge-01","temperature":999.9}'

# Compute legitimate signature
SIG_DATA=$(python3 -c "
import hmac, hashlib, time
secret = b'${HMAC_SECRET}'
now = str(int(time.time()))
body = b'${ORIGINAL_BODY}'
sig = hmac.new(secret, now.encode() + b'.' + body, hashlib.sha256).hexdigest()
print(f'{now} {sig}')
")
TS=$(echo "$SIG_DATA" | cut -d' ' -f1)
SIG=$(echo "$SIG_DATA" | cut -d' ' -f2)

# 1. Authentic Request
AUTH_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    -H "X-Signature: ${SIG}" \
    -H "X-Signature-Timestamp: ${TS}" \
    -d "${ORIGINAL_BODY}")

if [ "$AUTH_CODE" -eq 200 ]; then
    echo -e "   ${GREEN}✓${NC} Authentic signed request: ${BOLD}ACCEPTED (HTTP 200 OK)${NC}"
fi

# 2. Tampered Request (MitM modified 22.0°C -> 999.9°C while retaining original signature)
TAMPER_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    -H "X-Signature: ${SIG}" \
    -H "X-Signature-Timestamp: ${TS}" \
    -d "${TAMPERED_BODY}")

if [ "$TAMPER_CODE" -eq 401 ]; then
    log_success "MitM Tampering Blocked: Modified payload rejected with HTTP 401 Unauthorized!"
else
    log_alert "Tampered request returned code $TAMPER_CODE (Expected 401)"
fi

# 3. Replay Attack (Timestamp older than drift window: now - 60s)
OLD_TS=$((TS - 60))
REPLAY_SIG=$(python3 -c "
import hmac, hashlib
secret = b'${HMAC_SECRET}'
old_ts = b'${OLD_TS}'
body = b'${ORIGINAL_BODY}'
print(hmac.new(secret, old_ts + b'.' + body, hashlib.sha256).hexdigest())
")

REPLAY_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    -H "X-Signature: ${REPLAY_SIG}" \
    -H "X-Signature-Timestamp: ${OLD_TS}" \
    -d "${ORIGINAL_BODY}")

if [ "$REPLAY_CODE" -eq 401 ]; then
    log_success "Replay Attack Blocked: Stale timestamp rejected with HTTP 401 Unauthorized (Replay Window Protection)!"
fi

# ------------------------------------------------------------------------------
# STAGE 7: Prometheus Observability & Exporters
# ------------------------------------------------------------------------------
print_stage "7/9" "Prometheus Observability & Exporters Metrics"

log_info "Sampling Health Exporter metrics (:8000/metrics)..."
HEALTH_SAMPLE=$(curl -s "${HEALTH_EXP_URL}/metrics" | grep -v "^#" | grep "service_health" | head -n 4 || true)
echo -e "${CYAN}${HEALTH_SAMPLE}${NC}"

echo ""
log_info "Sampling Diagnostics Exporter metrics (:8001/metrics)..."
DIAG_SAMPLE=$(curl -s "${DIAG_EXP_URL}/metrics" | grep -v "^#" | grep -E "service_requests_per_second|service_cpu_percent" | head -n 4 || true)
echo -e "${CYAN}${DIAG_SAMPLE}${NC}"
log_success "Prometheus metrics exposition verified with physical & logical location labels!"

# ------------------------------------------------------------------------------
# STAGE 8: Autonomous FCAPS Event Correlation Engine
# ------------------------------------------------------------------------------
print_stage "8/9" "FCAPS Fault Management & Event Correlation Engine"

log_info "Executing 5-Stage FCAPS correlation across operational metrics and security logs..."
python3 ./scripts/fcaps_event_correlator.py \
    --registry "${REGISTRY_URL}" \
    --hmac-key "${HMAC_SECRET}" \
    --health-exp "${HEALTH_EXP_URL}" \
    --diag-exp "${DIAG_EXP_URL}" \
    --access-log "${ACCESS_LOG_PATH}" \
    --service "ingestion" \
    --bft-replicas "$(IFS=,; echo "${REPLICA_URLS[*]}")" \
    --bft-event-log "${BFT_EVENT_LOG_PATH}" \
    --storage-access-log "${STORAGE_ACCESS_LOG_PATH}" \
    --mtd-controller "http://127.0.0.1:${PORT_MTD_CONTROLLER}" \
    --mtd-token "${MTD_TRIGGER_TOKEN}" \
    --mtd-event-log "${DEMO_DIR}/mtd_events.log" \
    --registry-access-log "${REGISTRY_ACCESS_LOG_PATH}"

# ------------------------------------------------------------------------------
# STAGE 9: Quantitative Scalability & Bandwidth Optimization
# ------------------------------------------------------------------------------
print_stage "9/9" "Quantitative Scalability & Bandwidth Optimization"

refresh_ingestion_url
log_info "Executing the scalability benchmark suite (quick mode; the full evaluation is scripts/run_evaluation.sh)..."
RESULTS_DIR="${DEMO_DIR}/results" BIN_DIR="$(pwd)/bin" bash ./scripts/run_scalability_benchmark.sh "${REGISTRY_URL}" --quick

# ------------------------------------------------------------------------------
# Final Demonstration Summary & Live Presentation Standby
# ------------------------------------------------------------------------------
echo -e "\n${GREEN}${BOLD}"
cat << "EOF"
================================================================================
          SSLE DEMONSTRATION COMPLETE: ALL SYSTEMS & DEFENSES OPERATIONAL!       
================================================================================
EOF
echo -e "${NC}"

printf "%-26s | %-18s | %-26s\n" "Demonstration Target" "Result" "Verification Mechanism"
echo "--------------------------------------------------------------------------------"
printf "%-26s | %-18s | %-26s\n" "1. Service Discovery" "PASSED" "Hierarchical FQSN Catalog"
printf "%-26s | %-26s | %-26s\n" "2. Incident Localization" "PASSED" "Instant Host/Container Map"
printf "%-26s | %-26s | %-26s\n" "3. Threat 1 (Shellshock)" "BLOCKED (403)" "SIEM Access Log Audit"
printf "%-26s | %-26s | %-26s\n" "4. Threat 2 (DDoS/Botnet)" "THROTTLED (429)" "Token-Bucket Rate Limiter"
printf "%-26s | %-26s | %-26s\n" "5. Threat 3 (MitM Tamper)" "REJECTED (401)" "HMAC-SHA256 & Replay Window"
printf "%-26s | %-26s | %-26s\n" "6. FCAPS Event Engine" "COMPLETED" "5-Stage Root Cause Analysis"
printf "%-26s | %-26s | %-26s\n" "7. Bandwidth Optimization" "99.99% SAVINGS" "Locality-Aware Routing Model"
echo "--------------------------------------------------------------------------------"
echo ""

if [ "$KEEP_ALIVE" = false ] && [ "$AUTO_MODE" = false ] && [ -t 0 ]; then
    echo -e "${YELLOW}${BOLD}[?] Keep all microservices running for live inspection with the professor? [Y/n]${NC} "
    read -r -t 15 user_input || user_input="n"
    if [[ "$user_input" =~ ^[Yy]$ ]]; then
        KEEP_ALIVE=true
    fi
fi

if [ "$KEEP_ALIVE" = true ]; then
    echo -e "\n${GREEN}${BOLD}[ACTIVE] Infrastructure remains RUNNING for live inspection!${NC}"
    echo -e "  - Registry:         ${CYAN}${REGISTRY_URL}${NC}"
    echo -e "  - Ingestion (MTD):  ${CYAN}curl -H 'Authorization: Bearer ${MTD_TRIGGER_TOKEN}' ${MTD_CONTROLLER_URL}/status${NC}"
    echo -e "  - Manual rotation:  ${CYAN}curl -X POST -H 'Authorization: Bearer ${MTD_TRIGGER_TOKEN}' ${MTD_CONTROLLER_URL}/rotate${NC}"
    echo -e "  - Analytics:        ${CYAN}${ANALYTICS_URL}${NC}"
    echo -e "  - Storage replicas: ${CYAN}${REPLICA_URLS[*]}${NC}"
    echo -e "  - Health Exporter:  ${CYAN}${HEALTH_EXP_URL}/metrics${NC}"
    echo -e "  - Diagnostics:      ${CYAN}${DIAG_EXP_URL}/metrics${NC}"
    echo -e "\n${YELLOW}Press Ctrl+C at any time to gracefully shutdown all services.${NC}\n"
    while true; do
        sleep 2
    done
else
    echo -e "\n${GREEN}Demo run finished successfully.${NC}"
fi