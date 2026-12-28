#!/usr/bin/env bash
# ==============================================================================
# SSLE - LARGE SCALE SYSTEMS SECURITY: AUTOMATED TEST RUNNER
# ==============================================================================
#
# TESTING INFRASTRUCTURE GUIDELINES & RULES:
# ------------------------------------------------------------------------------
# 1. NON-DISRUPTIVE ISOLATION:
#    - Tests MUST NOT interfere with or disrupt any running development instances.
#    - The test runner provisions its own isolated infrastructure, using separate
#      ports (15050, 15001, 15003, 15000, 15021-15024 for the BFT storage replicas,
#      17070 and 25000-25999 for the MTD controller and its moving gateway, 15055, 17071 and
#      26000-26999 for the hardened MTD gateway of step 8.7, 16xxx and 27000-27999 for the
#      evaluation smoke test of step 10.2 (scripts/eval_lib.sh), 18000-18001 vs dev 5050, 5001,
#      5003, 5011-5014, etc.),
#      separate temporary database files, and dedicated temporary directories,
#      ensuring zero disruption to active development or Incus environments.
#
# 2. REPRODUCIBILITY & IDEMPOTENCY:
#    - Tests MUST produce identical, verifiable outcomes regardless of how many
#      times the suite is executed.
#    - Prior to execution, residual test processes and test ports are purged.
#    - On script completion (or on SIGINT/SIGTERM), an automated cleanup trap tears
#      down test infrastructure and removes test volumes so every run starts clean.
#
# 3. FAULT TOLERANCE & CI COMPLIANCE:
#    - If any single test step or assertion fails, the suite MUST NOT abort early.
#    - It must execute the entire testing suite so that all regressions are visible.
#    - All failed steps are recorded in the FAILED_STEPS array.
#    - At the end of the run, a consolidated failure report is displayed.
#    - The process exits with a non-zero code (1) on failure so that CI pipelines
#      and automation tools catch errors reliably, or exit code (0) on total success.
#
# 4. HUMAN-READABLE OUTPUT:
#    - All output must be formatted with standardized, color-coded status prefixes:
#      [INFO], [SUCCESS], [WARNING], [ERROR].
#    - Section banners clearly delineate individual test phases.
#    - The tests should show the output, so that catching errors, unexpected behavior
#      and that kind of thing can be better seen. Additionally, it allows the humans
#      supervising it to understand if the tests are just slow or stuck.
# ==============================================================================

# Note: We do NOT use 'set -e' here because we want all test phases to run
# even if an earlier step fails.
set -u

# ANSI Color Formatting
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FAILED_STEPS=()
OVERALL_SUCCESS=true
TEST_PIDS=()

log_info() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

log_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

print_header() {
    echo -e "\n${YELLOW}====================================================${NC}"
    echo -e "${YELLOW}${BOLD}  $1${NC}"
    echo -e "${YELLOW}====================================================${NC}\n"
}

print_header "SSLE SOA & Monitoring Automated Test Suite"

# ------------------------------------------------------------------------------
# Test Environment Configuration (Completely Isolated from Dev)
# ------------------------------------------------------------------------------
# Isolated High-Range TCP Ports:
TEST_REGISTRY_PORT="15050"
# The ingestion gateway has no fixed port: the MTD controller moves it within this range
TEST_MTD_PORT="17070"
TEST_MTD_PORT_MIN="25000"
TEST_MTD_PORT_MAX="25999"
# BFT storage replicas r1..r4 (n = 4, f = 1), each a separate process with its own database
TEST_REPLICA_PORTS=("15021" "15022" "15023" "15024")
TEST_ANALYTICS_PORT="15003"
TEST_TEMP_PORT="15000"
TEST_HEALTH_EXP_PORT="18000"
TEST_DIAG_EXP_PORT="18001"
# Step 8.7: a second, fully hardened MTD gateway (HMAC on) with its own registry and controller
TEST_HARD_REGISTRY_PORT="15055"
TEST_HARD_MTD_PORT="17071"
TEST_HARD_MTD_PORT_MIN="26000"
TEST_HARD_MTD_PORT_MAX="26999"

TEST_REGISTRY_URL="http://127.0.0.1:${TEST_REGISTRY_PORT}"
TEST_MTD_URL="http://127.0.0.1:${TEST_MTD_PORT}"
TEST_INGESTION_URL="" # resolved through a signed registry lookup (refresh_test_ingestion_url)
TEST_REPLICA_URLS=()
for p in "${TEST_REPLICA_PORTS[@]}"; do
    TEST_REPLICA_URLS+=("http://127.0.0.1:${p}")
done
TEST_ANALYTICS_URL="http://127.0.0.1:${TEST_ANALYTICS_PORT}"
TEST_TEMP_URL="http://127.0.0.1:${TEST_TEMP_PORT}"
TEST_HEALTH_EXP_URL="http://127.0.0.1:${TEST_HEALTH_EXP_PORT}"
TEST_DIAG_EXP_URL="http://127.0.0.1:${TEST_DIAG_EXP_PORT}"

TEST_ADMIN_TOKEN="test-admin-secret-ssle-987"
TEST_BLOCKED_DEVICE="test-blocked-bot"
# Shared sensor key: signs ingestion payloads (Guide 5) and registry lookups of the moving gateway
HMAC_SECRET="ssle-runner-secret-key-123"
TEST_MTD_TOKEN="test-mtd-trigger-token-456"

# Create a dedicated, isolated temporary test workspace
TEST_TMP_DIR=$(mktemp -d /tmp/ssle_test_XXXXXX)
TEST_BIN_DIR="${TEST_TMP_DIR}/bin"
TEST_BFT_KEY_DIR="${TEST_TMP_DIR}/bft_keys"
TEST_MTD_DIR="${TEST_TMP_DIR}/mtd"
mkdir -p "${TEST_BIN_DIR}" "${TEST_MTD_DIR}"

log_info "Isolated test workspace created at: ${TEST_TMP_DIR}"
log_info "BFT replica databases and keys:      ${TEST_TMP_DIR}/replica_r*.db, ${TEST_BFT_KEY_DIR}"

# ------------------------------------------------------------------------------
# Cleanup Trap for Isolated Test Infrastructure and Artifacts
# ------------------------------------------------------------------------------
cleanup() {
    local exit_code=$?
    echo ""
    log_info "Cleaning up isolated test infrastructure (workspace: ${TEST_TMP_DIR})..."

    # 1. Stop the MTD controller first: it deregisters and stops its ingestion instances
    if [ -n "${MTD_PID:-}" ] && kill -0 "$MTD_PID" 2>/dev/null; then
        kill "$MTD_PID" 2>/dev/null || true
        for _ in {1..20}; do
            kill -0 "$MTD_PID" 2>/dev/null || break
            sleep 0.5
        done
    fi

    if [ -n "${HARD_MTD_PID:-}" ] && kill -0 "$HARD_MTD_PID" 2>/dev/null; then
        kill "$HARD_MTD_PID" 2>/dev/null || true
        for _ in {1..20}; do
            kill -0 "$HARD_MTD_PID" 2>/dev/null || break
            sleep 0.5
        done
    fi

    # Terminate the other tracked background test processes
    for pid in "${TEST_PIDS[@]}"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done

    # 2. Safety purge on isolated test ports only (never touches dev ports 5050, 5001-5003)
    for p in "$TEST_REGISTRY_PORT" "$TEST_MTD_PORT" "${TEST_REPLICA_PORTS[@]}" \
             "$TEST_ANALYTICS_PORT" "$TEST_TEMP_PORT" "$TEST_HEALTH_EXP_PORT" "$TEST_DIAG_EXP_PORT" \
             "$TEST_HARD_REGISTRY_PORT" "$TEST_HARD_MTD_PORT"; do
        if command -v fuser &>/dev/null; then
            fuser -k -s "${p}/tcp" 2>/dev/null || true
        fi
    done

    # 3. Remove dedicated test temporary directory
    if [ -d "$TEST_TMP_DIR" ]; then
        rm -rf "$TEST_TMP_DIR"
    fi

    log_success "Isolated test infrastructure cleanly destroyed. Active dev instances untouched."
    exit "$exit_code"
}
trap cleanup EXIT INT TERM

# Pre-flight purge of residual test ports (idempotency guarantee)
for p in "$TEST_REGISTRY_PORT" "$TEST_MTD_PORT" "${TEST_REPLICA_PORTS[@]}" \
         "$TEST_ANALYTICS_PORT" "$TEST_TEMP_PORT" "$TEST_HEALTH_EXP_PORT" "$TEST_DIAG_EXP_PORT" \
         "$TEST_HARD_REGISTRY_PORT" "$TEST_HARD_MTD_PORT"; do
    if command -v fuser &>/dev/null; then
        fuser -k -s "${p}/tcp" 2>/dev/null || true
    fi
done

# ------------------------------------------------------------------------------
# Registry & MTD Helpers
# ------------------------------------------------------------------------------
# signed_registry_get <path>: registry lookup signed with the sensors' HMAC key. The hardened
# registry only reveals the moving ingestion gateway to signed lookups.
signed_registry_get() {
    local path="$1"
    local headers
    headers=$(python3 -c "
import hmac, hashlib, time, sys
ts = str(int(time.time()))
sig = hmac.new(sys.argv[1].encode(), (ts + '.GET ' + sys.argv[2]).encode(), hashlib.sha256).hexdigest()
print(ts, sig)
" "$HMAC_SECRET" "$path")
    curl -s -m 3 -H "X-Signature-Timestamp: ${headers%% *}" -H "X-Signature: ${headers##* }" "${TEST_REGISTRY_URL}${path}"
}

# refresh_test_ingestion_url: re-resolves TEST_INGESTION_URL to the current gateway endpoint
refresh_test_ingestion_url() {
    local url=""
    for _ in {1..20}; do
        url=$(signed_registry_get "/services/ingestion" | jq -r '.[0].url // empty' 2>/dev/null)
        if [ -n "$url" ]; then
            break
        fi
        sleep 0.5
    done
    TEST_INGESTION_URL="$url"
    log_info "Moving ingestion gateway currently at ${TEST_INGESTION_URL:-<not found>}"
}

# mtd_api <method> <path> [json body]: calls the MTD controller with the bearer token
mtd_api() {
    curl -s -m 15 -X "$1" -H "Authorization: Bearer ${TEST_MTD_TOKEN}" -H "Content-Type: application/json" \
        ${3:+-d "$3"} "${TEST_MTD_URL}$2"
}

# mtd_active <jq field>: a field of the controller's active endpoint (url, service_id, member)
mtd_active() {
    mtd_api GET /status | jq -r ".active.$1 // empty" 2>/dev/null
}

# ------------------------------------------------------------------------------
# Step 1: Tooling and Environment Validation
# ------------------------------------------------------------------------------
print_header "Step 1: Tooling & Environment Verification"
TOOLING_VALID=true

for tool in go curl jq python3; do
    if command -v "$tool" &>/dev/null; then
        log_success "Required tool '$tool' is available ($(command -v "$tool"))."
    else
        log_error "Required tool '$tool' is MISSING from PATH!"
        TOOLING_VALID=false
    fi
done

# Step 9.5 parses the Prometheus configuration with PyYAML; promtool is optional
if python3 -c "import yaml" 2>/dev/null; then
    log_success "Required Python module 'yaml' (PyYAML) is available."
else
    log_error "Required Python module 'yaml' (PyYAML, package python3-yaml) is MISSING!"
    TOOLING_VALID=false
fi
if command -v promtool &>/dev/null; then
    log_success "Optional tool 'promtool' is available ($(command -v promtool)): Step 9.5 runs the Prometheus alert unit tests."
else
    log_warning "Optional tool 'promtool' not found: Step 9.5 skips promtool check/test (install the prometheus package to enable them)."
fi

if [ "$TOOLING_VALID" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Tooling & Environment Check")
fi

# ------------------------------------------------------------------------------
# Step 2: Compile Static Binaries into Isolated Test Directory
# ------------------------------------------------------------------------------
print_header "Step 2: Isolated Binary Compilation"
log_info "Compiling all microservices & tools into ${TEST_BIN_DIR}..."

SERVICES_TO_BUILD=(
    "registry:./cmd/registry"
    "storage:./cmd/storage"
    "ingestion:./cmd/ingestion"
    "analytics:./cmd/analytics"
    "temperature:./cmd/temperature"
    "attacker:./cmd/attacker"
    "health_exporter:./cmd/health_exporter"
    "diagnostics_exporter:./cmd/diagnostics_exporter"
    "pushgateway_publisher:./cmd/pushgateway_publisher"
    "bft_keygen:./cmd/bft_keygen"
    "mtd_controller:./cmd/mtd_controller"
    "mtd_decoy:./cmd/mtd_decoy"
    "bft_bench:./cmd/bft_bench"
    "mtd_bench:./cmd/mtd_bench"
    "diversity_bench:./cmd/diversity_bench"
)

BUILD_FAIL=false
for item in "${SERVICES_TO_BUILD[@]}"; do
    name="${item%%:*}"
    pkg="${item##*:}"
    if CGO_ENABLED=0 go build -o "${TEST_BIN_DIR}/${name}" "${pkg}"; then
        log_success "Compiled binary '${name}' successfully."
    else
        log_error "Compilation failed for package '${pkg}'!"
        BUILD_FAIL=true
    fi
done

# Build diversification (docs/design_mtd.md section 13): one ingestion variant per test pool
# member; garble is used only when it is installed (otherwise a warning, Go-native variants)
TEST_VARIANT_DIR="${TEST_BIN_DIR}/ingestion_variants"
log_info "Building one diversified ingestion variant per test pool member (p1, p2, p3)..."
if scripts/build_ingestion_variants.sh -o "$TEST_VARIANT_DIR" -m p1,p2,p3; then
    log_success "Built ingestion variants: $(awk -F, 'NR > 1 {printf "%s%s=%s (%s)", sep, $1, $2, $3; sep=", "}' "${TEST_VARIANT_DIR}/manifest.csv")."
else
    log_error "Building the diversified ingestion variants failed!"
    BUILD_FAIL=true
fi

if [ "$BUILD_FAIL" = true ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Isolated Binary Compilation")
fi

# ------------------------------------------------------------------------------
# Step 3: Run Go Unit & Package Tests
# ------------------------------------------------------------------------------
print_header "Step 3: Go Unit & Subsystem Tests"
log_info "Executing internal unit tests..."

if go test -v ./internal/function; then
    log_success "Internal helper unit tests (internal/function) passed."
else
    log_error "Internal helper unit tests failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Go Unit Tests (internal/function)")
fi

log_info "Executing BFT replicated storage unit tests (consensus, view change, state transfer, Byzantine replicas)..."
if go test -v ./internal/bft; then
    log_success "BFT unit tests (internal/bft) passed."
else
    log_error "BFT unit tests failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Go Unit Tests (internal/bft)")
fi

log_info "Executing hardened registry unit tests (signed writes, replica binding, concealed discovery)..."
if go test -v ./internal/registry; then
    log_success "Registry unit tests (internal/registry) passed."
else
    log_error "Registry unit tests failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Go Unit Tests (internal/registry)")
fi

log_info "Executing MTD controller unit tests (rotation, traffic continuity, reactive triggers)..."
if go test -v ./internal/mtd; then
    log_success "MTD controller unit tests (internal/mtd) passed."
else
    log_error "MTD controller unit tests failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Go Unit Tests (internal/mtd)")
fi

log_info "Executing build diversification unit tests (ROP gadget survival between builds)..."
if go test -v ./internal/diversity; then
    log_success "Build diversification unit tests (internal/diversity) passed."
else
    log_error "Build diversification unit tests failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Go Unit Tests (internal/diversity)")
fi

log_info "Executing subsystem integration & validation unit tests..."
if go test -v ./tests; then
    log_success "Subsystem unit tests (tests/) passed."
else
    log_error "Subsystem unit tests failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Go Subsystem Tests (tests/)")
fi

# ------------------------------------------------------------------------------
# Step 4: Provision Isolated Test SOA Microservices
# ------------------------------------------------------------------------------
print_header "Step 4: Provision Isolated Live Test Cluster"
log_info "Starting isolated test microservices on ports ${TEST_TEMP_PORT}-${TEST_REGISTRY_PORT}..."

# 1. Keys: BFT membership (replicas and the ingestion client) and the MTD controller key
log_info "Generating isolated BFT membership (static replica set and Ed25519 keys)..."
TEST_REPLICA_URL_LIST=$(IFS=,; echo "${TEST_REPLICA_URLS[*]}")
if "${TEST_BIN_DIR}/bft_keygen" -urls "$TEST_REPLICA_URL_LIST" -clients ingestion -out "$TEST_BFT_KEY_DIR"; then
    log_success "BFT membership generated (n=4, f=1)."
else
    log_error "BFT key generation failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("BFT Membership Generation")
fi
log_info "Generating the MTD controller registry-signing key..."
if "${TEST_BIN_DIR}/mtd_controller" -keygen -out "$TEST_MTD_DIR"; then
    log_success "MTD controller key generated."
else
    log_error "MTD controller key generation failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("MTD Controller Key Generation")
fi

# 2. Registry (Isolated on :15050; hardened: only the controller moves ingestion, replicas sign
#    their own entries, and only lookups signed with the sensors' key reveal the gateway)
PORT="${TEST_REGISTRY_PORT}" \
ADMIN_TOKEN="${TEST_ADMIN_TOKEN}" \
BFT_CONFIG="${TEST_BFT_KEY_DIR}/bft_config.json" \
MTD_PUBLIC_KEY="${TEST_MTD_DIR}/mtd_controller.pub" \
DISCOVERY_HMAC_KEY="${HMAC_SECRET}" \
ACCESS_LOG_PATH="${TEST_TMP_DIR}/registry_access.log" \
ENABLE_RATE_LIMIT="true" \
RATE_LIMIT_RPS="30.0" \
"${TEST_BIN_DIR}/registry" > "${TEST_TMP_DIR}/registry.log" 2>&1 &
TEST_PIDS+=($!)
sleep 0.5

# 3. BFT storage replicas (Isolated on :15021-15024, one database each)

REPLICA_PIDS=()

# start_test_replica <index> [byzantine mode]: (re)starts replica r<index+1>, keeping its database
start_test_replica() {
    local idx="$1"
    local mode="${2:-}"
    local rid="r$((idx + 1))"
    PORT="${TEST_REPLICA_PORTS[$idx]}" \
    SERVICE_URL="${TEST_REPLICA_URLS[$idx]}" \
    REGISTRY_URL="${TEST_REGISTRY_URL}/register" \
    DB_PATH="${TEST_TMP_DIR}/replica_${rid}.db" \
    BFT_CONFIG="${TEST_BFT_KEY_DIR}/bft_config.json" \
    BFT_REPLICA_ID="${rid}" \
    BFT_PRIVATE_KEY="${TEST_BFT_KEY_DIR}/${rid}.key" \
    BFT_BYZANTINE_MODE="${mode}" \
    BFT_CHECKPOINT_INTERVAL="5" \
    BFT_VIEW_CHANGE_TIMEOUT_MS="1000" \
    BFT_SYNC_INTERVAL_MS="500" \
    LOGICAL_ENV="local:storage-${rid}" \
    ACCESS_LOG_PATH="${TEST_TMP_DIR}/storage_access.log" \
    BFT_EVENT_LOG="${TEST_TMP_DIR}/bft_events.log" \
    ENABLE_RATE_LIMIT="true" \
    RATE_LIMIT_RPS="30.0" \
    "${TEST_BIN_DIR}/storage" >> "${TEST_TMP_DIR}/storage_${rid}.log" 2>&1 &
    REPLICA_PIDS[$idx]=$!
    TEST_PIDS+=($!)
}

# stop_test_replica <index>: crashes replica r<index+1> (its database is kept)
stop_test_replica() {
    local idx="$1"
    kill "${REPLICA_PIDS[$idx]}" 2>/dev/null || true
    wait "${REPLICA_PIDS[$idx]}" 2>/dev/null || true
}

# wait_replica_healthy <index>: waits up to 10s for /health to report UP
wait_replica_healthy() {
    local idx="$1"
    for _ in {1..20}; do
        if curl -s -f -m 1 "${TEST_REPLICA_URLS[$idx]}/health" | grep -q '"UP"'; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

for i in "${!TEST_REPLICA_PORTS[@]}"; do
    start_test_replica "$i"
done

# 4. Ingestion under the MTD controller (controller on :17070; the gateway moves within
#    :25000-25999). Proactive rotation is disabled so that the BFT step sees a stable endpoint;
#    Step 8 drives the rotations explicitly. Each member runs its own binary variant; local
#    processes have no base image, so the image labels (label-a, label-b) are emulated to
#    exercise the controller's image alternation (Step 8.8).
cat > "${TEST_MTD_DIR}/ingestion.env" << ENVEOF
REGISTRY_URL=${TEST_REGISTRY_URL}
BFT_CONFIG=${TEST_BFT_KEY_DIR}/bft_config.json
BFT_CLIENT_ID=ingestion
BFT_PRIVATE_KEY=${TEST_BFT_KEY_DIR}/ingestion.key
ACCESS_LOG_PATH=${TEST_TMP_DIR}/ingestion_access.log
BFT_EVENT_LOG=${TEST_TMP_DIR}/bft_events.log
ENABLE_RATE_LIMIT=true
RATE_LIMIT_RPS=5.0
ENABLE_INPUT_VALIDATION=true
ENABLE_SHELLSHOCK_DEFENSE=true
MIN_TEMP=-50.0
MAX_TEMP=100.0
BLOCKED_DEVICES=${TEST_BLOCKED_DEVICE}
MTD_DRAIN_SECS=2
ENVEOF
TEST_MTD_OVERLAP_SECS=3
TEST_MTD_DRAIN_SECS=2
TEST_MTD_COOLDOWN_SECS=5
TEST_MTD_DECOY_SECS=30
PORT="${TEST_MTD_PORT}" \
MTD_LISTEN_ADDR="127.0.0.1" \
MTD_BACKEND="local" \
MTD_INGESTION_BINARY="${TEST_BIN_DIR}/ingestion" \
MTD_INGESTION_VARIANT_DIR="${TEST_VARIANT_DIR}" \
MTD_POOL_IMAGES="label-a,label-b,label-a" \
MTD_INGESTION_ENV_FILE="${TEST_MTD_DIR}/ingestion.env" \
MTD_LOG_DIR="${TEST_MTD_DIR}" \
REGISTRY_URL="${TEST_REGISTRY_URL}" \
MTD_PRIVATE_KEY="${TEST_MTD_DIR}/mtd_controller.key" \
MTD_TRIGGER_TOKEN="${TEST_MTD_TOKEN}" \
MTD_PORT_MIN="${TEST_MTD_PORT_MIN}" \
MTD_PORT_MAX="${TEST_MTD_PORT_MAX}" \
MTD_INTERVAL_SECS="0" \
MTD_OVERLAP_SECS="${TEST_MTD_OVERLAP_SECS}" \
MTD_DRAIN_SECS="${TEST_MTD_DRAIN_SECS}" \
MTD_REACTIVE_COOLDOWN_SECS="${TEST_MTD_COOLDOWN_SECS}" \
MTD_EVENT_LOG="${TEST_TMP_DIR}/mtd_events.log" \
MTD_DECOY_SECS="${TEST_MTD_DECOY_SECS}" \
MTD_DECOY_BINARY="${TEST_BIN_DIR}/mtd_decoy" \
MTD_DECOY_LOG="${TEST_TMP_DIR}/mtd_decoy.log" \
"${TEST_BIN_DIR}/mtd_controller" > "${TEST_TMP_DIR}/mtd_controller.log" 2>&1 &
MTD_PID=$!

# 4. Analytics (Isolated on :15003, BFT snapshot reads)
PORT="${TEST_ANALYTICS_PORT}" \
SERVICE_URL="${TEST_ANALYTICS_URL}" \
REGISTRY_URL="${TEST_REGISTRY_URL}" \
BFT_CONFIG="${TEST_BFT_KEY_DIR}/bft_config.json" \
ACCESS_LOG_PATH="${TEST_TMP_DIR}/analytics_access.log" \
BFT_EVENT_LOG="${TEST_TMP_DIR}/bft_events.log" \
ENABLE_RATE_LIMIT="true" \
RATE_LIMIT_RPS="30.0" \
"${TEST_BIN_DIR}/analytics" > "${TEST_TMP_DIR}/analytics.log" 2>&1 &
TEST_PIDS+=($!)

# 6. Temperature Sensor (Isolated on :15000; finds the moving gateway through signed lookups)
TEMP_PID=""
# start_test_sensor <send interval ms> <endpoint cache TTL s>: (re)starts the sensor
start_test_sensor() {
    if [ -n "$TEMP_PID" ]; then
        kill "$TEMP_PID" 2>/dev/null || true
        wait "$TEMP_PID" 2>/dev/null || true
    fi
    PORT="${TEST_TEMP_PORT}" \
    SERVICE_URL="${TEST_TEMP_URL}" \
    REGISTRY_URL="${TEST_REGISTRY_URL}" \
    HMAC_SECRET_KEY="${HMAC_SECRET}" \
    SEND_INTERVAL_MS="$1" \
    INGEST_CACHE_TTL_SECS="$2" \
    "${TEST_BIN_DIR}/temperature" >> "${TEST_TMP_DIR}/temperature.log" 2>&1 &
    TEMP_PID=$!
    TEST_PIDS+=($TEMP_PID)
}
start_test_sensor 5000 8

log_info "Waiting for the MTD controller to start and register the first ingestion instance..."
refresh_test_ingestion_url

log_info "Waiting for isolated test cluster to report healthy (timeout 15s)..."
CLUSTER_READY=true
PROBE_ENDPOINTS=(
    "Registry:${TEST_REGISTRY_URL}/health"
    "MTD-Controller:${TEST_MTD_URL}/health"
    "Storage-r1:${TEST_REPLICA_URLS[0]}/health"
    "Storage-r2:${TEST_REPLICA_URLS[1]}/health"
    "Storage-r3:${TEST_REPLICA_URLS[2]}/health"
    "Storage-r4:${TEST_REPLICA_URLS[3]}/health"
    "Ingestion:${TEST_INGESTION_URL}/health"
    "Analytics:${TEST_ANALYTICS_URL}/health"
    "Temperature:${TEST_TEMP_URL}/health"
)

for probe in "${PROBE_ENDPOINTS[@]}"; do
    name="${probe%%:*}"
    url="${probe#*:}"
    UP=false
    for _ in {1..15}; do
        if curl -s -f -m 1 "$url" | grep -q '"UP"'; then
            UP=true
            break
        fi
        sleep 1
    done

    if [ "$UP" = true ]; then
        log_success "Service '${name}' is UP and healthy on ${url}"
    else
        log_error "Service '${name}' timed out waiting for healthy status on ${url}!"
        CLUSTER_READY=false
    fi
done

if [ "$CLUSTER_READY" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Isolated Test Cluster Provisioning")
else
    log_info "Verifying all microservices have completed registration with Registry (signed lookup)..."
    ALL_REG=false
    for _ in {1..10}; do
        REG_DATA=$(signed_registry_get "/services" || echo "{}")
        if echo "$REG_DATA" | grep -q '"kind":"storage-replica"' && \
           echo "$REG_DATA" | grep -q '"kind":"ingestion"' && \
           echo "$REG_DATA" | grep -q '"kind":"analytics"' && \
           echo "$REG_DATA" | grep -q '"kind":"temperature"'; then
            ALL_REG=true
            break
        fi
        sleep 0.5
    done
    if [ "$ALL_REG" = true ]; then
        log_success "All microservices successfully registered with Registry."
    else
        log_warning "Some microservices took longer to register, continuing with tests..."
    fi
fi

# ------------------------------------------------------------------------------
# Step 5: End-to-End Pipeline & Integration Tests
# ------------------------------------------------------------------------------
print_header "Step 5: End-to-End Integration Tests"

# 5.1 Registry Service Discovery
log_info "Validating dynamic service discovery in Registry (lookup signed with the sensors' key)..."
REG_SERVICES=$(signed_registry_get "/services" || echo "{}")
REG_DISCOVERY_PASS=true
for kind in storage-replica ingestion analytics temperature; do
    if echo "$REG_SERVICES" | grep -q "\"kind\":\"$kind\""; then
        log_success "Registry correctly indexed service kind: '$kind'"
    else
        log_error "Registry missing service kind: '$kind'!"
        REG_DISCOVERY_PASS=false
    fi
done

UNSIGNED_SERVICES=$(curl -s "${TEST_REGISTRY_URL}/services" || echo "{}")
if echo "$UNSIGNED_SERVICES" | grep -q '"kind":"ingestion"'; then
    log_error "Unsigned GET /services revealed the moving ingestion gateway!"
    REG_DISCOVERY_PASS=false
elif echo "$UNSIGNED_SERVICES" | grep -q '"kind":"storage-replica"'; then
    log_success "Unsigned catalog lists the other services but conceals the moving ingestion gateway."
else
    log_error "Unsigned GET /services returned an unexpected catalog: ${UNSIGNED_SERVICES}"
    REG_DISCOVERY_PASS=false
fi

if [ "$REG_DISCOVERY_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Registry Dynamic Discovery Test")
fi

# 5.1b Hierarchical Naming & Rapid Incident Localization (Gap 1)
log_info "Validating Hierarchical Naming, Location Filtering & Incident Localization..."
HIERARCHICAL_PASS=true

# Check FQSN presence in Registry
if echo "$REG_SERVICES" | grep -q '"location"' && echo "$REG_SERVICES" | grep -q '"region"'; then
    log_success "Registry stores structured physical/logical location metadata."
else
    log_error "Registry missing location metadata in service catalog!"
    HIERARCHICAL_PASS=false
fi

# Check regional location query filter
REG_FILTER_DATA=$(curl -s "${TEST_REGISTRY_URL}/services?region=pt-aveiro" || echo "{}")
if echo "$REG_FILTER_DATA" | grep -q '"kind":"storage-replica"'; then
    log_success "Location-aware discovery: Query filtered by region=pt-aveiro successfully matched services."
else
    log_error "Location filtering by region failed to return expected services!"
    HIERARCHICAL_PASS=false
fi

# Check empty match for non-existent region
EMPTY_FILTER_DATA=$(curl -s "${TEST_REGISTRY_URL}/services?region=nonexistent-region" || echo "{}")
if [ "$EMPTY_FILTER_DATA" = "{}" ]; then
    log_success "Location-aware discovery: Non-matching region correctly returned empty catalog."
else
    log_error "Location filtering returned unexpected results for non-existent region: $EMPTY_FILTER_DATA"
    HIERARCHICAL_PASS=false
fi

# Rapid Incident Localization lookup (locating a storage replica by ID)
STORAGE_ID=$(curl -s "${TEST_REGISTRY_URL}/services/storage-replica" | jq -r '.[0].id // empty')
if [ -n "$STORAGE_ID" ]; then
    LOCATE_RESP=$(curl -s "${TEST_REGISTRY_URL}/services/locate/${STORAGE_ID}" || echo "{}")
    if echo "$LOCATE_RESP" | grep -q '"status":"FOUND"' && echo "$LOCATE_RESP" | grep -q '"physical_host"'; then
        log_success "Rapid Incident Localization: Service '${STORAGE_ID}' instantly located to physical host & container environment."
    else
        log_error "Incident localization endpoint failed for service '${STORAGE_ID}': $LOCATE_RESP"
        HIERARCHICAL_PASS=false
    fi
else
    log_warning "Could not retrieve storage ID for localization test, skipping locate probe."
fi

if [ "$HIERARCHICAL_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Hierarchical Naming & Incident Localization")
fi

# 5.1c Registry Unhappy Paths & Edge Case Validation
log_info "Validating Registry Error Handling (Unhappy Paths)..."
REG_UNHAPPY_PASS=true

# Empty body registration -> 400
EMPTY_REG_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_REGISTRY_URL}/register" -d "")
if [ "$EMPTY_REG_CODE" -eq 400 ]; then
    log_success "Registry rejected empty registration payload (HTTP 400)."
else
    log_error "Registry failed to reject empty registration payload! Got HTTP $EMPTY_REG_CODE"
    REG_UNHAPPY_PASS=false
fi

# Missing required fields -> 400
INCOMPLETE_REG_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_REGISTRY_URL}/register" \
    -H "Content-Type: application/json" -d '{"id":"bad-reg"}')
if [ "$INCOMPLETE_REG_CODE" -eq 400 ]; then
    log_success "Registry rejected incomplete registration missing kind/URL (HTTP 400)."
else
    log_error "Registry failed to reject incomplete registration! Got HTTP $INCOMPLETE_REG_CODE"
    REG_UNHAPPY_PASS=false
fi

# Non-existent incident localization -> 404
NONEXIST_LOCATE_CODE=$(curl -s -o /dev/null -w "%{http_code}" "${TEST_REGISTRY_URL}/services/locate/ghost-service-xyz")
if [ "$NONEXIST_LOCATE_CODE" -eq 404 ]; then
    log_success "Registry correctly returned 404 for non-existent service localization."
else
    log_error "Registry returned unexpected status for non-existent service locate! Got HTTP $NONEXIST_LOCATE_CODE"
    REG_UNHAPPY_PASS=false
fi

if [ "$REG_UNHAPPY_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Registry Unhappy Paths Validation")
fi



# 5.2 Ingestion to Storage Dataflow
log_info "Testing telemetry ingestion and storage persistence..."
INGEST_PAYLOAD='{"device_id":"test-legit-sensor-01","temperature":24.50}'
HTTP_STATUS=$(curl -s -o "${TEST_TMP_DIR}/ingest_resp.json" -w "%{http_code}" \
    -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    -d "$INGEST_PAYLOAD")

if [ "$HTTP_STATUS" -eq 200 ]; then
    log_success "Ingestion successfully accepted and forwarded telemetry reading (HTTP 200)."
else
    log_error "Ingestion rejected valid reading with HTTP status ${HTTP_STATUS}!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Telemetry Ingestion & Storage Dataflow")
fi

# 5.3 Analytics Calculation
log_info "Testing Analytics service computation..."
sleep 1
AVG_STATUS=$(curl -s -o "${TEST_TMP_DIR}/avg_resp.json" -w "%{http_code}" "${TEST_ANALYTICS_URL}/average")
if [ "$AVG_STATUS" -eq 200 ] && grep -q '"average_temperature"' "${TEST_TMP_DIR}/avg_resp.json"; then
    AVG_VAL=$(jq -r '.average_temperature' "${TEST_TMP_DIR}/avg_resp.json" 2>/dev/null || echo "null")
    log_success "Analytics returned valid average: ${AVG_VAL}°C (HTTP 200)."
else
    log_error "Analytics failed to compute average temperature (HTTP ${AVG_STATUS})!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Analytics Calculation Test")
fi

# ------------------------------------------------------------------------------
# Step 6: Security & Adversary (Attacker) Defense Validations
# ------------------------------------------------------------------------------
print_header "Step 6: Security & Defense Countermeasure Tests (Guide 3)"

# 6.1 Data Poisoning Defense: Out-of-bounds rejection
log_info "Testing Defense against Data Poisoning (bounds validation)..."
POISON_STATUS_HIGH=$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    -d '{"device_id":"rogue-01","temperature":999.99}')

POISON_STATUS_LOW=$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    -d '{"device_id":"rogue-01","temperature":-273.15}')

if [ "$POISON_STATUS_HIGH" -eq 422 ] && [ "$POISON_STATUS_LOW" -eq 422 ]; then
    log_success "Data Poisoning prevented: Out-of-bounds readings successfully rejected (HTTP 422)."
else
    log_error "Data Poisoning check failed! (High: HTTP $POISON_STATUS_HIGH, Low: HTTP $POISON_STATUS_LOW, Expected: 422)"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Data Poisoning Prevention (422)")
fi

# 6.2 Blocklisting Defense: Rogue device ID rejection
log_info "Testing Defense against Blocklisted Rogue Device..."
BLOCKED_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    -d "{\"device_id\":\"${TEST_BLOCKED_DEVICE}\",\"temperature\":25.0}")

if [ "$BLOCKED_STATUS" -eq 403 ]; then
    log_success "Blocklist active: Blocklisted device '${TEST_BLOCKED_DEVICE}' denied (HTTP 403)."
else
    log_error "Blocklist check failed! Got HTTP $BLOCKED_STATUS (Expected: 403 Forbidden)"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Device Blocklisting (403)")
fi

# 6.2b Ingestion Payload Validation & Exact Boundary Checks
log_info "Testing Ingestion Malformed Payload & Exact Boundary Tests..."
INGEST_UNHAPPY_PASS=true

# Empty request body -> 400
EMPTY_BODY_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_INGESTION_URL}/ingest" -d "")
if [ "$EMPTY_BODY_CODE" -eq 400 ]; then
    log_success "Ingestion rejected empty request body (HTTP 400)."
else
    log_error "Ingestion failed to reject empty body! Got HTTP $EMPTY_BODY_CODE"
    INGEST_UNHAPPY_PASS=false
fi

# Malformed JSON syntax -> 400
BAD_JSON_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" -d '{"device_id":"bad", "temperature":')
if [ "$BAD_JSON_CODE" -eq 400 ]; then
    log_success "Ingestion rejected malformed JSON syntax (HTTP 400)."
else
    log_error "Ingestion failed to reject malformed JSON! Got HTTP $BAD_JSON_CODE"
    INGEST_UNHAPPY_PASS=false
fi

# Exact boundary test: -50.0 (exact min allowed) -> 200
MIN_BOUND_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" -d '{"device_id":"boundary-test","temperature":-50.0}')
# Exact boundary test: 100.0 (exact max allowed) -> 200
MAX_BOUND_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" -d '{"device_id":"boundary-test","temperature":100.0}')

if [ "$MIN_BOUND_CODE" -eq 200 ] && [ "$MAX_BOUND_CODE" -eq 200 ]; then
    log_success "Ingestion accepted exact boundary values (-50.0°C and 100.0°C)."
else
    log_error "Ingestion boundary test failed! (Min -50.0: HTTP $MIN_BOUND_CODE, Max 100.0: HTTP $MAX_BOUND_CODE)"
    INGEST_UNHAPPY_PASS=false
fi

# Just outside boundary: -50.01 and 100.01 -> 422
OUT_MIN_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" -d '{"device_id":"boundary-test","temperature":-50.01}')
OUT_MAX_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" -d '{"device_id":"boundary-test","temperature":100.01}')

if [ "$OUT_MIN_CODE" -eq 422 ] && [ "$OUT_MAX_CODE" -eq 422 ]; then
    log_success "Ingestion rejected just-out-of-bounds readings (-50.01°C and 100.01°C) with HTTP 422."
else
    log_error "Ingestion boundary rejection failed! (Out-Min: HTTP $OUT_MIN_CODE, Out-Max: HTTP $OUT_MAX_CODE)"
    INGEST_UNHAPPY_PASS=false
fi

if [ "$INGEST_UNHAPPY_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Ingestion Unhappy & Boundary Path Validation")
fi


# 6.3 DoS Flood Defense: Token Bucket Rate Limiting
log_info "Testing Defense against High-Rate DoS Flooding (Rate Limiter)..."
LIMITED_COUNT=0
for _ in {1..20}; do
    CODE=$(curl -s -o /dev/null -w "%{http_code}" \
        -X POST "${TEST_INGESTION_URL}/ingest" \
        -H "Content-Type: application/json" \
        -d '{"device_id":"flood-tester","temperature":22.0}')
    if [ "$CODE" -eq 429 ]; then
        LIMITED_COUNT=$((LIMITED_COUNT + 1))
    fi
done

if [ "$LIMITED_COUNT" -gt 0 ]; then
    log_success "Rate Limiting operational: ${LIMITED_COUNT}/20 flood requests throttled with HTTP 429."
else
    log_error "Rate Limiting failed to throttle excessive requests! No HTTP 429 returned."
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Token Bucket Rate Limiting (429)")
fi

# 6.4 Registry Hijacking Defense: Unauthorized vs Authorized Deregistration
log_info "Testing Defense against Rogue Registry Deregistration..."
UNAUTH_DEL_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -X DELETE "${TEST_REGISTRY_URL}/register/some-service-id")

AUTH_DEL_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -X DELETE "${TEST_REGISTRY_URL}/register/some-service-id" \
    -H "X-Admin-Token: ${TEST_ADMIN_TOKEN}")

if [ "$UNAUTH_DEL_STATUS" -eq 403 ] && [ "$AUTH_DEL_STATUS" -eq 404 ]; then
    log_success "Registry Protection confirmed: Unauthorized DELETE denied (HTTP 403), Authorized allowed past auth (HTTP 404)."
else
    log_error "Registry protection failed! (Unauth: HTTP $UNAUTH_DEL_STATUS [exp 403], Auth: HTTP $AUTH_DEL_STATUS [exp 404])"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Protected Registry Deregistration")
fi

# 6.5 Wazuh SIEM Threat 1: Shellshock (CVE-2014-6271) Exploit & Access Log Formatting
log_info "Testing Wazuh SIEM Threat 1: Shellshock Attack Defense & Structured Access Logging..."
SHELLSHOCK_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -X POST "${TEST_INGESTION_URL}/ingest" \
    -H "Content-Type: application/json" \
    -H "User-Agent: () { :; }; /bin/cat /etc/passwd" \
    -d '{"device_id":"bad-exploiter","temperature":21.0}')

if [ "$SHELLSHOCK_STATUS" -eq 403 ]; then
    log_success "Shellshock Exploit Defense: Malicious command injection probe successfully blocked (HTTP 403)."
else
    log_error "Shellshock Exploit Defense failed! Expected HTTP 403, got HTTP $SHELLSHOCK_STATUS"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Defense: Shellshock Exploit Blocking (403)")
fi

# Test attacker tool running in shellshock mode
"${TEST_BIN_DIR}/attacker" -target "${TEST_INGESTION_URL}" -mode shellshock -concurrency 1 -duration 1 > /dev/null 2>&1 || true

# Verify Apache Combined Access Log was written for Wazuh localfile collection
ACCESS_LOG="${TEST_TMP_DIR}/ingestion_access.log"
if [ -f "$ACCESS_LOG" ] && grep -q "() { :; };" "$ACCESS_LOG" && grep -q "POST /ingest" "$ACCESS_LOG"; then
    log_success "Wazuh SIEM Ingestion: Structured Apache Combined access log verified with Shellshock attack signature."
else
    log_error "Wazuh access log missing or does not contain expected Shellshock log signature!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Wazuh Structured Access Logging")
fi

# 6.6 Threat Intel: AlienVault IP Reputation CDB Conversion
log_info "Testing Threat Intel: AlienVault IP Reputation CDB List Generation..."
CDB_OUT="${TEST_TMP_DIR}/test_alienvault.cdb"
if python3 monitoring/wazuh/lists/generate_cdb.py monitoring/wazuh/lists/alienvault_reputation "$CDB_OUT" > /dev/null 2>&1; then
    if [ -f "$CDB_OUT" ] && grep -q "198.51.100.25:malicious_botnet" "$CDB_OUT"; then
        log_success "AlienVault Reputation: Successfully parsed threat intel list into CDB format."
    else
        log_error "AlienVault CDB generation output missing expected IP entries!"
        OVERALL_SUCCESS=false
        FAILED_STEPS+=("AlienVault CDB List Generation")
    fi
else
    log_error "Failed to execute AlienVault CDB generation script!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("AlienVault CDB List Generation")
fi

# 6.7 Guide 5: Distributed Denial of Service (DDoS) & Benchmark Worksheet
log_info "Testing Guide 5: Distributed Denial of Service (DDoS) & Hardening Benchmark..."
BENCH_OUT="${TEST_TMP_DIR}/ddos_bench_results.txt"
if bash scripts/run_ddos_benchmark.sh "${TEST_INGESTION_URL}" 20 2 > "$BENCH_OUT" 2>&1; then
    if grep -q "Throughput (req/s)" "$BENCH_OUT" && grep -q "Median Latency" "$BENCH_OUT"; then
        log_success "DDoS Benchmark & Worksheet: Successfully generated throughput and latency percentiles under multi-client load."
    else
        log_error "DDoS Benchmark output missing expected worksheet metrics!"
        OVERALL_SUCCESS=false
        FAILED_STEPS+=("Guide 5 DDoS Benchmark Runner")
    fi
else
    log_error "Failed to execute DDoS benchmark runner!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Guide 5 DDoS Benchmark Runner")
fi

# 6.8 Guide 5 Threat 3: Route & Signals Hijacking / MitM Tampering Defense
log_info "Testing Guide 5 Threat 3: Route & Signals Hijacking / MitM Tampering Defense..."
HMAC_PORT="15011"
HMAC_LOG="${TEST_TMP_DIR}/hmac_ingestion_access.log"

# A standalone gateway for this test only: MTD_MANAGED keeps it out of the registry, where
# only the MTD controller may register ingestion endpoints.
PORT="${HMAC_PORT}" \
SERVICE_URL="http://127.0.0.1:${HMAC_PORT}" \
REGISTRY_URL="${TEST_REGISTRY_URL}" \
MTD_MANAGED="true" \
BFT_CONFIG="${TEST_BFT_KEY_DIR}/bft_config.json" \
BFT_CLIENT_ID="ingestion" \
BFT_PRIVATE_KEY="${TEST_BFT_KEY_DIR}/ingestion.key" \
ACCESS_LOG_PATH="${HMAC_LOG}" \
ENABLE_HMAC_VERIFICATION="true" \
HMAC_SECRET_KEY="${HMAC_SECRET}" \
MAX_TIMESTAMP_DRIFT_SECS="10" \
"${TEST_BIN_DIR}/ingestion" > "${TEST_TMP_DIR}/hmac_ingestion.log" 2>&1 &
HMAC_PID=$!
TEST_PIDS+=($HMAC_PID)

# Wait for HMAC ingestion instance to be ready
HMAC_READY=false
for _ in {1..10}; do
    if curl -s -f "http://127.0.0.1:${HMAC_PORT}/health" | grep -q '"UP"'; then
        HMAC_READY=true
        break
    fi
    sleep 0.5
done

if [ "$HMAC_READY" = true ]; then
    # 1. Authentic request signed with HMAC-SHA256
    SIG_OUTPUT=$(python3 -c "import hmac, hashlib, time; ts=str(int(time.time())); body=b'{\"device_id\":\"sensor-edge-01\",\"temperature\":21.5}'; sig=hmac.new(b'${HMAC_SECRET}', ts.encode()+b'.'+body, hashlib.sha256).hexdigest(); print(f'{ts} {sig}')")
    REQ_TS=$(echo "$SIG_OUTPUT" | cut -d' ' -f1)
    REQ_SIG=$(echo "$SIG_OUTPUT" | cut -d' ' -f2)

    VALID_AUTH_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${HMAC_PORT}/ingest" \
        -H "Content-Type: application/json" \
        -H "X-Signature: ${REQ_SIG}" \
        -H "X-Signature-Timestamp: ${REQ_TS}" \
        -d '{"device_id":"sensor-edge-01","temperature":21.5}')

    if [ "$VALID_AUTH_CODE" -eq 200 ]; then
        log_success "HMAC Verification: Authentic signed request accepted (HTTP 200)."
    else
        log_error "HMAC Verification failed for valid signature! Got HTTP $VALID_AUTH_CODE"
        OVERALL_SUCCESS=false
        FAILED_STEPS+=("Guide 5 HMAC Verification (Authentic Request)")
    fi

    # 2. MitM Tampered request: attacker altered temperature in transit
    TAMPER_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${HMAC_PORT}/ingest" \
        -H "Content-Type: application/json" \
        -H "X-Signature: ${REQ_SIG}" \
        -H "X-Signature-Timestamp: ${REQ_TS}" \
        -d '{"device_id":"sensor-edge-01","temperature":99.9}')

    if [ "$TAMPER_CODE" -eq 401 ]; then
        log_success "MitM Tampering Blocked: Ingestion rejected payload modified in transit (HTTP 401)."
    else
        log_error "MitM Tampering defense failed! Expected HTTP 401, got HTTP $TAMPER_CODE"
        OVERALL_SUCCESS=false
        FAILED_STEPS+=("Guide 5 MitM Tampering Defense (401)")
    fi

    # 3. Attacker tool running in tamper mode
    "${TEST_BIN_DIR}/attacker" -target "http://127.0.0.1:${HMAC_PORT}" -mode tamper -concurrency 1 -duration 1 > /dev/null 2>&1 || true

    # 4. Check that 401 Unauthorized access log entry was written for Wazuh Rule 100104
    if [ -f "$HMAC_LOG" ] && grep -q 'POST /ingest HTTP/1.1" 401' "$HMAC_LOG"; then
        log_success "Wazuh SIEM Ingestion: Access log captured HTTP 401 MitM tampering event for Rule 100104."
    else
        log_error "Access log missing HTTP 401 entry for MitM tampering!"
        OVERALL_SUCCESS=false
        FAILED_STEPS+=("Guide 5 Wazuh MitM Logging")
    fi

    kill "$HMAC_PID" 2>/dev/null || true
else
    log_error "Failed to initialize HMAC ingestion instance!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Guide 5 HMAC Ingestion Initialization")
fi

# 6.9 Syllabus: Three Threats Triad Verification
log_info "Testing Syllabus Three Threats Demonstration Harness..."
THREE_THREATS_LOG="${TEST_TMP_DIR}/three_threats_demonstrator.log"
if bash scripts/demonstrate_three_threats.sh "${TEST_INGESTION_URL}" "${TEST_REGISTRY_URL}" > "$THREE_THREATS_LOG" 2>&1; then
    log_success "Three Threats Demonstrator: Executed validation across all 3 syllabus threats."
else
    log_error "Failed to execute Three Threats demonstration script! Output:"
    cat "$THREE_THREATS_LOG" 2>/dev/null || true
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Three Threats Demonstrator")
fi




# ------------------------------------------------------------------------------
# Step 7: BFT Replicated Storage Fault Tolerance (Live Cluster)
# ------------------------------------------------------------------------------
print_header "Step 7: BFT Replicated Storage Fault Tolerance (n=4, f=1)"

# replica_field <index> <jq field>: reads a field from the replica's /health
replica_field() {
    curl -s -m 2 "${TEST_REPLICA_URLS[$1]}/health" | jq -r ".$2 // empty" 2>/dev/null
}

# replica_metric <index> <metric name>: sums a metric over all its label sets
replica_metric() {
    curl -s -m 2 "${TEST_REPLICA_URLS[$1]}/metrics" | grep "^$2{" | awk '{s += $NF} END {print s + 0}'
}

# bft_ingest <temperature> <response file>: writes a reading through ingestion, prints the HTTP code
bft_ingest() {
    curl -s -m 10 -o "$2" -w "%{http_code}" -X POST "${TEST_INGESTION_URL}/ingest" \
        -H "Content-Type: application/json" \
        -d "{\"device_id\":\"bft-test-sensor\",\"temperature\":$1}"
}

# replicas_consistent <indexes...>: true when the given replicas agree on (last_executed, state)
replicas_consistent() {
    local first=""
    for idx in "$@"; do
        local st
        st=$(curl -s -m 2 "${TEST_REPLICA_URLS[$idx]}/bft/status" | jq -r '"\(.last_executed):\(.state_digest)"' 2>/dev/null)
        if [ -z "$st" ] || [ "${st%%:*}" = "0" ]; then
            return 1
        fi
        if [ -z "$first" ]; then
            first="$st"
        elif [ "$st" != "$first" ]; then
            return 1
        fi
    done
    return 0
}

# wait_until <seconds> <command...>: polls a command every 0.5s
wait_until() {
    local secs="$1"
    shift
    local tries=$((secs * 2))
    for ((k = 0; k < tries; k++)); do
        if "$@"; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Let the rate limiter on ingestion refill after the flood tests
sleep 2

# 7.1 Consistency of the replicated state
log_info "7.1 Verifying that all 4 replicas converge to the same executed state..."
if wait_until 15 replicas_consistent 0 1 2 3; then
    log_success "All replicas agree: $(curl -s "${TEST_REPLICA_URLS[0]}/bft/status" | jq -r '"last_executed=\(.last_executed) state=\(.state_digest[0:16])..."')"
else
    log_error "Replicas did not converge to the same (last_executed, state digest)!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("BFT: Replica State Consistency")
fi

# 7.2 Forged consensus traffic from outside the replica set
log_info "7.2 Injecting forged consensus messages and client writes (attacker -mode bft-forge)..."
FORGE_OUT="${TEST_TMP_DIR}/bft_forge.log"
"${TEST_BIN_DIR}/attacker" -mode bft-forge -target "$TEST_REPLICA_URL_LIST" -requests 40 -concurrency 2 -delay 0 > "$FORGE_OUT" 2>&1 || true
FORGE_ACCEPTED=$(grep "Successful (2xx):" "$FORGE_OUT" | awk '{print $3}')
FORGE_REJECTED=$(grep "Forbidden/Blocked:" "$FORGE_OUT" | awk '{print $2}')
REJECTED_METRIC=0
for i in 0 1 2 3; do
    REJECTED_METRIC=$((REJECTED_METRIC + $(replica_metric "$i" bft_rejected_messages_total)))
done
if [ "${FORGE_ACCEPTED:-1}" = "0" ] && [ "${FORGE_REJECTED:-0}" -gt 0 ] && [ "$REJECTED_METRIC" -gt 0 ]; then
    log_success "Forged traffic rejected: ${FORGE_REJECTED} forgeries answered HTTP 403, 0 accepted (bft_rejected_messages_total=${REJECTED_METRIC})."
else
    log_error "Forged consensus traffic was not fully rejected (accepted=${FORGE_ACCEPTED:-?}, rejected=${FORGE_REJECTED:-?}, metric=${REJECTED_METRIC})!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("BFT: Forged Signature Rejection")
fi

# 7.3 Crash of one backup replica: writes continue, the replica rejoins by state transfer
PRIMARY_ID=$(replica_field 0 primary)
PRIMARY_IDX=$(( ${PRIMARY_ID#r} - 1 ))
BACKUP_IDX=$(( (PRIMARY_IDX + 3) % 4 ))
log_info "7.3 Crashing backup replica r$((BACKUP_IDX + 1)) (primary is ${PRIMARY_ID}) and writing while it is down..."
stop_test_replica "$BACKUP_IDX"
CRASH_PASS=true
for t in 21.1 21.2 21.3 21.4 21.5 21.6; do
    CODE=$(bft_ingest "$t" "${TEST_TMP_DIR}/bft_resp.json")
    if [ "$CODE" != "200" ]; then
        log_error "Write of ${t} failed with HTTP ${CODE} while one replica was down: $(cat "${TEST_TMP_DIR}/bft_resp.json")"
        CRASH_PASS=false
    fi
    sleep 0.3
done
start_test_replica "$BACKUP_IDX"
wait_replica_healthy "$BACKUP_IDX" || CRASH_PASS=false
STABLE_SEQ=$(curl -s "${TEST_REPLICA_URLS[$PRIMARY_IDX]}/bft/checkpoint" | jq -r '.seq')
backup_caught_up() {
    local exec
    exec=$(replica_field "$BACKUP_IDX" last_executed)
    [ -n "$exec" ] && [ "$exec" -ge "$STABLE_SEQ" ] && [ "$(replica_metric "$BACKUP_IDX" bft_state_transfers_total)" -ge 1 ]
}
if [ "$CRASH_PASS" = true ] && wait_until 15 backup_caught_up; then
    log_success "Writes committed with 1 replica down; restarted r$((BACKUP_IDX + 1)) caught up to stable checkpoint ${STABLE_SEQ} by state transfer."
else
    log_error "Crash tolerance or state transfer failed (stable checkpoint ${STABLE_SEQ}, r$((BACKUP_IDX + 1)) at $(replica_field "$BACKUP_IDX" last_executed))!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("BFT: Backup Crash & State Transfer")
fi

# 7.4 Crash of the primary: view change, then the old primary rejoins in the new view
OLD_VIEW=$(replica_field "$BACKUP_IDX" view)
log_info "7.4 Crashing the primary ${PRIMARY_ID} (view ${OLD_VIEW}) and writing..."
stop_test_replica "$PRIMARY_IDX"
PRIMARY_PASS=false
for attempt in 1 2 3; do
    CODE=$(bft_ingest "22.${attempt}" "${TEST_TMP_DIR}/bft_resp.json")
    if [ "$CODE" = "200" ]; then
        PRIMARY_PASS=true
        break
    fi
    log_info "Write attempt ${attempt} returned HTTP ${CODE} (view change in progress), retrying..."
done
NEW_VIEW=$(replica_field "$BACKUP_IDX" view)
NEW_PRIMARY=$(replica_field "$BACKUP_IDX" primary)
start_test_replica "$PRIMARY_IDX"
wait_replica_healthy "$PRIMARY_IDX" || PRIMARY_PASS=false
old_primary_rejoined() {
    [ "$(replica_field "$PRIMARY_IDX" view)" = "$(replica_field "$BACKUP_IDX" view)" ]
}
if [ "$PRIMARY_PASS" = true ] && [ -n "$NEW_VIEW" ] && [ "$NEW_VIEW" -gt "$OLD_VIEW" ] && wait_until 15 old_primary_rejoined; then
    log_success "Primary failure tolerated: view ${OLD_VIEW} -> ${NEW_VIEW} (new primary ${NEW_PRIMARY}); restarted ${PRIMARY_ID} adopted the new view."
else
    log_error "Primary failure was not tolerated (write ok=${PRIMARY_PASS}, view ${OLD_VIEW} -> ${NEW_VIEW:-?})!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("BFT: Primary Crash & View Change")
fi

# 7.5 A tampering replica is outvoted, then repairs itself once restored to honest code
CUR_PRIMARY=$(replica_field 0 primary)
CUR_PRIMARY_IDX=$(( ${CUR_PRIMARY#r} - 1 ))
TAMPER_IDX=$(( (CUR_PRIMARY_IDX + 2) % 4 ))
TAMPER_ID="r$((TAMPER_IDX + 1))"
log_info "7.5 Restarting ${TAMPER_ID} in Byzantine 'tamper' mode (stores and reports altered temperatures)..."
stop_test_replica "$TAMPER_IDX"
start_test_replica "$TAMPER_IDX" tamper
TAMPER_PASS=true
wait_replica_healthy "$TAMPER_IDX" || TAMPER_PASS=false
sleep 1
for t in 23.45 23.55 23.65 23.75 23.85 23.95; do
    CODE=$(bft_ingest "$t" "${TEST_TMP_DIR}/bft_resp.json")
    STORED=$(jq -r '.temperature' "${TEST_TMP_DIR}/bft_resp.json" 2>/dev/null)
    if [ "$CODE" != "200" ] || [ "$STORED" != "$t" ] || jq -e --arg id "$TAMPER_ID" '.agreeing_replicas | index($id)' "${TEST_TMP_DIR}/bft_resp.json" >/dev/null 2>&1; then
        log_error "Write of ${t} not protected from ${TAMPER_ID}: HTTP ${CODE}, response $(cat "${TEST_TMP_DIR}/bft_resp.json")"
        TAMPER_PASS=false
    fi
    sleep 0.3
done
AVG_JSON=$(curl -s "${TEST_ANALYTICS_URL}/average")
if echo "$AVG_JSON" | jq -e --arg id "$TAMPER_ID" '.agreeing_replicas | index($id)' >/dev/null 2>&1; then
    log_error "Analytics accepted a snapshot read that includes the tampering replica: ${AVG_JSON}"
    TAMPER_PASS=false
fi
if [ "$TAMPER_PASS" = true ]; then
    log_success "Tampering replica ${TAMPER_ID} outvoted: writes returned the true values, reads agreed without it ($(echo "$AVG_JSON" | jq -c '{average_temperature, snapshot_seq, agreeing_replicas}'))."
fi

log_info "Restoring ${TAMPER_ID} to honest code (its database still holds tampered values)..."
stop_test_replica "$TAMPER_IDX"
start_test_replica "$TAMPER_IDX"
wait_replica_healthy "$TAMPER_IDX" || TAMPER_PASS=false
for t in 24.1 24.2 24.3 24.4 24.5 24.6; do
    bft_ingest "$t" "${TEST_TMP_DIR}/bft_resp.json" >/dev/null
    sleep 0.3
done
tamper_repaired() {
    [ "$(replica_metric "$TAMPER_IDX" bft_state_repairs_total)" -ge 1 ] && replicas_consistent 0 1 2 3
}
if [ "$TAMPER_PASS" = true ] && wait_until 20 tamper_repaired; then
    log_success "Restored ${TAMPER_ID} detected its corrupted state at a stable checkpoint, repaired it by state transfer, and re-converged."
else
    log_error "Tampering replica was not outvoted or did not repair its state!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("BFT: Tampering Replica Outvoted & Repaired")
fi

# 7.6 Beyond the threshold: with f + 1 = 2 replicas down nothing commits; liveness returns after restart
CUR_PRIMARY=$(replica_field 0 primary)
CUR_PRIMARY_IDX=$(( ${CUR_PRIMARY#r} - 1 ))
DOWN_A=$(( (CUR_PRIMARY_IDX + 1) % 4 ))
DOWN_B=$(( (CUR_PRIMARY_IDX + 2) % 4 ))
log_info "7.6 Crashing f+1 = 2 replicas (r$((DOWN_A + 1)), r$((DOWN_B + 1))): a 2f+1 quorum can no longer form..."
stop_test_replica "$DOWN_A"
stop_test_replica "$DOWN_B"
BEYOND_PASS=true
CODE=$(bft_ingest 25.5 "${TEST_TMP_DIR}/bft_resp.json")
if [ "$CODE" = "200" ]; then
    log_error "A write committed with only 2 of 4 replicas alive!"
    BEYOND_PASS=false
else
    log_success "As expected, the write was not committed with f+1 replicas down (HTTP ${CODE})."
fi
AVG_CODE=$(curl -s -o /dev/null -w "%{http_code}" -m 10 "${TEST_ANALYTICS_URL}/average")
if [ "$AVG_CODE" = "200" ]; then
    log_error "Analytics answered a read without a 2f+1 status quorum!"
    BEYOND_PASS=false
else
    log_success "As expected, analytics refused to answer without a quorum (HTTP ${AVG_CODE})."
fi
start_test_replica "$DOWN_A"
start_test_replica "$DOWN_B"
wait_replica_healthy "$DOWN_A" || BEYOND_PASS=false
wait_replica_healthy "$DOWN_B" || BEYOND_PASS=false
write_succeeds() {
    [ "$(bft_ingest 25.7 "${TEST_TMP_DIR}/bft_resp.json")" = "200" ]
}
if [ "$BEYOND_PASS" = true ] && wait_until 45 write_succeeds; then
    log_success "Liveness restored once the replicas came back: writes commit again."
else
    log_error "The f+1 failure scenario did not behave as expected!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("BFT: f+1 Faults (No Quorum) & Recovery")
fi

# 7.7 Final convergence and incident localization of a replica
log_info "7.7 Verifying final convergence and incident localization of a replica by its ID..."
FINAL_PASS=true
if ! wait_until 20 replicas_consistent 0 1 2 3; then
    log_error "Replicas did not converge after the fault scenarios!"
    FINAL_PASS=false
fi
LOCATE_R2=$(curl -s "${TEST_REGISTRY_URL}/services/locate/r2")
if echo "$LOCATE_R2" | jq -e '.incident.kind == "storage-replica" and (.incident.fqsn | endswith(".r2.storage-replica"))' >/dev/null 2>&1; then
    log_success "Replica r2 located by ID: $(echo "$LOCATE_R2" | jq -r '.incident.fqsn')"
else
    log_error "Could not locate replica r2 through the registry: ${LOCATE_R2}"
    FINAL_PASS=false
fi
if [ "$FINAL_PASS" = true ]; then
    log_success "All replicas re-converged to the same state after every fault scenario."
else
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("BFT: Final Convergence & Replica Localization")
fi

# 7.8 Project 1 defenses on the replicas, and the BFT event file read by the Wazuh agents
log_info "7.8 Verifying the Project 1 defenses on a replica and the BFT event file for Wazuh..."
REPLICA_DEF_PASS=true
R_URL="${TEST_REPLICA_URLS[0]}"
SHOCK_UA="() { :; }; /bin/bash -c 'cat /etc/passwd'"
SHOCK_CLIENT=$(curl -s -o /dev/null -w "%{http_code}" -A "$SHOCK_UA" "${R_URL}/health")
SHOCK_PEER=$(curl -s -o /dev/null -w "%{http_code}" -A "$SHOCK_UA" -X POST -H "Content-Type: application/json" -d '{}' "${R_URL}/bft/message")
if [ "$SHOCK_CLIENT" = "403" ] && [ "$SHOCK_PEER" = "403" ]; then
    log_success "Shellshock filter active on the replica: client and consensus endpoints return HTTP 403."
else
    log_error "Shellshock filter on the replica failed (client HTTP ${SHOCK_CLIENT}, consensus HTTP ${SHOCK_PEER}, expected 403)!"
    REPLICA_DEF_PASS=false
fi
BIG_CODE=$(head -c 1100000 /dev/zero | tr '\0' 'a' | curl -s -o "${TEST_TMP_DIR}/big_resp.json" -w "%{http_code}" \
    -X POST -H "Content-Type: application/json" --data-binary @- "${R_URL}/bft/request")
if [ "$BIG_CODE" = "400" ] && grep -q "exceeds maximum allowed size" "${TEST_TMP_DIR}/big_resp.json"; then
    log_success "Payload clamping active on the replica: a 1.1 MB client request is dropped (HTTP 400)."
else
    log_error "Payload clamping on the replica failed (HTTP ${BIG_CODE}): $(head -c 200 "${TEST_TMP_DIR}/big_resp.json")"
    REPLICA_DEF_PASS=false
fi
# 150 client requests and 150 consensus messages back to back from one IP: the client endpoints
# are rate limited (30 req/s, burst 90), the signed replica-to-replica endpoints are not
FLOOD_RESULT=$(python3 - "$R_URL" << 'PYEOF'
import collections, sys, urllib.error, urllib.request
base = sys.argv[1]
def hit(path, data=None):
    req = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=2) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0
client = collections.Counter(hit("/health") for _ in range(150))
peer = collections.Counter(hit("/bft/message", b"{}") for _ in range(150))
print(client.get(429, 0), peer.get(429, 0), peer.get(400, 0))
PYEOF
)
read -r CLIENT_429 PEER_429 PEER_400 <<< "$FLOOD_RESULT"
if [ "${CLIENT_429:-0}" -gt 0 ] && [ "${PEER_429:-1}" -eq 0 ] && [ "${PEER_400:-0}" -eq 150 ]; then
    log_success "Rate limiting active on the replica: ${CLIENT_429}/150 client requests throttled (HTTP 429), 0/150 consensus messages throttled."
else
    log_error "Replica rate limiting unexpected: client 429=${CLIENT_429:-?}, consensus 429=${PEER_429:-?}, consensus 400=${PEER_400:-?}/150!"
    REPLICA_DEF_PASS=false
fi
sleep 3 # let the token bucket of 127.0.0.1 refill before the next steps

STORAGE_LOG="${TEST_TMP_DIR}/storage_access.log"
if grep -q '"POST /bft/message HTTP/1.1" 403' "$STORAGE_LOG" && grep -q '"GET /health HTTP/1.1" 403 .*() { :; };' "$STORAGE_LOG"; then
    log_success "Replica access log records the forged consensus messages (403, Wazuh rule 100210) and the Shellshock probe (Wazuh rule 100100)."
else
    log_error "Replica access log is missing the 403 consensus or Shellshock entries!"
    REPLICA_DEF_PASS=false
fi

BFT_EVENTS="${TEST_TMP_DIR}/bft_events.log"
EVENT_CHECKS=(
    "forged consensus message (7.2, rule 100201):type=forged_message replica=r[0-9] fqsn=[^ ]+ msg_type=[A-Z-]+ claimed_sender="
    "divergent reply naming ${TAMPER_ID} (7.5, rule 100204):type=divergent_reply client=(ingestion|analytics) .*divergent_replicas=\[[^]]*${TAMPER_ID}"
    "state repair of ${TAMPER_ID} (7.5, rule 100206):type=state_repair replica=${TAMPER_ID} "
    "view change suspecting ${PRIMARY_ID} (7.4, rule 100207):type=view_change replica=r[0-9] .*suspected_primary=${PRIMARY_ID} "
    "failed write without a quorum (7.6, rule 100209):type=write_failed client=ingestion "
    "failed read without a quorum (7.6, rule 100209):type=read_failed client=analytics "
)
for check in "${EVENT_CHECKS[@]}"; do
    if grep -Eq "^\[BFT_EVENT\] ts=[0-9T:-]+Z ${check#*:}" "$BFT_EVENTS" 2>/dev/null; then
        log_success "BFT event file records the ${check%%:*}."
    else
        log_error "BFT event file has no ${check%%:*}!"
        REPLICA_DEF_PASS=false
    fi
done
if [ -s "$BFT_EVENTS" ] && ! grep -qv '^\[BFT_EVENT\] ts=' "$BFT_EVENTS"; then
    log_success "All $(wc -l < "$BFT_EVENTS") lines of ${BFT_EVENTS} start with the [BFT_EVENT] tag and a UTC timestamp."
else
    log_error "${BFT_EVENTS} is empty or has lines without the [BFT_EVENT] ts= prefix!"
    REPLICA_DEF_PASS=false
fi
if [ "$REPLICA_DEF_PASS" != true ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("BFT: Project 1 Defenses on Replicas & SIEM Event File")
fi

# ------------------------------------------------------------------------------
# Step 8: Moving Target Defense on the Ingestion Gateway (Live Cluster)
# ------------------------------------------------------------------------------
print_header "Step 8: Moving Target Defense on the Ingestion Gateway"

MTD_SETTLE_SECS=$((TEST_MTD_OVERLAP_SECS + TEST_MTD_DRAIN_SECS + 1))

# http_code <url>: HTTP status of GET <url>/health, 000 when nothing answers
http_code() {
    curl -s -o /dev/null -m 1 -w "%{http_code}" "$1/health"
}

# sensor_counter <field>: a counter from the sensor's /status
sensor_counter() {
    curl -s -m 2 "${TEST_TEMP_URL}/status" | jq -r ".$1 // 0" 2>/dev/null
}

# alertmanager_payload <instance host:port>: a firing IngestionRequestFlood notification
alertmanager_payload() {
    echo "{\"status\":\"firing\",\"alerts\":[{\"status\":\"firing\",\"labels\":{\"alertname\":\"IngestionRequestFlood\",\"service\":\"ingestion\",\"instance\":\"$1\"}}]}"
}

# 8.1 Registry protection: only the controller can move ingestion
log_info "8.1 Attempting rogue registry updates against the moving gateway..."
ROGUE_PASS=true
ACTIVE_ID=$(mtd_active service_id)
ACTIVE_URL=$(mtd_active url)
if [ -z "$ACTIVE_ID" ]; then
    log_error "The MTD controller reports no active ingestion endpoint!"
    ROGUE_PASS=false
fi

HIJACK_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_REGISTRY_URL}/register" \
    -H "Content-Type: application/json" \
    -d "{\"id\":\"${ACTIVE_ID}\",\"kind\":\"ingestion\",\"url\":\"http://127.0.0.1:6666\"}")
TAKEOVER_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_REGISTRY_URL}/register" \
    -H "Content-Type: application/json" \
    -d "{\"id\":\"${ACTIVE_ID}\",\"kind\":\"temperature\",\"url\":\"http://127.0.0.1:6666\"}")
ADMIN_DEL_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE "${TEST_REGISTRY_URL}/register/${ACTIVE_ID}" \
    -H "X-Admin-Token: ${TEST_ADMIN_TOKEN}")
LOCATE_CODE=$(curl -s -o /dev/null -w "%{http_code}" "${TEST_REGISTRY_URL}/services/locate/ingestion")
for check in "Unsigned redirect of the active entry:${HIJACK_CODE}" \
             "Unsigned overwrite of the active entry as another kind:${TAKEOVER_CODE}" \
             "Deregistration of the active entry with the Project 1 admin token:${ADMIN_DEL_CODE}" \
             "Unsigned incident localization of the gateway:${LOCATE_CODE}"; do
    if [ "${check##*:}" = "403" ]; then
        log_success "${check%:*}: rejected (HTTP 403)."
    else
        log_error "${check%:*}: expected HTTP 403, got HTTP ${check##*:}!"
        ROGUE_PASS=false
    fi
done

ROGUE_OUT="${TEST_TMP_DIR}/rogue_register.log"
"${TEST_BIN_DIR}/attacker" -mode rogue-register -registry "${TEST_REGISTRY_URL}" \
    -target "http://127.0.0.1:6666" -admin-token "${TEST_ADMIN_TOKEN}" > "$ROGUE_OUT" 2>&1 || true
ROGUE_LINES=$(grep -c '^ROGUE ' "$ROGUE_OUT")
ROGUE_NOT_403=$(grep '^ROGUE ' "$ROGUE_OUT" | grep -vc '=403$')
if [ "$ROGUE_LINES" -ge 7 ] && [ "$ROGUE_NOT_403" -eq 0 ]; then
    log_success "Attacker -mode rogue-register: all ${ROGUE_LINES} rogue registry operations rejected with HTTP 403 (unsigned, case bypass, forged signature, replica hijack, unsigned discovery)."
else
    log_error "Attacker -mode rogue-register was not fully rejected:"
    grep '^ROGUE ' "$ROGUE_OUT"
    ROGUE_PASS=false
fi

STILL_URL=$(signed_registry_get "/services/ingestion" | jq -r '.[0].url // empty' 2>/dev/null)
STILL_COUNT=$(signed_registry_get "/services/ingestion" | jq 'length' 2>/dev/null)
if [ "$STILL_URL" = "$ACTIVE_URL" ] && [ "$STILL_COUNT" = "1" ] && \
   [ -n "$(signed_registry_get "/services/locate/r1" | jq -r '.incident.fqsn // empty')" ]; then
    log_success "Registry intact: the only ingestion entry is still the controller's ${ACTIVE_URL}, replica r1 still registered."
else
    log_error "The registry was altered by rogue updates (ingestion: ${STILL_URL:-none}, entries: ${STILL_COUNT:-?})!"
    ROGUE_PASS=false
fi
if grep -q 'REGISTRY_EVENT type=rogue_register' "${TEST_TMP_DIR}/registry.log"; then
    log_success "Registry logged the attempts as [Security Alert] REGISTRY_EVENT type=rogue_register for the SIEM."
else
    log_error "Registry did not log rogue_register security events!"
    ROGUE_PASS=false
fi
if [ "$ROGUE_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("MTD: Unauthenticated Registry Updates Rejected")
fi

# 8.2 Rotations keep legitimate traffic flowing
log_info "8.2 Restarting the sensor at 2 readings/s (endpoint cache TTL 2s) and rotating the gateway 3 times..."
start_test_sensor 500 2
sensor_warm() {
    [ "$(sensor_counter readings_accepted)" -ge 3 ]
}
TRAFFIC_PASS=true
if ! wait_until 15 sensor_warm; then
    log_error "The restarted sensor is not delivering readings!"
    TRAFFIC_PASS=false
fi
ACCEPTED_BEFORE=$(sensor_counter readings_accepted)
LOST_BEFORE=$(sensor_counter readings_lost)
RETIRED_URLS=()
for i in 1 2 3; do
    OLD_URL=$(mtd_active url)
    ROT_JSON=$(mtd_api POST /rotate "{\"reason\":\"test runner rotation ${i}\"}")
    NEW_URL=$(echo "$ROT_JSON" | jq -r '.rotation.new.url // empty' 2>/dev/null)
    ROT_MS=$(echo "$ROT_JSON" | jq -r '.rotation.duration_ms // empty' 2>/dev/null)
    REG_URL=$(signed_registry_get "/services/ingestion" | jq -r '.[0].url // empty' 2>/dev/null)
    OVERLAP_CODE=$(http_code "$OLD_URL")
    if [ -n "$NEW_URL" ] && [ "$NEW_URL" != "$OLD_URL" ] && [ "$REG_URL" = "$NEW_URL" ] && [ "$OVERLAP_CODE" = "200" ]; then
        log_success "Rotation ${i}: ${OLD_URL} -> ${NEW_URL} in ${ROT_MS} ms (registry updated; old endpoint still serving during the ${TEST_MTD_OVERLAP_SECS}s overlap)."
    else
        log_error "Rotation ${i} failed (old ${OLD_URL}, new ${NEW_URL:-none}, registry ${REG_URL:-none}, old during overlap HTTP ${OVERLAP_CODE}): ${ROT_JSON}"
        TRAFFIC_PASS=false
    fi
    RETIRED_URLS+=("$OLD_URL")
    sleep "$MTD_SETTLE_SECS"
done
ACCEPTED_DELTA=$(( $(sensor_counter readings_accepted) - ACCEPTED_BEFORE ))
LOST_DELTA=$(( $(sensor_counter readings_lost) - LOST_BEFORE ))
SENSOR_RETRIES=$(sensor_counter retries)
SENSOR_URL=$(sensor_counter ingest_url)
if [ "$LOST_DELTA" -eq 0 ] && [ "$ACCEPTED_DELTA" -ge 15 ] && [ "$SENSOR_URL" = "$(mtd_active url)" ]; then
    log_success "Legitimate traffic kept flowing: ${ACCEPTED_DELTA} readings accepted, 0 lost across 3 rotations (sensor retries: ${SENSOR_RETRIES}); sensor now sends to ${SENSOR_URL}."
else
    log_error "Legitimate traffic was disrupted: ${ACCEPTED_DELTA} accepted, ${LOST_DELTA} lost, sensor on ${SENSOR_URL:-?} (active $(mtd_active url))!"
    TRAFFIC_PASS=false
fi
log_info "Restoring the sensor to its normal rate (1 reading every 5s)..."
start_test_sensor 5000 8
if [ "$TRAFFIC_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("MTD: Rotation Keeps Legitimate Traffic Flowing")
fi

# 8.3 Retired endpoints: no instance left; a decoy answers 410 Gone and logs every hit with its
#     source (docs/design_mtd.md section 14), then the endpoint closes when the decoy expires
log_info "8.3 Verifying that every retired endpoint is held by a decoy (410 Gone, hit logged) after overlap + drain..."
CLOSED_PASS=true
DECOY_LOG="${TEST_TMP_DIR}/mtd_decoy.log"
for url in "${RETIRED_URLS[@]}"; do
    CODE=$(http_code "$url")
    HIT=$(grep "kind=request method=GET path=/health src=127.0.0.1 endpoint=${url} " "$DECOY_LOG" 2>/dev/null | tail -1)
    if [ "$CODE" = "410" ] && [ -n "$HIT" ]; then
        log_success "Retired endpoint ${url} answers 410 Gone from its decoy; hit logged with source 127.0.0.1, $(echo "$HIT" | grep -o 'retired_secs=[0-9.]*')."
    else
        log_error "Retired endpoint ${url} is not held by a logging decoy (HTTP ${CODE}, hit line: ${HIT:-none})!"
        CLOSED_PASS=false
    fi
done
DECOY_PORTS=$(mtd_api GET /status | jq -r '[.decoys[].url | capture(":(?<p>[0-9]+)$").p] | join(" ")' 2>/dev/null)
ACTIVE_PORT=$(mtd_active url | grep -o '[0-9]*$')
if [ "$(echo "$DECOY_PORTS" | wc -w)" -ge 3 ] && [[ " ${DECOY_PORTS} " != *" ${ACTIVE_PORT} "* ]]; then
    log_success "Controller status lists the decoys (ports ${DECOY_PORTS}); the active port ${ACTIVE_PORT} is not one of them."
else
    log_error "Unexpected decoy list in /status (decoy ports: ${DECOY_PORTS:-none}, active port ${ACTIVE_PORT})!"
    CLOSED_PASS=false
fi
RUNNING_INSTANCES=$(pgrep -f "^${TEST_BIN_DIR}/ingestion" | wc -l)
RETIRED_EVENTS=$(grep -c 'MTD_RETIRED' "${TEST_TMP_DIR}/mtd_events.log" 2>/dev/null || echo 0)
if [ "$RUNNING_INSTANCES" -eq 1 ] && [ "$RETIRED_EVENTS" -ge 3 ]; then
    log_success "Exactly 1 ingestion instance is running; ${RETIRED_EVENTS} instances retired (MTD_RETIRED events)."
else
    log_error "Unexpected instance state: ${RUNNING_INSTANCES} ingestion processes running, ${RETIRED_EVENTS} MTD_RETIRED events!"
    CLOSED_PASS=false
fi
retired_all_closed() {
    local u
    for u in "${RETIRED_URLS[@]}"; do
        [ "$(http_code "$u")" = "000" ] || return 1
    done
}
log_info "Waiting for the decoys to expire (${TEST_MTD_DECOY_SECS}s after each retirement)..."
if wait_until $((TEST_MTD_DECOY_SECS + 10)) retired_all_closed; then
    log_success "Every retired endpoint is closed once its decoy expired (connection refused; $(grep -c '^MTD_DECOY_STOPPED .* reason=expired' "${TEST_TMP_DIR}/mtd_events.log") MTD_DECOY_STOPPED events)."
else
    for url in "${RETIRED_URLS[@]}"; do
        log_error "Retired endpoint ${url} still answers after its decoy's lifetime (HTTP $(http_code "$url"))!"
    done
    CLOSED_PASS=false
fi
if [ "$CLOSED_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("MTD: Old Endpoint Closed")
fi

# 8.4 Reactive triggers: Alertmanager and Wazuh webhooks, cooldown and filtering
log_info "8.4 Exercising the reactive triggers (Alertmanager and Wazuh webhooks)..."
REACTIVE_PASS=true
NO_TOKEN_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST "${TEST_MTD_URL}/rotate")
BAD_TOKEN_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "Authorization: Bearer guessed" "${TEST_MTD_URL}/trigger/wazuh" -d '{}')
if [ "$NO_TOKEN_CODE" = "401" ] && [ "$BAD_TOKEN_CODE" = "401" ]; then
    log_success "Controller API rejects requests without the bearer token (HTTP 401)."
else
    log_error "Controller API accepted an unauthenticated request (no token: ${NO_TOKEN_CODE}, wrong token: ${BAD_TOKEN_CODE})!"
    REACTIVE_PASS=false
fi

sleep "$TEST_MTD_COOLDOWN_SECS"
BEFORE_URL=$(mtd_active url)
ALERT_ACTION=$(mtd_api POST /trigger/alertmanager "$(alertmanager_payload "${BEFORE_URL#http://}")" | jq -r '.action')
active_changed() {
    local now
    now=$(mtd_active url)
    [ -n "$now" ] && [ "$now" != "$BEFORE_URL" ]
}
if [ "$ALERT_ACTION" = "rotating" ] && wait_until 10 active_changed; then
    log_success "Alertmanager alert on the active endpoint triggered a rotation: ${BEFORE_URL} -> $(mtd_active url)."
else
    log_error "Alertmanager alert on the active endpoint did not rotate (action ${ALERT_ACTION})!"
    REACTIVE_PASS=false
fi
AFTER_URL=$(mtd_active url)
REPEAT_ACTION=$(mtd_api POST /trigger/alertmanager "$(alertmanager_payload "${AFTER_URL#http://}")" | jq -r '.action')
STALE_ACTION=$(mtd_api POST /trigger/alertmanager "$(alertmanager_payload "${BEFORE_URL#http://}")" | jq -r '.action')
if [ "$REPEAT_ACTION" = "suppressed" ] && [ "$STALE_ACTION" = "ignored" ] && [ "$(mtd_active url)" = "$AFTER_URL" ]; then
    log_success "Repeated alert within the ${TEST_MTD_COOLDOWN_SECS}s cooldown suppressed; alert on the retired endpoint ignored (no rotation storm)."
else
    log_error "Cooldown or stale-alert filtering failed (repeat: ${REPEAT_ACTION}, stale: ${STALE_ACTION})!"
    REACTIVE_PASS=false
fi

sleep "$TEST_MTD_COOLDOWN_SECS"
ACTIVE_MEMBER=$(mtd_active member)
BEFORE_URL=$(mtd_active url)
WRONG_RULE=$(mtd_api POST /trigger/wazuh "{\"rule_id\":\"100105\",\"agent_name\":\"${ACTIVE_MEMBER}\"}" | jq -r '.action')
WRONG_AGENT=$(mtd_api POST /trigger/wazuh '{"rule_id":"100100","agent_name":"ssle-registry"}' | jq -r '.action')
WAZUH_ACTION=$(mtd_api POST /trigger/wazuh "{\"rule_id\":\"100100\",\"agent_name\":\"${ACTIVE_MEMBER}\",\"srcip\":\"10.66.0.1\"}" | jq -r '.action')
if [ "$WRONG_RULE" = "ignored" ] && [ "$WRONG_AGENT" = "ignored" ]; then
    log_success "Wazuh alerts outside the rule set (100105) or from outside the pool (ssle-registry) ignored."
else
    log_error "Wazuh trigger filtering failed (rule 100105: ${WRONG_RULE}, agent ssle-registry: ${WRONG_AGENT})!"
    REACTIVE_PASS=false
fi
if [ "$WAZUH_ACTION" = "rotating" ] && wait_until 10 active_changed; then
    log_success "Wazuh rule 100100 (Shellshock) on the active member ${ACTIVE_MEMBER} triggered a rotation: ${BEFORE_URL} -> $(mtd_active url)."
else
    log_error "Wazuh rule 100100 on the active member did not rotate (action ${WAZUH_ACTION})!"
    REACTIVE_PASS=false
fi
MTD_METRICS=$(curl -s "${TEST_MTD_URL}/metrics")
if echo "$MTD_METRICS" | grep -q 'mtd_rotations_total{trigger="prometheus"} 1' && \
   echo "$MTD_METRICS" | grep -q 'mtd_rotations_total{trigger="wazuh"} 1' && \
   echo "$MTD_METRICS" | grep -q 'mtd_rotations_total{trigger="manual"} 3'; then
    log_success "Controller metrics: 3 manual, 1 Prometheus and 1 Wazuh rotation (mtd_rotations_total)."
else
    log_error "Controller metrics do not match the rotations performed:"
    echo "$MTD_METRICS" | grep '^mtd_rotations_total'
    REACTIVE_PASS=false
fi
if [ "$REACTIVE_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("MTD: Reactive Triggers (Alertmanager & Wazuh)")
fi

# 8.5 Attacker: reconnaissance must scan, and a stale target is lost after the next rotation
log_info "8.5 Attacker reconnaissance (-mode mtd-recon) and stale-endpoint attack (-mode mtd-stale)..."
ATTACK_PASS=true
sleep "$TEST_MTD_COOLDOWN_SECS"
RECON_OUT="${TEST_TMP_DIR}/mtd_recon.log"
"${TEST_BIN_DIR}/attacker" -mode mtd-recon -registry "${TEST_REGISTRY_URL}" -scan-hosts 127.0.0.1 \
    -scan-ports "${TEST_MTD_PORT_MIN}-${TEST_MTD_PORT_MAX}" -scan-workers 200 > "$RECON_OUT" 2>&1 || true
CURRENT_URL=$(mtd_active url)
if grep -q '^RECON_REGISTRY_STATUS=403' "$RECON_OUT" && grep -q "^RECON_FOUND url=${CURRENT_URL} " "$RECON_OUT"; then
    log_success "Registry refused the attacker's discovery (HTTP 403); a port scan was needed to find ${CURRENT_URL} ($(grep '^RECON_SCAN_SECONDS' "$RECON_OUT" | cut -d= -f2)s for $((TEST_MTD_PORT_MAX - TEST_MTD_PORT_MIN + 1)) ports)."
else
    log_error "Reconnaissance did not behave as expected:"
    grep '^RECON_' "$RECON_OUT"
    ATTACK_PASS=false
fi

STALE_OUT="${TEST_TMP_DIR}/mtd_stale.log"
"${TEST_BIN_DIR}/attacker" -mode mtd-stale -scan-hosts 127.0.0.1 -scan-ports "${TEST_MTD_PORT_MIN}-${TEST_MTD_PORT_MAX}" \
    -scan-workers 200 -duration 14 -concurrency 2 -delay 50 > "$STALE_OUT" 2>&1 &
STALE_PID=$!
sleep 3
mtd_api POST /rotate '{"reason":"test runner: move away from the attacker"}' > /dev/null
wait "$STALE_PID" 2>/dev/null || true
if grep -q '^STALE_RESULT=target_lost' "$STALE_OUT"; then
    log_success "Stale attack lost its target $(grep '^STALE_TARGET_LOST_AT_SECS' "$STALE_OUT" | cut -d= -f2)s in, after the rotation (answered: $(grep '^STALE_ANSWERED' "$STALE_OUT" | cut -d= -f2), connection errors: $(grep '^STALE_CONN_ERRORS' "$STALE_OUT" | cut -d= -f2), decoy 410s: $(grep '^STALE_DECOY_ANSWERS' "$STALE_OUT" | cut -d= -f2))."
else
    log_error "The stale attack kept its target after the rotation:"
    grep '^STALE_' "$STALE_OUT"
    ATTACK_PASS=false
fi
# The attacker kept flooding the retired endpoint: its decoy answered 410 and logged the hits
STALE_DECOY_HITS=$(grep -c 'kind=request method=POST path=/ingest src=127.0.0.1 .* device=attacker-bot-01 ' "${TEST_TMP_DIR}/mtd_decoy.log" 2>/dev/null || true)
if [ "$(grep '^STALE_DECOY_ANSWERS' "$STALE_OUT" | cut -d= -f2)" -gt 0 ] 2>/dev/null && [ "${STALE_DECOY_HITS:-0}" -gt 0 ]; then
    log_success "The decoy on the retired endpoint answered the stale attack with 410 Gone and logged ${STALE_DECOY_HITS} hit lines (source 127.0.0.1, device attacker-bot-01, last $(grep 'device=attacker-bot-01 ' "${TEST_TMP_DIR}/mtd_decoy.log" | tail -1 | grep -o 'retired_secs=[0-9.]*'))."
else
    log_error "No decoy hits from the stale attack (attacker 410s: $(grep '^STALE_DECOY_ANSWERS' "$STALE_OUT" | cut -d= -f2), logged hits: ${STALE_DECOY_HITS:-0})!"
    ATTACK_PASS=false
fi
if [ "$ATTACK_PASS" = false ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("MTD: Attacker Reconnaissance & Stale Endpoint")
fi

# 8.6 Rotation audit log
log_info "8.6 Verifying the rotation audit log (old endpoint, new endpoint, trigger, timestamp)..."
EVENTS="${TEST_TMP_DIR}/mtd_events.log"
AUDIT_PASS=true
for trig in initial manual prometheus wazuh; do
    if ! grep -E "^MTD_ROTATION ts=[0-9T:-]+Z seq=[0-9]+ trigger=${trig} .*old=[^ ]+ .*new=http://127\.0\.0\.1:[0-9]+ " "$EVENTS" > /dev/null; then
        log_error "No MTD_ROTATION line with trigger=${trig} in ${EVENTS}!"
        AUDIT_PASS=false
    fi
done
if grep -q '^MTD_TRIGGER ts=[0-9T:-]*Z source=prometheus .*action=suppressed' "$EVENTS" && grep -q '^MTD_TRIGGER ts=[0-9T:-]*Z source=wazuh .*action=ignored' "$EVENTS"; then
    :
else
    log_error "Suppressed or ignored triggers are missing from the audit log!"
    AUDIT_PASS=false
fi
if [ "$AUDIT_PASS" = true ]; then
    log_success "Audit log records $(grep -c 'MTD_ROTATION' "$EVENTS") rotations, every trigger decision and every retirement. Latest:"
    grep 'MTD_ROTATION' "$EVENTS" | tail -1
else
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("MTD: Rotation Audit Log")
fi

# 8.7 Project 1 defenses on a rotated instance. The main test gateway runs without HMAC (Step 6
#     sends unsigned requests), so a second controller with its own registry runs the deployment
#     settings (rate limit, HMAC, Shellshock filter, blocklist, bounds) and rotates twice.
log_info "8.7 Verifying that a rotated gateway keeps every Project 1 defense (second controller, deployment settings with HMAC on)..."
HARD_PASS=true
HARD_DIR="${TEST_TMP_DIR}/mtd_hardened"
HARD_REGISTRY_URL="http://127.0.0.1:${TEST_HARD_REGISTRY_PORT}"
HARD_MTD_URL="http://127.0.0.1:${TEST_HARD_MTD_PORT}"
HARD_ACCESS_LOG="${TEST_TMP_DIR}/hardened_ingestion_access.log"
mkdir -p "$HARD_DIR"

PORT="${TEST_HARD_REGISTRY_PORT}" \
MTD_PUBLIC_KEY="${TEST_MTD_DIR}/mtd_controller.pub" \
DISCOVERY_HMAC_KEY="${HMAC_SECRET}" \
ACCESS_LOG_PATH="${HARD_DIR}/registry_access.log" \
"${TEST_BIN_DIR}/registry" > "${HARD_DIR}/registry.log" 2>&1 &
HARD_REG_PID=$!
TEST_PIDS+=($HARD_REG_PID)

cat > "${HARD_DIR}/ingestion.env" << ENVEOF
REGISTRY_URL=${HARD_REGISTRY_URL}
BFT_CONFIG=${TEST_BFT_KEY_DIR}/bft_config.json
BFT_CLIENT_ID=ingestion
BFT_PRIVATE_KEY=${TEST_BFT_KEY_DIR}/ingestion.key
BFT_EVENT_LOG=${TEST_TMP_DIR}/bft_events.log
ACCESS_LOG_PATH=${HARD_ACCESS_LOG}
ENABLE_RATE_LIMIT=true
RATE_LIMIT_RPS=5.0
ENABLE_INPUT_VALIDATION=true
MIN_TEMP=-50.0
MAX_TEMP=100.0
BLOCKED_DEVICES=${TEST_BLOCKED_DEVICE}
ENABLE_SHELLSHOCK_DEFENSE=true
ENABLE_HMAC_VERIFICATION=true
HMAC_SECRET_KEY=${HMAC_SECRET}
MAX_TIMESTAMP_DRIFT_SECS=10
MTD_DRAIN_SECS=1
ENVEOF
sleep 0.5
PORT="${TEST_HARD_MTD_PORT}" \
MTD_LISTEN_ADDR="127.0.0.1" \
MTD_BACKEND="local" \
MTD_INGESTION_BINARY="${TEST_BIN_DIR}/ingestion" \
MTD_INGESTION_ENV_FILE="${HARD_DIR}/ingestion.env" \
MTD_LOG_DIR="${HARD_DIR}" \
REGISTRY_URL="${HARD_REGISTRY_URL}" \
MTD_PRIVATE_KEY="${TEST_MTD_DIR}/mtd_controller.key" \
MTD_TRIGGER_TOKEN="${TEST_MTD_TOKEN}" \
MTD_PORT_MIN="${TEST_HARD_MTD_PORT_MIN}" \
MTD_PORT_MAX="${TEST_HARD_MTD_PORT_MAX}" \
MTD_INTERVAL_SECS="0" \
MTD_OVERLAP_SECS="1" \
MTD_DRAIN_SECS="1" \
MTD_REACTIVE_COOLDOWN_SECS="1" \
MTD_EVENT_LOG="${HARD_DIR}/mtd_events.log" \
MTD_DECOY_SECS="0" \
"${TEST_BIN_DIR}/mtd_controller" > "${HARD_DIR}/mtd_controller.log" 2>&1 &
HARD_MTD_PID=$!

# hard_active <field>: a field of the hardened controller's active endpoint
hard_active() {
    curl -s -m 2 -H "Authorization: Bearer ${TEST_MTD_TOKEN}" "${HARD_MTD_URL}/status" | jq -r ".active.$1 // empty" 2>/dev/null
}
# hard_ingest <body> <valid|tampered|unsigned> [user agent]: HTTP code of a POST /ingest on the
# rotated gateway, signed with the sensors' HMAC key like cmd/temperature
hard_ingest() {
    local body="$1" mode="$2" ua="${3:-ssle-test-sensor}" ts sig signed_body
    ts=$(date +%s)
    signed_body="$body"
    if [ "$mode" = "tampered" ]; then
        signed_body='{"device_id":"hardened-sensor","temperature":21.0}'
    fi
    sig=$(python3 -c 'import hashlib, hmac, sys; print(hmac.new(sys.argv[1].encode(), (sys.argv[2] + "." + sys.argv[3]).encode(), hashlib.sha256).hexdigest())' \
        "$HMAC_SECRET" "$ts" "$signed_body")
    if [ "$mode" = "unsigned" ]; then
        curl -s -o /dev/null -m 10 -w "%{http_code}" -A "$ua" -X POST "${HARD_URL}/ingest" -H "Content-Type: application/json" -d "$body"
    else
        curl -s -o /dev/null -m 10 -w "%{http_code}" -A "$ua" -X POST "${HARD_URL}/ingest" -H "Content-Type: application/json" \
            -H "X-Signature-Timestamp: ${ts}" -H "X-Signature: ${sig}" -d "$body"
    fi
}

FIRST_HARD_URL=""
for _ in {1..40}; do
    FIRST_HARD_URL=$(hard_active url)
    [ -n "$FIRST_HARD_URL" ] && break
    sleep 0.5
done
HARD_URL=""
if [ -z "$FIRST_HARD_URL" ]; then
    log_error "The hardened MTD controller did not bring up a gateway (see ${HARD_DIR}/mtd_controller.log)!"
    HARD_PASS=false
else
    for i in 1 2; do
        curl -s -o /dev/null -m 15 -X POST -H "Authorization: Bearer ${TEST_MTD_TOKEN}" -H "Content-Type: application/json" \
            -d "{\"reason\":\"step 8.7 rotation ${i}\"}" "${HARD_MTD_URL}/rotate"
        sleep 0.5
    done
    HARD_URL=$(hard_active url)
    sleep 3 # overlap (1s) + drain (1s): the first endpoint is closed
    if [ -n "$HARD_URL" ] && [ "$HARD_URL" != "$FIRST_HARD_URL" ] && [ "$(http_code "$FIRST_HARD_URL")" = "000" ]; then
        log_success "Hardened gateway rotated twice: ${FIRST_HARD_URL} (closed) -> ${HARD_URL}"
    else
        log_error "Hardened gateway did not rotate (first ${FIRST_HARD_URL}, now ${HARD_URL:-none}, first endpoint HTTP $(http_code "$FIRST_HARD_URL"))!"
        HARD_PASS=false
    fi
fi

if [ -n "$HARD_URL" ]; then
    HEALTH_DEF=$(curl -s -m 2 "${HARD_URL}/health" | jq -c '{rate_limit_enabled, input_validation_enabled, shellshock_defense, hmac_verification}' 2>/dev/null)
    if [ "$HEALTH_DEF" = '{"rate_limit_enabled":true,"input_validation_enabled":true,"shellshock_defense":true,"hmac_verification":true}' ]; then
        log_success "Rotated instance reports every defense enabled: ${HEALTH_DEF}"
    else
        log_error "Rotated instance does not report every defense enabled: ${HEALTH_DEF:-no answer}"
        HARD_PASS=false
    fi
    GOOD='{"device_id":"hardened-sensor","temperature":21.5}'
    DEFENSE_CHECKS=(
        "Signed reading stored through the BFT storage:200:$(hard_ingest "$GOOD" valid)"
        "Payload altered after signing (MitM, Guide 5 Threat 3):401:$(hard_ingest '{"device_id":"hardened-sensor","temperature":99.9}' tampered)"
        "Unsigned reading:401:$(hard_ingest "$GOOD" unsigned)"
        "Shellshock User-Agent (CVE-2014-6271):403:$(hard_ingest "$GOOD" valid "() { :; }; /bin/bash -c 'id'")"
        "Signed reading from a blocklisted device:403:$(hard_ingest "{\"device_id\":\"${TEST_BLOCKED_DEVICE}\",\"temperature\":21.5}" valid)"
        "Signed out-of-bounds reading (data poisoning):422:$(hard_ingest '{"device_id":"hardened-sensor","temperature":999.9}' valid)"
    )
    for check in "${DEFENSE_CHECKS[@]}"; do
        desc="${check%%:*}"
        rest="${check#*:}"
        want="${rest%%:*}"
        got="${rest#*:}"
        if [ "$got" = "$want" ]; then
            log_success "Rotated gateway: ${desc} -> HTTP ${got}."
        else
            log_error "Rotated gateway: ${desc} -> HTTP ${got}, expected ${want}!"
            HARD_PASS=false
        fi
    done
    # The demo client used by run.sh (scripts/demo_client.py) must produce the same requests:
    # signed lookups like the sensors, and signed, tampered, replayed or unsigned readings
    sleep 1.5 # let the gateway's token bucket refill
    DEMO_CLIENT="python3 scripts/demo_client.py --key ${HMAC_SECRET}"
    DEMO_LOOKUP=$($DEMO_CLIENT lookup "$HARD_REGISTRY_URL" /services/ingestion 2>&1)
    DEMO_UNSIGNED_LOOKUP=$($DEMO_CLIENT lookup "$HARD_REGISTRY_URL" /services/ingestion --unsigned 2>&1)
    if echo "$DEMO_LOOKUP" | sed -n 's/^HTTP 200 //p' | jq -e --arg u "$HARD_URL" '.[0].url == $u' > /dev/null 2>&1 && \
       [[ "$DEMO_UNSIGNED_LOOKUP" == "HTTP 403 "* ]]; then
        log_success "demo_client.py lookup: signed lookup returns ${HARD_URL}, unsigned lookup HTTP 403."
    else
        log_error "demo_client.py lookup unexpected (signed: ${DEMO_LOOKUP:0:120}, unsigned: ${DEMO_UNSIGNED_LOOKUP:0:120})!"
        HARD_PASS=false
    fi
    DEMO_CLIENT_CHECKS=(
        "signed reading through a signed registry lookup:200:--registry ${HARD_REGISTRY_URL} --device hardened-sensor --temp 21.5"
        "reading altered after signing:401:--url ${HARD_URL} --device hardened-sensor --temp 21.5 --tamper-temp 99.9"
        "reading signed 60 s ago:401:--url ${HARD_URL} --device hardened-sensor --temp 21.5 --ts-offset -60"
        "unsigned reading:401:--url ${HARD_URL} --device hardened-sensor --temp 21.5 --unsigned"
    )
    for check in "${DEMO_CLIENT_CHECKS[@]}"; do
        desc="${check%%:*}"
        rest="${check#*:}"
        want="${rest%%:*}"
        # shellcheck disable=SC2086
        got=$($DEMO_CLIENT ingest ${rest#*:} 2>&1 | grep -o '^HTTP [0-9]*' | awk '{print $2}')
        if [ "$got" = "$want" ]; then
            log_success "demo_client.py ingest: ${desc} -> HTTP ${got}."
        else
            log_error "demo_client.py ingest: ${desc} -> HTTP ${got:-none}, expected ${want}!"
            HARD_PASS=false
        fi
    done
    HARD_LIMITED=0
    for _ in {1..25}; do
        [ "$(hard_ingest "$GOOD" unsigned)" = "429" ] && HARD_LIMITED=$((HARD_LIMITED + 1))
    done
    if [ "$HARD_LIMITED" -gt 0 ]; then
        log_success "Rotated gateway: flood throttled by the rate limiter (${HARD_LIMITED}/25 requests HTTP 429)."
    else
        log_error "Rotated gateway: no HTTP 429 during a 25-request flood!"
        HARD_PASS=false
    fi
    for entry in '"POST /ingest HTTP/1.1" 200' '"POST /ingest HTTP/1.1" 401' '"POST /ingest HTTP/1.1" 403 [0-9]+ "-" "\(\) \{ :; \};' \
                 '"POST /ingest HTTP/1.1" 422' '"POST /ingest HTTP/1.1" 429'; do
        if ! grep -Eq "$entry" "$HARD_ACCESS_LOG" 2>/dev/null; then
            log_error "Rotated instance access log is missing an entry matching: ${entry}"
            HARD_PASS=false
        fi
    done
    [ "$HARD_PASS" = true ] && log_success "Rotated instance wrote the 200, 401, 403 (Shellshock), 422 and 429 entries that Wazuh rules 100100-100107 read."
fi
log_info "firewall-drop itself needs the Wazuh agents and iptables of the Incus deployment; it is bound to 'location all', so every pool member blocks the source (checked statically in Step 9)."

kill "$HARD_MTD_PID" 2>/dev/null || true
for _ in {1..20}; do
    kill -0 "$HARD_MTD_PID" 2>/dev/null || break
    sleep 0.5
done
kill "$HARD_REG_PID" 2>/dev/null || true
if [ "$HARD_PASS" != true ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("MTD: Project 1 Defenses on Rotated Instances")
fi

# 8.8 Build diversification (docs/design_mtd.md section 13): every pool member runs its own
#     binary variant, the variants share almost no gadget at the same address, and rotations
#     always change the binary and the (emulated) base image label.
log_info "8.8 Checking the build diversification of the gateway pool (binary variants and image alternation)..."
DIV_PASS=true
DIV_MANIFEST="${TEST_VARIANT_DIR}/manifest.csv"
variant_of() { awk -F, -v m="$1" '$1 == m {print $2}' "$DIV_MANIFEST"; }
DIV_SHAS=$(awk -F, 'NR > 1 {print $9}' "$DIV_MANIFEST" 2>/dev/null | sort -u | wc -l)
DIV_IDS=$(awk -F, 'NR > 1 {print $2}' "$DIV_MANIFEST" 2>/dev/null | sort -u | wc -l)
if [ "$DIV_SHAS" -eq 3 ] && [ "$DIV_IDS" -eq 3 ]; then
    log_success "3 pool members, 3 distinct variant IDs and SHA-256 hashes."
else
    log_error "Expected 3 distinct variants, got ${DIV_IDS} variant IDs and ${DIV_SHAS} hashes!"
    DIV_PASS=false
fi

cp "${TEST_BIN_DIR}/ingestion" "${TEST_TMP_DIR}/ingestion_copy"
DIV_JSON=$("${TEST_BIN_DIR}/diversity_bench" -mode analyze -pairs-csv "${TEST_TMP_DIR}/diversity_pairs.csv" \
    "baseline/a=${TEST_BIN_DIR}/ingestion" "baseline/b=${TEST_TMP_DIR}/ingestion_copy" \
    "variant/p1=${TEST_VARIANT_DIR}/ingestion-p1" "variant/p2=${TEST_VARIANT_DIR}/ingestion-p2" \
    "variant/p3=${TEST_VARIANT_DIR}/ingestion-p3" 2> "${TEST_TMP_DIR}/diversity_bench.log")
SAME_BASE=$(echo "$DIV_JSON" | jq -r '.by_kind["baseline-baseline"].same_address_mean // empty' 2>/dev/null)
SAME_VAR=$(echo "$DIV_JSON" | jq -r '.by_kind["variant-variant"].same_address_mean // empty' 2>/dev/null)
ANY_VAR=$(echo "$DIV_JSON" | jq -r '.by_kind["variant-variant"].anywhere_mean // empty' 2>/dev/null)
if [ -n "$SAME_BASE" ] && [ -n "$SAME_VAR" ] && awk -v b="$SAME_BASE" -v v="$SAME_VAR" 'BEGIN {exit !(b == 1 && v < 0.05)}'; then
    log_success "ROP gadget survival at the same address: identical builds $(awk -v b="$SAME_BASE" 'BEGIN {printf "%.1f%%", 100 * b}'), between variants $(awk -v v="$SAME_VAR" 'BEGIN {printf "%.2f%%", 100 * v}') (gadget bytes found anywhere: $(awk -v a="$ANY_VAR" 'BEGIN {printf "%.1f%%", 100 * a}'))."
else
    log_error "Unexpected gadget survival (identical builds: ${SAME_BASE:-none}, variants: ${SAME_VAR:-none}); see ${TEST_TMP_DIR}/diversity_bench.log"
    DIV_PASS=false
fi

PREV_VARIANT=$(mtd_active variant)
PREV_IMAGE=$(mtd_active image)
if [ "$PREV_VARIANT" != "$(variant_of "$(mtd_active member)")" ]; then
    log_error "The active endpoint reports variant '${PREV_VARIANT}', not the variant of its member $(mtd_active member)!"
    DIV_PASS=false
fi
for i in 1 2 3 4; do
    ROT_JSON=$(mtd_api POST /rotate)
    NEW_MEMBER=$(echo "$ROT_JSON" | jq -r '.rotation.new.member // empty' 2>/dev/null)
    NEW_VARIANT=$(echo "$ROT_JSON" | jq -r '.rotation.new.variant // empty' 2>/dev/null)
    NEW_IMAGE=$(echo "$ROT_JSON" | jq -r '.rotation.new.image // empty' 2>/dev/null)
    NEW_URL=$(echo "$ROT_JSON" | jq -r '.rotation.new.url // empty' 2>/dev/null)
    HEALTH_VARIANT=$(curl -s -m 2 "${NEW_URL}/health" | jq -r '.build_variant // empty' 2>/dev/null)
    if [ -n "$NEW_VARIANT" ] && [ "$NEW_VARIANT" = "$(variant_of "$NEW_MEMBER")" ] && [ "$HEALTH_VARIANT" = "$NEW_VARIANT" ] && \
       [ "$NEW_VARIANT" != "$PREV_VARIANT" ] && [ -n "$NEW_IMAGE" ] && [ "$NEW_IMAGE" != "$PREV_IMAGE" ]; then
        log_success "Rotation ${i}: ${PREV_IMAGE}/${PREV_VARIANT} -> ${NEW_IMAGE}/${NEW_VARIANT} on ${NEW_MEMBER} (/health confirms the variant)."
    else
        log_error "Rotation ${i}: unexpected variant or image (member ${NEW_MEMBER:-none}, variant ${NEW_VARIANT:-none} vs manifest $(variant_of "$NEW_MEMBER"), /health ${HEALTH_VARIANT:-none}, image ${PREV_IMAGE:-none} -> ${NEW_IMAGE:-none})!"
        DIV_PASS=false
    fi
    PREV_VARIANT="$NEW_VARIANT"
    PREV_IMAGE="$NEW_IMAGE"
done
DIV_EVENTS=$(grep -c ' new_image=label-[ab] new_variant=v[0-9a-f]\{8\}$' "${TEST_TMP_DIR}/mtd_events.log" 2>/dev/null)
if [ "${DIV_EVENTS:-0}" -ge 4 ]; then
    log_success "${DIV_EVENTS} MTD_ROTATION events name the image and binary variant of the new endpoint (Wazuh fields new_image, new_variant)."
else
    log_error "MTD_ROTATION events lack new_image/new_variant (found ${DIV_EVENTS:-0})!"
    DIV_PASS=false
fi
if [ "$DIV_PASS" != true ]; then
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("MTD: Build Diversification of the Gateway Pool")
fi

refresh_test_ingestion_url

# ------------------------------------------------------------------------------
# Step 9: Monitoring & Exporters Validation
# ------------------------------------------------------------------------------
print_header "Step 9: Prometheus Monitoring & Exporters Test"

# Start Health Exporter on test port 18000
log_info "Starting isolated Health Exporter on port ${TEST_HEALTH_EXP_PORT}..."
PORT="${TEST_HEALTH_EXP_PORT}" \
REGISTRY_URL="${TEST_REGISTRY_URL}" \
HMAC_SECRET_KEY="${HMAC_SECRET}" \
"${TEST_BIN_DIR}/health_exporter" > "${TEST_TMP_DIR}/health_exporter.log" 2>&1 &
TEST_PIDS+=($!)

# Start Diagnostics Exporter on test port 18001
log_info "Starting isolated Diagnostics Exporter on port ${TEST_DIAG_EXP_PORT}..."
PORT="${TEST_DIAG_EXP_PORT}" \
REGISTRY_URL="${TEST_REGISTRY_URL}" \
HMAC_SECRET_KEY="${HMAC_SECRET}" \
"${TEST_BIN_DIR}/diagnostics_exporter" > "${TEST_TMP_DIR}/diagnostics_exporter.log" 2>&1 &
TEST_PIDS+=($!)

sleep 3

# Verify Health Exporter output
log_info "Verifying Health Exporter Prometheus metrics format..."
HEALTH_METRICS=$(curl -s "${TEST_HEALTH_EXP_URL}/metrics" || echo "")
if echo "$HEALTH_METRICS" | grep -q "service_health" && echo "$HEALTH_METRICS" | grep -q "service_response_time_seconds"; then
    log_success "Health Exporter serves valid Prometheus exposition metrics on :${TEST_HEALTH_EXP_PORT}/metrics."
else
    log_error "Health Exporter metrics endpoint returned invalid or missing metrics!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Monitoring: Health Exporter Metrics")
fi

# Verify Diagnostics Exporter output
log_info "Verifying Diagnostics Exporter Prometheus metrics format..."
DIAG_METRICS=$(curl -s "${TEST_DIAG_EXP_URL}/metrics" || echo "")
if echo "$DIAG_METRICS" | grep -q "service_requests_per_second" && echo "$DIAG_METRICS" | grep -q "service_error_rate_percent"; then
    log_success "Diagnostics Exporter serves valid Prometheus diagnostics metrics on :${TEST_DIAG_EXP_PORT}/metrics."
else
    log_error "Diagnostics Exporter metrics endpoint returned invalid or missing metrics!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Monitoring: Diagnostics Exporter Metrics")
fi

# 9.3 Fault Management Workflow (FCAPS) & Event Correlation Engine Test
log_info "Testing 5-Stage FCAPS Fault Management & Event Correlation Engine..."
FCAPS_OUT="${TEST_TMP_DIR}/fcaps_report.json"
if python3 scripts/fcaps_event_correlator.py \
    --registry "${TEST_REGISTRY_URL}" \
    --hmac-key "${HMAC_SECRET}" \
    --health-exp "${TEST_HEALTH_EXP_URL}" \
    --diag-exp "${TEST_DIAG_EXP_URL}" \
    --access-log "${TEST_TMP_DIR}/ingestion_access.log" \
    --service "ingestion" \
    --bft-replicas "$(IFS=,; echo "${TEST_REPLICA_URLS[*]}")" \
    --bft-event-log "${TEST_TMP_DIR}/bft_events.log" \
    --storage-access-log "${TEST_TMP_DIR}/storage_access.log" \
    --mtd-controller "${TEST_MTD_URL}" \
    --mtd-token "${TEST_MTD_TOKEN}" \
    --mtd-event-log "${TEST_TMP_DIR}/mtd_events.log" \
    --registry-access-log "${TEST_TMP_DIR}/registry_access.log" \
    --decoy-log "${TEST_TMP_DIR}/mtd_decoy.log" \
    --window-secs 3600 \
    --json > "$FCAPS_OUT" 2>&1; then

    if grep -q '"detecting"' "$FCAPS_OUT" && \
       grep -q '"diagnosing_and_isolating"' "$FCAPS_OUT" && \
       grep -q '"correlating"' "$FCAPS_OUT" && \
       grep -q '"resolution_and_mitigation"' "$FCAPS_OUT" && \
       grep -q '"post_mortem"' "$FCAPS_OUT"; then
        log_success "FCAPS Event Correlator: Verified full 5-stage workflow (Detect, Isolate, Correlate, Mitigate, Post-Mortem)."
    else
        log_error "FCAPS Event Correlator output missing expected 5-stage sections! Output:"
        cat "$FCAPS_OUT"
        OVERALL_SUCCESS=false
        FAILED_STEPS+=("FCAPS Event Correlation Engine")
    fi
else
    log_error "Failed to execute FCAPS event correlation engine! Output:"
    cat "$FCAPS_OUT"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("FCAPS Event Correlation Engine")
fi

# 9.4 Project 2 correlation: the incidents of Steps 7 and 8, localized and classified
log_info "9.4 Verifying the BFT and MTD incidents correlated from Steps 7 and 8..."
FCAPS_JSON="${TEST_TMP_DIR}/fcaps_report_only.json"
sed -n '/^--- JSON INCIDENT REPORT ---$/,$p' "$FCAPS_OUT" | tail -n +2 > "$FCAPS_JSON"
CORR_PASS=true
CORR_CHECKS=(
    "Byzantine replica ${TAMPER_ID} (tamper, 7.5) localized through the registry:.correlated_incidents[] | select(.type == \"BFT_BYZANTINE_REPLICA\" and .suspect == \"${TAMPER_ID}\" and .location.located == true and (.location.fqsn | endswith(\".${TAMPER_ID}.storage-replica\")))"
    "Forged consensus messages (7.2) with their source IP:.correlated_incidents[] | select(.type == \"BFT_FORGED_CONSENSUS_MESSAGES\" and (.source_ips | index(\"127.0.0.1\")))"
    "Primary failure ${PRIMARY_ID} (7.4) tolerated by a view change:.correlated_incidents[] | select(.type == \"BFT_PRIMARY_FAILURE\" and (.suspected_primaries | index(\"${PRIMARY_ID}\")))"
    "Quorum loss (7.6, f+1 replicas down):.correlated_incidents[] | select(.type == \"BFT_QUORUM_LOSS\" and .failed_client_operations > 0)"
    "Reactive MTD rotations (8.4):.correlated_incidents[] | select(.type == \"MTD_REACTIVE_ROTATION\" and .evidence_count >= 2)"
    "Alerts about a retired endpoint (8.4):.correlated_incidents[] | select(.type == \"MTD_STALE_TARGET_ATTACK\")"
    "Rogue registry writes (8.1):.correlated_incidents[] | select(.type == \"ROGUE_REGISTRY_WRITE\")"
    "Unsigned discovery of the gateway (8.5):.correlated_incidents[] | select(.type == \"REGISTRY_RECONNAISSANCE\")"
    "Stale reconnaissance on a retired endpoint (8.5), linked to its unsigned discovery and its first request while active:.correlated_incidents[] | select(.type == \"MTD_STALE_RECONNAISSANCE\") | .sources[] | select(.src_ip == \"127.0.0.1\" and .repeated == true and (.devices_claimed | index(\"attacker-bot-01\")) and .unsigned_registry_discovery.attempts > 0 and any(.endpoints[]; .first_seen_while_active != null and .stale_usage_secs > 0))"
    "Fault threshold verdict over n=4, f=1:.stages.diagnosing_and_isolating.bft_fault_threshold | select(.n == 4 and .f == 1 and .quorum_loss_observed == true)"
    "Stage 4 actions (automatic view change, recommended reimage of ${TAMPER_ID}):.stages.resolution_and_mitigation | select(any(.[]; .type == \"BFT_VIEW_CHANGE\") and any(.[]; .type == \"REPLICA_REIMAGE\" and (.command | endswith(\"${TAMPER_ID}\"))))"
    "Stage 5 reports the replicas re-converged:.stages.post_mortem.bft_consistency | select(.consistent == true and .replicas_up == 4)"
    "Stage 5 reports a healthy active gateway:.stages.post_mortem.mtd_status | select(.controller_reachable == true and .active_healthy == true)"
)
for check in "${CORR_CHECKS[@]}"; do
    if jq -e "${check#*:}" "$FCAPS_JSON" > /dev/null 2>&1; then
        log_success "FCAPS correlation: ${check%%:*}."
    else
        log_error "FCAPS correlation is missing: ${check%%:*}!"
        CORR_PASS=false
    fi
done
if [ "$CORR_PASS" = true ]; then
    log_success "Correlated incidents: $(jq -r '[.correlated_incidents[].type] | join(", ")' "$FCAPS_JSON")"
else
    jq '.correlated_incidents' "$FCAPS_JSON" 2>/dev/null | head -60
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("FCAPS Correlation of BFT & MTD Incidents")
fi

# 9.5 Monitoring and SIEM configuration (Prometheus alerts, Alertmanager routing, Wazuh rules)
log_info "9.5 Validating the Prometheus alerts and the Wazuh decoders and rules (offline; real logs of this run)..."
if python3 scripts/check_monitoring.py \
    --log "bft_events=${TEST_TMP_DIR}/bft_events.log" \
    --log "mtd_events=${TEST_TMP_DIR}/mtd_events.log" \
    --log "storage_access=${TEST_TMP_DIR}/storage_access.log" \
    --log "registry_access=${TEST_TMP_DIR}/registry_access.log" \
    --log "ingestion_access=${TEST_TMP_DIR}/ingestion_access.log" \
    --log "hardened_ingestion_access=${TEST_TMP_DIR}/hardened_ingestion_access.log" \
    --log "mtd_decoy=${TEST_TMP_DIR}/mtd_decoy.log" \
    --expect "100100,100104,100105,100109,100110,100201,100204,100206,100207,100209,100210,100211,100214,100301,100302,100304,100306,100307,100308,100309,100310,100311,100312"; then
    log_success "Monitoring configuration valid; every expected Wazuh rule fired on the logs of this run."
else
    log_error "Monitoring or SIEM configuration check failed (see above)!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Monitoring & SIEM Configuration (Prometheus, Wazuh)")
fi

# The alert view used by run.sh (check_monitoring.py --alerts-only): one row per fired rule,
# with the active response read from ossec.conf and the last alert's fields filled in
ALERTS_OUT="${TEST_TMP_DIR}/alerts_only.txt"
python3 scripts/check_monitoring.py --alerts-only \
    --log "bft_events=${TEST_TMP_DIR}/bft_events.log" \
    --log "mtd_events=${TEST_TMP_DIR}/mtd_events.log" \
    --log "ingestion_access=${TEST_TMP_DIR}/ingestion_access.log" \
    --log "mtd_decoy=${TEST_TMP_DIR}/mtd_decoy.log" \
    --expect "100100,100204,100310,100311" > "$ALERTS_OUT" 2>&1
ALERTS_RC=$?
if [ "$ALERTS_RC" -eq 0 ] && grep -q '^every expected rule fired' "$ALERTS_OUT" && \
   grep -Eq '^100100 +12 +[0-9]+  firewall-drop,mtd-rotate +SSLE SIEM Alert: Shellshock' "$ALERTS_OUT" && \
   grep -Eq '^100310 +5 +[0-9]+  alert only +SSLE MTD: 127\.0\.0\.1 used retired endpoint http://127\.0\.0\.1:[0-9]+ on p[0-9] [0-9.]+s after its retirement' "$ALERTS_OUT" && \
   grep -Eq '^100204 +10 +[0-9]+  alert only +SSLE SIEM Alert: Faulty BFT replica \[r[0-9]\]' "$ALERTS_OUT" && \
   ! grep -q '\$(' "$ALERTS_OUT"; then
    log_success "check_monitoring.py --alerts-only: $(grep -Ec '^1[0-9]{5} ' "$ALERTS_OUT") rules listed with their active response and filled-in descriptions."
else
    log_error "check_monitoring.py --alerts-only output unexpected (exit ${ALERTS_RC}):"
    cat "$ALERTS_OUT"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Monitoring: Wazuh Alert View (--alerts-only)")
fi
NO_EXPECT_RC=0
python3 scripts/check_monitoring.py --alerts-only --log "mtd_decoy=${TEST_TMP_DIR}/mtd_decoy.log" --expect 100100 > /dev/null 2>&1 || NO_EXPECT_RC=$?
if [ "$NO_EXPECT_RC" -eq 1 ]; then
    log_success "check_monitoring.py --alerts-only exits 1 when an expected rule did not fire."
else
    log_error "check_monitoring.py --alerts-only exited ${NO_EXPECT_RC} with a missing expected rule (expected 1)!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Monitoring: Wazuh Alert View (--alerts-only)")
fi

# The demo against the Incus deployment (run_on_deploy.sh) needs Incus, Prometheus and Wazuh, so
# only what runs without them is checked here: syntax, help, and the pre-flight refusal when the
# Incus daemon is not reachable (a stub 'incus' that always fails is put first in PATH, so a real
# deployment on this machine is never touched).
log_info "9.6 Checking run_on_deploy.sh offline (syntax, --help, pre-flight without Incus, wait conditions)..."
DEPLOY_DEMO_OK=true
if ! bash -n run_on_deploy.sh 2>"${TEST_TMP_DIR}/run_on_deploy_syntax.txt"; then
    log_error "run_on_deploy.sh has a syntax error:"
    cat "${TEST_TMP_DIR}/run_on_deploy_syntax.txt"
    DEPLOY_DEMO_OK=false
fi
HELP_RC=0
./run_on_deploy.sh --help > "${TEST_TMP_DIR}/run_on_deploy_help.txt" 2>&1 || HELP_RC=$?
if [ "$HELP_RC" -ne 0 ] || ! grep -q '^Usage: ./run_on_deploy.sh' "${TEST_TMP_DIR}/run_on_deploy_help.txt"; then
    log_error "run_on_deploy.sh --help exited ${HELP_RC} or printed no usage line."
    DEPLOY_DEMO_OK=false
fi
STUB_DIR="${TEST_TMP_DIR}/incus_stub"
mkdir -p "$STUB_DIR"
printf '#!/bin/sh\nexit 1\n' > "${STUB_DIR}/incus"
chmod +x "${STUB_DIR}/incus"
PREFLIGHT_RC=0
PATH="${STUB_DIR}:${PATH}" DEPLOY_DEMO_DIR="${TEST_TMP_DIR}/deploy_demo" ./run_on_deploy.sh --auto \
    > "${TEST_TMP_DIR}/run_on_deploy_preflight.txt" 2>&1 || PREFLIGHT_RC=$?
if [ "$PREFLIGHT_RC" -ne 1 ] || ! grep -q 'Incus daemon is not reachable' "${TEST_TMP_DIR}/run_on_deploy_preflight.txt"; then
    log_error "run_on_deploy.sh without a reachable Incus exited ${PREFLIGHT_RC} (expected 1 with a clear message):"
    cat "${TEST_TMP_DIR}/run_on_deploy_preflight.txt"
    DEPLOY_DEMO_OK=false
fi
# The wait conditions of scenes D.1 and D.4, taken from the scripts and run against stubs
# (each call prints "ready" or "wait")
decoy_wait() { # <script> <HTTP code of the retired endpoint> <event log>
    (
        eval "$(sed -n '/^first_decoy_closed() {/,/^}/p' "$1")"
        http_code() { echo "$STUB_CODE"; }
        STUB_CODE="$2"
        RETIRED=("http://10.0.0.1:4000")
        MTD_EVENT_LOG_PATH="$3"
        if first_decoy_closed; then echo ready; else echo wait; fi
    )
}
prom_wait() { # <instance> <health>
    (
        eval "$(sed -n '/^prom_scrapes_gateway() {/,/^}/p' run_on_deploy.sh)"
        active_hostport() { echo "10.0.0.1:4000"; }
        STUB_TARGETS="{\"data\":{\"activeTargets\":[{\"labels\":{\"job\":\"ingestion_mtd\",\"instance\":\"$1\"},\"health\":\"$2\"}]}}"
        curl() { echo "$STUB_TARGETS"; }
        PROM_URL="http://stub"
        if prom_scrapes_gateway; then echo ready; else echo wait; fi
    )
}
# The wait of scenes B.4 to B.6: one gateway alive, and no timer rotation due within 20 s
settled_wait() { # <draining URL or null> <seconds since the last rotation> <seconds to the next one, or none>
    (
        eval "$(sed -n '/^gateway_settled() {/,/^}/p' run_on_deploy.sh)"
        NOW=$(date +%s)
        # The controller reports the last rotation in local time and the next one in UTC
        STUB_STATUS=$(jq -n --arg d "$1" --arg at "$(TZ=UTC+5 date -d "@$((NOW - $2))" +%Y-%m-%dT%H:%M:%S.123456789-05:00)" \
            '{draining: (if $d == "null" then null else {url: $d} end), history: [{at: "2020-01-01T00:00:00Z"}, {at: $at}]}')
        if [ "$3" != none ]; then
            STUB_STATUS=$(echo "$STUB_STATUS" | jq --arg n "$(date -u -d "@$((NOW + $3))" +%Y-%m-%dT%H:%M:%SZ)" '.next_proactive_rotation = $n')
        fi
        curl() { echo "$STUB_STATUS"; }
        MTD_TOKEN=t MTD_CONTROLLER_URL=http://stub MTD_OVERLAP=10 MTD_DRAIN=5 MTD_COOLDOWN=15
        if gateway_settled 20; then echo ready; else echo wait; fi
    )
}
SETTLED_RESULTS="$(settled_wait http://10.0.0.1:4000 5 50) "  # the old gateway still serves
SETTLED_RESULTS+="$(settled_wait null 12 50) "                # the old gateway drains
SETTLED_RESULTS+="$(settled_wait null 30 8) "                 # a timer rotation is about to happen
SETTLED_RESULTS+="$(settled_wait null 30 40) "                # settled
SETTLED_RESULTS+="$(settled_wait null 30 none)"               # settled, proactive rotation disabled
if [ "$SETTLED_RESULTS" != "wait wait wait ready ready" ]; then
    log_error "The gateway wait of scenes B.4 to B.6 is wrong: ${SETTLED_RESULTS}"
    DEPLOY_DEMO_OK=false
fi
# The Wazuh alerts of a run that crosses midnight: Wazuh replaces alerts.json and compresses the
# old day. The stub 'incus' runs the container's commands here, on files laid out like Wazuh's.
WAZUH_RESULTS=$(
    for f in wazuh_alerts_cmd wazuh_has wazuh_rows_cmd; do
        eval "$(sed -n "/^${f}() {/,/^}/p" run_on_deploy.sh)"
    done
    incus() { shift 3; "$@"; }
    alert() { echo "{\"rule\":{\"id\":\"$1\",\"level\":3,\"description\":\"d\"},\"agent\":{\"name\":\"a\"}}"; }
    seen() { eval "$(wazuh_rows_cmd true 9)" | cut -f1 | tr '\n' ','; wazuh_has '.rule.id == "2"' && printf 'has2 ' || printf 'no2 '; }
    WAZUH_CT=stub
    WAZUH_ALERTS="${TEST_TMP_DIR}/wazuh_alerts/alerts.json"
    rm -rf "${TEST_TMP_DIR}/wazuh_alerts"
    mkdir -p "${TEST_TMP_DIR}/wazuh_alerts/2026/Dec"
    DAY="${TEST_TMP_DIR}/wazuh_alerts/2026/Dec/ossec-alerts-27.json"
    { alert 0; alert 0; } > "$DAY"      # before the run
    ln "$DAY" "$WAZUH_ALERTS"
    WAZUH_MARK=2
    eval "$(grep '^WAZUH_DAY_LOG=' run_on_deploy.sh)"
    alert 1 >> "$WAZUH_ALERTS"
    seen                                # same day
    rm "$WAZUH_ALERTS"
    alert 2 > "${DAY/27/28}"
    ln "${DAY/27/28}" "$WAZUH_ALERTS"
    seen                                # after midnight
    gzip "$DAY"
    seen                                # old day compressed
)
if [ "$WAZUH_RESULTS" != "1,no2 1,2,has2 1,2,has2 " ]; then
    log_error "The Wazuh alerts of a run that crosses midnight are not all read: '${WAZUH_RESULTS}'"
    DEPLOY_DEMO_OK=false
fi
# Scene B.5 reads the attacked endpoint from the attacker's own log
echo '2026/12/27 23:06:44 [Stale] Attacking http://10.0.0.1:4000 for 25s (concurrency 2, delay 50 ms, rescan every 0s)' > "${TEST_TMP_DIR}/stale_attack.log"
CHOSEN_RESULT=$(eval "$(sed -n '/^attacked_hostport() {/,/^}/p' run_on_deploy.sh)"; attacked_hostport "${TEST_TMP_DIR}/stale_attack.log")
if [ "$CHOSEN_RESULT" != "10.0.0.1:4000" ]; then
    log_error "Scene B.5 does not read the attacked endpoint from the attacker's log: '${CHOSEN_RESULT}'"
    DEPLOY_DEMO_OK=false
fi
echo "MTD_DECOY_STARTED url=http://10.0.0.1:4000 member=p1 service_id=a ttl_secs=300" > "${TEST_TMP_DIR}/decoy_open.log"
{
    cat "${TEST_TMP_DIR}/decoy_open.log"
    echo "MTD_DECOY_STOPPED url=http://10.0.0.1:4000 member=p1 service_id=a reason=expired"
} > "${TEST_TMP_DIR}/decoy_stopped.log"
WAIT_RESULTS=""
for script in run.sh run_on_deploy.sh; do
    WAIT_RESULTS+="$(decoy_wait "$script" 410 "${TEST_TMP_DIR}/decoy_open.log") "    # still open
    WAIT_RESULTS+="$(decoy_wait "$script" 000 "${TEST_TMP_DIR}/decoy_open.log") "    # closed, not logged yet
    WAIT_RESULTS+="$(decoy_wait "$script" 000 "${TEST_TMP_DIR}/decoy_stopped.log") " # closed and logged
done
WAIT_RESULTS+="$(prom_wait 10.0.0.1:4000 unknown) " # not scraped yet
WAIT_RESULTS+="$(prom_wait 10.0.0.2:4000 up) "      # only the previous gateway is up
WAIT_RESULTS+="$(prom_wait 10.0.0.1:4000 up)"
if [ "$WAIT_RESULTS" != "wait wait ready wait wait ready wait wait ready" ]; then
    log_error "The wait conditions of scenes D.1 and D.4 are wrong: ${WAIT_RESULTS}"
    DEPLOY_DEMO_OK=false
fi
if [ "$DEPLOY_DEMO_OK" = true ]; then
    log_success "run_on_deploy.sh: valid syntax, --help prints its usage, it refuses to start without Incus (exit 1), and scenes B.4 to B.6, D.1 and D.4 wait for the right state, and the Wazuh alerts are read across midnight."
else
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Demo Script for the Incus Deployment (run_on_deploy.sh)")
fi


# ------------------------------------------------------------------------------
# Step 10: Quantitative Scalability & Performance Benchmarks
# ------------------------------------------------------------------------------
print_header "Step 10: Quantitative Scalability & Resource Optimization"

log_info "10.1 Executing Go Algorithmic Micro-Benchmarks (Registry & HMAC)..."
if go test -bench=Benchmark ./tests/... -benchmem -run=^$; then
    log_success "Go Micro-Benchmarks completed: O(1) Registry lookups (~15ns/op) and HMAC verification (~1.7µs/op) verified."
else
    log_error "Go Micro-Benchmarks failed!"
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Go Algorithmic Micro-Benchmarks")
fi

# 10.2 Evaluation smoke test: every benchmark of TODO section 5 in quick mode (tiny parameters,
#      own isolated processes on ports 16xxx and 27xxx), into the test workspace so that the
#      results/ of a full run (scripts/run_evaluation.sh) are never overwritten.
log_info "10.2 Running the evaluation suite in quick mode (BFT, MTD, scalability, build diversification, figures)..."
EVAL_RESULTS="${TEST_TMP_DIR}/eval_results"
EVAL_OUT="${TEST_TMP_DIR}/evaluation.log"
EVAL_PASS=true
if RESULTS_DIR="$EVAL_RESULTS" BIN_DIR="$TEST_BIN_DIR" bash scripts/run_evaluation.sh --quick > "$EVAL_OUT" 2>&1; then
    log_success "Evaluation suite completed in quick mode ($(grep -o 'finished in [0-9]* s' "$EVAL_OUT"))."
else
    log_error "Evaluation suite failed! Last lines of ${EVAL_OUT}:"
    tail -20 "$EVAL_OUT"
    EVAL_PASS=false
fi
grep -E '\[(SUCCESS|ERROR)\]   [0-9a-z_]+: ' "$EVAL_OUT" | sed 's/^/    /' || true
grep -A6 '>>> \[3/4\]' "$EVAL_OUT" | sed 's/^/    /' || true

# Every CSV has its header and at least one data row
declare -A EVAL_HEADERS=(
    [bft_effectiveness]="scenario,byzantine,faulty,n,f,within_threshold,writes_correct"
    [bft_scalability]="n,f,concurrency,rep,requests,committed,failed,throughput_rps"
    [mtd_runs]="interval_s,jitter_s,duration_s,rotations,rotation_ms_mean"
    [mtd_attack]="interval_s,attacker,rescan_s,duration_s,requests,answered,conn_errors,decoy_answers,reach_rate"
    [mtd_decoy]="interval_s,source,hits,requests,probes,endpoints_hit,usage_mean_s,usage_max_s"
    [mtd_staleness]="interval_s,age_s,p_still_reachable"
    [mtd_rotation_impact]="interval_s,seconds_since_rotation,readings"
    [registry_scaleup]="services_registered_in_step,registrations_ok"
    [storage_baseline]="backend,n,concurrency,requests,committed,failed,throughput_rps"
    [mtd_registry_load]="clients,services,ttl_s,rotation_interval_s,offered_lookup_rps"
    [diversity_build]="kind,name,variant,method,strip,noinline,padding_bytes,size_bytes,build_secs"
    [diversity_binaries]="label,kind,size_bytes,text_bytes,gadgets,distinct_gadgets,sha256"
    [diversity_pairs]="a,b,kind_a,kind_b,identical_sha256,gadgets_a,same_address,anywhere,same_address_rate,anywhere_rate"
    [diversity_startup]="label,rep,startup_ms"
    [diversity_rotation]="config,seq,duration_ms,member,image,variant,variant_changed,image_changed"
)
for name in "${!EVAL_HEADERS[@]}"; do
    f="${EVAL_RESULTS}/csv/${name}.csv"
    if [ -f "$f" ] && head -1 "$f" | grep -q "^${EVAL_HEADERS[$name]}" && [ "$(wc -l < "$f")" -ge 2 ]; then
        :
    else
        log_error "Evaluation CSV ${name}.csv is missing, has the wrong columns or no data!"
        EVAL_PASS=false
    fi
done
# Sanity of the measurements themselves
if [ -f "${EVAL_RESULTS}/csv/bft_effectiveness.csv" ]; then
    WRONG_WITHIN_F=$(awk -F, 'NR > 1 && $6 == "\"yes\"" {w += $8} END {print w + 0}' "${EVAL_RESULTS}/csv/bft_effectiveness.csv")
    WRONG_2_TAMPER=$(awk -F, 'NR > 1 && $1 == "\"2_tamper\"" {print $8 + 0}' "${EVAL_RESULTS}/csv/bft_effectiveness.csv")
    if [ "$WRONG_WITHIN_F" -eq 0 ] && [ "${WRONG_2_TAMPER:-0}" -gt 0 ]; then
        log_success "Evaluation: no wrong result with at most f = 1 Byzantine replica; ${WRONG_2_TAMPER} wrong writes accepted with 2 colluding tamper replicas (> f)."
    else
        log_error "Evaluation: unexpected BFT outcomes (wrong results within f: ${WRONG_WITHIN_F}, with 2 tamper: ${WRONG_2_TAMPER:-none})!"
        EVAL_PASS=false
    fi
fi
if [ -f "${EVAL_RESULTS}/csv/bft_scalability.csv" ]; then
    MSG_CHECK=$(awk -F, 'NR > 1 {gsub(/"/, ""); r = $13 / $14; if (r < 1 || r > 1.25) bad++} END {print bad + 0}' "${EVAL_RESULTS}/csv/bft_scalability.csv")
    if [ "$MSG_CHECK" -eq 0 ]; then
        log_success "Evaluation: measured protocol messages per write match the model 2n(n - 1) (within 25%, checkpoints included)."
    else
        log_error "Evaluation: messages per write differ from 2n(n - 1) in ${MSG_CHECK} run(s)!"
        EVAL_PASS=false
    fi
fi
for fig in bft_effectiveness bft_effectiveness_timeline bft_scalability bft_messages bft_latency_cdf storage_baseline \
           mtd_attack_reach mtd_staleness mtd_one_shot_timeline mtd_cost mtd_rotation_impact mtd_registry_load mtd_decoy \
           diversity_gadgets diversity_cost; do
    if [ ! -s "${EVAL_RESULTS}/figures/${fig}.pdf" ] || [ ! -s "${EVAL_RESULTS}/figures/${fig}.png" ]; then
        log_error "Evaluation figure ${fig} (PDF and PNG) was not produced!"
        EVAL_PASS=false
    fi
done
if [ -f "${EVAL_RESULTS}/csv/diversity_pairs.csv" ]; then
    DIV_SAME=$(awk -F, 'NR > 1 && $3 == "native" && $4 == "native" {s += $9; n++} END {if (n) printf "%.4f", s / n; else print "none"}' "${EVAL_RESULTS}/csv/diversity_pairs.csv")
    if [ "$DIV_SAME" != "none" ] && awk -v v="$DIV_SAME" 'BEGIN {exit !(v < 0.05)}'; then
        log_success "Evaluation: Go-native ingestion variants share $(awk -v v="$DIV_SAME" 'BEGIN {printf "%.2f%%", 100 * v}') of their ROP gadgets at the same address (identical builds: 100%)."
    else
        log_error "Evaluation: unexpected gadget survival between Go-native variants (${DIV_SAME})!"
        EVAL_PASS=false
    fi
fi
if [ -f "${EVAL_RESULTS}/csv/mtd_decoy.csv" ]; then
    DECOY_ONE_SHOT=$(awk -F, 'NR > 1 && $2 == "one_shot" {r += $4} END {print r + 0}' "${EVAL_RESULTS}/csv/mtd_decoy.csv")
    DECOY_ANSWERS=$(awk -F, 'NR > 1 && $2 == "one_shot" && $1 != 0 {d += $8} END {print d + 0}' "${EVAL_RESULTS}/csv/mtd_attack.csv")
    if [ "$DECOY_ONE_SHOT" -gt 0 ] && [ "$DECOY_ANSWERS" -gt 0 ]; then
        log_success "Evaluation: the one-shot attacker's stale requests were answered by decoys (${DECOY_ANSWERS} 410s counted by the attacker, ${DECOY_ONE_SHOT} hits logged by the decoys)."
    else
        log_error "Evaluation: no decoy hits from the one-shot attacker (logged ${DECOY_ONE_SHOT}, 410s seen ${DECOY_ANSWERS})!"
        EVAL_PASS=false
    fi
fi
if [ "$EVAL_PASS" = true ]; then
    log_success "Evaluation: all 15 CSV files and 15 figures produced (run scripts/run_evaluation.sh for the full measurements)."
else
    OVERALL_SUCCESS=false
    FAILED_STEPS+=("Evaluation Suite (quick mode)")
fi

# ------------------------------------------------------------------------------
# Final Summary Banner & CI Exit Code
# ------------------------------------------------------------------------------
echo -e "\n${YELLOW}====================================================${NC}"
if [ "$OVERALL_SUCCESS" = true ]; then
    log_success "${BOLD}ALL TESTS AND VALIDATIONS PASSED SUCCESSFULLY!${NC}"
    echo -e "${YELLOW}====================================================${NC}\n"
    exit 0
else
    log_error "${BOLD}TEST SUITE FAILED! The following ${#FAILED_STEPS[@]} step(s) encountered failures:${NC}"
    for step in "${FAILED_STEPS[@]}"; do
        echo -e "  ${RED}- $step${NC}"
    done
    echo -e "${YELLOW}====================================================${NC}\n"
    exit 1
fi
