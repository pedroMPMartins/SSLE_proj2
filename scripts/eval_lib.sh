#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: shared helpers of the evaluation scripts (TODO section 5)
# Sourced by run_bft_benchmark.sh, run_mtd_benchmark.sh, run_scalability_benchmark.sh and
# run_diversity_benchmark.sh.
#
# Every experiment runs as local processes on 127.0.0.1 in an isolated workspace, on its own
# ports (never the dev ports 5050, 5001-5003, 5011-5014, 7070 nor the test_runner.sh ports):
#   16050       evaluation registry          16051       registry of the registry-load sweep
#   16070       MTD controller               16101-16110 BFT replicas r1..r10
#   16200       single-node storage          27000-27999 moving ingestion gateway
#   16300       ingestion startup timing (run_diversity_benchmark.sh)
#
# Environment (all optional):
#   RESULTS_DIR   output directory (default <repo>/results): csv/, csv/raw/, figures/
#   BIN_DIR       directory with prebuilt binaries (default: built into the workspace)
#   QUICK=1       tiny parameters, for the smoke test in test_runner.sh
#   BFT_STORAGE   tmpfs (default) or disk: where the storage databases live
#
# Storage medium: by default the databases of the replicas (and of the single-node baseline)
# are on tmpfs (/dev/shm). On one host the replicas share one disk, and their synchronous
# SQLite commits made throughput fall from ~110 to ~27 writes/s within minutes on the
# development laptop, so disk-backed numbers measure that disk rather than the protocol.
# run_bft_benchmark.sh adds one disk-backed point (BFT_STORAGE=disk) to show the cost of
# durable commits separately.
# ==============================================================================

EVAL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RESULTS_DIR="${RESULTS_DIR:-${EVAL_ROOT}/results}"
CSV_DIR="${RESULTS_DIR}/csv"
RAW_DIR="${CSV_DIR}/raw"
FIG_DIR="${RESULTS_DIR}/figures"
QUICK="${QUICK:-0}"

EVAL_REGISTRY_PORT=16050
EVAL_LOAD_REGISTRY_PORT=16051
EVAL_MTD_PORT=16070
EVAL_REPLICA_BASE_PORT=16100 # replica ri listens on 16100 + i
EVAL_SINGLE_STORAGE_PORT=16200
EVAL_STARTUP_PORT=16300
EVAL_MTD_PORT_MIN=27000
EVAL_MTD_PORT_MAX=27999
EVAL_HMAC_SECRET="ssle-eval-sensor-key-321"
EVAL_MTD_TOKEN="ssle-eval-mtd-token-654"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
NC='\033[0m'

log_info() { echo -e "${BLUE}[INFO]${NC} $1"; }
log_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
log_warning() { echo -e "${YELLOW}[WARNING]${NC} $1"; }
log_error() { echo -e "${RED}[ERROR]${NC} $1"; }
print_header() {
    echo -e "\n${YELLOW}====================================================${NC}"
    echo -e "${YELLOW}${BOLD}  $1${NC}"
    echo -e "${YELLOW}====================================================${NC}\n"
}

EVAL_PIDS=()
EVAL_WORK=""
EVAL_DB_ROOT=""
BFT_STORAGE="${BFT_STORAGE:-tmpfs}"

eval_ports() {
    local p
    echo "$EVAL_REGISTRY_PORT $EVAL_LOAD_REGISTRY_PORT $EVAL_MTD_PORT $EVAL_SINGLE_STORAGE_PORT $EVAL_STARTUP_PORT"
    for p in $(seq 1 10); do
        echo "$((EVAL_REPLICA_BASE_PORT + p))"
    done
}

eval_purge_ports() {
    command -v fuser &>/dev/null || return 0
    local p
    for p in $(eval_ports); do
        fuser -k -s "${p}/tcp" 2>/dev/null || true
    done
}

eval_cleanup() {
    local code=$?
    local pid
    for pid in "${EVAL_PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    sleep 0.5
    for pid in "${EVAL_PIDS[@]}"; do
        kill -9 "$pid" 2>/dev/null || true
    done
    eval_purge_ports
    [ -n "$EVAL_WORK" ] && [ -d "$EVAL_WORK" ] && rm -rf "$EVAL_WORK"
    [ -n "$EVAL_DB_ROOT" ] && [ -d "$EVAL_DB_ROOT" ] && rm -rf "$EVAL_DB_ROOT"
    exit "$code"
}

# eval_init <name>: workspace, output directories, binaries and the cleanup trap
eval_init() {
    local name="$1"
    EVAL_WORK=$(mktemp -d "/tmp/ssle_eval_${name}_XXXXXX")
    trap eval_cleanup EXIT INT TERM
    if [ -d /dev/shm ] && [ -w /dev/shm ]; then
        EVAL_DB_ROOT=$(mktemp -d "/dev/shm/ssle_eval_${name}_XXXXXX")
    else
        log_warning "/dev/shm is not available: databases stay on disk"
        EVAL_DB_ROOT=""
    fi
    mkdir -p "$CSV_DIR" "$RAW_DIR" "$FIG_DIR"
    eval_purge_ports
    if [ -z "${BIN_DIR:-}" ]; then
        BIN_DIR="${EVAL_WORK}/bin"
        mkdir -p "$BIN_DIR"
        log_info "Building the binaries into ${BIN_DIR}..."
        local cmd
        for cmd in registry storage ingestion mtd_controller mtd_decoy attacker bft_keygen bft_bench mtd_bench diversity_bench; do
            (cd "$EVAL_ROOT" && go build -o "${BIN_DIR}/${cmd}" "./cmd/${cmd}") || {
                log_error "Failed to build cmd/${cmd}"
                exit 1
            }
        done
    fi
    log_info "Workspace: ${EVAL_WORK}; results: ${RESULTS_DIR}; quick mode: ${QUICK}; databases: ${BFT_STORAGE}"
}

# db_dir <name>: directory for a set of databases on the current medium (BFT_STORAGE)
db_dir() {
    local d
    if [ "$BFT_STORAGE" = "tmpfs" ] && [ -n "$EVAL_DB_ROOT" ]; then
        d="${EVAL_DB_ROOT}/$1"
    else
        d="${EVAL_WORK}/db_$1"
    fi
    mkdir -p "$d"
    echo "$d"
}

# wait_http <url> [tries]: waits until GET url answers 200 (0.25 s between tries)
wait_http() {
    local url="$1" tries="${2:-40}"
    for _ in $(seq 1 "$tries"); do
        [ "$(curl -s -o /dev/null -m 1 -w '%{http_code}' "$url")" = "200" ] && return 0
        sleep 0.25
    done
    return 1
}

# start_registry <port> <log> [VAR=value...]: an isolated registry; extra env enables hardening
start_registry() {
    local port="$1" logf="$2"
    shift 2
    env PORT="$port" ACCESS_LOG_PATH="${EVAL_WORK}/registry_${port}_access.log" "$@" \
        "${BIN_DIR}/registry" > "$logf" 2>&1 &
    EVAL_PIDS+=($!)
    LAST_PID=$!
    wait_http "http://127.0.0.1:${port}/health" || {
        log_error "Registry on port ${port} did not start (see ${logf})"
        return 1
    }
}

# ------------------------------------------------------------------------------
# BFT cluster
# ------------------------------------------------------------------------------
BFT_PIDS=()
BFT_KEYS=""
BFT_N=0

replica_url() { echo "http://127.0.0.1:$((EVAL_REPLICA_BASE_PORT + $1))"; }

# start_bft_cluster <n> [byzantine modes, one word per replica, "-" for honest]
# Fresh keys and databases; client endpoints without per-IP rate limiting (the benchmark
# client is a single IP). Waits until every replica answers /health.
start_bft_cluster() {
    local n="$1"
    shift
    local modes=("$@")
    local dir="${EVAL_WORK}/bft_n${n}_$(date +%s%N)"
    mkdir -p "$dir"
    local dbs
    dbs=$(db_dir "bft_n${n}_$(date +%s%N)")
    local urls="" i
    for i in $(seq 1 "$n"); do
        urls+="${urls:+,}$(replica_url "$i")"
    done
    "${BIN_DIR}/bft_keygen" -urls "$urls" -clients ingestion -out "${dir}/keys" > /dev/null || return 1
    BFT_KEYS="${dir}/keys"
    BFT_N="$n"
    BFT_PIDS=()
    for i in $(seq 1 "$n"); do
        local mode="${modes[$((i - 1))]:--}"
        [ "$mode" = "-" ] && mode=""
        PORT="$((EVAL_REPLICA_BASE_PORT + i))" \
        SERVICE_URL="$(replica_url "$i")" \
        REGISTRY_URL="http://127.0.0.1:${EVAL_REGISTRY_PORT}/register" \
        DB_PATH="${dbs}/replica_r${i}.db" \
        BFT_CONFIG="${BFT_KEYS}/bft_config.json" \
        BFT_REPLICA_ID="r${i}" \
        BFT_PRIVATE_KEY="${BFT_KEYS}/r${i}.key" \
        BFT_BYZANTINE_MODE="$mode" \
        LOGICAL_ENV="local:eval-storage-r${i}" \
        ACCESS_LOG_PATH="${dir}/storage_access.log" \
        ENABLE_RATE_LIMIT="false" \
        "${BIN_DIR}/storage" > "${dir}/storage_r${i}.log" 2>&1 &
        BFT_PIDS+=($!)
        EVAL_PIDS+=($!)
    done
    for i in $(seq 1 "$n"); do
        wait_http "$(replica_url "$i")/health" || {
            log_error "Replica r${i} did not start (see ${dir}/storage_r${i}.log)"
            return 1
        }
    done
}

stop_bft_cluster() {
    local pid
    for pid in "${BFT_PIDS[@]}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${BFT_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    BFT_PIDS=()
}

# bft_bench [flags...]: runs cmd/bft_bench against the current cluster, prints its JSON summary
bft_bench() {
    "${BIN_DIR}/bft_bench" -config "${BFT_KEYS}/bft_config.json" -client-id ingestion "$@" 2>> "${EVAL_WORK}/bft_bench.log"
}
