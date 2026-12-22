#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: end-to-end demonstration (local processes on 127.0.0.1)
#
# Starts the whole system (service registry, 4 BFT storage replicas, the MTD controller with
# its moving ingestion gateway, analytics, the temperature sensor and the exporters) and runs
# every scenario end to end:
#
#   Part A  BFT replicated storage (n = 4, f = 1): forged consensus messages, a crashed
#           backup, an equivocating primary, a tampering replica, and the f + 1 limit.
#   Part B  MTD on the ingestion gateway: registry hardening, rotation under live traffic,
#           attacker reconnaissance, a stale attack answered by a decoy, reactive triggers,
#           build diversification, and the rotation audit log.
#   Part C  The Project 1 defenses on the moving gateway.
#   Part D  Monitoring: Prometheus metrics, the Wazuh alerts raised by this run's logs
#           (offline emulator of the project's decoders and rules), FCAPS correlation, and
#           the decoy lifetime.
#
# Output conventions (also printed at the start):
#   # ...     explanation printed by this script
#   $ ...     the exact command the script runs next (evaluated as shown)
#   | ...     that command's output, unmodified; long outputs are cut, and the cut is
#             marked with a '#' line naming the file that holds the full output
#   CHECK     the script's verdict, computed from the output above
#
# Usage: ./run.sh [--auto] [--keep-alive]
#
# Environment:
#   DEMO_PAUSE_SECS     pause after each scene's explanation (default 2; 0 for none)
#   MTD_DIVERSIFY       false to run the same ingestion binary on every pool member
#   MTD_INTERVAL_SECS   proactive rotation period (default 60)
#   MTD_JITTER_SECS     jitter of the proactive period (default 20)
#   MTD_DECOY_SECS      lifetime of the decoy on a retired endpoint (default 120)
#
# The settings that differ from the deployment are shorter timings, so the video stays short:
# MTD overlap 6 s, drain 3 s, reactive cooldown 5 s, sensor endpoint cache 4 s, BFT checkpoint
# every 5 requests, view-change timeout 1 s. The full Incus deployment is deploy.sh.
# ==============================================================================
set -uo pipefail
cd "$(dirname "$0")"

# ------------------------------------------------------------------------------
# Terminal colors
# ------------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[0;33m'
MAGENTA='\033[0;35m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

# ------------------------------------------------------------------------------
# Configuration and ports
# ------------------------------------------------------------------------------
PORT_REGISTRY="5050"
PORT_MTD_CONTROLLER="7070"
# The ingestion gateway has no fixed port: the MTD controller moves it within this range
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
REPLICA_URLS=()
for p in "${REPLICA_PORTS[@]}"; do
    REPLICA_URLS+=("http://127.0.0.1:${p}")
done
REPLICA_URL_LIST=$(IFS=,; echo "${REPLICA_URLS[*]}")
ANALYTICS_URL="http://127.0.0.1:${PORT_ANALYTICS}"
TEMPERATURE_URL="http://127.0.0.1:${PORT_TEMPERATURE}"
HEALTH_EXP_URL="http://127.0.0.1:${PORT_HEALTH_EXP}"
DIAG_EXP_URL="http://127.0.0.1:${PORT_DIAG_EXP}"

DEMO_DIR="/tmp/ssle_live_demo"
OUT_DIR="${DEMO_DIR}/outputs"
ACCESS_LOG_PATH="${DEMO_DIR}/ingestion_access.log"
REGISTRY_ACCESS_LOG_PATH="${DEMO_DIR}/registry_access.log"
STORAGE_ACCESS_LOG_PATH="${DEMO_DIR}/storage_access.log"
ANALYTICS_ACCESS_LOG_PATH="${DEMO_DIR}/analytics_access.log"
BFT_EVENT_LOG_PATH="${DEMO_DIR}/bft_events.log"
MTD_EVENT_LOG_PATH="${DEMO_DIR}/mtd_events.log"
DECOY_LOG_PATH="${DEMO_DIR}/mtd_decoy.log"
BFT_KEY_DIR="${DEMO_DIR}/bft_keys"
MTD_DIR="${DEMO_DIR}/mtd"

HMAC_SECRET="ssle-demo-shared-secret-key-32b"
ADMIN_TOKEN="ssle-admin-secret-token-2026"
MTD_TRIGGER_TOKEN="ssle-demo-mtd-trigger-token"
BLOCKED_DEVICE="malicious-bot-99"

# Demo timings (see the header)
MTD_OVERLAP="6"
MTD_DRAIN="3"
MTD_COOLDOWN="5"
MTD_DECOY="${MTD_DECOY_SECS:-120}"
PAUSE="${DEMO_PAUSE_SECS:-2}"

# The commands shown below read these two secrets from the environment, as the services do
export HMAC_SECRET_KEY="$HMAC_SECRET"
export MTD_TOKEN="$MTD_TRIGGER_TOKEN"

TRACKED_PIDS=()
REPLICA_PIDS=()

# ------------------------------------------------------------------------------
# Output helpers
# ------------------------------------------------------------------------------
CMD_NO=0
OUT=""
RC=0
CHECK_PASS=0
CHECK_FAIL=0
CHECK_RESULTS=()   # "PASS|part|description" or "FAIL|part|description"
CURRENT_PART=""

part() {
    CURRENT_PART="$1"
    echo ""
    echo -e "${BLUE}${BOLD}==========================================================================================${NC}"
    echo -e "${BLUE}${BOLD} PART $1  $2${NC}"
    echo -e "${BLUE}${BOLD}==========================================================================================${NC}"
}

scene() {
    echo ""
    echo -e "${MAGENTA}${BOLD}--- $1  $2 ---${NC}"
}

# say <text>: an explanation printed by this script (not the output of any process)
say() {
    echo -e "  ${YELLOW}# $*${NC}"
}

pause() {
    if [ "$PAUSE" != "0" ]; then
        sleep "$PAUSE"
    fi
}

# print_output <file> <max lines>: a command's output, every line behind the '|' gutter
print_output() {
    local file="$1" max="$2" total line
    if [ ! -s "$file" ]; then
        echo -e "  ${DIM}|${NC} ${DIM}(no output)${NC}"
        return
    fi
    total=$(wc -l < "$file")
    [ -n "$(tail -c 1 "$file")" ] && total=$((total + 1))
    head -n "$max" "$file" | while IFS= read -r line || [ -n "$line" ]; do
        printf '  %b|%b %s\n' "$DIM" "$NC" "$line"
    done
    if [ "$total" -gt "$max" ]; then
        say "... $((total - max)) more lines not shown (full output: ${file})"
    fi
}

# show_command <command>: prints a command exactly as it will be evaluated (no escape processing)
show_command() {
    printf '  %b$%b %b%s%b\n' "${GREEN}${BOLD}" "$NC" "$BOLD" "$1" "$NC"
}

# run_cmd <command> [max lines]: shows the command, runs it exactly as shown, shows its output.
# The output is kept in $OUT (a file) and the exit code in $RC for the checks that follow.
run_cmd() {
    local cmd="$1" max="${2:-30}"
    CMD_NO=$((CMD_NO + 1))
    OUT="${OUT_DIR}/$(printf '%03d' "$CMD_NO").txt"
    show_command "$cmd"
    RC=0
    eval "$cmd" > "$OUT" 2>&1 < /dev/null || RC=$?
    print_output "$OUT" "$max"
}

# run_bg <command> <log file>: shows and starts a command in the background (output to the
# log file); the PID is left in $BG_PID
BG_PID=""
run_bg() {
    local cmd="$1" log="$2"
    show_command "${cmd} >> ${log} 2>&1 &"
    eval "exec ${cmd}" >> "$log" 2>&1 < /dev/null &
    BG_PID=$!
    TRACKED_PIDS+=("$BG_PID")
    say "started in the background as PID ${BG_PID}"
}

# check <description> <test command...>: the script's verdict on what was just shown
check() {
    local desc="$1"
    shift
    if "$@"; then
        echo -e "  ${GREEN}${BOLD}CHECK PASS${NC} ${desc}"
        CHECK_PASS=$((CHECK_PASS + 1))
        CHECK_RESULTS+=("PASS|${CURRENT_PART}|${desc}")
    else
        echo -e "  ${RED}${BOLD}CHECK FAIL${NC} ${desc}"
        CHECK_FAIL=$((CHECK_FAIL + 1))
        CHECK_RESULTS+=("FAIL|${CURRENT_PART}|${desc}")
    fi
}

# out_has <extended regex>: the last command's output contains a matching line
out_has() {
    grep -Eq -- "$1" "$OUT"
}

# out_json <jq filter>: evaluates a jq test on the JSON body of the last "HTTP <code> <body>" line
out_json() {
    sed -n 's/^HTTP [0-9]* //p' "$OUT" | tail -n 1 | jq -e "$@" > /dev/null 2>&1
}

# out_count <extended regex>: number of matching lines in the last command's output
out_count() {
    grep -Ec -- "$1" "$OUT" || true
}

# wait_until <seconds> <command...>: polls a command every 0.5 s
wait_until() {
    local tries=$(($1 * 2))
    shift
    for ((k = 0; k < tries; k++)); do
        if "$@"; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# ------------------------------------------------------------------------------
# Silent helpers used by the checks (never shown as evidence on their own)
# ------------------------------------------------------------------------------
replica_health() {
    curl -s -m 2 "${REPLICA_URLS[$1]}/health" | jq -r ".$2 // empty" 2>/dev/null
}

replica_metric() {
    curl -s -m 2 "${REPLICA_URLS[$1]}/metrics" | grep "^$2{" | awk '{s += $NF} END {print s + 0}'
}

# current_primary: the primary named by the first replica that answers
current_primary() {
    local i p
    for i in 0 1 2 3; do
        p=$(replica_health "$i" primary)
        if [ -n "$p" ]; then
            echo "$p"
            return
        fi
    done
}

replicas_consistent() {
    local first="" idx st
    for idx in "$@"; do
        # A replica in a view change still reports its old view and state: not consistent
        st=$(curl -s -m 2 "${REPLICA_URLS[$idx]}/bft/status" | jq -r 'select(.in_view_change != true) | "\(.last_executed):\(.view):\(.state_digest)"' 2>/dev/null)
        if [ -z "$st" ] || [ "${st%%:*}" = "0" ]; then
            return 1
        fi
        if [ -z "$first" ]; then
            first="$st"
        elif [ "$st" != "$first" ]; then
            return 1
        fi
    done
}

replica_up() {
    curl -s -f -m 1 "${REPLICA_URLS[$1]}/health" 2>/dev/null | grep -q '"UP"'
}

mtd_status_field() {
    curl -s -m 3 -H "Authorization: Bearer ${MTD_TRIGGER_TOKEN}" "${MTD_CONTROLLER_URL}/status" | jq -r "$1 // empty" 2>/dev/null
}

sensor_field() {
    curl -s -m 2 "${TEMPERATURE_URL}/status" | jq -r ".$1 // 0" 2>/dev/null
}

http_code() {
    curl -s -o /dev/null -m 2 -w "%{http_code}" "$1/health"
}

# The shown commands for the replica set and the gateway
SHOW_REPLICAS="for p in ${REPLICA_PORTS[*]}; do curl -s -m 2 http://127.0.0.1:\$p/bft/status | jq -c '{replica_id, view, last_executed, stable_seq, state_digest: .state_digest[0:16]}' || echo \"127.0.0.1:\$p no answer\"; done"
SHOW_ACTIVE="curl -s -H \"Authorization: Bearer \$MTD_TOKEN\" ${MTD_CONTROLLER_URL}/status | jq -c '.active | {url, member, variant, service_id}'"
SHOW_SENSOR="curl -s ${TEMPERATURE_URL}/status | jq -c '{ingest_url, readings_sent, readings_accepted, readings_lost, retries}'"
ROTATE="curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" ${MTD_CONTROLLER_URL}/rotate | jq -c '.rotation | {trigger, old: .old.url, new: .new.url, new_member: .new.member, new_variant: .new.variant, duration_ms}'"

# ingest_cmd <args>: the shown command for one signed reading through the moving gateway
ingest_cmd() {
    echo "python3 scripts/demo_client.py ingest --registry ${REGISTRY_URL} $*"
}

# ------------------------------------------------------------------------------
# CLI arguments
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
            sed -n '2,38p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Unknown option: $arg (see ./run.sh --help)"
            exit 2
            ;;
    esac
done

# ------------------------------------------------------------------------------
# Cleanup
# ------------------------------------------------------------------------------
cleanup() {
    local exit_code=$?
    echo ""
    echo -e "${DIM}Stopping every process started by this demo...${NC}"
    for pid in "${TRACKED_PIDS[@]}"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    sleep 1
    for p in "$PORT_REGISTRY" "$PORT_MTD_CONTROLLER" "${REPLICA_PORTS[@]}" "$PORT_ANALYTICS" \
             "$PORT_TEMPERATURE" "$PORT_HEALTH_EXP" "$PORT_DIAG_EXP"; do
        if command -v fuser &>/dev/null; then
            fuser -k -s "${p}/tcp" 2>/dev/null || true
        fi
    done
    echo -e "${DIM}Stopped. Logs and command outputs are kept in ${DEMO_DIR}.${NC}"
    exit "$exit_code"
}
trap cleanup EXIT INT TERM

# ------------------------------------------------------------------------------
# Banner and reading guide
# ------------------------------------------------------------------------------
clear 2>/dev/null || true
echo -e "${CYAN}${BOLD}"
cat << "EOF"
==========================================================================================
  SSLE Project 2 - Attack Tolerance: BFT replicated storage + Moving Target Defense
==========================================================================================
EOF
echo -e "${NC}"
echo -e "  How to read this demo:"
echo -e "    ${YELLOW}# text${NC}          an explanation printed by this script"
echo -e "    ${GREEN}${BOLD}\$${NC} ${BOLD}command${NC}       the exact command the script runs next"
echo -e "    ${DIM}|${NC} output        that command's output, unmodified"
echo -e "    ${GREEN}${BOLD}CHECK PASS${NC}/${RED}${BOLD}FAIL${NC}   the script's verdict, computed from the output above it"
echo -e "  Every process runs locally on 127.0.0.1; logs and outputs go to ${DEMO_DIR}."

# ------------------------------------------------------------------------------
# Pre-flight: tools, binaries, clean workspace
# ------------------------------------------------------------------------------
for tool in go curl jq python3; do
    if ! command -v "$tool" &>/dev/null; then
        echo -e "${RED}Required tool '$tool' is missing from PATH.${NC}"
        exit 1
    fi
done

mkdir -p "$DEMO_DIR"
rm -rf "${DEMO_DIR}"/*.log "${DEMO_DIR}"/*.out "${DEMO_DIR}"/replica_r*.db "$BFT_KEY_DIR" "$MTD_DIR" "$OUT_DIR" 2>/dev/null || true
mkdir -p "$MTD_DIR" "$OUT_DIR"

for p in "$PORT_REGISTRY" "$PORT_MTD_CONTROLLER" "${REPLICA_PORTS[@]}" "$PORT_ANALYTICS" \
         "$PORT_TEMPERATURE" "$PORT_HEALTH_EXP" "$PORT_DIAG_EXP"; do
    if command -v fuser &>/dev/null; then
        fuser -k -s "${p}/tcp" 2>/dev/null || true
    fi
done

NEEDED_BINS="registry storage ingestion analytics temperature attacker health_exporter diagnostics_exporter bft_keygen mtd_controller mtd_decoy diversity_bench"
for b in $NEEDED_BINS; do
    if [ ! -f "./bin/$b" ]; then
        echo -e "${DIM}Compiling the Go binaries (./build_binaries.sh)...${NC}"
        if ! ./build_binaries.sh > "${DEMO_DIR}/build.log" 2>&1; then
            mkdir -p ./bin
            for s in $NEEDED_BINS; do
                go build -o "./bin/$s" "./cmd/$s" || exit 1
            done
        fi
        break
    fi
done

# Build diversification (docs/design_mtd.md section 13): one ingestion variant per pool member
MTD_VARIANT_DIR=""
if [ "${MTD_DIVERSIFY:-true}" = true ]; then
    if [ ! -f ./bin/ingestion_variants/ingestion-p1 ] || [ ! -f ./bin/ingestion_variants/ingestion-p2 ] || [ ! -f ./bin/ingestion_variants/ingestion-p3 ]; then
        echo -e "${DIM}Building the diversified ingestion variants for the pool members p1, p2, p3...${NC}"
        scripts/build_ingestion_variants.sh -o ./bin/ingestion_variants -m p1,p2,p3 > "${DEMO_DIR}/variants_build.log" 2>&1 || true
    fi
    if [ -f ./bin/ingestion_variants/ingestion-p1 ] && [ -f ./bin/ingestion_variants/ingestion-p2 ] && [ -f ./bin/ingestion_variants/ingestion-p3 ]; then
        MTD_VARIANT_DIR="./bin/ingestion_variants"
    fi
fi

# ------------------------------------------------------------------------------
# Start-up scripts written to the workspace, so that the replica and sensor restarts shown
# later are ordinary, inspectable commands
# ------------------------------------------------------------------------------
cat > "${DEMO_DIR}/start_replica.sh" << EOF
#!/usr/bin/env bash
# start_replica.sh <r1|r2|r3|r4>: starts one BFT storage replica of the demo (written by run.sh).
# BFT_BYZANTINE_MODE (tamper | equivocate | silent | forge) makes it misbehave on purpose.
rid="\$1"
idx="\${rid#r}"
port=\$((5010 + idx))
export PORT="\$port"
export SERVICE_URL="http://127.0.0.1:\$port"
export REGISTRY_URL="${REGISTRY_URL}/register"
export DB_PATH="${DEMO_DIR}/replica_\${rid}.db"
export BFT_CONFIG="${BFT_KEY_DIR}/bft_config.json"
export BFT_REPLICA_ID="\$rid"
export BFT_PRIVATE_KEY="${BFT_KEY_DIR}/\${rid}.key"
export BFT_BYZANTINE_MODE="\${BFT_BYZANTINE_MODE:-}"
export BFT_CHECKPOINT_INTERVAL=5
export BFT_VIEW_CHANGE_TIMEOUT_MS=1000
export BFT_SYNC_INTERVAL_MS=500
export LOGICAL_ENV="local:storage-\${rid}"
export ACCESS_LOG_PATH="${STORAGE_ACCESS_LOG_PATH}"
export BFT_EVENT_LOG="${BFT_EVENT_LOG_PATH}"
export ENABLE_RATE_LIMIT=true
export RATE_LIMIT_RPS=30.0
exec "$(pwd)/bin/storage"
EOF
chmod +x "${DEMO_DIR}/start_replica.sh"

# start_replica_quiet <index> [mode]: start-up without showing the command (initial start)
start_replica_quiet() {
    local rid="r$(($1 + 1))"
    BFT_BYZANTINE_MODE="${2:-}" "${DEMO_DIR}/start_replica.sh" "$rid" >> "${DEMO_DIR}/storage_${rid}.log" 2>&1 < /dev/null &
    REPLICA_PIDS[$1]=$!
    TRACKED_PIDS+=($!)
}

# start_replica_shown <index> [mode]: the same, shown as a command
start_replica_shown() {
    local rid="r$(($1 + 1))" cmd
    if [ -n "${2:-}" ]; then
        cmd="env BFT_BYZANTINE_MODE=$2 ${DEMO_DIR}/start_replica.sh ${rid}"
    else
        cmd="${DEMO_DIR}/start_replica.sh ${rid}"
    fi
    run_bg "$cmd" "${DEMO_DIR}/storage_${rid}.log"
    REPLICA_PIDS[$1]=$BG_PID
}

# stop_replica_shown <index>: crashes a replica (its database is kept)
stop_replica_shown() {
    local pid="${REPLICA_PIDS[$1]}"
    say "Killing replica r$(($1 + 1)) (PID ${pid}):"
    run_cmd "kill -9 ${pid}"
    wait "$pid" 2>/dev/null || true
}

# ==============================================================================
# PART 0: the system
# ==============================================================================
part "0" "The system under test"

scene "0.1" "Start-up"
say "Services: registry, 4 BFT storage replicas (n = 4, f = 1), the MTD controller with the"
say "moving ingestion gateway, analytics, a temperature sensor and 2 Prometheus exporters."
pause

./bin/bft_keygen -urls "$REPLICA_URL_LIST" -clients ingestion -out "$BFT_KEY_DIR" > "${DEMO_DIR}/bft_keygen.log" 2>&1
./bin/mtd_controller -keygen -out "$MTD_DIR" > /dev/null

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

for i in 0 1 2 3; do
    start_replica_quiet "$i"
done
sleep 0.5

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
BLOCKED_DEVICES=${BLOCKED_DEVICE}
ENABLE_SHELLSHOCK_DEFENSE=true
ENABLE_HMAC_VERIFICATION=true
HMAC_SECRET_KEY=${HMAC_SECRET}
MAX_TIMESTAMP_DRIFT_SECS=10
MTD_DRAIN_SECS=${MTD_DRAIN}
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
MTD_OVERLAP_SECS="${MTD_OVERLAP}" \
MTD_DRAIN_SECS="${MTD_DRAIN}" \
MTD_REACTIVE_COOLDOWN_SECS="${MTD_COOLDOWN}" \
MTD_EVENT_LOG="${MTD_EVENT_LOG_PATH}" \
MTD_DECOY_SECS="${MTD_DECOY}" \
MTD_DECOY_BINARY="./bin/mtd_decoy" \
MTD_DECOY_LOG="${DECOY_LOG_PATH}" \
./bin/mtd_controller > "${DEMO_DIR}/mtd_controller.log" 2>&1 &
MTD_PID=$!
TRACKED_PIDS+=($MTD_PID)
sleep 0.5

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

PORT="${PORT_TEMPERATURE}" \
SERVICE_URL="${TEMPERATURE_URL}" \
REGISTRY_URL="${REGISTRY_URL}" \
HMAC_SECRET_KEY="${HMAC_SECRET}" \
SEND_INTERVAL_MS="1000" \
INGEST_CACHE_TTL_SECS="4" \
./bin/temperature > "${DEMO_DIR}/temperature.log" 2>&1 &
TEMP_PID=$!
TRACKED_PIDS+=($TEMP_PID)

PORT="${PORT_HEALTH_EXP}" REGISTRY_URL="${REGISTRY_URL}" HMAC_SECRET_KEY="${HMAC_SECRET}" \
./bin/health_exporter > "${DEMO_DIR}/health_exporter.log" 2>&1 &
HEALTH_EXP_PID=$!
TRACKED_PIDS+=($HEALTH_EXP_PID)

PORT="${PORT_DIAG_EXP}" REGISTRY_URL="${REGISTRY_URL}" HMAC_SECRET_KEY="${HMAC_SECRET}" \
./bin/diagnostics_exporter > "${DEMO_DIR}/diagnostics_exporter.log" 2>&1 &
DIAG_EXP_PID=$!
TRACKED_PIDS+=($DIAG_EXP_PID)

gateway_registered() {
    [ -n "$(mtd_status_field '.active.url')" ]
}
all_up() {
    local u
    for u in "${REGISTRY_URL}/health" "${MTD_CONTROLLER_URL}/health" "${ANALYTICS_URL}/health" "${TEMPERATURE_URL}/health" \
             "${HEALTH_EXP_URL}/metrics" "${DIAG_EXP_URL}/metrics" "${REPLICA_URLS[0]}/health" "${REPLICA_URLS[1]}/health" \
             "${REPLICA_URLS[2]}/health" "${REPLICA_URLS[3]}/health"; do
        curl -s -f -m 1 -o /dev/null "$u" || return 1
    done
}
if ! wait_until 20 gateway_registered || ! wait_until 20 all_up; then
    echo -e "${RED}The system did not start; see the logs in ${DEMO_DIR}.${NC}"
    exit 1
fi
sleep 3 # first sensor readings and registrations

run_cmd "ps -o pid,args -p ${REG_PID},$(IFS=,; echo "${REPLICA_PIDS[*]}"),${MTD_PID},${ANALYTICS_PID},${TEMP_PID},${HEALTH_EXP_PID},${DIAG_EXP_PID} --ppid ${MTD_PID}"
GW_PROC=$(pgrep -a -P "$MTD_PID" | awk '{print $2}' | head -n 1)
say "${GW_PROC} is the ingestion gateway: a child process of the MTD controller (PID ${MTD_PID})."
check "11 processes running, including the controller's ingestion instance" test "$(out_count '^ *[0-9]+ ')" -ge 11

scene "0.2" "Service discovery and the hidden gateway"
say "The registry lists every service with its hierarchical name (FQSN). The moving gateway is"
say "only revealed to signed lookups (HMAC key of the sensors), so an attacker must scan for it."
pause
run_cmd "curl -s ${REGISTRY_URL}/services | jq -r '.[] | [.kind, .url, .name] | @tsv' | column -t"
check "4 storage replicas registered with their FQSN" test "$(out_count 'storage-replica')" -ge 4
check "The ingestion gateway is not in the unsigned listing" test "$(out_count '^ingestion ')" -eq 0
run_cmd "python3 scripts/demo_client.py lookup ${REGISTRY_URL} /services/ingestion --unsigned"
check "Unsigned lookup of the gateway refused (HTTP 403)" out_has '^HTTP 403'
run_cmd "python3 scripts/demo_client.py lookup ${REGISTRY_URL} /services/ingestion"
check "Signed lookup returns the gateway's current endpoint" out_has '^HTTP 200 .*"url": ?"http://127.0.0.1:[0-9]+"'

scene "0.3" "Signed telemetry through the gateway into the BFT storage"
say "The sensor signs every reading (HMAC-SHA256 over timestamp and body). The gateway verifies"
say "it, then writes it to the replicated storage and waits for f + 1 = 2 matching replies."
pause
run_cmd "$SHOW_SENSOR"
check "The sensor is delivering readings" test "$(sensor_field readings_accepted)" -ge 1
run_cmd "$(ingest_cmd --device demo-sensor --temp 21.5)"
check "Signed reading stored (HTTP 200) and confirmed by at least 2 replicas" out_has '^HTTP 200 .*"agreeing_replicas": ?\["r[1-4]", ?"r[1-4]"'
run_cmd "curl -s ${ANALYTICS_URL}/average | jq -c ."
check "Analytics answers from a snapshot that 2f + 1 replicas agree on" out_has '"agreeing_replicas"'

# ==============================================================================
# PART A: BFT replicated storage
# ==============================================================================
part "A" "BFT replicated storage: 4 replicas tolerate f = 1 Byzantine replica"
say "Threat: a storage node crashes, lies about the data, or is impersonated."
say "Why it matters: in Project 1 one SQLite node held every reading (a single point of failure)."
say "Mechanism: 4 replicas order every write with PBFT (pre-prepare, prepare, commit), all messages"
say "signed with Ed25519; clients accept a result only when f + 1 = 2 replicas return the same one."
say "Why it works: any two quorums of 2f + 1 = 3 replicas share at least one honest replica, so one"
say "faulty replica can neither make the others commit different values nor forge a result."

scene "A.1" "Normal operation"
say "All replicas execute the same requests in the same order: same view, same last executed"
say "request, same state digest (a hash of the stored data)."
pause
wait_until 10 replicas_consistent 0 1 2 3 || true
run_cmd "$SHOW_REPLICAS"
check "All 4 replicas report the same last_executed and state digest" replicas_consistent 0 1 2 3

scene "A.2" "Forged consensus messages from outside the replica set"
say "Threat: an attacker who reaches the replicas injects PRE-PREPARE/PREPARE/COMMIT messages"
say "and client writes with forged or missing signatures. Defense: every message is verified."
pause
run_cmd "./bin/attacker -mode bft-forge -target ${REPLICA_URL_LIST} -requests 40 -concurrency 2 -delay 0 2>&1 | grep -E 'Successful|Forbidden|Total Requests'"
check "No forged message or write accepted (0 x 2xx)" out_has 'Successful \(2xx\): *0 '
check "Forgeries rejected with HTTP 403" out_has 'Forbidden/Blocked: *[1-9]'
run_cmd "curl -s ${REPLICA_URLS[0]}/metrics | grep '^bft_rejected_messages_total'"
check "Replica r1 counts the rejected messages" out_has 'bft_rejected_messages_total\{.*\} [1-9]'

scene "A.3" "Crash of a backup replica"
PRIMARY=$(current_primary)
PRIMARY_IDX=$(( ${PRIMARY#r} - 1 ))
BACKUP_IDX=$(( (PRIMARY_IDX + 3) % 4 ))
BACKUP="r$((BACKUP_IDX + 1))"
say "Threat: a replica crashes or is taken down. The primary is ${PRIMARY}; ${BACKUP} is killed now."
say "Defense: a quorum of 2f + 1 = 3 replicas is enough to commit."
pause
stop_replica_shown "$BACKUP_IDX"
for t in 22.1 22.2 22.3; do
    run_cmd "$(ingest_cmd --device demo-sensor --temp $t)"
    check "Reading ${t} committed with ${BACKUP} down" out_has "^HTTP 200 .*\"temperature\": ?${t}"
done
say "${BACKUP} restarts with its old database and catches up by state transfer from a checkpoint."
start_replica_shown "$BACKUP_IDX"
backup_caught_up() {
    replica_up "$BACKUP_IDX" && replicas_consistent 0 1 2 3
}
wait_until 20 backup_caught_up || true
run_cmd "$SHOW_REPLICAS"
check "${BACKUP} caught up: all 4 replicas in the same state again" replicas_consistent 0 1 2 3
run_cmd "curl -s ${REPLICA_URLS[$BACKUP_IDX]}/metrics | grep '^bft_state_transfers_total'"
check "${BACKUP} used state transfer" out_has 'bft_state_transfers_total\{.*\} [1-9]'

scene "A.4" "Primary crash, then an equivocating primary"
PRIMARY=$(current_primary)
PRIMARY_IDX=$(( ${PRIMARY#r} - 1 ))
OLD_VIEW=$(replica_health "$PRIMARY_IDX" view)
EQUIV_IDX=$(( (PRIMARY_IDX + 1) % 4 ))
EQUIV="r$((EQUIV_IDX + 1))"
say "Threat 1: the primary (${PRIMARY}, view ${OLD_VIEW}) crashes, so nothing gets ordered."
say "Threat 2: the next primary in line (${EQUIV}) is compromised and sends conflicting orderings"
say "to different backups. ${EQUIV} is restarted with BFT_BYZANTINE_MODE=equivocate, then ${PRIMARY} is killed."
say "Defense: backups commit only with 2f + 1 matching messages; when a request is not executed"
say "in time they suspect the primary and move to the next view (view change)."
pause
stop_replica_shown "$EQUIV_IDX"
start_replica_shown "$EQUIV_IDX" equivocate
wait_until 10 replica_up "$EQUIV_IDX" || true
run_cmd "grep 'listening' ${DEMO_DIR}/storage_${EQUIV}.log | tail -n 1"
check "${EQUIV} runs in Byzantine mode equivocate" out_has 'Byzantine mode: equivocate'
say "Waiting until ${EQUIV} has caught up with the others (same view and state)..."
wait_until 20 replicas_consistent 0 1 2 3 || true
stop_replica_shown "$PRIMARY_IDX"
say "Writing while the view changes (the first attempts may time out)..."
write_succeeds() {
    python3 scripts/demo_client.py ingest --registry "$REGISTRY_URL" --device demo-sensor --temp 23.0 2>/dev/null | grep -q '^HTTP 200'
}
wait_until 30 write_succeeds || true
run_cmd "$(ingest_cmd --device demo-sensor --temp 23.1)"
check "Writes commit again after the view changes" out_has '^HTTP 200'
run_cmd "grep -h '\\[BYZANTINE\\]' ${DEMO_DIR}/storage_${EQUIV}.log | tail -n 1"
check "${EQUIV} did equivocate as primary (its own log)" out_has 'equivocating'
run_cmd "grep 'type=view_change' ${BFT_EVENT_LOG_PATH} | grep -E 'suspected_primary=(${PRIMARY}|${EQUIV}) ' | tail -n 2"
check "Backups suspected the crashed primary ${PRIMARY}" bash -c "grep -q 'suspected_primary=${PRIMARY} ' ${BFT_EVENT_LOG_PATH}"
check "Backups suspected the equivocating primary ${EQUIV}" bash -c "grep -q 'suspected_primary=${EQUIV} ' ${BFT_EVENT_LOG_PATH}"
HONEST_IDX=$(( (PRIMARY_IDX + 2) % 4 ))
run_cmd "curl -s ${REPLICA_URLS[$HONEST_IDX]}/health | jq -c '{replica_id, view, primary}'"
NEW_PRIMARY=$(replica_health "$HONEST_IDX" primary)
check "An honest replica leads now (${NEW_PRIMARY}; neither ${PRIMARY} nor ${EQUIV})" \
    test -n "$NEW_PRIMARY" -a "$NEW_PRIMARY" != "$PRIMARY" -a "$NEW_PRIMARY" != "$EQUIV"
say "${PRIMARY} restarts and ${EQUIV} is restored to honest code; both rejoin in the new view."
start_replica_shown "$PRIMARY_IDX"
stop_replica_shown "$EQUIV_IDX"
start_replica_shown "$EQUIV_IDX"
wait_until 20 replicas_consistent 0 1 2 3 || true
run_cmd "$SHOW_REPLICAS"
check "All 4 replicas in the same view and state" replicas_consistent 0 1 2 3

scene "A.5" "Tampering replica"
PRIMARY=$(current_primary)
PRIMARY_IDX=$(( ${PRIMARY#r} - 1 ))
TAMPER_IDX=$(( (PRIMARY_IDX + 2) % 4 ))
TAMPER="r$((TAMPER_IDX + 1))"
say "Threat: a compromised replica stores and reports altered temperatures."
say "${TAMPER} is restarted with BFT_BYZANTINE_MODE=tamper."
say "Defense: clients accept a result only when f + 1 replicas return the same answer."
pause
stop_replica_shown "$TAMPER_IDX"
start_replica_shown "$TAMPER_IDX" tamper
wait_until 10 replica_up "$TAMPER_IDX" || true
run_cmd "grep 'listening' ${DEMO_DIR}/storage_${TAMPER}.log | tail -n 1"
check "${TAMPER} runs in Byzantine mode tamper" out_has 'Byzantine mode: tamper'
say "Waiting until ${TAMPER} has caught up with the others..."
wait_until 20 replicas_consistent 0 1 2 3 || true
say "Writing readings until a reply of ${TAMPER} has been caught disagreeing (at least 3, at most 6):"
tamper_caught() {
    grep -Eq "type=divergent_reply .*divergent_replicas=\[[^]]*${TAMPER}" "$BFT_EVENT_LOG_PATH" 2>/dev/null
}
n=0
for t in 23.45 23.55 23.65 23.75 23.85 23.95; do
    run_cmd "$(ingest_cmd --device demo-sensor --temp $t)"
    check "Reading ${t} stored with its true value; ${TAMPER} is not among the agreeing replicas" \
        out_json --arg r "$TAMPER" ".temperature == ${t} and (.agreeing_replicas | index(\$r) | not)"
    n=$((n + 1))
    if [ "$n" -ge 3 ] && tamper_caught; then
        break
    fi
    sleep 0.3
done
sleep 1
run_cmd "$SHOW_REPLICAS"
tamper_state_differs() {
    local honest=() i
    for i in 0 1 2 3; do
        [ "$i" -ne "$TAMPER_IDX" ] && honest+=("$i")
    done
    replicas_consistent "${honest[@]}" && ! replicas_consistent "${honest[0]}" "$TAMPER_IDX"
}
check "The 3 honest replicas agree; ${TAMPER} holds a different state (its stored values were altered)" tamper_state_differs
run_cmd "grep 'type=divergent_reply' ${BFT_EVENT_LOG_PATH} | tail -n 2"
check "The BFT clients (gateway, analytics) logged ${TAMPER}'s divergent replies (for Wazuh)" out_has "divergent_replicas=\[[^]]*${TAMPER}"
run_cmd "curl -s ${ANALYTICS_URL}/average | jq -c ."
check "Analytics agrees on a snapshot without ${TAMPER}" \
    eval "jq -e --arg r '$TAMPER' '(.agreeing_replicas | length) >= 2 and (.agreeing_replicas | index(\$r) | not)' '$OUT' > /dev/null"
say "${TAMPER} is restored to honest code; its database still holds the tampered values."
stop_replica_shown "$TAMPER_IDX"
start_replica_shown "$TAMPER_IDX"
wait_until 10 replica_up "$TAMPER_IDX" || true
for t in 24.1 24.2 24.3 24.4 24.5 24.6; do
    python3 scripts/demo_client.py ingest --registry "$REGISTRY_URL" --device demo-sensor --temp "$t" > /dev/null 2>&1
    sleep 0.3
done
say "(6 more readings were written to reach the next checkpoint)"
tamper_repaired() {
    [ "$(replica_metric "$TAMPER_IDX" bft_state_repairs_total)" -ge 1 ] && replicas_consistent 0 1 2 3
}
wait_until 20 tamper_repaired || true
run_cmd "grep 'type=state_repair' ${BFT_EVENT_LOG_PATH} | tail -n 1"
check "${TAMPER} detected its corrupted state at a checkpoint and repaired it" out_has "type=state_repair replica=${TAMPER}"
run_cmd "$SHOW_REPLICAS"
check "All 4 replicas in the same state again" replicas_consistent 0 1 2 3

scene "A.6" "Beyond the threshold: f + 1 = 2 faulty replicas"
PRIMARY=$(current_primary)
PRIMARY_IDX=$(( ${PRIMARY#r} - 1 ))
DOWN_A=$(( (PRIMARY_IDX + 1) % 4 ))
DOWN_B=$(( (PRIMARY_IDX + 2) % 4 ))
say "Limit: with n = 4 the system tolerates only f = 1 fault. r$((DOWN_A + 1)) and r$((DOWN_B + 1)) are killed: no quorum"
say "of 2f + 1 = 3 can form, so writes and reads must fail instead of returning unsafe results."
pause
stop_replica_shown "$DOWN_A"
stop_replica_shown "$DOWN_B"
run_cmd "$(ingest_cmd --device demo-sensor --temp 25.5)"
check "The write is not committed with 2 of 4 replicas down" bash -c "! grep -q '^HTTP 200' '$OUT'"
run_cmd "curl -s -m 10 -w ' HTTP %{http_code}\n' ${ANALYTICS_URL}/average"
check "Analytics refuses to answer without a quorum" bash -c "! grep -q 'HTTP 200' '$OUT'"
say "Both replicas come back: liveness returns."
start_replica_shown "$DOWN_A"
start_replica_shown "$DOWN_B"
write_succeeds() {
    python3 scripts/demo_client.py ingest --registry "$REGISTRY_URL" --device demo-sensor --temp 25.7 2>/dev/null | grep -q '^HTTP 200'
}
wait_until 45 write_succeeds || true
run_cmd "$(ingest_cmd --device demo-sensor --temp 25.8)"
check "Writes commit again" out_has '^HTTP 200'
wait_until 20 replicas_consistent 0 1 2 3 || true
run_cmd "$SHOW_REPLICAS"
check "All 4 replicas converge after every fault scenario" replicas_consistent 0 1 2 3
run_cmd "python3 scripts/demo_client.py lookup ${REGISTRY_URL} /services/locate/${TAMPER} | cut -c1-220"
check "A faulty replica is located by its ID through the registry (FQSN, host, environment)" out_has "\.${TAMPER}\.storage-replica"

# ==============================================================================
# PART B: Moving Target Defense
# ==============================================================================
part "B" "Moving Target Defense: the ingestion gateway keeps changing its endpoint"
say "Threat: an attacker maps the internet-facing gateway once, then attacks that address."
say "Why it matters: a static endpoint keeps the attacker's reconnaissance valid forever."
say "Mechanism: the controller moves the gateway to a random pool member and port (timer and"
say "alerts); only its signed registry entries count; sensors re-resolve through signed lookups;"
say "retired endpoints get a logging decoy; every pool member runs a different build."
say "Why it works: the attacker's knowledge expires at every rotation, while legitimate clients"
say "learn the new address through a channel the attacker cannot use."

scene "B.1" "Registry hardening: only the controller can move the gateway"
say "Threat: redirect the sensors by rewriting the registry entry (Project 1 rogue registration)."
say "Defense: ingestion entries need the controller's Ed25519 signature; discovery needs an HMAC."
pause
run_cmd "./bin/attacker -mode rogue-register -registry ${REGISTRY_URL} -target http://127.0.0.1:6666 -admin-token ${ADMIN_TOKEN} 2>/dev/null | grep '^ROGUE'"
check "Every rogue registry operation rejected (HTTP 403)" bash -c "[ \$(grep -c '^ROGUE ' '$OUT') -ge 7 ] && ! grep '^ROGUE ' '$OUT' | grep -qv '=403\$'"
run_cmd "python3 scripts/demo_client.py lookup ${REGISTRY_URL} /services/ingestion"
ACTIVE_URL=$(mtd_status_field '.active.url')
check "The registry still has one gateway entry: the controller's ${ACTIVE_URL}" \
    out_json --arg u "$ACTIVE_URL" 'length == 1 and .[0].url == $u'
run_cmd "grep -m 2 'type=rogue_register' ${DEMO_DIR}/registry.log"
check "The registry logged the attempts as security events" out_has 'REGISTRY_EVENT type=rogue_register'

scene "B.2" "Rotation under live traffic"
say "The controller starts a new instance on a random member and port, registers it (signed),"
say "keeps the old one serving for ${MTD_OVERLAP} s, then drains it for ${MTD_DRAIN} s and stops it. The sensor"
say "sends a reading every second and re-resolves the gateway through the registry."
pause
run_cmd "$SHOW_ACTIVE"
ACCEPTED_BEFORE=$(sensor_field readings_accepted)
LOST_BEFORE=$(sensor_field readings_lost)
run_cmd "$SHOW_SENSOR"
RETIRED=()
for i in 1 2; do
    OLD_URL=$(mtd_status_field '.active.url')
    run_cmd "$ROTATE"
    check "Rotation ${i}: new endpoint registered" out_has '"new":"http://127.0.0.1:[0-9]+"'
    run_cmd "curl -s -o /dev/null -w 'old endpoint ${OLD_URL}: HTTP %{http_code}\n' ${OLD_URL}/health"
    check "The old endpoint still serves during the overlap" out_has 'HTTP 200'
    RETIRED+=("$OLD_URL")
    sleep 2
done
say "Waiting $((MTD_OVERLAP + MTD_DRAIN + 2)) s (overlap + drain) while the sensor keeps sending..."
sleep $((MTD_OVERLAP + MTD_DRAIN + 2))
run_cmd "$SHOW_SENSOR"
ACCEPTED_DELTA=$(( $(sensor_field readings_accepted) - ACCEPTED_BEFORE ))
LOST_DELTA=$(( $(sensor_field readings_lost) - LOST_BEFORE ))
check "Sensor kept delivering across both rotations (+${ACCEPTED_DELTA} accepted, +${LOST_DELTA} lost)" test "$LOST_DELTA" -eq 0 -a "$ACCEPTED_DELTA" -ge 10
check "The sensor follows the new endpoint" bash -c "grep -q \"$(mtd_status_field '.active.url')\" '$OUT'"
run_cmd "pgrep -a -P ${MTD_PID}"
check "Exactly 1 ingestion instance left running" test "$(out_count 'ingestion')" -eq 1

scene "B.3" "Decoys on retired endpoints"
say "A retired endpoint is not simply closed: for ${MTD_DECOY} s a decoy holds it, answers 410 Gone and"
say "logs every hit with its source. Sensors treat 410 as 'moved' and re-resolve; an attacker who"
say "keeps using the old address is now visible. The decoy runs no ingestion code."
pause
run_cmd "curl -s -i ${RETIRED[0]}/ingest -X POST -d '{}' | head -n 1; curl -s ${RETIRED[0]}/ingest -X POST -d '{}'"
check "The retired endpoint answers 410 Gone" out_has '410 Gone'
run_cmd "tail -n 2 ${DECOY_LOG_PATH}"
check "The decoy logged the hit with its source address" out_has "^MTD_DECOY_HIT .*src=127.0.0.1 endpoint=${RETIRED[0]} "
run_cmd "curl -s -H \"Authorization: Bearer \$MTD_TOKEN\" ${MTD_CONTROLLER_URL}/status | jq -c '.decoys[] | {url, member, expires_at}'"
check "The controller tracks the decoys" bash -c "grep -q '${RETIRED[0]}' '$OUT' && grep -q '${RETIRED[1]}' '$OUT'"
check "The active port is never a decoy port" bash -c "! grep -q \"\\\"url\\\":\\\"$(mtd_status_field '.active.url')\\\"\" '$OUT'"

scene "B.4" "Attacker reconnaissance"
say "The attacker first asks the registry (refused without the sensors' key), then scans all"
say "$((MTD_PORT_MAX - MTD_PORT_MIN + 1)) ports of the range to find the gateway."
pause
run_cmd "./bin/attacker -mode mtd-recon -registry ${REGISTRY_URL} -scan-hosts 127.0.0.1 -scan-ports ${MTD_PORT_MIN}-${MTD_PORT_MAX} 2>/dev/null | grep '^RECON'"
check "The registry refused the attacker's discovery (HTTP 403)" out_has '^RECON_REGISTRY_STATUS=403'
check "Only a port scan found the gateway" out_has "^RECON_FOUND url=$(mtd_status_field '.active.url') "

scene "B.5" "Stale attack: the target moves away"
say "The attacker scans once, then floods the address it found (2 workers). After 5 s the gateway"
say "rotates. The attacker's own timeline shows its requests turning into 410s from the decoy."
pause
STALE_OUT="${DEMO_DIR}/mtd_stale.out"
run_bg "./bin/attacker -mode mtd-stale -scan-hosts 127.0.0.1 -scan-ports ${MTD_PORT_MIN}-${MTD_PORT_MAX} -duration 14 -concurrency 2 -delay 50" "$STALE_OUT"
STALE_PID=$BG_PID
sleep 5
run_cmd "$ROTATE"
say "Waiting for the attacker to finish..."
wait "$STALE_PID" 2>/dev/null || true
run_cmd "sed -n '/Attack Timeline/,\$p' ${STALE_OUT}" 40
check "The attacker lost its target after the rotation" out_has '^STALE_RESULT=target_lost'
check "The attacker received 410 Gone from the decoy" out_has '^STALE_DECOY_ANSWERS=[1-9]'
run_cmd "grep 'device=attacker-bot-01' ${DECOY_LOG_PATH} | tail -n 2"
check "The decoy logged the stale attack: source, retired endpoint, seconds since retirement" out_has 'kind=request method=POST path=/ingest src=127.0.0.1 .*retired_secs=[0-9.]+ device=attacker-bot-01'

scene "B.6" "Reactive rotation: alerts move the gateway"
say "Prometheus (through Alertmanager) and Wazuh (active response) call the controller when the"
say "active gateway is attacked. A cooldown of ${MTD_COOLDOWN} s and filters prevent rotation storms."
pause
run_cmd "curl -s -o /dev/null -w 'no token: HTTP %{http_code}\n' -X POST ${MTD_CONTROLLER_URL}/rotate"
check "The controller API requires its bearer token" out_has 'HTTP 401'
sleep "$MTD_COOLDOWN"
ACTIVE_HOSTPORT=$(mtd_status_field '.active.url' | sed 's|^http://||')
echo "{\"status\":\"firing\",\"alerts\":[{\"status\":\"firing\",\"labels\":{\"alertname\":\"IngestionRequestFlood\",\"service\":\"ingestion\",\"instance\":\"${ACTIVE_HOSTPORT}\"}}]}" > "${DEMO_DIR}/alert_active.json"
run_cmd "cat ${DEMO_DIR}/alert_active.json"
run_cmd "curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" -d @${DEMO_DIR}/alert_active.json ${MTD_CONTROLLER_URL}/trigger/alertmanager"
check "Alertmanager alert on the active endpoint: rotating" out_has '"action":"rotating"'
gateway_moved() {
    [ "$(mtd_status_field '.active.url' | sed 's|^http://||')" != "$ACTIVE_HOSTPORT" ]
}
wait_until 10 gateway_moved || true
run_cmd "$SHOW_ACTIVE"
check "The gateway moved away from ${ACTIVE_HOSTPORT}" bash -c "! grep -q '${ACTIVE_HOSTPORT}' '$OUT'"
say "The same alert arrives again (e.g. the attacker keeps flooding the old address):"
run_cmd "curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" -d @${DEMO_DIR}/alert_active.json ${MTD_CONTROLLER_URL}/trigger/alertmanager"
check "Alert about a retired endpoint: ignored (the attacker is on a stale address)" out_has '"action":"ignored"'
sleep "$MTD_COOLDOWN"
ACTIVE_MEMBER=$(mtd_status_field '.active.member')
run_cmd "curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" -d '{\"rule_id\":\"100105\",\"agent_name\":\"${ACTIVE_MEMBER}\"}' ${MTD_CONTROLLER_URL}/trigger/wazuh"
check "Wazuh rule 100105 (a single HTTP 429) is not a rotation trigger: ignored" out_has '"action":"ignored"'
run_cmd "curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" -d '{\"rule_id\":\"100100\",\"agent_name\":\"${ACTIVE_MEMBER}\",\"srcip\":\"10.66.0.1\"}' ${MTD_CONTROLLER_URL}/trigger/wazuh"
check "Wazuh rule 100100 (Shellshock) on the active member ${ACTIVE_MEMBER}: rotating" out_has '"action":"rotating"'
run_cmd "curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" -d '{\"rule_id\":\"100100\",\"agent_name\":\"$(mtd_status_field '.active.member')\",\"srcip\":\"10.66.0.1\"}' ${MTD_CONTROLLER_URL}/trigger/wazuh"
check "A second alert within the cooldown: suppressed" out_has '"action":"suppressed"'

scene "B.7" "Build diversification of the pool"
say "Each pool member runs its own build of the gateway (randomized link order and padding), so an"
say "exploit tuned to one binary's memory layout (e.g. a ROP chain) does not carry over. Below:"
say "the share of ROP gadgets found at the same address (and anywhere) in another binary."
pause
if [ -n "$MTD_VARIANT_DIR" ]; then
    run_cmd "cut -d, -f1,2,9 ${MTD_VARIANT_DIR}/manifest.csv | column -t -s,"
    check "3 pool members, 3 different binaries" test "$(tail -n +2 "${MTD_VARIANT_DIR}/manifest.csv" | cut -d, -f9 | sort -u | wc -l)" -eq 3
    sleep 1
    for i in 1 2; do
        run_cmd "$ROTATE"
        NEW_URL=$(grep -o '"new":"[^"]*"' "$OUT" | cut -d'"' -f4)
        NEW_VARIANT=$(grep -o '"new_variant":"[^"]*"' "$OUT" | cut -d'"' -f4)
        run_cmd "curl -s ${NEW_URL}/health | jq -c '{build_variant, hmac_verification, shellshock_defense, rate_limit_enabled}'"
        check "Rotation ${i}: the new instance runs variant ${NEW_VARIANT}" out_has "\"build_variant\":\"${NEW_VARIANT}\""
    done
    cp ./bin/ingestion "${DEMO_DIR}/ingestion_copy"
    run_cmd "./bin/diversity_bench -mode analyze baseline/a=./bin/ingestion baseline/b=${DEMO_DIR}/ingestion_copy variant/p1=${MTD_VARIANT_DIR}/ingestion-p1 variant/p2=${MTD_VARIANT_DIR}/ingestion-p2 variant/p3=${MTD_VARIANT_DIR}/ingestion-p3 2>/dev/null | jq -c '.by_kind | to_entries[] | {pair: .key, same_address: .value.same_address_mean, anywhere: .value.anywhere_mean}'"
    check "Identical builds share every gadget address; variants share almost none (< 5%)" \
        bash -c "grep -q '\"pair\":\"baseline-baseline\",\"same_address\":1,' '$OUT' && grep '\"pair\":\"variant-variant\"' '$OUT' | jq -e '.same_address < 0.05' > /dev/null"
else
    say "Diversification is off (MTD_DIVERSIFY=false or the variants could not be built)."
fi

scene "B.8" "Rotation audit trail"
say "Every rotation (old endpoint, new endpoint, trigger, member, variant) and every trigger"
say "decision is logged for Wazuh. Proactive rotations happen every ${MTD_INTERVAL_SECS:-60} +/- ${MTD_JITTER_SECS:-20} s on their own."
pause
run_cmd "grep -o 'trigger=[a-z]*' ${MTD_EVENT_LOG_PATH} | sort | uniq -c"
check "Rotations from the manual, Prometheus and Wazuh triggers are logged" \
    bash -c "grep -q 'trigger=manual' '$OUT' && grep -q 'trigger=prometheus' '$OUT' && grep -q 'trigger=wazuh' '$OUT'"
run_cmd "grep '^MTD_ROTATION' ${MTD_EVENT_LOG_PATH} | tail -n 2"
check "Rotation lines name the old and new endpoints" out_has '^MTD_ROTATION .*old=.* new=http'

# ==============================================================================
# PART C: Project 1 defenses on the moving gateway
# ==============================================================================
part "C" "Project 1 defenses still hold on the moving gateway"

GW=$(mtd_status_field '.active.url')
scene "C.1" "The gateway now"
say "Every rotated instance starts with the same hardening. The current endpoint is ${GW}."
pause
run_cmd "curl -s ${GW}/health | jq -c '{build_variant, rate_limit_enabled, input_validation_enabled, shellshock_defense, hmac_verification}'"
check "Rotated instance reports every defense enabled" \
    out_has '"rate_limit_enabled":true,"input_validation_enabled":true,"shellshock_defense":true,"hmac_verification":true'

scene "C.2" "Route and signal hijacking (MitM): tampering, replay, no signature"
say "Threat: an attacker on the path changes a reading, replays an old one, or sends its own."
say "Defense: HMAC-SHA256 over timestamp and body, with a 10 s replay window."
pause
sleep 1
run_cmd "$(ingest_cmd --device demo-sensor --temp 21.0 --tamper-temp 99.9)"
check "Reading altered after signing: rejected (HTTP 401)" out_has '^HTTP 401'
run_cmd "$(ingest_cmd --device demo-sensor --temp 21.0 --ts-offset -60)"
check "Replayed reading (signed 60 s ago): rejected (HTTP 401)" out_has '^HTTP 401'
run_cmd "$(ingest_cmd --device demo-sensor --temp 21.0 --unsigned)"
check "Unsigned reading: rejected (HTTP 401)" out_has '^HTTP 401'

scene "C.3" "Web exploitation: Shellshock (CVE-2014-6271)"
say "Threat: a Bash function definition in a header executes commands on a vulnerable CGI host."
say "Defense: requests with the signature are dropped (403); Wazuh rule 100100 then triggers"
say "firewall-drop and a rotation on the deployment."
pause
run_cmd "$(ingest_cmd --device demo-sensor --temp 21.0 --user-agent "'() { :; }; /bin/cat /etc/passwd'")"
check "Shellshock probe blocked (HTTP 403)" out_has '^HTTP 403'
run_cmd "grep '() { :; };' ${ACCESS_LOG_PATH} | tail -n 1"
check "The probe is in the access log that Wazuh reads" out_has '"POST /ingest HTTP/1.1" 403 .*\(\) \{ :; \};'

scene "C.4" "Data poisoning: blocked devices and impossible values"
pause
sleep 1
run_cmd "$(ingest_cmd --device ${BLOCKED_DEVICE} --temp 21.0)"
check "Signed reading from a blocklisted device: rejected (HTTP 403)" out_has '^HTTP 403'
run_cmd "$(ingest_cmd --device demo-sensor --temp 999.9)"
check "Signed out-of-bounds reading: rejected (HTTP 422)" out_has '^HTTP 422'

scene "C.5" "Denial of service: request flood and oversized payloads"
say "Defense: a per-IP token bucket (5 requests/s) answers 429; bodies are capped at 1 MB."
say "All local clients share 127.0.0.1, so the sensor is throttled too during this flood."
pause
GW=$(mtd_status_field '.active.url')
run_cmd "./bin/attacker -mode flood -target ${GW} -concurrency 5 -delay 10 -duration 3 2>&1 | grep -E '^ +(Total Requests|Successful|Throttled|Forbidden)'"
check "Flood throttled with HTTP 429" out_has 'Throttled.*: *[1-9]'
sleep 2
run_cmd "head -c 2000000 /dev/zero | tr '\\0' A | curl -s -w ' HTTP %{http_code}\\n' -X POST -H 'Content-Type: application/json' --data-binary @- ${GW}/ingest"
check "2 MB payload rejected before it is read (HTTP 400)" out_has 'HTTP 400$'

# ==============================================================================
# PART D: Monitoring, SIEM and FCAPS
# ==============================================================================
part "D" "Monitoring, SIEM and fault management"

scene "D.1" "Prometheus metrics"
say "The controller, the replicas and the exporters expose metrics that Prometheus scrapes."
pause
run_cmd "curl -s ${MTD_CONTROLLER_URL}/metrics | grep -E '^mtd_(rotations_total|decoys_active|decoys_started_total|endpoint_age_seconds)'"
check "Rotation counters per trigger are exported" out_has '^mtd_rotations_total\{trigger="wazuh"\} [1-9]'
run_cmd "curl -s ${REPLICA_URLS[0]}/metrics | grep -E '^bft_(view|last_executed|rejected_messages_total|view_changes_total)'"
check "BFT metrics are exported" out_has '^bft_'
run_cmd "curl -s ${HEALTH_EXP_URL}/metrics | grep '^service_health' | head -n 4"
check "Health exporter reports services with location labels" out_has '^service_health\{'

scene "D.2" "Wazuh alerts raised by this run's logs"
say "The logs written during this demo are replayed through the project's Wazuh decoders and"
say "rules (offline emulator in scripts/check_monitoring.py; the deployment runs real Wazuh)."
say "Decoy hits are alert-only: they never trigger firewall-drop or a rotation."
pause
run_cmd "python3 scripts/check_monitoring.py --alerts-only --log bft_events=${BFT_EVENT_LOG_PATH} --log mtd_events=${MTD_EVENT_LOG_PATH} --log mtd_decoy=${DECOY_LOG_PATH} --log ingestion_access=${ACCESS_LOG_PATH} --log registry_access=${REGISTRY_ACCESS_LOG_PATH} --log storage_access=${STORAGE_ACCESS_LOG_PATH} --expect 100100,100104,100201,100204,100206,100207,100209,100302,100310,100311" 60
check "Alerts for the Byzantine replica, view changes, forged messages, quorum loss and decoy hits" out_has '^every expected rule fired'

scene "D.3" "FCAPS correlation"
say "The correlator joins metrics, access logs, BFT and MTD events and decoy hits into incidents:"
say "detect, isolate (registry localization), correlate, mitigate, post-mortem."
pause
run_cmd "python3 scripts/fcaps_event_correlator.py --registry ${REGISTRY_URL} --hmac-key \$HMAC_SECRET_KEY --health-exp ${HEALTH_EXP_URL} --diag-exp ${DIAG_EXP_URL} --access-log ${ACCESS_LOG_PATH} --service ingestion --bft-replicas ${REPLICA_URL_LIST} --bft-event-log ${BFT_EVENT_LOG_PATH} --storage-access-log ${STORAGE_ACCESS_LOG_PATH} --mtd-controller ${MTD_CONTROLLER_URL} --mtd-token \$MTD_TOKEN --mtd-event-log ${MTD_EVENT_LOG_PATH} --registry-access-log ${REGISTRY_ACCESS_LOG_PATH} --decoy-log ${DECOY_LOG_PATH} --window-secs 3600" 120
check "Byzantine replica ${TAMPER} identified and located" out_has "BFT_BYZANTINE_REPLICA"
check "Stale reconnaissance correlated with the decoy hits" out_has "MTD_STALE_RECONNAISSANCE"
check "Post-mortem: replicas consistent and gateway healthy" bash -c "grep -q 'BFT replicas: 4/4 up' '$OUT'"

scene "D.4" "Decoy lifetime"
say "Decoys are short-lived (${MTD_DECOY} s here, 300 s by default): afterwards the old endpoint is closed."
pause
# The decoy exits by itself; the controller logs the stop shortly after the port has closed
first_decoy_closed() {
    [ "$(http_code "${RETIRED[0]}")" = "000" ] &&
        grep -q "MTD_DECOY_STOPPED .*url=${RETIRED[0]} .*reason=expired" "$MTD_EVENT_LOG_PATH"
}
say "Waiting until the first decoy (${RETIRED[0]}) expires..."
wait_until $((MTD_DECOY + 10)) first_decoy_closed || true
run_cmd "curl -s -m 2 -o /dev/null -w 'HTTP %{http_code}\n' ${RETIRED[0]}/health; grep 'MTD_DECOY_STOPPED .*url=${RETIRED[0]} ' ${MTD_EVENT_LOG_PATH}"
check "The first retired endpoint is closed after its decoy expired" bash -c "grep -q '^HTTP 000' '$OUT' && grep -q 'reason=expired' '$OUT'"

# ==============================================================================
# Summary (computed from the checks above)
# ==============================================================================
echo ""
echo -e "${CYAN}${BOLD}==========================================================================================${NC}"
echo -e "${CYAN}${BOLD} SUMMARY: ${CHECK_PASS} checks passed, ${CHECK_FAIL} failed${NC}"
echo -e "${CYAN}${BOLD}==========================================================================================${NC}"
for p in 0 A B C D; do
    np=0
    nf=0
    for r in "${CHECK_RESULTS[@]}"; do
        IFS='|' read -r res rp _ <<< "$r"
        [ "$rp" = "$p" ] || continue
        if [ "$res" = "PASS" ]; then np=$((np + 1)); else nf=$((nf + 1)); fi
    done
    case "$p" in
        0) title="The system (discovery, signed telemetry)" ;;
        A) title="BFT replicated storage" ;;
        B) title="Moving Target Defense" ;;
        C) title="Project 1 defenses on the moving gateway" ;;
        D) title="Monitoring, SIEM and FCAPS" ;;
    esac
    printf "  Part %s  %-44s %3d passed  %3d failed\n" "$p" "$title" "$np" "$nf"
done
if [ "$CHECK_FAIL" -gt 0 ]; then
    echo ""
    echo -e "  ${RED}${BOLD}Failed checks:${NC}"
    for r in "${CHECK_RESULTS[@]}"; do
        IFS='|' read -r res rp desc <<< "$r"
        [ "$res" = "FAIL" ] && echo -e "  ${RED}- Part ${rp}: ${desc}${NC}"
    done
fi
echo ""

if [ "$KEEP_ALIVE" = false ] && [ "$AUTO_MODE" = false ] && [ -t 0 ]; then
    echo -e "${YELLOW}Keep every service running for inspection? [y/N]${NC} "
    read -r -t 15 user_input || user_input="n"
    if [[ "$user_input" =~ ^[Yy]$ ]]; then
        KEEP_ALIVE=true
    fi
fi

if [ "$KEEP_ALIVE" = true ]; then
    echo -e "\n${GREEN}${BOLD}The system keeps running (Ctrl+C stops everything).${NC}"
    echo -e "  export HMAC_SECRET_KEY=${HMAC_SECRET} MTD_TOKEN=${MTD_TRIGGER_TOKEN}"
    echo -e "  Gateway:          python3 scripts/demo_client.py lookup ${REGISTRY_URL} /services/ingestion"
    echo -e "  Controller:       curl -s -H \"Authorization: Bearer \$MTD_TOKEN\" ${MTD_CONTROLLER_URL}/status | jq ."
    echo -e "  Manual rotation:  curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" ${MTD_CONTROLLER_URL}/rotate | jq ."
    echo -e "  Replicas:         ${REPLICA_URLS[*]} (/health, /bft/status, /metrics)"
    echo -e "  Analytics:        ${ANALYTICS_URL}/average"
    echo -e "  Sensor:           ${TEMPERATURE_URL}/status"
    echo -e "  Exporters:        ${HEALTH_EXP_URL}/metrics ${DIAG_EXP_URL}/metrics"
    while true; do
        sleep 2
    done
fi

[ "$CHECK_FAIL" -eq 0 ]
