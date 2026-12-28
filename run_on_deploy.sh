#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: end-to-end demonstration against the Incus deployment (deploy.sh)
#
# The same scenarios as run.sh, run against the system that deploy.sh built: the BFT replicas
# in ssle-storage-rN, the moving gateway on the ssle-ingestion-pN pool (Ubuntu and Debian
# members, one binary variant each), the MTD controller on the host, Prometheus with
# Alertmanager, and Wazuh with its agents, real alerts and real active responses
# (firewall-drop on every agent, mtd-rotate on the manager).
#
#   Part 0  The deployment, the attacker containers, discovery and signed telemetry.
#   Part A  BFT replicated storage (n = 4, f = 1): forged consensus messages, a stopped
#           backup, an equivocating primary, a tampering replica, and the f + 1 limit.
#   Part B  MTD: registry hardening, rotation under live traffic, decoys, reconnaissance,
#           an attack that Wazuh detects (block and move), reactive triggers from a real
#           flood and from Alertmanager, build and image diversification, the audit log.
#   Part C  The Project 1 defenses on the moving gateway, each followed by Wazuh's reaction.
#   Part D  Prometheus (targets, counters, alerts fired during the run), the Wazuh alerts
#           and active responses of this run, FCAPS correlation, and the decoy lifetime.
#
# The deployment is tested as deployed: no setting is changed. The only changes are the
# ones the scenarios need, and they are undone at the end: replicas are stopped and started
# (systemctl), and a replica is made Byzantine through the BFT_BYZANTINE_MODE variable of
# its container's service manager (systemctl set-environment / unset-environment).
#
# Every attack comes from a throw-away attacker container (ssle-atk-<role>, no Wazuh agent),
# created at the start and deleted at the end. Wazuh's firewall-drop blocks an attacker's
# address on every agent for 60 s, so each attack that ends in a block has its own
# container. The host only observes and sends legitimate, signed traffic: a block of the
# host's address would also cut off the MTD controller.
#
# Output conventions (the same as run.sh, also printed at the start):
#   # ...     explanation printed by this script
#   $ ...     the exact command the script runs next (evaluated as shown)
#   | ...     that command's output, unmodified; long outputs are cut, and the cut is
#             marked with a '#' line naming the file that holds the full output
#   CHECK     the script's verdict, computed from the output above
#
# Usage: ./run_on_deploy.sh [--auto] [--keep-attackers]
#   --auto             no prompt at the end
#   --keep-attackers   do not delete the attacker containers at the end
#
# Environment:
#   DEMO_PAUSE_SECS    pause after each scene's explanation (default 2; 0 for none)
#   MTD_STATE_DIR      the controller's state directory of deploy.sh (default ./.mtd_state)
#   ATTACKER_IMAGE     image of the attacker containers (default images:ubuntu/22.04)
#   DEPLOY_DEMO_DIR    where outputs and collected logs go (default /tmp/ssle_deploy_demo)
#
# Run it on the Incus host, from the repository where deploy.sh was run. It takes about
# 15 minutes, mostly waiting for the deployment's own timers (Prometheus 'for' windows,
# the reactive cooldown, BFT checkpoints every 50 requests).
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
# Configuration (the constants are the ones deploy.sh uses)
# ------------------------------------------------------------------------------
HMAC_SECRET="ssle-demo-shared-secret-key-32b"
ADMIN_TOKEN="ssle-admin-secret-token-2026"
BLOCKED_DEVICE="malicious-bot-99"
MTD_PORT_MIN="20000"
MTD_PORT_MAX="60000"
MTD_STATE_DIR="${MTD_STATE_DIR:-$(pwd)/.mtd_state}"
MTD_EVENT_LOG_PATH="${MTD_STATE_DIR}/events/mtd_events.log"
VARIANT_DIR="bin/ingestion_variants"
ATTACKER_IMAGE="${ATTACKER_IMAGE:-images:ubuntu/22.04}"
ATTACKER_ROLES=(forger scout stale tamper replay unsigned shellshock flood)
WAZUH_CT="wazuh-container"
PROM_CT="prometheus-container"
WAZUH_ALERTS="/var/ossec/logs/alerts/alerts.json"
WAZUH_AR_LOG="/var/ossec/logs/active-responses.log"
PAUSE="${DEMO_PAUSE_SECS:-2}"
POLL=2 # seconds between the polls of the silent helpers (keeps the host's request rate low)

DEMO_DIR="${DEPLOY_DEMO_DIR:-/tmp/ssle_deploy_demo}"
OUT_DIR="${DEMO_DIR}/outputs"
COLLECT_DIR="${DEMO_DIR}/collected"

# The commands shown below read these two secrets from the environment
export HMAC_SECRET_KEY="$HMAC_SECRET"

# ------------------------------------------------------------------------------
# Output helpers (identical to run.sh)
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

# run_bg <command> <log file>: shows and starts a command in the background; PID in $BG_PID
BG_PID=""
run_bg() {
    local cmd="$1" log="$2"
    show_command "${cmd} >> ${log} 2>&1 &"
    eval "${cmd}" >> "$log" 2>&1 < /dev/null &
    BG_PID=$!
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

# wait_until <seconds> <command...>: polls a command every $POLL seconds
wait_until() {
    local tries=$(( ($1 + POLL - 1) / POLL ))
    shift
    for ((k = 0; k < tries; k++)); do
        if "$@"; then
            return 0
        fi
        sleep "$POLL"
    done
    return 1
}

# ------------------------------------------------------------------------------
# CLI arguments
# ------------------------------------------------------------------------------
AUTO_MODE=false
KEEP_ATTACKERS=false
for arg in "$@"; do
    case "$arg" in
        --auto|-a|--non-interactive)
            AUTO_MODE=true
            ;;
        --keep-attackers)
            KEEP_ATTACKERS=true
            ;;
        --help|-h)
            sed -n '2,52p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Unknown option: $arg (see ./run_on_deploy.sh --help)"
            exit 2
            ;;
    esac
done

# ------------------------------------------------------------------------------
# Pre-flight: tools, the deployment, the controller's credentials
# ------------------------------------------------------------------------------
fail_preflight() {
    echo -e "${RED}${BOLD}[ERROR]${NC} $*"
    exit 1
}
for tool in incus curl jq python3; do
    command -v "$tool" &>/dev/null || fail_preflight "Required tool '${tool}' is missing (run this on the Incus host)."
done
incus info &>/dev/null || fail_preflight "The Incus daemon is not reachable (is your user in the incus-admin group?)."
[ -s "${MTD_STATE_DIR}/trigger_token" ] && [ -s "${MTD_STATE_DIR}/controller_url" ] || \
    fail_preflight "No controller state in ${MTD_STATE_DIR} (run ./deploy.sh first, or set MTD_STATE_DIR)."
[ -f ./bin/attacker ] && [ -f ./scripts/demo_client.py ] || fail_preflight "bin/attacker or scripts/demo_client.py is missing (./build_binaries.sh)."

MTD_CONTROLLER_URL=$(cat "${MTD_STATE_DIR}/controller_url")
export MTD_TOKEN
MTD_TOKEN=$(cat "${MTD_STATE_DIR}/trigger_token")
HOST_BRIDGE_IP=$(echo "$MTD_CONTROLLER_URL" | sed -E 's|^http://([^:/]+).*|\1|')

# ip_of <container>: its first global IPv4 address (from one incus list call, refreshed on demand)
declare -A CT_IP
refresh_ips() {
    local name ip
    CT_IP=()
    while read -r name ip; do
        [ -n "$name" ] && CT_IP["$name"]="${ip:-}"
    done < <(incus list -f json 2>/dev/null | jq -r '.[] | .name + " " + ([(.state.network // {}) | to_entries[] | select(.key != "lo") | .value.addresses[] | select(.family == "inet" and .scope == "global") | .address][0] // "")')
}
ip_of() {
    echo "${CT_IP[$1]:-}"
}
refresh_ips

REPLICA_CTS=()
POOL_CTS=()
for name in $(printf '%s\n' "${!CT_IP[@]}" | sort -V); do
    [[ "$name" =~ ^ssle-storage-r[0-9]+$ ]] && REPLICA_CTS+=("$name")
    [[ "$name" =~ ^ssle-ingestion-p[0-9]+$ ]] && POOL_CTS+=("$name")
done
[ "${#REPLICA_CTS[@]}" -eq 4 ] || fail_preflight "This demo expects the default 4 BFT replicas (found ${#REPLICA_CTS[@]}: ${REPLICA_CTS[*]})."
[ "${#POOL_CTS[@]}" -ge 2 ] || fail_preflight "No ingestion pool found (ssle-ingestion-pN)."
for ct in ssle-registry ssle-analytics ssle-temperature ssle-exporter "$WAZUH_CT" "$PROM_CT"; do
    [ -n "$(ip_of "$ct")" ] || fail_preflight "Container ${ct} is missing or has no IPv4 address (deploy.sh with monitoring and Wazuh)."
done

REPLICA_IPS=()
REPLICA_URLS=()
for ct in "${REPLICA_CTS[@]}"; do
    REPLICA_IPS+=("$(ip_of "$ct")")
    REPLICA_URLS+=("http://$(ip_of "$ct"):5002")
done
REPLICA_URL_LIST=$(IFS=,; echo "${REPLICA_URLS[*]}")
REPLICA_DNS_LIST=$(for ct in "${REPLICA_CTS[@]}"; do printf 'http://%s.incus:5002,' "$ct"; done | sed 's/,$//')
POOL_IPS=()
for ct in "${POOL_CTS[@]}"; do
    POOL_IPS+=("$(ip_of "$ct")")
done
POOL_IP_LIST=$(IFS=,; echo "${POOL_IPS[*]}")
REGISTRY_URL="http://$(ip_of ssle-registry):5050"
ANALYTICS_URL="http://$(ip_of ssle-analytics):5003"
TEMPERATURE_URL="http://$(ip_of ssle-temperature):5000"
HEALTH_EXP_URL="http://$(ip_of ssle-exporter):8000"
DIAG_EXP_URL="http://$(ip_of ssle-exporter):8001"
PROM_URL="http://$(ip_of "$PROM_CT"):9090"
# The containers with a Wazuh agent (deploy.sh step 8): firewall-drop acts on all of them
AGENT_CTS=("${POOL_CTS[@]}" ssle-registry "${REPLICA_CTS[@]}" ssle-analytics)

# ------------------------------------------------------------------------------
# Silent helpers used by the checks (never shown as evidence on their own)
# ------------------------------------------------------------------------------
replica_health() {
    curl -s -m 3 "${REPLICA_URLS[$1]}/health" | jq -r ".$2 // empty" 2>/dev/null
}

replica_metric() {
    curl -s -m 3 "${REPLICA_URLS[$1]}/metrics" | grep "^$2{" | awk '{s += $NF} END {print s + 0}'
}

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
        st=$(curl -s -m 3 "${REPLICA_URLS[$idx]}/bft/status" | jq -r 'select(.in_view_change != true) | "\(.last_executed):\(.view):\(.state_digest)"' 2>/dev/null)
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
    curl -s -f -m 2 "${REPLICA_URLS[$1]}/health" 2>/dev/null | grep -q '"UP"'
}

mtd_status_field() {
    curl -s -m 5 -H "Authorization: Bearer ${MTD_TOKEN}" "${MTD_CONTROLLER_URL}/status" | jq -r "$1 // empty" 2>/dev/null
}

active_hostport() {
    mtd_status_field '.active.url' | sed 's|^http://||'
}

# gateway_settled <secs>: exactly one gateway is alive (the last rotation's overlap, drain and
# cooldown are over) and the next proactive rotation is at least <secs> away
gateway_settled() {
    local need="$1" draining last next now settle
    read -r draining last next < <(curl -s -m 5 -H "Authorization: Bearer ${MTD_TOKEN}" "${MTD_CONTROLLER_URL}/status" | \
        jq -r '"\(.draining.url // "-") \(.history[-1].at // "-") \(.next_proactive_rotation // "-")"' 2>/dev/null)
    [ -n "$next" ] && [ "$draining" = "-" ] || return 1
    now=$(date +%s)
    settle=$((MTD_OVERLAP + MTD_DRAIN))
    [ "$MTD_COOLDOWN" -gt "$settle" ] && settle="$MTD_COOLDOWN"
    if [ "$last" != "-" ] && [ $((now - $(date -d "$last" +%s))) -lt $((settle + 2)) ]; then
        return 1
    fi
    [ "$next" = "-" ] || [ $(($(date -d "$next" +%s) - now)) -ge "$need" ]
}

# wait_settled <secs>: waits for gateway_settled, so that a proactive rotation does not land in the
# middle of a scene that attacks the active gateway. The deployment's timer is not changed.
wait_settled() {
    gateway_settled "$1" && return 0
    say "Waiting until one gateway is alive and no timer rotation is due in the next $1 s..."
    wait_until $((2 * (MTD_INTERVAL + MTD_JITTER) + MTD_OVERLAP + MTD_DRAIN)) gateway_settled "$1" || \
        say "The gateway did not settle (short rotation interval?); a timer rotation may interfere below."
}

# member_of <host:port>: the pool container with that address
member_of() {
    local ct
    for ct in "${POOL_CTS[@]}"; do
        [ "$(ip_of "$ct")" = "${1%:*}" ] && echo "$ct"
    done
}

# attacked_hostport <attacker output>: the endpoint the mtd-stale attacker chose, from its own log
attacked_hostport() {
    sed -n 's|.*\[Stale\] Attacking http://\([^ /]*\) for .*|\1|p' "$1" | head -n 1
}

sensor_field() {
    curl -s -m 3 "${TEMPERATURE_URL}/status" | jq -r ".$1 // 0" 2>/dev/null
}

http_code() {
    curl -s -o /dev/null -m 3 -w "%{http_code}" "$1/health"
}

# blocked_on <container> <ip>: Wazuh's firewall-drop rule for the address is in the container
blocked_on() {
    incus exec "$1" -- iptables -S INPUT 2>/dev/null | grep -Eq -- "-s $2(/32)? .*-j DROP"
}

# mtd_events_since <extended regex>: matching controller events of this run
mtd_events_since() {
    awk -v t="ts=${RUN_START}" '$2 >= t' "$MTD_EVENT_LOG_PATH" 2>/dev/null | grep -E -- "$1"
}

# A shown command: every alert line of this run. Wazuh starts a new alerts.json at midnight: the
# old day stays in its dated file (WAZUH_DAY_LOG, the same file as alerts.json until then) and is
# compressed soon after. A run that crosses midnight reads the rest of the old day, then the new.
wazuh_alerts_cmd() {
    local from="tail -n +$((WAZUH_MARK + 1))"
    if [ -z "$WAZUH_DAY_LOG" ] || incus exec "$WAZUH_CT" -- test "$WAZUH_ALERTS" -ef "$WAZUH_DAY_LOG" < /dev/null 2>/dev/null; then
        echo "incus exec ${WAZUH_CT} -- ${from} ${WAZUH_ALERTS}"
    else
        echo "incus exec ${WAZUH_CT} -- sh -c '{ cat ${WAZUH_DAY_LOG} 2>/dev/null || zcat ${WAZUH_DAY_LOG}.gz; } | ${from}; cat ${WAZUH_ALERTS}'"
    fi
}

# wazuh_has <jq condition>: an alert of this run matches the condition
wazuh_has() {
    eval "$(wazuh_alerts_cmd)" 2>/dev/null < /dev/null | \
        jq -R -n -e "[inputs | fromjson? | select($1)] | length > 0" > /dev/null 2>&1
}

# A shown command: the alerts of this run in one row each (rule, level, agent, source, text)
wazuh_rows_cmd() {
    echo "$(wazuh_alerts_cmd) | jq -R -r 'fromjson? | select($1) | [.rule.id, .rule.level, .agent.name, (.data.srcip // \"-\"), .rule.description[0:100]] | @tsv' | tail -n ${2:-4}"
}

# The shown commands for the replica set, the gateway and the sensor
SHOW_REPLICAS="for ip in ${REPLICA_IPS[*]}; do curl -s -m 3 http://\$ip:5002/bft/status | jq -c '{replica_id, view, last_executed, stable_seq, state_digest: .state_digest[0:16]}' | grep . || echo \"\$ip: no answer\"; done"
SHOW_ACTIVE="curl -s -H \"Authorization: Bearer \$MTD_TOKEN\" ${MTD_CONTROLLER_URL}/status | jq -c '.active | {url, member, image, variant, service_id}'"
SHOW_SENSOR="curl -s ${TEMPERATURE_URL}/status | jq -c '{ingest_url, readings_sent, readings_accepted, readings_lost, retries}'"
ROTATE="curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" ${MTD_CONTROLLER_URL}/rotate | jq -c '.rotation | {trigger, old: .old.url, new: .new.url, new_member: .new.member, new_image: .new.image, new_variant: .new.variant, duration_ms}'"

# ingest_cmd <args>: one signed reading from the host (a legitimate client) through the gateway
ingest_cmd() {
    echo "python3 scripts/demo_client.py ingest --registry ${REGISTRY_URL} $*"
}

# atk <role>: the attacker container of a role; atk_ip <role>: its address
atk() {
    echo "ssle-atk-$1"
}
atk_ip() {
    ip_of "ssle-atk-$1"
}

# write_until <max readings> <condition...>: one signed reading every 2 s until the condition
# holds. A replica that missed requests (stopped or restarting) catches up only at the next
# stable checkpoint, every 50 executed requests on the deployment, so the scenes drive the
# requests instead of waiting for the sensor's one reading every 5 s. The condition is tested
# every third reading, to keep the host's request rate low. WRITES: readings written.
WRITES=0
write_until() {
    local max="$1"
    shift
    WRITES=0
    while [ "$WRITES" -lt "$max" ]; do
        if [ $((WRITES % 3)) -eq 0 ] && "$@"; then
            return 0
        fi
        python3 scripts/demo_client.py ingest --registry "$REGISTRY_URL" --device demo-sensor --temp 24.0 > /dev/null 2>&1
        WRITES=$((WRITES + 1))
        sleep 2
    done
    "$@"
}

# A shown command: the firewall-drop rules for an address on a few agents
show_blocks_cmd() {
    local ip="$1"
    shift
    echo "for c in $*; do echo \"\$c: \$(incus exec \$c -- iptables -S INPUT | grep -- '-s ${ip}' | tr '\\n' ' ')\"; done"
}

# ------------------------------------------------------------------------------
# Replica operations (systemd units of deploy.sh)
# ------------------------------------------------------------------------------
declare -A REPLICA_STOPPED
declare -A REPLICA_BYZANTINE

stop_replica_shown() {
    local ct="${REPLICA_CTS[$1]}"
    say "Stopping replica r$(($1 + 1)) (container ${ct}):"
    run_cmd "incus exec ${ct} -- systemctl stop ssle-storage-replica"
    REPLICA_STOPPED["$ct"]=1
}

# start_replica_shown <index> [mode]: starts the replica, honest or in a Byzantine mode
start_replica_shown() {
    local ct="${REPLICA_CTS[$1]}"
    if [ -n "${2:-}" ]; then
        run_cmd "incus exec ${ct} -- sh -c 'systemctl set-environment BFT_BYZANTINE_MODE=$2; systemctl restart ssle-storage-replica'"
        REPLICA_BYZANTINE["$ct"]=1
    else
        run_cmd "incus exec ${ct} -- sh -c 'systemctl unset-environment BFT_BYZANTINE_MODE; systemctl restart ssle-storage-replica'"
        unset 'REPLICA_BYZANTINE[$ct]'
    fi
    unset 'REPLICA_STOPPED[$ct]'
}

# show_listening <index>: the replica's own start-up line (it names its Byzantine mode)
show_listening() {
    run_cmd "incus exec ${REPLICA_CTS[$1]} -- journalctl -u ssle-storage-replica -n 400 --no-pager -o cat | grep 'listening' | tail -n 1"
}

# ------------------------------------------------------------------------------
# Cleanup: restore the replicas, delete the attacker containers
# ------------------------------------------------------------------------------
ATTACKERS_CREATED=false
cleanup() {
    local exit_code=$? ct role
    trap - EXIT INT TERM
    echo ""
    echo -e "${DIM}Restoring the deployment...${NC}"
    for ct in "${!REPLICA_BYZANTINE[@]}" "${!REPLICA_STOPPED[@]}"; do
        [ -n "$ct" ] || continue
        incus exec "$ct" -- sh -c 'systemctl unset-environment BFT_BYZANTINE_MODE; systemctl restart ssle-storage-replica' &>/dev/null || true
        echo -e "${DIM}  ${ct}: replica restarted with honest code${NC}"
    done
    if [ "$ATTACKERS_CREATED" = true ] && [ "$KEEP_ATTACKERS" = false ]; then
        for role in "${ATTACKER_ROLES[@]}"; do
            incus delete -f "$(atk "$role")" &>/dev/null || true
        done
        echo -e "${DIM}  attacker containers deleted${NC}"
    fi
    echo -e "${DIM}Done. Command outputs and collected logs are kept in ${DEMO_DIR}.${NC}"
    exit "$exit_code"
}
trap cleanup EXIT INT TERM

# ------------------------------------------------------------------------------
# Banner and reading guide
# ------------------------------------------------------------------------------
mkdir -p "$DEMO_DIR"
rm -rf "$OUT_DIR" "$COLLECT_DIR"
mkdir -p "$OUT_DIR" "$COLLECT_DIR"

clear 2>/dev/null || true
echo -e "${CYAN}${BOLD}"
cat << "EOF"
==========================================================================================
  SSLE Project 2 - Attack Tolerance on the Incus deployment (deploy.sh)
==========================================================================================
EOF
echo -e "${NC}"
echo -e "  How to read this demo:"
echo -e "    ${YELLOW}# text${NC}          an explanation printed by this script"
echo -e "    ${GREEN}${BOLD}\$${NC} ${BOLD}command${NC}       the exact command the script runs next"
echo -e "    ${DIM}|${NC} output        that command's output, unmodified"
echo -e "    ${GREEN}${BOLD}CHECK PASS${NC}/${RED}${BOLD}FAIL${NC}   the script's verdict, computed from the output above it"
echo -e "  Services run in Incus containers; the MTD controller runs on this host (${MTD_CONTROLLER_URL})."
echo -e "  Attacks come from the ssle-atk-* containers. Outputs go to ${DEMO_DIR}."

# Deployment timings, read from the controller (nothing is reconfigured)
MTD_OVERLAP=$(mtd_status_field '.overlap_secs' | cut -d. -f1)
MTD_DRAIN=$(mtd_status_field '.drain_secs' | cut -d. -f1)
MTD_COOLDOWN=$(mtd_status_field '.cooldown_secs' | cut -d. -f1)
MTD_DECOY=$(mtd_status_field '.decoy_secs' | cut -d. -f1)
MTD_INTERVAL=$(mtd_status_field '.interval_secs' | cut -d. -f1)
MTD_JITTER=$(mtd_status_field '.jitter_secs' | cut -d. -f1)
[ -n "$MTD_OVERLAP" ] && [ -n "$MTD_COOLDOWN" ] || fail_preflight "The MTD controller at ${MTD_CONTROLLER_URL} does not answer /status with the token of ${MTD_STATE_DIR}."

# Everything this run checks is newer than these marks
RUN_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
RUN_START_EPOCH=$(date +%s)
WAZUH_MARK=$(incus exec "$WAZUH_CT" -- sh -c "wc -l < ${WAZUH_ALERTS}" 2>/dev/null | tr -dc '0-9')
WAZUH_MARK=${WAZUH_MARK:-0}
# Today's dated alerts file, found as the hard link of alerts.json (see wazuh_alerts_cmd)
WAZUH_DAY_LOG=$(incus exec "$WAZUH_CT" -- find "$(dirname "$WAZUH_ALERTS")" -samefile "$WAZUH_ALERTS" -name 'ossec-alerts-*.json' 2>/dev/null | head -n 1)
WAZUH_AR_MARK=$(incus exec "$WAZUH_CT" -- sh -c "wc -l < ${WAZUH_AR_LOG}" 2>/dev/null | tr -dc '0-9')
WAZUH_AR_MARK=${WAZUH_AR_MARK:-0}

# ==============================================================================
# PART 0: the deployment
# ==============================================================================
part "0" "The deployment under test"

scene "0.1" "Containers, controller, monitoring"
say "deploy.sh built: the registry, 4 BFT replicas, a pool of ingestion containers (the moving"
say "gateway), analytics, a sensor, exporters, Prometheus with Alertmanager, and Wazuh. The"
say "MTD controller runs on the host. Throw-away attacker containers are created now."
pause
echo -e "${DIM}  (creating ${#ATTACKER_ROLES[@]} attacker containers from ${ATTACKER_IMAGE}; setup log: ${DEMO_DIR}/attackers_setup.log)${NC}"
{
    for role in "${ATTACKER_ROLES[@]}"; do
        incus delete -f "$(atk "$role")" 2>/dev/null || true
    done
    for role in "${ATTACKER_ROLES[@]}"; do
        incus launch "$ATTACKER_IMAGE" "$(atk "$role")" &
    done
    wait
} > "${DEMO_DIR}/attackers_setup.log" 2>&1
ATTACKERS_CREATED=true
attackers_have_ip() {
    local role
    refresh_ips
    for role in "${ATTACKER_ROLES[@]}"; do
        [ -n "$(atk_ip "$role")" ] || return 1
    done
}
wait_until 90 attackers_have_ip || true
{
    for role in "${ATTACKER_ROLES[@]}"; do
        incus file push ./bin/attacker "$(atk "$role")/usr/local/bin/attacker" --mode 0755
        incus file push ./scripts/demo_client.py "$(atk "$role")/usr/local/bin/demo_client.py" --mode 0755
    done
    # The scout also sends the oversized body of scene C.5 with curl
    incus exec "$(atk scout)" -- sh -c 'command -v curl || (apt-get update && apt-get install -y curl)'
} >> "${DEMO_DIR}/attackers_setup.log" 2>&1

run_cmd "incus list -c ns4 'ssle-|prometheus-|wazuh-'" 60
check "4 BFT replica containers running" test "$(out_count '\| ssle-storage-r[0-9]+ +\| RUNNING')" -eq 4
check "${#POOL_CTS[@]} ingestion pool containers running" test "$(out_count '\| ssle-ingestion-p[0-9]+ +\| RUNNING')" -eq "${#POOL_CTS[@]}"
check "Prometheus and Wazuh containers running" bash -c "grep -Eq '\\| ${PROM_CT} +\\| RUNNING' '$OUT' && grep -Eq '\\| ${WAZUH_CT} +\\| RUNNING' '$OUT'"
check "${#ATTACKER_ROLES[@]} attacker containers running with an address" attackers_have_ip
run_cmd "curl -s -H \"Authorization: Bearer \$MTD_TOKEN\" ${MTD_CONTROLLER_URL}/status | jq -c '{backend, pool, pool_images, active: .active.url, interval_secs, overlap_secs, drain_secs, cooldown_secs, decoy_secs}'"
check "The controller drives the Incus pool and has an active gateway" out_has '"backend":"incus".*"active":"http://[0-9.]+:[0-9]+"'
run_cmd "incus exec ${WAZUH_CT} -- /var/ossec/bin/agent_control -l | grep -E 'Name: (ssle-|${WAZUH_CT})'" 20
check "A Wazuh agent is active on every core container (${#AGENT_CTS[@]})" test "$(out_count 'Name: ssle-.*Active')" -ge "${#AGENT_CTS[@]}"
say "Wazuh's firewall-drop blocks an attacker on every agent. No deployment address may be"
say "blocked before the demo starts (the host ${HOST_BRIDGE_IP} is the MTD controller's address):"
run_cmd "for c in ${AGENT_CTS[*]}; do incus exec \$c -- iptables -S INPUT | grep -- '-j DROP' | sed \"s/^/\$c: /\"; done"
internal_not_blocked() {
    local ct ip
    for ct in "${!CT_IP[@]}"; do
        [[ "$ct" == ssle-atk-* ]] && continue
        ip="${CT_IP[$ct]}"
        [ -n "$ip" ] && grep -q -- "-s ${ip}/" "$OUT" && return 1
    done
    ! grep -q -- "-s ${HOST_BRIDGE_IP}/" "$OUT"
}
check "No deployment address (host, services, replicas) is blocked" internal_not_blocked

scene "0.2" "Service discovery and the hidden gateway"
say "The registry lists every service with its hierarchical name (FQSN). The moving gateway is"
say "only revealed to signed lookups (HMAC key of the sensors): an outsider must scan for it."
pause
run_cmd "curl -s ${REGISTRY_URL}/services | jq -r '.[] | [.kind, .url, .name] | @tsv' | column -t"
check "4 storage replicas registered with their FQSN" test "$(out_count 'storage-replica')" -ge 4
check "The ingestion gateway is not in the unsigned listing" test "$(out_count '^ingestion ')" -eq 0
run_cmd "incus exec $(atk scout) -- python3 /usr/local/bin/demo_client.py lookup http://ssle-registry.incus:5050 /services/ingestion --unsigned"
check "Unsigned lookup from the attacker's container refused (HTTP 403)" out_has '^HTTP 403'
run_cmd "python3 scripts/demo_client.py lookup ${REGISTRY_URL} /services/ingestion"
check "Signed lookup returns the gateway's current endpoint in the pool" out_has '^HTTP 200 .*"url": ?"http://[0-9.]+:[0-9]+"'

scene "0.3" "Signed telemetry through the gateway into the BFT storage"
say "The sensor container signs a reading every 5 s. The gateway verifies it, then writes it"
say "to the replicated storage and waits for f + 1 = 2 matching replies."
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
say "Mechanism: 4 replicas (one container each) order every write with PBFT, all messages signed"
say "with Ed25519; clients accept a result only when f + 1 = 2 replicas return the same one."
say "Why it works: any two quorums of 2f + 1 = 3 replicas share at least one honest replica."

scene "A.1" "Normal operation"
say "All replicas execute the same requests in the same order: same view, same last executed"
say "request, same state digest (a hash of the stored data)."
pause
wait_until 20 replicas_consistent 0 1 2 3 || true
run_cmd "$SHOW_REPLICAS"
check "All 4 replicas report the same last_executed and state digest" replicas_consistent 0 1 2 3

scene "A.2" "Forged consensus messages from outside the replica set"
say "Threat: an attacker who reaches the replicas injects PRE-PREPARE/PREPARE/COMMIT messages"
say "and client writes with forged or missing signatures. Defense: every message is verified."
say "Wazuh reads the replicas' logs; the forger may also be blocked for its request rate."
pause
run_cmd "incus exec $(atk forger) -- attacker -mode bft-forge -target ${REPLICA_DNS_LIST} -requests 40 -concurrency 2 -delay 0 2>&1 | grep -E 'Successful|Forbidden|Total'"
check "No forged message or write accepted (0 x 2xx)" out_has 'Successful \(2xx\): *0 '
check "Forgeries rejected with HTTP 403" out_has 'Forbidden/Blocked: *[1-9]'
run_cmd "curl -s ${REPLICA_URLS[0]}/metrics | grep '^bft_rejected_messages_total'"
check "Replica r1 counts the rejected messages" out_has 'bft_rejected_messages_total\{.*\} [1-9]'
FORGER_IP=$(atk_ip forger)
say "Waiting for Wazuh to raise the forged-message alerts (source ${FORGER_IP})..."
wait_until 45 wazuh_has "(.rule.id == \"100210\" or .rule.id == \"100211\") and .data.srcip == \"${FORGER_IP}\"" || true
run_cmd "$(wazuh_rows_cmd "(.rule.id == \"100210\" or .rule.id == \"100211\") and .data.srcip == \"${FORGER_IP}\"" 2)"
check "Wazuh alert: forged BFT messages from the attacker's address ${FORGER_IP}" out_has "^1002(10|11)	.*	${FORGER_IP//./\\.}	"

scene "A.3" "A backup replica goes down"
PRIMARY=$(current_primary)
PRIMARY_IDX=$(( ${PRIMARY#r} - 1 ))
BACKUP_IDX=$(( (PRIMARY_IDX + 3) % 4 ))
BACKUP="r$((BACKUP_IDX + 1))"
say "Threat: a replica crashes or is taken down. The primary is ${PRIMARY}; ${BACKUP} is stopped now"
say "(systemd restarts a crashed replica within 2 s, so the demo stops its service)."
say "Defense: a quorum of 2f + 1 = 3 replicas is enough to commit. Prometheus reports the outage."
pause
stop_replica_shown "$BACKUP_IDX"
for t in 22.1 22.2 22.3; do
    run_cmd "$(ingest_cmd --device demo-sensor --temp $t)"
    check "Reading ${t} committed with ${BACKUP} down" out_has "^HTTP 200 .*\"temperature\": ?${t}"
    sleep 1
done
prom_alert_firing() { # <alertname> [instance regex]
    curl -s -m 5 "${PROM_URL}/api/v1/alerts" | jq -e --arg a "$1" --arg i "${2:-.}" \
        '[.data.alerts[] | select(.labels.alertname == $a and .state == "firing" and ((.labels.instance // "") | test($i)))] | length > 0' > /dev/null 2>&1
}
say "Waiting for Prometheus to fire BFTReplicaDown (the replica must be down for 15 s)..."
wait_until 75 prom_alert_firing BFTReplicaDown "ssle-storage-${BACKUP}" || true
run_cmd "curl -s ${PROM_URL}/api/v1/alerts | jq -c '.data.alerts[] | select(.labels.alertname == \"BFTReplicaDown\") | {alert: .labels.alertname, instance: .labels.instance, state, since: .activeAt}'"
check "Prometheus fired BFTReplicaDown for ${BACKUP}" out_has "\"instance\":\"ssle-storage-${BACKUP}[.:].*\"state\":\"firing\""
say "${BACKUP} restarts with its old database. It missed requests, so it catches up at the next"
say "stable checkpoint (every 50 requests) by state transfer. One signed reading every 2 s until then:"
start_replica_shown "$BACKUP_IDX"
wait_until 30 replica_up "$BACKUP_IDX" || true
write_until 70 replicas_consistent 0 1 2 3 || true
say "(${WRITES} readings were written)"
run_cmd "$SHOW_REPLICAS"
check "${BACKUP} caught up: all 4 replicas in the same state again" replicas_consistent 0 1 2 3
run_cmd "curl -s ${REPLICA_URLS[$BACKUP_IDX]}/metrics | grep '^bft_state_transfers_total'"
check "${BACKUP} used state transfer" out_has 'bft_state_transfers_total\{.*\} [1-9]'

scene "A.4" "Primary goes down, then an equivocating primary"
PRIMARY=$(current_primary)
PRIMARY_IDX=$(( ${PRIMARY#r} - 1 ))
OLD_VIEW=$(replica_health "$PRIMARY_IDX" view)
EQUIV_IDX=$(( (PRIMARY_IDX + 1) % 4 ))
EQUIV="r$((EQUIV_IDX + 1))"
say "Threat 1: the primary (${PRIMARY}, view ${OLD_VIEW}) goes down, so nothing gets ordered."
say "Threat 2: the next primary in line (${EQUIV}) is compromised and sends conflicting orderings"
say "to different backups. ${EQUIV} restarts with BFT_BYZANTINE_MODE=equivocate, then ${PRIMARY} is stopped."
say "Defense: backups commit only with 2f + 1 matching messages; when a request is not executed"
say "in time they suspect the primary and move to the next view (view change)."
pause
A4_EPOCH=$(date +%s)
start_replica_shown "$EQUIV_IDX" equivocate
wait_until 30 replica_up "$EQUIV_IDX" || true
show_listening "$EQUIV_IDX"
check "${EQUIV} runs in Byzantine mode equivocate (its own start-up line)" out_has 'Byzantine mode: equivocate'
say "Writing until ${EQUIV} is in the same view and state as the others (it must be able to lead)..."
write_until 70 replicas_consistent 0 1 2 3 || true
check "All 4 replicas in the same state before ${PRIMARY} goes down" replicas_consistent 0 1 2 3
stop_replica_shown "$PRIMARY_IDX"
say "Writing until a write commits again (the first attempts wait for the view changes)..."
write_succeeds() {
    python3 scripts/demo_client.py --timeout 15 ingest --registry "$REGISTRY_URL" --device demo-sensor --temp 23.0 2>/dev/null | grep -q '^HTTP 200'
}
wait_until 90 write_succeeds || true
run_cmd "$(ingest_cmd --device demo-sensor --temp 23.1)"
check "Writes commit again after the view changes" out_has '^HTTP 200'
run_cmd "incus exec ${REPLICA_CTS[$EQUIV_IDX]} -- journalctl -u ssle-storage-replica --since @${A4_EPOCH} --no-pager -o cat | grep '\\[BYZANTINE\\]' | tail -n 1"
check "${EQUIV} did equivocate as primary (its own log)" out_has 'equivocating'
HONEST_IDX=$(( (PRIMARY_IDX + 2) % 4 ))
run_cmd "incus exec ${REPLICA_CTS[$HONEST_IDX]} -- awk '\$2 >= \"ts=${RUN_START}\"' /var/log/ssle/bft_events.log | grep 'type=view_change' | grep -E 'suspected_primary=(${PRIMARY}|${EQUIV}) ' | tail -n 2"
check "Backups suspected the stopped primary ${PRIMARY} or the equivocating ${EQUIV}" out_has "suspected_primary=(${PRIMARY}|${EQUIV}) "
run_cmd "curl -s ${REPLICA_URLS[$HONEST_IDX]}/health | jq -c '{replica_id, view, primary}'"
NEW_PRIMARY=$(replica_health "$HONEST_IDX" primary)
check "An honest replica leads now (${NEW_PRIMARY}; neither ${PRIMARY} nor ${EQUIV})" \
    test -n "$NEW_PRIMARY" -a "$NEW_PRIMARY" != "$PRIMARY" -a "$NEW_PRIMARY" != "$EQUIV"
say "${PRIMARY} restarts and ${EQUIV} is restored to honest code; both rejoin in the new view."
start_replica_shown "$PRIMARY_IDX"
start_replica_shown "$EQUIV_IDX"
wait_until 30 replica_up "$EQUIV_IDX" || true
write_until 70 replicas_consistent 0 1 2 3 || true
run_cmd "$SHOW_REPLICAS"
check "All 4 replicas in the same view and state" replicas_consistent 0 1 2 3

scene "A.5" "Tampering replica"
PRIMARY=$(current_primary)
PRIMARY_IDX=$(( ${PRIMARY#r} - 1 ))
TAMPER_IDX=$(( (PRIMARY_IDX + 2) % 4 ))
TAMPER="r$((TAMPER_IDX + 1))"
say "Threat: a compromised replica stores and reports altered temperatures."
say "${TAMPER} restarts with BFT_BYZANTINE_MODE=tamper."
say "Defense: clients accept a result only when f + 1 replicas return the same answer."
pause
start_replica_shown "$TAMPER_IDX" tamper
wait_until 30 replica_up "$TAMPER_IDX" || true
show_listening "$TAMPER_IDX"
check "${TAMPER} runs in Byzantine mode tamper (its own start-up line)" out_has 'Byzantine mode: tamper'
say "Writing until ${TAMPER} has caught up with the others..."
write_until 70 replicas_consistent 0 1 2 3 || true
say "Writing readings until a reply of ${TAMPER} has been caught disagreeing (at least 3, at most 6):"
BFT_CLIENT_CTS="${POOL_CTS[*]} ssle-analytics"
tamper_caught() {
    local c
    for c in $BFT_CLIENT_CTS; do
        incus exec "$c" -- awk -v t="ts=${RUN_START}" '$2 >= t' /var/log/ssle/bft_events.log 2>/dev/null
    done | grep -Eq "type=divergent_reply .*divergent_replicas=\[[^]]*${TAMPER}"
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
    sleep 1
done
sleep 2
run_cmd "$SHOW_REPLICAS"
tamper_state_differs() {
    local honest=() i
    for i in 0 1 2 3; do
        [ "$i" -ne "$TAMPER_IDX" ] && honest+=("$i")
    done
    replicas_consistent "${honest[@]}" && ! replicas_consistent "${honest[0]}" "$TAMPER_IDX"
}
check "The 3 honest replicas agree; ${TAMPER} holds a different state (its stored values were altered)" tamper_state_differs
run_cmd "for c in ${BFT_CLIENT_CTS}; do incus exec \$c -- awk '\$2 >= \"ts=${RUN_START}\"' /var/log/ssle/bft_events.log; done | grep 'type=divergent_reply' | tail -n 2"
check "The BFT clients (gateway, analytics) logged ${TAMPER}'s divergent replies" out_has "divergent_replicas=\[[^]]*${TAMPER}"
say "Waiting for Wazuh to raise the faulty-replica alert (rule 100204)..."
wait_until 45 wazuh_has "(.rule.id == \"100204\" or .rule.id == \"100205\") and ((.full_log // \"\") | test(\"${TAMPER}\"))" || true
run_cmd "$(wazuh_rows_cmd '.rule.id == "100204" or .rule.id == "100205"' 2)"
check "Wazuh alert: faulty BFT replica [${TAMPER}]" out_has "^10020[45]	.*\[${TAMPER}\]"
say "${TAMPER} is restored to honest code; its database still holds the tampered values. It finds"
say "out at the next checkpoint (every 50 executed requests on the deployment)."
start_replica_shown "$TAMPER_IDX"
wait_until 30 replica_up "$TAMPER_IDX" || true
tamper_repaired() {
    [ "$(replica_metric "$TAMPER_IDX" bft_state_repairs_total)" -ge 1 ] && replicas_consistent 0 1 2 3
}
say "Writing one signed reading every 2 s until the checkpoint (at most 70)..."
write_until 70 tamper_repaired || true
say "(${WRITES} readings were written)"
run_cmd "incus exec ${REPLICA_CTS[$TAMPER_IDX]} -- awk '\$2 >= \"ts=${RUN_START}\"' /var/log/ssle/bft_events.log | grep 'type=state_repair' | tail -n 1"
check "${TAMPER} detected its corrupted state at a checkpoint and repaired it" out_has "type=state_repair replica=${TAMPER}"
run_cmd "$SHOW_REPLICAS"
check "All 4 replicas in the same state again" replicas_consistent 0 1 2 3

scene "A.6" "Beyond the threshold: f + 1 = 2 replicas down"
PRIMARY=$(current_primary)
PRIMARY_IDX=$(( ${PRIMARY#r} - 1 ))
DOWN_A=$(( (PRIMARY_IDX + 1) % 4 ))
DOWN_B=$(( (PRIMARY_IDX + 2) % 4 ))
say "Limit: with n = 4 the system tolerates only f = 1 fault. r$((DOWN_A + 1)) and r$((DOWN_B + 1)) are stopped: no quorum"
say "of 2f + 1 = 3 can form, so writes and reads must fail instead of returning unsafe results."
pause
stop_replica_shown "$DOWN_A"
stop_replica_shown "$DOWN_B"
run_cmd "python3 scripts/demo_client.py --timeout 30 ingest --registry ${REGISTRY_URL} --device demo-sensor --temp 25.5"
check "The write is not committed with 2 of 4 replicas down" bash -c "! grep -q '^HTTP 200' '$OUT'"
run_cmd "curl -s -m 30 -w ' HTTP %{http_code}\n' ${ANALYTICS_URL}/average"
check "Analytics refuses to answer without a quorum" bash -c "! grep -q 'HTTP 200' '$OUT'"
say "Waiting for Prometheus to fire BFTQuorumLost (more than f replicas down for 10 s)..."
wait_until 75 prom_alert_firing BFTQuorumLost || true
run_cmd "curl -s ${PROM_URL}/api/v1/alerts | jq -c '.data.alerts[] | select(.labels.alertname == \"BFTQuorumLost\") | {alert: .labels.alertname, state, summary: .annotations.summary}'"
check "Prometheus fired BFTQuorumLost" out_has '"state":"firing"'
say "Both replicas come back: liveness returns."
start_replica_shown "$DOWN_A"
start_replica_shown "$DOWN_B"
write_succeeds() {
    python3 scripts/demo_client.py --timeout 15 ingest --registry "$REGISTRY_URL" --device demo-sensor --temp 25.7 2>/dev/null | grep -q '^HTTP 200'
}
wait_until 120 write_succeeds || true
run_cmd "$(ingest_cmd --device demo-sensor --temp 25.8)"
check "Writes commit again" out_has '^HTTP 200'
write_until 70 replicas_consistent 0 1 2 3 || true
run_cmd "$SHOW_REPLICAS"
check "All 4 replicas converge after every fault scenario" replicas_consistent 0 1 2 3
run_cmd "python3 scripts/demo_client.py lookup ${REGISTRY_URL} /services/locate/${TAMPER} | cut -c1-220"
check "A faulty replica is located by its ID through the registry (FQSN, host, container)" out_has "\.${TAMPER}\.storage-replica"

# ==============================================================================
# PART B: Moving Target Defense
# ==============================================================================
part "B" "Moving Target Defense: the ingestion gateway keeps changing its endpoint"
say "Threat: an attacker maps the internet-facing gateway once, then attacks that address."
say "Why it matters: a static endpoint keeps the attacker's reconnaissance valid forever."
say "Mechanism: the controller moves the gateway to a random pool container and port (timer and"
say "alerts); only its signed registry entries count; sensors re-resolve through signed lookups;"
say "retired endpoints get a logging decoy; members differ in base image and build."
say "Why it works: the attacker's knowledge expires at every rotation, while legitimate clients"
say "learn the new address through a channel the attacker cannot use."

scene "B.1" "Registry hardening: only the controller can move the gateway"
say "Threat: redirect the sensors by rewriting the registry entry (Project 1 rogue registration)."
say "Defense: ingestion entries need the controller's Ed25519 signature; discovery needs an HMAC."
pause
run_cmd "incus exec $(atk scout) -- attacker -mode rogue-register -registry http://ssle-registry.incus:5050 -target http://$(atk_ip scout):6666 -admin-token ${ADMIN_TOKEN} 2>/dev/null | grep '^ROGUE'"
check "Every rogue registry operation rejected (HTTP 403)" bash -c "[ \$(grep -c '^ROGUE ' '$OUT') -ge 7 ] && ! grep '^ROGUE ' '$OUT' | grep -qv '=403\$'"
run_cmd "python3 scripts/demo_client.py lookup ${REGISTRY_URL} /services/ingestion"
ACTIVE_URL=$(mtd_status_field '.active.url')
check "The registry still has one gateway entry: the controller's ${ACTIVE_URL}" \
    out_json --arg u "$ACTIVE_URL" 'length == 1 and .[0].url == $u'
SCOUT_IP=$(atk_ip scout)
wait_until 45 wazuh_has ".rule.id == \"100109\" and .data.srcip == \"${SCOUT_IP}\"" || true
run_cmd "$(wazuh_rows_cmd ".rule.id == \"100109\" and .data.srcip == \"${SCOUT_IP}\"" 2)"
check "Wazuh alert: rogue registry write from ${SCOUT_IP} (rule 100109, alert only)" out_has "^100109	"

scene "B.2" "Rotation under live traffic"
say "The controller starts a new instance on a random pool container and port, registers it"
say "(signed), keeps the old one serving for ${MTD_OVERLAP} s, then drains it for ${MTD_DRAIN} s and stops it. The"
say "sensor container sends a reading every 5 s and re-resolves the gateway through the registry."
pause
run_cmd "$SHOW_ACTIVE"
ACCEPTED_BEFORE=$(sensor_field readings_accepted)
LOST_BEFORE=$(sensor_field readings_lost)
run_cmd "$SHOW_SENSOR"
RETIRED=()
RETIRED_MEMBER=()
for i in 1 2; do
    OLD_URL=$(mtd_status_field '.active.url')
    OLD_MEMBER=$(mtd_status_field '.active.member')
    run_cmd "$ROTATE"
    check "Rotation ${i}: new endpoint registered" out_has '"new":"http://[0-9.]+:[0-9]+"'
    run_cmd "curl -s -o /dev/null -w 'old endpoint ${OLD_URL}: HTTP %{http_code}\n' ${OLD_URL}/health"
    check "The old endpoint still serves during the overlap" out_has 'HTTP 200'
    RETIRED+=("$OLD_URL")
    RETIRED_MEMBER+=("$OLD_MEMBER")
    sleep 3
done
FIRST_RETIRED_AT=$(date +%s)
say "Waiting $((MTD_OVERLAP + MTD_DRAIN + 12)) s (overlap + drain) while the sensor keeps sending..."
sleep $((MTD_OVERLAP + MTD_DRAIN + 12))
run_cmd "$SHOW_SENSOR"
ACCEPTED_DELTA=$(( $(sensor_field readings_accepted) - ACCEPTED_BEFORE ))
LOST_DELTA=$(( $(sensor_field readings_lost) - LOST_BEFORE ))
check "Sensor kept delivering across both rotations (+${ACCEPTED_DELTA} accepted, +${LOST_DELTA} lost)" test "$LOST_DELTA" -eq 0 -a "$ACCEPTED_DELTA" -ge 3
check "The sensor follows the new endpoint" bash -c "grep -q \"$(mtd_status_field '.active.url')\" '$OUT'"
run_cmd "for c in ${POOL_CTS[*]}; do incus exec \$c -- systemctl list-units --no-legend 'ssle-ingestion-mtd-*' 'ssle-mtd-decoy-*' | sed \"s/^/\$c: /\"; done"
check "Exactly 1 ingestion instance left running in the pool (the others are decoys)" test "$(out_count 'ssle-ingestion-mtd-[0-9]+\.service +loaded active running')" -eq 1

scene "B.3" "Decoys on retired endpoints"
say "A retired endpoint is not simply closed: for ${MTD_DECOY} s a decoy holds it, answers 410 Gone and"
say "logs every hit with its source. Sensors treat 410 as 'moved' and re-resolve; an attacker who"
say "keeps using the old address is now visible. Decoy hits only raise alerts: no block, no rotation."
pause
run_cmd "incus exec $(atk scout) -- python3 /usr/local/bin/demo_client.py ingest --url ${RETIRED[0]} --unsigned"
check "The retired endpoint answers 410 Gone" out_has '^HTTP 410'
run_cmd "incus exec $(atk scout) -- attacker -mode mtd-stale -skip-scan -target ${RETIRED[0]} -duration 6 -concurrency 1 -delay 300 2>/dev/null | grep '^STALE_'"
check "Every request of the stale attacker got the decoy's 410 (none reached a gateway)" bash -c "grep -Eq '^STALE_DECOY_ANSWERS=[1-9]' '$OUT' && grep -q '^STALE_ANSWERED=0' '$OUT'"
run_cmd "incus exec ${RETIRED_MEMBER[0]} -- grep 'src=${SCOUT_IP} ' /var/log/ssle/mtd_decoy.log | tail -n 2"
check "The decoy on ${RETIRED_MEMBER[0]} logged the hits with the attacker's address" out_has "^MTD_DECOY_HIT .*src=${SCOUT_IP//./\\.} endpoint=${RETIRED[0]} "
say "Waiting for Wazuh to raise the decoy alerts (100310 per hit, 100311 for repeated hits)..."
wait_until 45 wazuh_has ".rule.id == \"100311\" and .data.srcip == \"${SCOUT_IP}\"" || true
run_cmd "$(wazuh_rows_cmd ".rule.id == \"100310\" and .data.srcip == \"${SCOUT_IP}\"" 1)"
run_cmd "$(wazuh_rows_cmd ".rule.id == \"100311\" and .data.srcip == \"${SCOUT_IP}\"" 1)"
check "Wazuh alert: ${SCOUT_IP} keeps using a retired endpoint (rule 100311)" out_has "^100311	"
run_cmd "$(show_blocks_cmd "$SCOUT_IP" "${RETIRED_MEMBER[0]}" ssle-registry)"
check "Decoy hits are alert-only: the scout is not blocked" bash -c "! grep -q -- '-j DROP' '$OUT'"
run_cmd "curl -s -H \"Authorization: Bearer \$MTD_TOKEN\" ${MTD_CONTROLLER_URL}/status | jq -c '.decoys[] | {url, member, expires_at}'"
check "The controller tracks both decoys" bash -c "grep -q '${RETIRED[0]}' '$OUT' && grep -q '${RETIRED[1]}' '$OUT'"

scene "B.4" "Attacker reconnaissance"
say "The attacker first asks the registry (refused without the sensors' key), then scans all"
say "$((MTD_PORT_MAX - MTD_PORT_MIN + 1)) ports of the range on the ${#POOL_CTS[@]} pool containers to find the gateway."
pause
wait_settled 10
run_cmd "incus exec $(atk scout) -- attacker -mode mtd-recon -registry http://ssle-registry.incus:5050 -scan-hosts ${POOL_IP_LIST} -scan-ports ${MTD_PORT_MIN}-${MTD_PORT_MAX} 2>/dev/null | grep '^RECON'"
check "The registry refused the attacker's discovery (HTTP 403)" out_has '^RECON_REGISTRY_STATUS=403'
check "Only a port scan found the gateway" out_has "^RECON_FOUND url=$(mtd_status_field '.active.url') "

scene "B.5" "An attack that Wazuh detects: block and move"
say "Another attacker scans once, then floods the address it found with forged readings. Wazuh"
say "sees the 401s in the gateway's access log (rule 100104): firewall-drop blocks the attacker on"
say "every agent, and the mtd-rotate active response asks the controller to move the gateway."
pause
wait_settled 20
STALE_IP=$(atk_ip stale)
B5_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ATTACKED=$(active_hostport)
ATTACKED_MEMBER=$(mtd_status_field '.active.member')
STALE_OUT="${DEMO_DIR}/mtd_stale.out"
: > "$STALE_OUT"
run_bg "incus exec $(atk stale) -- attacker -mode mtd-stale -scan-hosts ${POOL_IP_LIST} -scan-ports ${MTD_PORT_MIN}-${MTD_PORT_MAX} -duration 25 -concurrency 2 -delay 50" "$STALE_OUT"
STALE_PID=$BG_PID
say "Waiting for the attacker to finish..."
wait "$STALE_PID" 2>/dev/null || true
# The checks below are about the endpoint the attacker really chose
CHOSEN=$(attacked_hostport "$STALE_OUT")
if [ -n "$CHOSEN" ] && [ -n "$(member_of "$CHOSEN")" ]; then
    ATTACKED="$CHOSEN"
    ATTACKED_MEMBER=$(member_of "$CHOSEN")
fi
run_cmd "sed -n '/Attack Timeline/,\$p' ${STALE_OUT}" 40
check "The attacker lost its target" out_has '^STALE_RESULT=target_lost'
check "The attacker's forged readings were rejected first" out_has '^ +[0-9]+ +\| +[0-9]+ +\| +[1-9]'
wait_until 30 wazuh_has ".rule.id == \"100104\" and .data.srcip == \"${STALE_IP}\"" || true
run_cmd "$(wazuh_rows_cmd ".rule.id == \"100104\" and .data.srcip == \"${STALE_IP}\"" 1)"
check "Wazuh alert: forged readings from ${STALE_IP} (rule 100104)" out_has "^100104	"
run_cmd "$(show_blocks_cmd "$STALE_IP" "$ATTACKED_MEMBER" ssle-registry "${REPLICA_CTS[0]}")"
check "firewall-drop blocks ${STALE_IP} on the attacked member and on the other agents" test "$(out_count '-j DROP')" -ge 3
run_cmd "incus exec ${WAZUH_CT} -- tail -n +$((WAZUH_AR_MARK + 1)) ${WAZUH_AR_LOG} | grep 'mtd_rotate: rule=100104' | grep '${STALE_IP}' | tail -n 1"
check "Wazuh's mtd-rotate active response called the controller" out_has 'mtd_rotate: rule=100104 .*-> HTTP'
run_cmd "awk '\$2 >= \"ts=${B5_START}\"' ${MTD_EVENT_LOG_PATH} | grep -E '^MTD_TRIGGER source=wazuh .*action=rotating|^MTD_ROTATION ' | cut -c1-200 | head -n 2"
check "The controller accepted the Wazuh trigger and rotated" out_has '^MTD_ROTATION .*trigger=wazuh'
check "The attacked endpoint ${ATTACKED} is no longer the active one" test "$(active_hostport)" != "$ATTACKED"

scene "B.6" "Reactive rotation from a real flood, and from Alertmanager"
FLOOD_IP=$(atk_ip flood)
say "Prometheus (alert IngestionRequestFlood, through Alertmanager) and Wazuh (rules 100102 and"
say "100106) both watch for floods. A real flood comes first; the cooldown of ${MTD_COOLDOWN} s is waited out."
say "The flooder opens 60 connections at once: the gateway's token bucket (45 requests) is empty"
say "within the first wave, before Wazuh can react to the first rejected request and block it."
pause
sleep $((MTD_COOLDOWN + 1))
wait_settled 20
GW=$(mtd_status_field '.active.url')
ATTACKED=$(active_hostport)
ATTACKED_MEMBER=$(mtd_status_field '.active.member')
B6_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
run_cmd "incus exec $(atk flood) -- attacker -mode flood -target ${GW} -concurrency 60 -delay 0 -duration 20 2>&1 | grep -E '^ +(Total Completed|Successful|Throttled|Forbidden|Failed)'"
check "Flood throttled with HTTP 429" out_has 'Throttled.*: *[1-9]'
wait_until 30 wazuh_has "(.rule.id == \"100106\" or .rule.id == \"100102\") and .data.srcip == \"${FLOOD_IP}\"" || true
run_cmd "$(wazuh_rows_cmd "(.rule.id == \"100106\" or .rule.id == \"100102\") and .data.srcip == \"${FLOOD_IP}\"" 2)"
check "Wazuh alert: flood from ${FLOOD_IP} (rule 100102 or 100106)" out_has '^1001(02|06)	'
run_cmd "$(show_blocks_cmd "$FLOOD_IP" "$ATTACKED_MEMBER" ssle-registry)"
check "firewall-drop blocks the flooder" out_has '-j DROP'
run_cmd "awk '\$2 >= \"ts=${B6_START}\"' ${MTD_EVENT_LOG_PATH} | grep -E '^MTD_TRIGGER .*action=rotating|^MTD_ROTATION ' | cut -c1-200 | head -n 2"
check "A reactive trigger moved the gateway off the flooded endpoint" out_has '^MTD_ROTATION .*trigger=(wazuh|prometheus)'
say "Prometheus saw the same flood in the gateway's own counters. Its alert needs 10 s of sustained"
say "flooding ('for: 10s'), and Wazuh blocked the source sooner; the alert state is shown as it is."
run_cmd "curl -s -G ${PROM_URL}/api/v1/query --data-urlencode 'query=sum by (instance) (increase(ingestion_requests_total{code=\"429\"}[2m]))' | jq -c '.data.result[] | {instance: .metric.instance, throttled_last_2m: .value[1]}'"
check "Prometheus counted the 429s of the flooded instance ${ATTACKED}" \
    bash -c "grep -F '\"instance\":\"${ATTACKED}\"' '$OUT' | grep -Eq '\"throttled_last_2m\":\"[1-9]'"
run_cmd "curl -s ${PROM_URL}/api/v1/alerts | jq -c '.data.alerts[] | select(.labels.alertname == \"IngestionRequestFlood\") | {alert: .labels.alertname, instance: .labels.instance, state}'"

say "The Prometheus path: an IngestionRequestFlood alert for the current gateway is given to the"
say "deployed Alertmanager (amtool), which routes it to the controller's webhook with the token."
sleep $((MTD_COOLDOWN + 1))
wait_settled 20
ACTIVE_HOSTPORT=$(active_hostport)
B6B_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ALERT_END=$(date -u -d '+45 seconds' +%Y-%m-%dT%H:%M:%SZ)
run_cmd "incus exec ${PROM_CT} -- amtool --alertmanager.url=http://localhost:9093 alert add alertname=IngestionRequestFlood service=ingestion instance=${ACTIVE_HOSTPORT} severity=critical mtd_trigger=true --annotation=summary='Request flood on the ingestion gateway ${ACTIVE_HOSTPORT}' --end=${ALERT_END}"
run_cmd "incus exec ${PROM_CT} -- amtool --alertmanager.url=http://localhost:9093 alert query alertname=IngestionRequestFlood"
check "Alertmanager holds the alert for ${ACTIVE_HOSTPORT}" out_has "IngestionRequestFlood"
prometheus_rotated() {
    mtd_events_since 'MTD_ROTATION .*trigger=prometheus' | awk -v t="ts=${B6B_START}" '$2 >= t' | grep -q .
}
say "Waiting for Alertmanager to deliver it (group_wait 5 s)..."
wait_until 40 prometheus_rotated || true
run_cmd "awk '\$2 >= \"ts=${B6B_START}\"' ${MTD_EVENT_LOG_PATH} | grep -E '^MTD_(TRIGGER source=prometheus|ROTATION .*trigger=prometheus)' | cut -c1-200 | head -n 2"
check "Alertmanager's webhook made the controller rotate (trigger=prometheus)" out_has '^MTD_ROTATION .*trigger=prometheus'
check "The gateway moved away from ${ACTIVE_HOSTPORT}" test "$(active_hostport)" != "$ACTIVE_HOSTPORT"

say "The controller's filters, called directly with the requests Alertmanager and Wazuh send:"
run_cmd "curl -s -o /dev/null -w 'no token: HTTP %{http_code}\n' -X POST ${MTD_CONTROLLER_URL}/rotate"
check "The controller API requires its bearer token" out_has 'HTTP 401'
echo "{\"status\":\"firing\",\"alerts\":[{\"status\":\"firing\",\"labels\":{\"alertname\":\"IngestionRequestFlood\",\"service\":\"ingestion\",\"instance\":\"${ACTIVE_HOSTPORT}\"}}]}" > "${DEMO_DIR}/alert_stale.json"
run_cmd "curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" -d @${DEMO_DIR}/alert_stale.json ${MTD_CONTROLLER_URL}/trigger/alertmanager"
check "Alert about a retired endpoint: ignored (the attacker is on a stale address)" out_has '"action":"ignored"'
sleep $((MTD_COOLDOWN + 1))
wait_settled 10
ACTIVE_MEMBER=$(mtd_status_field '.active.member')
run_cmd "curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" -d '{\"rule_id\":\"100105\",\"agent_name\":\"${ACTIVE_MEMBER}\"}' ${MTD_CONTROLLER_URL}/trigger/wazuh"
check "Wazuh rule 100105 (a single HTTP 429) is not a rotation trigger: ignored" out_has '"action":"ignored"'
run_cmd "curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" -d '{\"rule_id\":\"100100\",\"agent_name\":\"${ACTIVE_MEMBER}\",\"srcip\":\"10.66.0.1\"}' ${MTD_CONTROLLER_URL}/trigger/wazuh"
check "Wazuh rule 100100 (Shellshock) on the active member ${ACTIVE_MEMBER}: rotating" out_has '"action":"rotating"'
# The second alert must name the new active member: wait until the rotation has finished
member_moved() {
    local member
    member=$(mtd_status_field '.active.member')
    [ -n "$member" ] && [ "$member" != "$ACTIVE_MEMBER" ]
}
wait_until 10 member_moved || true
run_cmd "curl -s -X POST -H \"Authorization: Bearer \$MTD_TOKEN\" -d '{\"rule_id\":\"100100\",\"agent_name\":\"$(mtd_status_field '.active.member')\",\"srcip\":\"10.66.0.1\"}' ${MTD_CONTROLLER_URL}/trigger/wazuh"
check "A second alert within the cooldown: suppressed" out_has '"action":"suppressed"'

scene "B.7" "Diversification of the pool: base images and builds"
say "The pool containers alternate base images (Ubuntu and Debian: different bash, glibc, OpenSSL)"
say "and each runs its own build of the gateway (randomized link order and padding), so an exploit"
say "tuned to one userland or one binary's memory layout does not carry over to the next member."
pause
run_cmd "for c in ${POOL_CTS[*]}; do echo \"\$c \$(incus exec \$c -- sh -c '. /etc/os-release; echo \$ID-\$VERSION_ID') \$(incus exec \$c -- sha256sum /usr/local/bin/ingestion | cut -c1-16)\"; done"
check "At least 2 different base images in the pool" test "$(awk '{print $2}' "$OUT" | sort -u | wc -l)" -ge 2
check "Every pool member runs a different binary" test "$(awk '{print $3}' "$OUT" | sort -u | wc -l)" -eq "${#POOL_CTS[@]}"
if [ -f "${VARIANT_DIR}/manifest.csv" ]; then
    run_cmd "cut -d, -f1,2,9 ${VARIANT_DIR}/manifest.csv | column -t -s,"
fi
sleep 1
for i in 1 2; do
    run_cmd "$ROTATE"
    NEW_URL=$(grep -o '"new":"[^"]*"' "$OUT" | cut -d'"' -f4)
    NEW_VARIANT=$(grep -o '"new_variant":"[^"]*"' "$OUT" | cut -d'"' -f4)
    run_cmd "curl -s ${NEW_URL}/health | jq -c '{build_variant, hmac_verification, shellshock_defense, rate_limit_enabled}'"
    check "Rotation ${i}: the new instance runs variant ${NEW_VARIANT}" bash -c "[ -n '${NEW_VARIANT}' ] && grep -q '\"build_variant\":\"${NEW_VARIANT}\"' '$OUT'"
done
VARIANT_ARGS=""
for ct in "${POOL_CTS[@]}"; do
    [ -f "${VARIANT_DIR}/ingestion-${ct}" ] && VARIANT_ARGS="${VARIANT_ARGS} variant/${ct#ssle-ingestion-}=${VARIANT_DIR}/ingestion-${ct}"
done
if [ -n "$VARIANT_ARGS" ] && [ -f ./bin/diversity_bench ] && [ -f ./bin/ingestion ]; then
    cp ./bin/ingestion "${DEMO_DIR}/ingestion_copy"
    run_cmd "./bin/diversity_bench -mode analyze baseline/a=./bin/ingestion baseline/b=${DEMO_DIR}/ingestion_copy${VARIANT_ARGS} 2>/dev/null | jq -c '.by_kind | to_entries[] | {pair: .key, same_address: .value.same_address_mean, anywhere: .value.anywhere_mean}'"
    check "Identical builds share every gadget address; the deployed variants share almost none (< 5%)" \
        bash -c "grep -q '\"pair\":\"baseline-baseline\",\"same_address\":1,' '$OUT' && grep '\"pair\":\"variant-variant\"' '$OUT' | jq -e '.same_address < 0.05' > /dev/null"
else
    say "The deployed variants are not in ${VARIANT_DIR} on this host; the gadget analysis is skipped."
fi

scene "B.8" "Rotation audit trail"
say "Every rotation (old endpoint, new endpoint, trigger, member, image, variant) and every trigger"
say "decision is logged on the host, and Wazuh reads it. Proactive rotations happen every ${MTD_INTERVAL} +/- ${MTD_JITTER} s."
pause
run_cmd "awk '\$2 >= \"ts=${RUN_START}\"' ${MTD_EVENT_LOG_PATH} | grep -o 'trigger=[a-z]*' | sort | uniq -c"
check "Rotations from the manual, Prometheus and Wazuh triggers are logged" \
    bash -c "grep -q 'trigger=manual' '$OUT' && grep -q 'trigger=prometheus' '$OUT' && grep -q 'trigger=wazuh' '$OUT'"
run_cmd "awk '\$2 >= \"ts=${RUN_START}\"' ${MTD_EVENT_LOG_PATH} | grep '^MTD_ROTATION' | tail -n 2"
check "Rotation lines name the old and new endpoints, image and variant" out_has '^MTD_ROTATION .*old=.* new=http.*new_image=[a-z]+-[0-9.]+ new_variant='

# ==============================================================================
# PART C: Project 1 defenses on the moving gateway
# ==============================================================================
part "C" "Project 1 defenses still hold on the moving gateway, and Wazuh reacts"
say "Each attack below comes from its own container: Wazuh blocks it afterwards on every agent."

GW=$(mtd_status_field '.active.url')
scene "C.1" "The gateway now"
say "Every rotated instance starts with the same hardening. The current endpoint is ${GW}."
pause
run_cmd "curl -s ${GW}/health | jq -c '{build_variant, rate_limit_enabled, input_validation_enabled, shellshock_defense, hmac_verification}'"
check "Rotated instance reports every defense enabled" \
    out_has '"rate_limit_enabled":true,"input_validation_enabled":true,"shellshock_defense":true,"hmac_verification":true'

scene "C.2" "Route and signal hijacking (MitM): tampering, replay, no signature"
say "Threat: an attacker on the path changes a reading, replays an old one, or sends its own."
say "Defense: HMAC-SHA256 over timestamp and body, with a 10 s replay window. The tamper and"
say "replay attackers below hold a captured signed reading (they are given the key to make one)."
pause
C2_GW=$(mtd_status_field '.active.url')
run_cmd "incus exec $(atk tamper) --env HMAC_SECRET_KEY=\$HMAC_SECRET_KEY -- python3 /usr/local/bin/demo_client.py ingest --url ${C2_GW} --device demo-sensor --temp 21.0 --tamper-temp 99.9"
check "Reading altered after signing: rejected (HTTP 401)" out_has '^HTTP 401'
run_cmd "incus exec $(atk replay) --env HMAC_SECRET_KEY=\$HMAC_SECRET_KEY -- python3 /usr/local/bin/demo_client.py ingest --url ${C2_GW} --device demo-sensor --temp 21.0 --ts-offset -60"
check "Replayed reading (signed 60 s ago): rejected (HTTP 401)" out_has '^HTTP 401'
run_cmd "incus exec $(atk unsigned) -- python3 /usr/local/bin/demo_client.py ingest --url ${C2_GW} --device demo-sensor --temp 21.0 --unsigned"
check "Unsigned reading: rejected (HTTP 401)" out_has '^HTTP 401'
TAMPER_IP=$(atk_ip tamper)
say "Waiting for Wazuh's reaction (rule 100104 for each of the three addresses)..."
wait_until 45 wazuh_has ".rule.id == \"100104\" and .data.srcip == \"$(atk_ip unsigned)\"" || true
run_cmd "$(wazuh_rows_cmd ".rule.id == \"100104\" and (.data.srcip == \"${TAMPER_IP}\" or .data.srcip == \"$(atk_ip replay)\" or .data.srcip == \"$(atk_ip unsigned)\")" 3)"
check "Wazuh alert 100104 for the tamper, replay and unsigned attackers" \
    bash -c "grep -q '	${TAMPER_IP}	' '$OUT' && grep -q '	$(atk_ip replay)	' '$OUT' && grep -q '	$(atk_ip unsigned)	' '$OUT'"
wait_until 20 blocked_on ssle-registry "$TAMPER_IP" || true
run_cmd "incus exec $(atk tamper) -- python3 /usr/local/bin/demo_client.py --timeout 3 ingest --url $(mtd_status_field '.active.url') --unsigned; incus exec $(atk tamper) -- python3 /usr/local/bin/demo_client.py --timeout 3 lookup http://ssle-registry.incus:5050 /services --unsigned"
check "The tamper attacker is now cut off from the gateway and the registry (firewall-drop)" test "$(out_count '^NO ANSWER')" -eq 2

scene "C.3" "Web exploitation: Shellshock (CVE-2014-6271)"
say "Threat: a Bash function definition in a header executes commands on a vulnerable CGI host."
say "Defense: requests with the signature are dropped (403); Wazuh rule 100100 then triggers"
say "firewall-drop and a rotation."
pause
C3_GW=$(mtd_status_field '.active.url')
C3_MEMBER=$(mtd_status_field '.active.member')
SHELLSHOCK_IP=$(atk_ip shellshock)
run_cmd "incus exec $(atk shellshock) -- python3 /usr/local/bin/demo_client.py ingest --url ${C3_GW} --device demo-sensor --temp 21.0 --unsigned --user-agent '() { :; }; /bin/cat /etc/passwd'"
check "Shellshock probe blocked (HTTP 403)" out_has '^HTTP 403'
run_cmd "incus exec ${C3_MEMBER} -- grep '() { :; };' /var/log/ssle/ingestion_access.log | tail -n 1"
check "The probe is in the access log that the agent of ${C3_MEMBER} forwards" out_has "^${SHELLSHOCK_IP//./\\.} .*\"POST /ingest HTTP/1.1\" 403 .*\(\) \{ :; \};"
wait_until 45 wazuh_has ".rule.id == \"100100\" and .data.srcip == \"${SHELLSHOCK_IP}\"" || true
run_cmd "$(wazuh_rows_cmd ".rule.id == \"100100\" and .data.srcip == \"${SHELLSHOCK_IP}\"" 1)"
check "Wazuh alert: Shellshock from ${SHELLSHOCK_IP} (rule 100100, level 12)" out_has '^100100	12	'
wait_until 20 blocked_on "$C3_MEMBER" "$SHELLSHOCK_IP" || true
run_cmd "incus exec ${C3_MEMBER} -- grep '${SHELLSHOCK_IP}' /var/ossec/logs/active-responses.log | tail -n 1 | cut -c1-220"
check "The agent on ${C3_MEMBER} ran firewall-drop for ${SHELLSHOCK_IP}" out_has 'firewall-drop'
run_cmd "$(show_blocks_cmd "$SHELLSHOCK_IP" "$C3_MEMBER" ssle-registry ssle-analytics)"
check "The Shellshock attacker is blocked on every agent shown" test "$(out_count '-j DROP')" -ge 3

scene "C.4" "Data poisoning: blocked devices and impossible values"
say "Threat: a device with a valid key (stolen or compromised) sends poisoned readings."
pause
GW=$(mtd_status_field '.active.url')
run_cmd "incus exec $(atk scout) --env HMAC_SECRET_KEY=\$HMAC_SECRET_KEY -- python3 /usr/local/bin/demo_client.py ingest --url ${GW} --device ${BLOCKED_DEVICE} --temp 21.0"
check "Signed reading from a blocklisted device: rejected (HTTP 403)" out_has '^HTTP 403'
run_cmd "incus exec $(atk scout) --env HMAC_SECRET_KEY=\$HMAC_SECRET_KEY -- python3 /usr/local/bin/demo_client.py ingest --url ${GW} --device demo-sensor --temp 999.9"
check "Signed out-of-bounds reading: rejected (HTTP 422)" out_has '^HTTP 422'

scene "C.5" "Denial of service: oversized payloads (the flood was scene B.6)"
say "Defense: request bodies are capped at 1 MB; the per-IP token bucket was shown in B.6."
pause
GW_INGEST="$(mtd_status_field '.active.url')/ingest"
run_cmd "incus exec $(atk scout) -- sh -c 'head -c 2000000 /dev/zero | tr \"\\0\" A | curl -s -o /dev/null -w \"HTTP %{http_code}\\n\" -X POST -H \"Content-Type: application/json\" --data-binary @- ${GW_INGEST}'"
check "2 MB payload rejected before it is read (HTTP 400 or 413)" out_has 'HTTP (400|413)$'

# ==============================================================================
# PART D: Monitoring, SIEM and FCAPS
# ==============================================================================
part "D" "Monitoring, SIEM and fault management"

scene "D.1" "Prometheus"
say "Prometheus scrapes the replicas, the controller and the moving gateway (found through the"
say "controller's service discovery). Below: its targets, the rotation counters, and the alerts"
say "that fired during this run."
pause
# A rotation changes the targets and their labels, and a changed target is "unknown" until its
# first scrape (service discovery and scrapes run every 5 s). PROM_GW: the gateway looked for.
PROM_GW=""
prom_scrapes_gateway() {
    PROM_GW=$(active_hostport)
    [ -n "$PROM_GW" ] && curl -s -m 3 "${PROM_URL}/api/v1/targets" | jq -e --arg gw "$PROM_GW" \
        'any(.data.activeTargets[]; .labels.job == "ingestion_mtd" and .labels.instance == $gw and .health == "up")' > /dev/null 2>&1
}
say "Waiting until Prometheus has scraped the current gateway (at most 30 s after a rotation)..."
wait_until 30 prom_scrapes_gateway || true
run_cmd "curl -s ${PROM_URL}/api/v1/targets | jq -r '.data.activeTargets[] | select(.labels.job | test(\"bft_storage|mtd_controller|ingestion_mtd\")) | [.labels.job, .labels.instance, .health] | @tsv' | column -t"
check "All 4 replicas and the controller are up in Prometheus" \
    bash -c "[ \$(grep -c '^bft_storage .* up\$' '$OUT') -eq 4 ] && grep -q '^mtd_controller .* up\$' '$OUT'"
check "Prometheus follows the moving gateway (current gateway ${PROM_GW} up)" out_has "^ingestion_mtd +${PROM_GW//./\\.} +up\$"
run_cmd "curl -s -G ${PROM_URL}/api/v1/query --data-urlencode 'query=mtd_rotations_total' | jq -r '.data.result[] | [.metric.trigger, .value[1]] | @tsv'"
check "Prometheus has the Wazuh and Prometheus rotation counters" bash -c "grep -Eq '^wazuh	[1-9]' '$OUT' && grep -Eq '^prometheus	[1-9]' '$OUT'"
ELAPSED=$(( $(date +%s) - RUN_START_EPOCH + 60 ))
run_cmd "curl -s -G ${PROM_URL}/api/v1/query --data-urlencode 'query=count by (alertname) (max_over_time(ALERTS{alertstate=\"firing\"}[${ELAPSED}s]))' | jq -r '.data.result[].metric.alertname' | sort"
check "Alerts fired during the run include BFTReplicaDown, BFTQuorumLost and BFTForgedMessages" \
    bash -c "grep -qx BFTReplicaDown '$OUT' && grep -qx BFTQuorumLost '$OUT' && grep -qx BFTForgedMessages '$OUT'"

scene "D.2" "Wazuh: the alerts and active responses of this run"
say "Every alert the Wazuh manager raised since the demo started, one row per rule (count, level,"
say "last description). Decoy hits (1003xx) and BFT alerts (1002xx) only report; firewall-drop"
say "and mtd-rotate are bound to the Project 1 attack rules."
pause
run_cmd "$(wazuh_alerts_cmd) | jq -R -n -r '[inputs | fromjson? | select(.rule.id | test(\"^100[1-3][0-9]{2}\$\"))] | group_by(.rule.id)[] | [.[0].rule.id, .[0].rule.level, length, .[-1].rule.description[0:90]] | @tsv'" 60
rules_fired() {
    local spec alt ok
    for spec in "$@"; do
        ok=false
        for alt in ${spec//|/ }; do
            grep -q "^${alt}	" "$OUT" && ok=true
        done
        [ "$ok" = true ] || return 1
    done
}
check "Alerts for Shellshock, MitM, flood, rogue registry, recon and forged BFT messages" \
    rules_fired 100100 100104 "100102|100106" 100109 100110 "100201|100210|100211"
check "Alerts for the faulty replica, state repair, view changes, quorum loss, rotations, decoy hits" \
    rules_fired "100204|100205" 100206 100207 100209 100302 100310
run_cmd "incus exec ${WAZUH_CT} -- tail -n +$((WAZUH_AR_MARK + 1)) ${WAZUH_AR_LOG} | grep 'mtd_rotate:' | cut -c1-160 | tail -n 4"
check "The manager's mtd-rotate response called the controller during this run" out_has 'mtd_rotate: rule=.* -> HTTP 20[02]'
ATTACKER_IP_RE=$(for role in "${ATTACKER_ROLES[@]}"; do printf '%s|' "$(atk_ip "$role")"; done | sed 's/|$//; s/\./\\./g')
run_cmd "for c in ${AGENT_CTS[*]}; do echo \"\$c \$(incus exec \$c -- grep -c 'firewall-drop' ${WAZUH_AR_LOG}) firewall-drop runs, \$(incus exec \$c -- grep -Ec '${ATTACKER_IP_RE}' ${WAZUH_AR_LOG}) for the attackers\"; done"
check "firewall-drop ran for the attackers on every agent" test "$(out_count ' [1-9][0-9]* for the attackers$')" -eq "${#AGENT_CTS[@]}"

scene "D.3" "FCAPS correlation"
say "The correlator joins metrics, access logs, BFT and MTD events and decoy hits into incidents:"
say "detect, isolate (registry localization), correlate, mitigate, post-mortem. The containers'"
say "logs are collected first."
pause
run_cmd "for c in ${POOL_CTS[*]}; do incus exec \$c -- cat /var/log/ssle/ingestion_access.log >> ${COLLECT_DIR}/ingestion_access.log; incus exec \$c -- cat /var/log/ssle/mtd_decoy.log >> ${COLLECT_DIR}/mtd_decoy.log; done; for c in ${POOL_CTS[*]} ${REPLICA_CTS[*]} ssle-analytics; do incus exec \$c -- cat /var/log/ssle/bft_events.log >> ${COLLECT_DIR}/bft_events.log; done; for c in ${REPLICA_CTS[*]}; do incus exec \$c -- cat /var/log/ssle/storage_access.log >> ${COLLECT_DIR}/storage_access.log; done; incus exec ssle-registry -- cat /var/log/ssle/registry_access.log > ${COLLECT_DIR}/registry_access.log; wc -l ${COLLECT_DIR}/*.log"
run_cmd "python3 scripts/fcaps_event_correlator.py --registry ${REGISTRY_URL} --hmac-key \$HMAC_SECRET_KEY --health-exp ${HEALTH_EXP_URL} --diag-exp ${DIAG_EXP_URL} --access-log ${COLLECT_DIR}/ingestion_access.log --service ingestion --bft-replicas ${REPLICA_URL_LIST} --bft-event-log ${COLLECT_DIR}/bft_events.log --storage-access-log ${COLLECT_DIR}/storage_access.log --mtd-controller ${MTD_CONTROLLER_URL} --mtd-token \$MTD_TOKEN --mtd-event-log ${MTD_EVENT_LOG_PATH} --registry-access-log ${COLLECT_DIR}/registry_access.log --decoy-log ${COLLECT_DIR}/mtd_decoy.log --window-secs $(( $(date +%s) - RUN_START_EPOCH + 60 ))" 120
check "Byzantine replica ${TAMPER} identified and located" out_has "BFT_BYZANTINE_REPLICA"
check "Stale reconnaissance correlated with the decoy hits" out_has "MTD_STALE_RECONNAISSANCE"
check "Post-mortem: replicas consistent and gateway healthy" bash -c "grep -q 'BFT replicas: 4/4 up' '$OUT'"

scene "D.4" "Decoy lifetime and the final state"
say "Decoys are short-lived (${MTD_DECOY} s on the deployment): afterwards the old endpoint is closed."
pause
# The decoy exits by itself; the controller logs the stop shortly after the port has closed
first_decoy_closed() {
    [ "$(http_code "${RETIRED[0]}")" = "000" ] &&
        grep -q "MTD_DECOY_STOPPED .*url=${RETIRED[0]} .*reason=expired" "$MTD_EVENT_LOG_PATH"
}
WAIT_LEFT=$(( FIRST_RETIRED_AT + MTD_OVERLAP + MTD_DRAIN + MTD_DECOY + 30 - $(date +%s) ))
[ "$WAIT_LEFT" -lt 10 ] && WAIT_LEFT=10
say "Waiting until the first decoy (${RETIRED[0]}) expires (at most ${WAIT_LEFT} s)..."
wait_until "$WAIT_LEFT" first_decoy_closed || true
run_cmd "curl -s -m 3 -o /dev/null -w 'HTTP %{http_code}\n' ${RETIRED[0]}/health; grep 'MTD_DECOY_STOPPED .*url=${RETIRED[0]} ' ${MTD_EVENT_LOG_PATH}"
check "The first retired endpoint is closed after its decoy expired" bash -c "grep -q '^HTTP 000' '$OUT' && grep -q 'reason=expired' '$OUT'"
say "Finally: no deployment address was blocked by firewall-drop during the run (only attackers):"
refresh_ips
run_cmd "for c in ${AGENT_CTS[*]}; do incus exec \$c -- iptables -S INPUT | grep -- '-j DROP' | sed \"s/^/\$c: /\"; done" 40
check "No deployment address (host, services, replicas) is blocked" internal_not_blocked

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
        0) title="The deployment (containers, discovery, telemetry)" ;;
        A) title="BFT replicated storage" ;;
        B) title="Moving Target Defense" ;;
        C) title="Project 1 defenses and Wazuh's reaction" ;;
        D) title="Prometheus, Wazuh and FCAPS" ;;
    esac
    printf "  Part %s  %-50s %3d passed  %3d failed\n" "$p" "$title" "$np" "$nf"
done
if [ "$CHECK_FAIL" -gt 0 ]; then
    echo ""
    echo -e "  ${RED}${BOLD}Failed checks:${NC}"
    for r in "${CHECK_RESULTS[@]}"; do
        IFS='|' read -r res rp desc <<< "$r"
        [ "$res" = "FAIL" ] && echo -e "  ${RED}- Part ${rp}: ${desc}${NC}"
    done
fi
echo -e "  Elapsed: $(( $(date +%s) - RUN_START_EPOCH )) s"
echo ""

if [ "$AUTO_MODE" = false ] && [ "$KEEP_ATTACKERS" = false ] && [ -t 0 ]; then
    echo -e "${YELLOW}Keep the attacker containers for inspection? [y/N]${NC} "
    read -r -t 15 user_input || user_input="n"
    if [[ "$user_input" =~ ^[Yy]$ ]]; then
        KEEP_ATTACKERS=true
    fi
fi

[ "$CHECK_FAIL" -eq 0 ]
