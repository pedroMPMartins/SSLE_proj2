#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: Moving Target Defense evaluation (TODO section 5)
#
# For each proactive rotation interval T (static endpoint = no MTD, then 10, 30, 60, 120 s,
# jitter J = T/3 as in the deployment's T = 60 s, J = 20 s; overlap 10 s and drain 5 s are the
# deployment defaults) one run of max(120 s, 3T) measures at the same time:
#   - Effectiveness: three attackers that scan the gateway's port range and then flood the
#     address they found (attacker -mode mtd-stale): one-shot (scan once), re-scan every 15 s
#     and re-scan every 60 s. Attack success = reach rate: the fraction of attack requests that
#     reach a live ingestion instance (any HTTP answer, also 401/403/429, also an old instance
#     still draining). How stale reconnaissance becomes over time is derived from the rotation
#     log by scripts/plot_results.py (csv/mtd_staleness.csv).
#   - Decoys (docs/design_mtd.md section 14): every retired endpoint keeps a decoy for
#     MTD_DECOY_SECS = 300 s that answers 410 Gone; a 410 counts as not reaching the gateway
#     (decoy_answers). From the decoy log: hits per attacker and the time from an endpoint's
#     retirement to the last hit on it, i.e. how long stale reconnaissance keeps being used
#     (csv/mtd_decoy.csv). All clients share 127.0.0.1 here, so hits are attributed by the
#     device ID they claim (eval-attacker-<name>, mtd-bench-<n>); requests without one (the
#     re-scans' TCP connects and /health fingerprints) are counted as "scans".
#   - Cost: 5 legitimate sensors (cmd/mtd_bench, exactly the sensors' MTD client behavior),
#     one signed reading each every 200 ms: readings lost, readings retried after a moved
#     endpoint, their latency, and the rotation time from the controller's event log.
#
# The ingestion instances run the deployment settings (HMAC verification, Shellshock filter,
# input validation), except per-IP rate limiting: attackers and sensors all come from
# 127.0.0.1 here, so a shared token bucket would mix attack and legitimate traffic.
#
# Usage: scripts/run_mtd_benchmark.sh [--quick]
# Output: results/csv/mtd_runs.csv, results/csv/mtd_attack.csv, results/csv/mtd_decoy.csv and
#         raw files in results/csv/raw/ (per-reading CSV, attack timelines, controller event
#         logs, decoy hits per endpoint and source).
# ==============================================================================
set -euo pipefail
[ "${1:-}" = "--quick" ] && QUICK=1
source "$(dirname "${BASH_SOURCE[0]}")/eval_lib.sh"
eval_init mtd

if [ "$QUICK" = "1" ]; then
    INTERVALS=(0 10)
    MIN_DURATION=35 # long enough for the first retirement (T + J + overlap 10 s + drain 5 s)
else
    INTERVALS=(0 10 30 60 120)
    MIN_DURATION=120
fi
SENSORS=5
SENSOR_INTERVAL=200ms
DECOY_SECS=300
ATTACKERS=("one_shot:0" "rescan_15s:15" "rescan_60s:60")
MTD_URL="http://127.0.0.1:${EVAL_MTD_PORT}"
REGISTRY_URL="http://127.0.0.1:${EVAL_REGISTRY_PORT}"
BENCH_PASS=true

# 1. Shared infrastructure: BFT storage (n = 4), controller key, hardened registry
start_bft_cluster 4
"${BIN_DIR}/mtd_controller" -keygen -out "${EVAL_WORK}/mtd_keys" > /dev/null
start_registry "$EVAL_REGISTRY_PORT" "${EVAL_WORK}/registry.log" \
    BFT_CONFIG="${BFT_KEYS}/bft_config.json" \
    MTD_PUBLIC_KEY="${EVAL_WORK}/mtd_keys/mtd_controller.pub" \
    DISCOVERY_HMAC_KEY="${EVAL_HMAC_SECRET}" \
    ENABLE_RATE_LIMIT="false"

cat > "${EVAL_WORK}/ingestion.env" << ENVEOF
REGISTRY_URL=${REGISTRY_URL}
BFT_CONFIG=${BFT_KEYS}/bft_config.json
BFT_CLIENT_ID=ingestion
BFT_PRIVATE_KEY=${BFT_KEYS}/ingestion.key
ACCESS_LOG_PATH=${EVAL_WORK}/ingestion_access.log
ENABLE_RATE_LIMIT=false
ENABLE_INPUT_VALIDATION=true
MIN_TEMP=-50.0
MAX_TEMP=100.0
ENABLE_SHELLSHOCK_DEFENSE=true
ENABLE_HMAC_VERIFICATION=true
HMAC_SECRET_KEY=${EVAL_HMAC_SECRET}
MAX_TIMESTAMP_DRIFT_SECS=10
ENVEOF

RUNS_CSV="${CSV_DIR}/mtd_runs.csv"
ATTACK_CSV="${CSV_DIR}/mtd_attack.csv"
DECOY_CSV="${CSV_DIR}/mtd_decoy.csv"
echo "interval_s,jitter_s,duration_s,rotations,rotation_ms_mean,rotation_ms_p95,rotation_ms_max,readings,accepted,lost,retried,loss_rate,retry_rate,latency_p50_ms,latency_p95_ms,latency_p99_ms,latency_max_ms,retried_latency_p50_ms,retried_latency_max_ms,registry_lookups,endpoints_used" > "$RUNS_CSV"
echo "interval_s,attacker,rescan_s,duration_s,requests,answered,conn_errors,decoy_answers,reach_rate,seconds_reaching,seconds_total,target_lost_at_s,result" > "$ATTACK_CSV"
echo "interval_s,source,hits,requests,probes,endpoints_hit,usage_mean_s,usage_max_s" > "$DECOY_CSV"

for T in "${INTERVALS[@]}"; do
    J=$((T / 3))
    D=$((3 * T > MIN_DURATION ? 3 * T : MIN_DURATION))
    NAME="T${T}"
    [ "$T" = "0" ] && NAME="static"
    print_header "MTD run ${NAME}: interval ${T}s (0 = static endpoint), jitter ${J}s, ${D}s"
    RUN_DIR="${EVAL_WORK}/${NAME}"
    mkdir -p "$RUN_DIR"

    PORT="${EVAL_MTD_PORT}" \
    MTD_LISTEN_ADDR="127.0.0.1" \
    MTD_BACKEND="local" \
    MTD_INGESTION_BINARY="${BIN_DIR}/ingestion" \
    MTD_INGESTION_ENV_FILE="${EVAL_WORK}/ingestion.env" \
    MTD_LOG_DIR="${RUN_DIR}" \
    REGISTRY_URL="${REGISTRY_URL}" \
    MTD_PRIVATE_KEY="${EVAL_WORK}/mtd_keys/mtd_controller.key" \
    MTD_TRIGGER_TOKEN="${EVAL_MTD_TOKEN}" \
    MTD_PORT_MIN="${EVAL_MTD_PORT_MIN}" \
    MTD_PORT_MAX="${EVAL_MTD_PORT_MAX}" \
    MTD_INTERVAL_SECS="${T}" \
    MTD_JITTER_SECS="${J}" \
    MTD_EVENT_LOG="${RUN_DIR}/mtd_events.log" \
    MTD_DECOY_SECS="${DECOY_SECS}" \
    MTD_DECOY_BINARY="${BIN_DIR}/mtd_decoy" \
    MTD_DECOY_LOG="${RUN_DIR}/mtd_decoy.log" \
    MTD_DECOY_MAX_LINES_PER_SEC=1000000 \
    "${BIN_DIR}/mtd_controller" > "${RUN_DIR}/mtd_controller.log" 2>&1 &
    MTD_PID=$!
    EVAL_PIDS+=($MTD_PID)

    ACTIVE=""
    for _ in $(seq 1 60); do
        ACTIVE=$(curl -s -m 1 -H "Authorization: Bearer ${EVAL_MTD_TOKEN}" "${MTD_URL}/status" | jq -r '.active.url // empty' 2>/dev/null || true)
        [ -n "$ACTIVE" ] && break
        sleep 0.5
    done
    if [ -z "$ACTIVE" ]; then
        log_error "The controller did not bring up a gateway (see ${RUN_DIR}/mtd_controller.log)"
        exit 1
    fi
    log_info "Gateway up at ${ACTIVE}; starting ${#ATTACKERS[@]} attackers and ${SENSORS} sensors for ${D}s..."

    ATTACK_PIDS=()
    for a in "${ATTACKERS[@]}"; do
        an="${a%%:*}"
        rescan="${a#*:}"
        "${BIN_DIR}/attacker" -mode mtd-stale -target "http://127.0.0.1:${EVAL_MTD_PORT_MIN}" \
            -scan-hosts 127.0.0.1 -scan-ports "${EVAL_MTD_PORT_MIN}-${EVAL_MTD_PORT_MAX}" \
            -duration "$D" -concurrency 2 -delay 50 -rescan-secs "$rescan" \
            -device-id "eval-attacker-${an}" > "${RUN_DIR}/attack_${an}.out" 2> "${RUN_DIR}/attack_${an}.log" &
        ATTACK_PIDS+=($!)
        EVAL_PIDS+=($!)
    done

    CLIENT_SUMMARY=$("${BIN_DIR}/mtd_bench" -mode client -registry "$REGISTRY_URL" -hmac-key "$EVAL_HMAC_SECRET" \
        -clients "$SENSORS" -interval "$SENSOR_INTERVAL" -duration "${D}s" \
        -csv "${RAW_DIR}/mtd_client_${NAME}.csv" -label "$NAME" 2> "${RUN_DIR}/mtd_bench.log")
    for pid in "${ATTACK_PIDS[@]}"; do
        wait "$pid" 2>/dev/null || true
    done
    kill "$MTD_PID" 2>/dev/null || true
    wait "$MTD_PID" 2>/dev/null || true
    cp "${RUN_DIR}/mtd_events.log" "${RAW_DIR}/mtd_events_${NAME}.log"

    # Rotation statistics from the controller's event log (the initial start is not a rotation)
    ROT_STATS=$(python3 - "${RUN_DIR}/mtd_events.log" << 'PYEOF'
import re, statistics, sys
d = []
for line in open(sys.argv[1]):
    if line.startswith("MTD_ROTATION ") and " trigger=initial " not in line:
        m = re.search(r" duration_ms=(\d+)", line)
        if m:
            d.append(int(m.group(1)))
d.sort()
p95 = d[max(0, -(-95 * len(d) // 100) - 1)] if d else 0
print(len(d), round(statistics.mean(d), 1) if d else 0, p95, max(d) if d else 0)
PYEOF
)
    read -r ROTS ROT_MEAN ROT_P95 ROT_MAX <<< "$ROT_STATS"
    echo "$CLIENT_SUMMARY" | jq -r --arg T "$T" --arg J "$J" --arg D "$D" --arg rots "$ROTS" --arg rm "$ROT_MEAN" --arg rp "$ROT_P95" --arg rx "$ROT_MAX" \
        '[($T|tonumber), ($J|tonumber), ($D|tonumber), ($rots|tonumber), ($rm|tonumber), ($rp|tonumber), ($rx|tonumber),
          .readings, .accepted, .lost, .retried, .loss_rate, .retry_rate,
          .latency_p50_ms, .latency_p95_ms, .latency_p99_ms, .latency_max_ms,
          .retried_latency_p50_ms, .retried_latency_max_ms, .registry_lookups, .distinct_endpoints_used] | @csv' >> "$RUNS_CSV"
    log_info "  ${ROTS} rotations (mean ${ROT_MEAN} ms, max ${ROT_MAX} ms); sensors: $(echo "$CLIENT_SUMMARY" | jq -r '"\(.accepted)/\(.readings) readings accepted, \(.lost) lost, \(.retried) retried, p50 \(.latency_p50_ms) ms, p99 \(.latency_p99_ms) ms, max \(.latency_max_ms) ms"')"

    # Attack timelines: "t | answered | rejected | conn_error | decoy | target" -> CSV
    for a in "${ATTACKERS[@]}"; do
        an="${a%%:*}"
        rescan="${a#*:}"
        OUT="${RUN_DIR}/attack_${an}.out"
        echo "t_s,answered,rejected,conn_errors,decoy_answers,target" > "${RAW_DIR}/mtd_attack_${NAME}_${an}.csv"
        awk -F'|' '/^  [0-9]+ +\|/ {for (i = 1; i <= 5; i++) gsub(/ /, "", $i); gsub(/^ +| +$/, "", $6); print $1 "," $2 "," $3 "," $4 "," $5 "," $6}' \
            "$OUT" >> "${RAW_DIR}/mtd_attack_${NAME}_${an}.csv"
        python3 - "${RAW_DIR}/mtd_attack_${NAME}_${an}.csv" "$OUT" "$T" "$an" "$rescan" "$D" >> "$ATTACK_CSV" << 'PYEOF'
import csv, re, sys
path, out, T, name, rescan, D = sys.argv[1:]
rows = list(csv.DictReader(open(path)))
answered = sum(int(r["answered"]) for r in rows)
conn = sum(int(r["conn_errors"]) for r in rows)
decoy = sum(int(r["decoy_answers"]) for r in rows)
reaching = sum(1 for r in rows if int(r["answered"]) > 0)
text = open(out).read()
lost = re.search(r"STALE_TARGET_LOST_AT_SECS=(\d+)", text)
result = re.search(r"STALE_RESULT=(\w+)", text)
total = answered + conn + decoy
print(",".join(str(x) for x in [T, name, rescan, D, total, answered, conn, decoy,
      round(answered / total, 4) if total else 0, reaching, len(rows),
      lost.group(1) if lost else "", result.group(1) if result else "no_output"]))
PYEOF
        log_info "  attacker ${an}: $(tail -1 "$ATTACK_CSV" | awk -F, '{printf "reach rate %s (%s of %s requests, %s answered by a decoy), reached the gateway in %s of %s seconds, result %s", $9, $6, $5, $8, $10, $11, $13}')"
    done

    # Decoy hits: per source and retired endpoint (raw), per source (mtd_decoy.csv)
    python3 - "${RUN_DIR}/mtd_decoy.log" "${RAW_DIR}/mtd_decoy_${NAME}.csv" "$T" >> "$DECOY_CSV" << 'PYEOF'
import collections, csv, re, statistics, sys
log, raw, T = sys.argv[1:]
KV = re.compile(r"(\w+)=(\S+)")
per = collections.defaultdict(lambda: {"requests": 0, "probes": 0, "first": None, "last": 0.0})
try:
    lines = open(log, errors="replace").readlines()
except OSError:
    lines = []
for line in lines:
    if not line.startswith("MTD_DECOY_HIT "):
        continue
    f = dict(KV.findall(line))
    dev = f.get("device", "-")
    if dev.startswith("eval-attacker-"):
        source = dev[len("eval-attacker-"):]
    elif dev.startswith("mtd-bench-"):
        source = "sensors"
    else:
        source = "scans"
    n = 1 + int(f.get("suppressed", "0"))
    secs = float(f.get("retired_secs", "0"))
    e = per[(source, f.get("endpoint", "?"))]
    e["requests" if f.get("kind") == "request" else "probes"] += n
    e["first"] = secs if e["first"] is None else min(e["first"], secs)
    e["last"] = max(e["last"], secs)
with open(raw, "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["source", "endpoint", "requests", "probes", "first_hit_retired_s", "last_hit_retired_s"])
    for (source, ep), e in sorted(per.items()):
        w.writerow([source, ep, e["requests"], e["probes"], round(e["first"], 1), round(e["last"], 1)])
order = ["one_shot", "rescan_15s", "rescan_60s", "sensors", "scans"]
for source in sorted({s for s, _ in per}, key=lambda s: order.index(s) if s in order else len(order)):
    eps = [e for (s, _), e in per.items() if s == source]
    usage = [e["last"] for e in eps]
    req = sum(e["requests"] for e in eps)
    probes = sum(e["probes"] for e in eps)
    print(",".join(str(x) for x in [T, source, req + probes, req, probes, len(eps),
          round(statistics.mean(usage), 1), round(max(usage), 1)]))
PYEOF
    if grep -q "^${T}," "$DECOY_CSV"; then
        grep "^${T}," "$DECOY_CSV" | while IFS=, read -r _ src hits req probes eps umean umax; do
            log_info "  decoys, ${src}: ${hits} hits (${req} requests, ${probes} probes) on ${eps} retired endpoint(s); last hit ${umean} s after retirement on average, at most ${umax} s"
        done
    else
        log_info "  decoys: no hits (no endpoint retired during the run)"
    fi

    # Checks: the static endpoint keeps the one-shot attacker on target, MTD makes it lose it
    ONE_SHOT=$(grep "^${T},one_shot," "$ATTACK_CSV" | cut -d, -f13)
    if [ "$T" = "0" ] && [ "$ONE_SHOT" != "target_kept" ]; then
        log_error "  Without MTD the one-shot attacker should keep its target (got ${ONE_SHOT})!"
        BENCH_PASS=false
    elif [ "$T" != "0" ] && [ "$ROTS" -ge 1 ] && [ "$ONE_SHOT" != "target_lost" ]; then
        log_error "  With ${ROTS} rotation(s) the one-shot attacker should lose its target (got ${ONE_SHOT})!"
        BENCH_PASS=false
    fi
    RETIRED=$(grep -c '^MTD_RETIRED ' "${RUN_DIR}/mtd_events.log" || true)
    if [ "$T" != "0" ] && [ "${RETIRED:-0}" -ge 1 ] && ! grep -q "^${T},one_shot," "$DECOY_CSV"; then
        log_error "  ${RETIRED} endpoint(s) retired, but the one-shot attacker never hit a decoy!"
        BENCH_PASS=false
    fi
    if [ "$(echo "$CLIENT_SUMMARY" | jq '.accepted')" -eq 0 ]; then
        log_error "  No legitimate reading was accepted!"
        BENCH_PASS=false
    fi
done
stop_bft_cluster

log_info "Results: ${RUNS_CSV}, ${ATTACK_CSV}, ${DECOY_CSV} (raw files in ${RAW_DIR})"
if [ "$BENCH_PASS" = true ]; then
    log_success "MTD benchmark finished."
else
    log_error "MTD benchmark finished with failed checks (see above)."
    exit 1
fi
