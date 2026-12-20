#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: BFT replicated storage evaluation (TODO section 5)
#
#   1. Effectiveness: n = 4 (f = 1) with no fault, with each Byzantine behavior on one
#      replica, and with 2 faulty replicas (more than f): 2 tamper, 1 tamper + 1 silent,
#      2 silent. Every write and snapshot read is classified as correct, wrong (f + 1 replicas
#      agreed on a false result), failed (no f + 1 matching replies) or skipped (the replica
#      set stalled: not attempted after 5 consecutive failures).
#   2. Scalability: closed-loop write load for n = 4, 7, 10 (f = 1, 2, 3) at several
#      concurrency levels: throughput, latency percentiles and protocol messages per
#      committed request, compared with the normal-case model 2n(n - 1). The databases are on
#      tmpfs (see scripts/eval_lib.sh); one extra point, n = 4 with the databases on disk,
#      shows the cost of durable commits on a shared disk separately.
#
# Usage: scripts/run_bft_benchmark.sh [--quick]
# Output: results/csv/bft_effectiveness.csv, results/csv/bft_scalability.csv and per-operation
#         files in results/csv/raw/ (see scripts/eval_lib.sh for RESULTS_DIR, BIN_DIR, QUICK).
# All replicas run on this host: they share its CPU and disk, so absolute throughput is a
# single-host figure; the trends with n are what the evaluation compares.
# ==============================================================================
set -euo pipefail
[ "${1:-}" = "--quick" ] && QUICK=1
source "$(dirname "${BASH_SOURCE[0]}")/eval_lib.sh"
eval_init bft

if [ "$QUICK" = "1" ]; then
    EFF_WRITES=20
    SCALE_NS=(4 7)
    SCALE_CONC=(4)
    SCALE_REPS=1
    SCALE_DURATION=3s
    SCALE_WARMUP=1s
    DISK_CONC=(4)
else
    EFF_WRITES=300 # above the log window (2 x checkpoint interval 50) to show stalls
    SCALE_NS=(4 7 10)
    SCALE_CONC=(1 8 32)
    SCALE_REPS=3
    SCALE_DURATION=20s
    SCALE_WARMUP=3s
    DISK_CONC=(1 8)
fi
BENCH_PASS=true

start_registry "$EVAL_REGISTRY_PORT" "${EVAL_WORK}/registry.log"

# ------------------------------------------------------------------------------
# 1. Effectiveness
# ------------------------------------------------------------------------------
print_header "BFT effectiveness: n = 4, f = 1, ${EFF_WRITES} writes per scenario"

# name|modes of r1..r4|maximum faults tolerated? (yes: at most f = 1 faulty replica)
SCENARIOS=(
    "no_fault|- - - -|yes"
    "1_tamper|- tamper - -|yes"
    "1_silent_primary|silent - - -|yes"
    "1_equivocate_primary|equivocate - - -|yes"
    "1_forge|- - - forge|yes"
    "2_tamper|- tamper tamper -|no"
    "1_tamper_1_silent|- tamper - silent|no"
    "2_silent|- - silent silent|no"
)
EFF_CSV="${CSV_DIR}/bft_effectiveness.csv"
echo "scenario,byzantine,faulty,n,f,within_threshold,writes_correct,writes_wrong,writes_failed,writes_skipped,reads_correct,reads_wrong,reads_failed,reads_skipped,stalled_after_write,first_wrong_at" > "$EFF_CSV"

for sc in "${SCENARIOS[@]}"; do
    IFS='|' read -r name modes within <<< "$sc"
    read -ra mode_arr <<< "$modes"
    byz=""
    faulty=0
    for i in "${!mode_arr[@]}"; do
        if [ "${mode_arr[$i]}" != "-" ]; then
            byz+="${byz:+ }r$((i + 1))=${mode_arr[$i]}"
            faulty=$((faulty + 1))
        fi
    done
    log_info "Scenario ${name}: ${byz:-all replicas honest}"
    start_bft_cluster 4 "${mode_arr[@]}"
    sleep 1
    SUMMARY=$(bft_bench -mode effectiveness -writes "$EFF_WRITES" -read-every 10 -stop-after 5 \
        -csv "${RAW_DIR}/bft_effectiveness_${name}.csv" -label "$name")
    stop_bft_cluster
    echo "$SUMMARY" | jq -r --arg name "$name" --arg byz "${byz:-none}" --arg faulty "$faulty" --arg within "$within" \
        '[$name, $byz, ($faulty|tonumber), .n, .f, $within,
          (.writes.correct // 0), (.writes.wrong // 0), (.writes.failed // 0), (.writes.skipped // 0),
          (.reads.correct // 0), (.reads.wrong // 0), (.reads.failed // 0), (.reads.skipped // 0),
          .stalled_after, .first_wrong_at] | @csv' >> "$EFF_CSV"
    W_OK=$(echo "$SUMMARY" | jq '.writes.correct // 0')
    W_WRONG=$(echo "$SUMMARY" | jq '(.writes.wrong // 0) + (.reads.wrong // 0)')
    W_FAIL=$(echo "$SUMMARY" | jq '(.writes.failed // 0) + (.writes.skipped // 0)')
    R_OK=$(echo "$SUMMARY" | jq '.reads.correct // 0')
    log_info "  writes correct ${W_OK}/${EFF_WRITES}, wrong results ${W_WRONG}, failed or skipped writes ${W_FAIL}, correct reads ${R_OK}, stalled after write $(echo "$SUMMARY" | jq '.stalled_after')"
    if [ "$within" = "yes" ]; then
        # Within the threshold BFT must give only correct results. A silent primary costs one
        # view change, so a few writes may time out first.
        if [ "$W_WRONG" -eq 0 ] && [ "$W_OK" -ge $((EFF_WRITES - 3)) ]; then
            log_success "  ${name}: tolerated (no wrong result, ${W_OK}/${EFF_WRITES} writes correct)."
        else
            log_error "  ${name}: a fault within the threshold was not tolerated!"
            BENCH_PASS=false
        fi
    fi
done

# ------------------------------------------------------------------------------
# 2. Scalability
# ------------------------------------------------------------------------------
print_header "BFT scalability: n = ${SCALE_NS[*]}, concurrency ${SCALE_CONC[*]}, ${SCALE_REPS} repetition(s) of ${SCALE_DURATION}"
SCALE_CSV="${CSV_DIR}/bft_scalability.csv"
echo "n,f,concurrency,rep,requests,committed,failed,throughput_rps,latency_mean_ms,latency_p50_ms,latency_p95_ms,latency_p99_ms,messages_per_request,messages_model,pre_prepare_per_request,prepare_per_request,commit_per_request,checkpoint_per_request,storage" > "$SCALE_CSV"

# scale_point <n> <concurrency list...>: load runs on a fresh cluster of n replicas
scale_point() {
    local n="$1"
    shift
    local c rep tag="n${n}"
    [ "$BFT_STORAGE" = "disk" ] && tag="n${n}_disk"
    start_bft_cluster "$n"
    sleep 1
    for c in "$@"; do
        for rep in $(seq 1 "$SCALE_REPS"); do
            SUMMARY=$(bft_bench -mode load -concurrency "$c" -duration "$SCALE_DURATION" -warmup "$SCALE_WARMUP" \
                -csv "${RAW_DIR}/bft_load_${tag}_c${c}_r${rep}.csv" -label "${tag}_c${c}_r${rep}")
            echo "$SUMMARY" | jq -r --arg rep "$rep" --arg storage "$BFT_STORAGE" \
                '[.n, .f, .concurrency, ($rep|tonumber), .requests, .committed, .failed, .throughput_rps,
                  .latency_mean_ms, .latency_p50_ms, .latency_p95_ms, .latency_p99_ms,
                  .messages_per_request, .messages_model,
                  (.messages_per_request_by["PRE-PREPARE"] // 0), (.messages_per_request_by["PREPARE"] // 0),
                  (.messages_per_request_by["COMMIT"] // 0), (.messages_per_request_by["CHECKPOINT"] // 0), $storage] | @csv' >> "$SCALE_CSV"
            log_info "  n=${n} (${BFT_STORAGE}) concurrency=${c} rep=${rep}: $(echo "$SUMMARY" | jq -r '"\(.throughput_rps) req/s, p50 \(.latency_p50_ms) ms, p95 \(.latency_p95_ms) ms, \(.messages_per_request) msgs/request (model \(.messages_model)), failed \(.failed)"')"
            if [ "$(echo "$SUMMARY" | jq '.committed')" -eq 0 ]; then
                log_error "  No write committed with n=${n}!"
                BENCH_PASS=false
            fi
        done
    done
    stop_bft_cluster
}

for n in "${SCALE_NS[@]}"; do
    scale_point "$n" "${SCALE_CONC[@]}"
done
log_info "Disk-backed point: n = 4 with the replica databases on disk (durable commits on one shared disk)..."
BFT_STORAGE=disk
scale_point 4 "${DISK_CONC[@]}"
BFT_STORAGE=tmpfs

log_info "Results: ${EFF_CSV}, ${SCALE_CSV} (per-operation files in ${RAW_DIR})"
if [ "$BENCH_PASS" = true ]; then
    log_success "BFT benchmark finished."
else
    log_error "BFT benchmark finished with failed checks (see above)."
    exit 1
fi
