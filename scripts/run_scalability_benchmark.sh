#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: Quantitative Scalability Benchmark Harness
# Evaluates:
#   1. Registry Scalability: Registration throughput & lookup latency (N=10..500)
#   2. Locality-Aware Discovery: Bandwidth optimization modeling (LAN vs. WAN)
#   3. Storage write throughput: single-node SQLite storage (Project 1) vs BFT replicated
#      storage (n = 4), measured at several concurrency levels
#   4. MTD registry load: signed lookups of C sensors (one per cache TTL) and signed
#      re-registrations of S rotating ingestion services, against a hardened registry
#
# Usage: scripts/run_scalability_benchmark.sh [REGISTRY_URL] [INGESTION_URL] [--quick]
# Section 1 uses REGISTRY_URL (default: an isolated registry started by this script);
# INGESTION_URL is accepted for compatibility and not used. Sections 3 and 4 start their own
# isolated processes (see
# scripts/eval_lib.sh for the ports and for RESULTS_DIR, BIN_DIR, QUICK).
# Output: results/csv/registry_scaleup.csv, storage_baseline.csv, mtd_registry_load.csv
# ==============================================================================
set -euo pipefail

ARGS=()
for a in "$@"; do
    if [ "$a" = "--quick" ]; then QUICK=1; else ARGS+=("$a"); fi
done
REGISTRY_URL="${ARGS[0]:-}"
INGESTION_URL="${ARGS[1]:-not used}"
source "$(dirname "${BASH_SOURCE[0]}")/eval_lib.sh"
eval_init scale
TMP_DIR="$EVAL_WORK"
# Without a REGISTRY_URL, section 1 runs against an isolated registry of its own
start_registry "$EVAL_REGISTRY_PORT" "${EVAL_WORK}/registry.log" ENABLE_RATE_LIMIT="false"
REGISTRY_URL="${REGISTRY_URL:-http://127.0.0.1:${EVAL_REGISTRY_PORT}}"

echo "================================================================================"
echo "          SSLE Project 2: Quantitative Scalability Evaluation Harness           "
echo "================================================================================"
echo "Registry Target:  $REGISTRY_URL"
echo "Ingestion Target: $INGESTION_URL"
echo "Workspace:        $TMP_DIR"
echo ""

# ------------------------------------------------------------------------------
# 1. Registry Scalability Benchmark (Scale-up N=10 to N=1000)
# ------------------------------------------------------------------------------
echo ">>> [1/4] Benchmarking Service Registry Scalability & Lookup Latency..."
printf "%-10s | %-16s | %-16s | %-16s\n" "Services" "Reg Rate (ops/s)" "Lookup Lat (p50)" "Lookup Lat (p95)"
echo "--------------------------------------------------------------------------------"

python3 - <<EOF
import urllib.request
import json
import time
import statistics

REG_URL = "${REGISTRY_URL}"
CSV_PATH = "${CSV_DIR}/registry_scaleup.csv"
SIZES = [10, 50] if "${QUICK}" == "1" else [10, 50, 200, 500]
rows = []

def benchmark_scale(n_services):
    # 1. Batch Register
    reg_times = []
    t_start = time.perf_counter()
    for i in range(n_services):
        payload = {
            "kind": "temperature",
            "url": f"http://10.20.1.{10 + (i % 200)}:5000",
            "location": {
                "region": "pt-aveiro" if i % 2 == 0 else "pt-porto",
                "zone": "lab-ssle" if i % 4 == 0 else "lab-remote",
                "physical_host": f"host-node-{i % 5}",
                "logical_env": f"incus:ssle-sensor-{i}"
            }
        }
        data = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(f"{REG_URL}/register", data=data, headers={"Content-Type": "application/json"})
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                pass
            reg_times.append(time.perf_counter() - t0)
        except Exception:
            pass
    total_reg_time = time.perf_counter() - t_start
    reg_ops = n_services / total_reg_time if total_reg_time > 0 else 0

    # 2. Batch Lookup & Filter
    lookup_latencies = []
    for _ in range(50):
        t0 = time.perf_counter()
        req = urllib.request.Request(f"{REG_URL}/services?region=pt-aveiro")
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                resp.read()
            lookup_latencies.append((time.perf_counter() - t0) * 1000) # ms
        except Exception:
            pass

    p50 = statistics.median(lookup_latencies) if lookup_latencies else 0.0
    lookup_latencies.sort()
    p95_idx = int(len(lookup_latencies) * 0.95)
    p95 = lookup_latencies[p95_idx] if lookup_latencies else 0.0

    print(f"{n_services:<10} | {reg_ops:<16.1f} | {p50:<16.2f} ms | {p95:<16.2f} ms")
    rows.append((n_services, len(reg_times), round(reg_ops, 2), round(p50, 3), round(p95, 3)))

for n in SIZES:
    benchmark_scale(n)

with open(CSV_PATH, "w") as f:
    f.write("services_registered_in_step,registrations_ok,registration_rate_ops,lookup_p50_ms,lookup_p95_ms\n")
    for r in rows:
        f.write(",".join(str(x) for x in r) + "\n")
EOF

echo ""

# ------------------------------------------------------------------------------
# 2. Bandwidth Optimization Modeling (Locality-Aware vs. Global Polling)
# ------------------------------------------------------------------------------
echo ">>> [2/4] Quantitative Bandwidth Optimization Modeling..."
python3 - <<EOF
# Modeling 500 Edge Sensors publishing 1 reading per second (payload ~128 bytes)
sensors = 500
reading_size_bytes = 128
freq_hz = 1.0 # 1 per sec
discovery_poll_interval_s = 10.0 # poll every 10s
catalog_size_bytes = 45000 # 500 services ~ 45 KB

# Scenario A: Global Centralized Discovery (Every sensor polls remote central registry across WAN)
wan_discovery_bps = (sensors * (catalog_size_bytes * 8)) / discovery_poll_interval_s
wan_telemetry_bps = (sensors * (reading_size_bytes * 8) * freq_hz)
total_wan_global_mbps = (wan_discovery_bps + wan_telemetry_bps) / 1e6

# Scenario B: Locality-Aware Discovery (DiscoverLocally confines discovery to local zone cache)
# Sensors query intra-zone local gateway (LAN: zero cross-datacenter WAN traffic).
# Only aggregated anomalies or regional average sent over WAN (1 req / 5s).
wan_telemetry_local_bps = (1 * (reading_size_bytes * 8)) / 5.0
total_wan_local_mbps = (wan_telemetry_local_bps) / 1e6

savings_pct = ((total_wan_global_mbps - total_wan_local_mbps) / total_wan_global_mbps) * 100

print(f"  Configuration:           500 Edge Sensors emitting 1 telemetry packet/sec")
print(f"  Global Polling WAN Load: {total_wan_global_mbps:.2f} Mbps (Unoptimized global queries)")
print(f"  Locality-Aware WAN Load: {total_wan_local_mbps:.4f} Mbps (Intra-zone discovery + aggregation)")
print(f"  Bandwidth Optimization:  {savings_pct:.2f}% reduction in cross-region WAN transit!")
EOF

echo ""

# ------------------------------------------------------------------------------
# 3. Storage write throughput: single-node storage vs BFT replicated storage (n = 4)
# ------------------------------------------------------------------------------
# Replaces the earlier hard-coded table: both backends are measured with the same closed-loop
# client (cmd/bft_bench), per-IP rate limiting disabled (one client IP), databases on the same
# medium (BFT_STORAGE, tmpfs by default).
echo ">>> [3/4] Measuring storage write throughput: single-node storage vs BFT storage (n = 4)..."
if [ "$QUICK" = "1" ]; then
    STORE_CONC=(1 5)
    STORE_DURATION=2s
else
    STORE_CONC=(1 5 10 25 50)
    STORE_DURATION=10s
fi
STORE_CSV="${CSV_DIR}/storage_baseline.csv"
echo "backend,n,concurrency,requests,committed,failed,throughput_rps,latency_p50_ms,latency_p95_ms,latency_p99_ms" > "$STORE_CSV"
printf "%-12s | %-11s | %-18s | %-14s | %-14s | %-8s\n" "Backend" "Concurrency" "Throughput (req/s)" "Latency p50" "Latency p95" "Failed"
echo "--------------------------------------------------------------------------------"

store_row() {
    local backend="$1" summary="$2"
    echo "$summary" | jq -r --arg b "$backend" '[$b, .n, .concurrency, .requests, .committed, .failed, .throughput_rps, .latency_p50_ms, .latency_p95_ms, .latency_p99_ms] | @csv' >> "$STORE_CSV"
    echo "$summary" | jq -r --arg b "$backend" '"\($b)|\(.concurrency)|\(.throughput_rps)|\(.latency_p50_ms) ms|\(.latency_p95_ms) ms|\(.failed)"' |
        awk -F'|' '{printf "%-12s | %-11s | %-18s | %-14s | %-14s | %-8s\n", $1, $2, $3, $4, $5, $6}'
}

PORT="${EVAL_SINGLE_STORAGE_PORT}" \
SERVICE_URL="http://127.0.0.1:${EVAL_SINGLE_STORAGE_PORT}" \
REGISTRY_URL="http://127.0.0.1:${EVAL_REGISTRY_PORT}/register" \
DB_PATH="$(db_dir single)/single_storage.db" \
ACCESS_LOG_PATH="${EVAL_WORK}/single_storage_access.log" \
ENABLE_RATE_LIMIT="false" \
"${BIN_DIR}/storage" > "${EVAL_WORK}/single_storage.log" 2>&1 &
SINGLE_PID=$!
EVAL_PIDS+=($SINGLE_PID)
wait_http "http://127.0.0.1:${EVAL_SINGLE_STORAGE_PORT}/health" || { log_error "Single-node storage did not start"; exit 1; }
for c in "${STORE_CONC[@]}"; do
    store_row single "$("${BIN_DIR}/bft_bench" -mode load -single-url "http://127.0.0.1:${EVAL_SINGLE_STORAGE_PORT}" \
        -concurrency "$c" -duration "$STORE_DURATION" -warmup 1s 2>> "${EVAL_WORK}/bft_bench.log")"
done
kill "$SINGLE_PID" 2>/dev/null || true

start_bft_cluster 4
for c in "${STORE_CONC[@]}"; do
    store_row bft_n4 "$(bft_bench -mode load -concurrency "$c" -duration "$STORE_DURATION" -warmup 1s)"
done
stop_bft_cluster
echo ""
echo "Finding: BFT replication trades write throughput for tolerance of f = 1 Byzantine replica"
echo "(4 replicas, 3 protocol phases, 2n(n-1) = 24 messages and 4 database writes per request)."
echo ""

# ------------------------------------------------------------------------------
# 4. MTD registry load: rotating services and sensors resolving the moving gateway
# ------------------------------------------------------------------------------
echo ">>> [4/4] Measuring the registry load of the moving ingestion gateway..."
if [ "$QUICK" = "1" ]; then
    LOAD_CLIENTS=(10 100)
    LOAD_SERVICES=(1 10)
    LOAD_DURATION=3s
    LOAD_WARMUP=2s
else
    LOAD_CLIENTS=(10 100 1000 5000)
    LOAD_SERVICES=(1 10 50)
    LOAD_DURATION=20s
    LOAD_WARMUP=8s # one cache TTL: every simulated sensor has started its lookups
fi
LOAD_TTL=8s
LOAD_ROTATION=30s
"${BIN_DIR}/mtd_controller" -keygen -out "${EVAL_WORK}/mtd_keys" > /dev/null
start_registry "$EVAL_LOAD_REGISTRY_PORT" "${EVAL_WORK}/load_registry.log" \
    MTD_PUBLIC_KEY="${EVAL_WORK}/mtd_keys/mtd_controller.pub" \
    DISCOVERY_HMAC_KEY="${EVAL_HMAC_SECRET}" \
    ENABLE_RATE_LIMIT="false"
LOAD_REG_PID=$LAST_PID
LOAD_CSV="${CSV_DIR}/mtd_registry_load.csv"
echo "clients,services,ttl_s,rotation_interval_s,offered_lookup_rps,offered_write_rps,achieved_lookup_rps,achieved_write_rps,lookup_errors,write_errors,lookup_p50_ms,lookup_p95_ms,lookup_p99_ms,write_p50_ms,write_p95_ms,lookup_response_kib,registry_cpu_percent" > "$LOAD_CSV"
printf "%-8s | %-8s | %-16s | %-16s | %-12s | %-12s | %-8s | %-8s\n" "Clients" "Services" "Offered (req/s)" "Achieved lookups" "Lookup p50" "Lookup p99" "Errors" "CPU %"
echo "--------------------------------------------------------------------------------------------------"
for s_count in "${LOAD_SERVICES[@]}"; do
    for c_count in "${LOAD_CLIENTS[@]}"; do
        SUMMARY=$("${BIN_DIR}/mtd_bench" -mode registry-load -registry "http://127.0.0.1:${EVAL_LOAD_REGISTRY_PORT}" \
            -hmac-key "$EVAL_HMAC_SECRET" -mtd-key "${EVAL_WORK}/mtd_keys/mtd_controller.key" \
            -clients "$c_count" -services "$s_count" -ttl "$LOAD_TTL" -rotation-interval "$LOAD_ROTATION" \
            -duration "$LOAD_DURATION" -warmup "$LOAD_WARMUP" -pid "$LOAD_REG_PID" 2>> "${EVAL_WORK}/mtd_bench.log")
        echo "$SUMMARY" | jq -r '[.clients, .services, .ttl_s, .rotation_interval_s, .offered_lookup_rps, .offered_write_rps,
            .achieved_lookup_rps, .achieved_write_rps, .lookup_errors, .write_errors, .lookup_p50_ms, .lookup_p95_ms,
            .lookup_p99_ms, .write_p50_ms, .write_p95_ms, .lookup_response_kib, .registry_cpu_percent] | @csv' >> "$LOAD_CSV"
        echo "$SUMMARY" | jq -r '"\(.clients)|\(.services)|\(.offered_lookup_rps + .offered_write_rps)|\(.achieved_lookup_rps)|\(.lookup_p50_ms) ms|\(.lookup_p99_ms) ms|\(.lookup_errors + .write_errors)|\(.registry_cpu_percent)"' |
            awk -F'|' '{printf "%-8s | %-8s | %-16s | %-16s | %-12s | %-12s | %-8s | %-8s\n", $1, $2, $3, $4, $5, $6, $7, $8}'
    done
done
echo ""
echo "Model: offered registry load = C / TTL lookups + 2 S / T writes per second (TTL = ${LOAD_TTL}, T = ${LOAD_ROTATION})."
echo "Results: ${CSV_DIR}/registry_scaleup.csv, ${STORE_CSV}, ${LOAD_CSV}"
echo "================================================================================"
echo "          Quantitative Scalability Evaluation Benchmark Complete!               "
echo "================================================================================"
