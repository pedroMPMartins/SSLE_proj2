#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: build diversification of the moving gateway (TODO section 9,
# docs/design_mtd.md section 13)
#
# Measures, on one host:
#   - Build cost: build time and binary size of ordinary builds (baseline), Go-native variants
#     (random function layout, padding and flags) and, when garble can build, garble variants
#     (scripts/build_ingestion_variants.sh). Builds use a fresh Go build cache, so the first
#     build of each kind is a cold build and the later ones reuse what they can.
#   - Diversity: ROP gadget survival between every pair of binaries (cmd/diversity_bench):
#     the share of gadgets with the same bytes at the same virtual address (what an exploit
#     with hard-coded addresses needs) and anywhere in the other binary.
#   - Deploy cost: start-up time of every binary until /health answers, and the rotation time
#     of the MTD controller with identical binaries vs one variant per member (with emulated
#     alternating image labels; local processes have no base image).
# The base image half of the diversification needs Incus: scripts/run_diversity_incus_benchmark.sh.
#
# Usage: scripts/run_diversity_benchmark.sh [--quick]
# Output: results/csv/diversity_build.csv, diversity_binaries.csv, diversity_pairs.csv,
#         diversity_startup.csv, diversity_rotation.csv (and raw/diversity_*.json, *.log)
# ==============================================================================
set -euo pipefail
[ "${1:-}" = "--quick" ] && QUICK=1
source "$(dirname "${BASH_SOURCE[0]}")/eval_lib.sh"
eval_init diversity

if [ "$QUICK" = "1" ]; then
    NATIVE_VARIANTS=3
    GARBLE_VARIANTS=0
    STARTUP_REPS=3
    ROTATIONS=3
else
    NATIVE_VARIANTS=6
    GARBLE_VARIANTS=3
    STARTUP_REPS=20
    ROTATIONS=30
fi
MTD_URL="http://127.0.0.1:${EVAL_MTD_PORT}"
REGISTRY_URL="http://127.0.0.1:${EVAL_REGISTRY_PORT}"
BENCH_PASS=true
DIV_DIR="${EVAL_WORK}/variants"
mkdir -p "$DIV_DIR"

# Fresh build cache: build times do not depend on what the user built before (quick mode
# keeps the user's cache, it only checks that everything works).
if [ "$QUICK" != "1" ]; then
    export GOCACHE="${EVAL_WORK}/gocache"
    mkdir -p "$GOCACHE"
fi

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$(now)" 'BEGIN {printf "%.2f", b - a}'; }
members() { # members <prefix> <count>: p1,p2,...
    local out="" i
    for i in $(seq 1 "$2"); do
        out+="${out:+,}$1$i"
    done
    echo "$out"
}

# ------------------------------------------------------------------------------
# 1. Builds
# ------------------------------------------------------------------------------
print_header "Diversity [1/4]: building baseline, Go-native and garble ingestion binaries"
BUILD_CSV="${CSV_DIR}/diversity_build.csv"
echo "kind,name,variant,method,strip,noinline,padding_bytes,size_bytes,build_secs" > "$BUILD_CSV"

mkdir -p "${DIV_DIR}/baseline"
for b in b1 b2; do
    t0=$(now)
    (cd "$EVAL_ROOT" && CGO_ENABLED=0 go build -trimpath -o "${DIV_DIR}/baseline/ingestion-${b}" ./cmd/ingestion)
    echo "baseline,${b},default,ordinary,false,false,0,$(stat -c %s "${DIV_DIR}/baseline/ingestion-${b}"),$(elapsed "$t0")" >> "$BUILD_CSV"
done
log_info "Baseline: 2 ordinary builds ($(tail -2 "$BUILD_CSV" | cut -d, -f9 | paste -sd/) s)"

add_variants() { # add_variants <kind> <dir>
    awk -F, -v k="$1" 'NR > 1 {print k "," $1 "," $2 "," $3 "," $5 "," $6 "," $7 "," $8 "," $10}' "$2/manifest.csv" >> "$BUILD_CSV"
}
"${EVAL_ROOT}/scripts/build_ingestion_variants.sh" -o "${DIV_DIR}/native" -m "$(members n "$NATIVE_VARIANTS")" --garble off \
    2> "${RAW_DIR}/diversity_build_native.log"
add_variants native "${DIV_DIR}/native"
log_info "Go-native: ${NATIVE_VARIANTS} variants ($(awk -F, 'NR > 1 {print $10}' "${DIV_DIR}/native/manifest.csv" | paste -sd/) s)"

GARBLE_BUILT=0
if [ "$GARBLE_VARIANTS" -gt 0 ]; then
    if "${EVAL_ROOT}/scripts/build_ingestion_variants.sh" -o "${DIV_DIR}/garble" -m "$(members g "$GARBLE_VARIANTS")" --garble on \
        2> "${RAW_DIR}/diversity_build_garble.log"; then
        add_variants garble "${DIV_DIR}/garble"
        GARBLE_BUILT=$GARBLE_VARIANTS
        log_info "garble: ${GARBLE_VARIANTS} variants ($(awk -F, 'NR > 1 {print $10}' "${DIV_DIR}/garble/manifest.csv" | paste -sd/) s)"
    else
        log_warning "garble variants skipped: $(grep -m1 '\[ERROR\]' "${RAW_DIR}/diversity_build_garble.log" || echo 'garble failed')"
    fi
fi

# ------------------------------------------------------------------------------
# 2. Gadget survival between every pair of binaries
# ------------------------------------------------------------------------------
print_header "Diversity [2/4]: ROP gadget survival between builds"
ANALYZE_ARGS=("baseline/b1=${DIV_DIR}/baseline/ingestion-b1" "baseline/b2=${DIV_DIR}/baseline/ingestion-b2")
for i in $(seq 1 "$NATIVE_VARIANTS"); do
    ANALYZE_ARGS+=("native/n${i}=${DIV_DIR}/native/ingestion-n${i}")
done
for i in $(seq 1 "$GARBLE_BUILT"); do
    ANALYZE_ARGS+=("garble/g${i}=${DIV_DIR}/garble/ingestion-g${i}")
done
"${BIN_DIR}/diversity_bench" -mode analyze -binaries-csv "${CSV_DIR}/diversity_binaries.csv" \
    -pairs-csv "${CSV_DIR}/diversity_pairs.csv" "${ANALYZE_ARGS[@]}" > "${RAW_DIR}/diversity_analyze.json"
jq -r '.by_kind | to_entries[] | "\(.key): \(.value.pairs) pairs, same address \(.value.same_address_mean * 100 | . * 100 | round / 100)%, anywhere \(.value.anywhere_mean * 100 | . * 100 | round / 100)%"' \
    "${RAW_DIR}/diversity_analyze.json" | sed 's/^/   /'
if jq -e '.by_kind["baseline-baseline"].same_address_mean == 1 and .by_kind["native-native"].same_address_mean < 0.05' \
    "${RAW_DIR}/diversity_analyze.json" > /dev/null; then
    log_success "  gadgets: identical builds keep every gadget; Go-native variants keep almost none at the same address"
else
    log_error "  gadgets: unexpected survival rates (see ${RAW_DIR}/diversity_analyze.json)"
    BENCH_PASS=false
fi

# ------------------------------------------------------------------------------
# 3. Start-up time of every binary
# ------------------------------------------------------------------------------
print_header "Diversity [3/4]: start-up time until /health answers (${STARTUP_REPS} starts per binary)"
STARTUP_CSV="${CSV_DIR}/diversity_startup.csv"
rm -f "$STARTUP_CSV"
cat > "${EVAL_WORK}/startup.env" << ENVEOF
REGISTRY_URL=http://127.0.0.1:1
ACCESS_LOG_PATH=${EVAL_WORK}/startup_access.log
ENABLE_RATE_LIMIT=false
ENVEOF
for arg in "${ANALYZE_ARGS[@]}"; do
    label="${arg%%=*}"
    "${BIN_DIR}/diversity_bench" -mode startup -binary "${arg#*=}" -reps "$STARTUP_REPS" -port "$EVAL_STARTUP_PORT" \
        -env-file "${EVAL_WORK}/startup.env" -csv "$STARTUP_CSV" -label "$label" > "${EVAL_WORK}/startup_${label//\//_}.json" || {
        log_error "  start-up of ${label} failed"
        BENCH_PASS=false
        continue
    }
    log_info "  ${label}: p50 $(jq -r .startup_ms_p50 "${EVAL_WORK}/startup_${label//\//_}.json") ms"
done

# ------------------------------------------------------------------------------
# 4. Rotation time: identical binaries vs one variant per member
# ------------------------------------------------------------------------------
print_header "Diversity [4/4]: rotation time with identical vs diversified pool members (${ROTATIONS} rotations each)"
"${BIN_DIR}/mtd_controller" -keygen -out "${EVAL_WORK}/mtd_keys" > /dev/null
start_registry "$EVAL_REGISTRY_PORT" "${EVAL_WORK}/registry.log" \
    MTD_PUBLIC_KEY="${EVAL_WORK}/mtd_keys/mtd_controller.pub" \
    DISCOVERY_HMAC_KEY="${EVAL_HMAC_SECRET}" \
    ENABLE_RATE_LIMIT="false"
cat > "${EVAL_WORK}/ingestion.env" << ENVEOF
REGISTRY_URL=${REGISTRY_URL}
ACCESS_LOG_PATH=${EVAL_WORK}/ingestion_access.log
ENABLE_RATE_LIMIT=false
MTD_DRAIN_SECS=1
ENVEOF
# The diversified pool: the first three Go-native variants as members p1, p2, p3
mkdir -p "${DIV_DIR}/pool"
for i in 1 2 3; do
    ln -sf "${DIV_DIR}/native/ingestion-n${i}" "${DIV_DIR}/pool/ingestion-p${i}"
done

ROT_CSV="${CSV_DIR}/diversity_rotation.csv"
echo "config,seq,duration_ms,member,image,variant,variant_changed,image_changed" > "$ROT_CSV"
for config in identical diversified; do
    variant_dir=""
    images=""
    if [ "$config" = diversified ]; then
        variant_dir="${DIV_DIR}/pool"
        images="label-a,label-b,label-a"
    fi
    PORT="${EVAL_MTD_PORT}" \
    MTD_LISTEN_ADDR="127.0.0.1" \
    MTD_BACKEND="local" \
    MTD_INGESTION_BINARY="${DIV_DIR}/baseline/ingestion-b1" \
    MTD_INGESTION_VARIANT_DIR="$variant_dir" \
    MTD_POOL_IMAGES="$images" \
    MTD_INGESTION_ENV_FILE="${EVAL_WORK}/ingestion.env" \
    REGISTRY_URL="${REGISTRY_URL}" \
    MTD_PRIVATE_KEY="${EVAL_WORK}/mtd_keys/mtd_controller.key" \
    MTD_TRIGGER_TOKEN="${EVAL_MTD_TOKEN}" \
    MTD_PORT_MIN="${EVAL_MTD_PORT_MIN}" \
    MTD_PORT_MAX="${EVAL_MTD_PORT_MAX}" \
    MTD_INTERVAL_SECS="0" \
    MTD_OVERLAP_SECS="1" \
    MTD_DRAIN_SECS="1" \
    MTD_EVENT_LOG="${EVAL_WORK}/mtd_events_${config}.log" \
    "${BIN_DIR}/mtd_controller" > "${EVAL_WORK}/mtd_controller_${config}.log" 2>&1 &
    MTD_PID=$!
    EVAL_PIDS+=($MTD_PID)
    ACTIVE=""
    for _ in $(seq 1 60); do
        ACTIVE=$(curl -s -m 1 -H "Authorization: Bearer ${EVAL_MTD_TOKEN}" "${MTD_URL}/status" | jq -r '.active.url // empty' 2>/dev/null || true)
        [ -n "$ACTIVE" ] && break
        sleep 0.5
    done
    if [ -z "$ACTIVE" ]; then
        log_error "  ${config}: the controller did not bring up a gateway (see ${EVAL_WORK}/mtd_controller_${config}.log)"
        BENCH_PASS=false
        kill "$MTD_PID" 2>/dev/null || true
        wait "$MTD_PID" 2>/dev/null || true
        continue
    fi
    for i in $(seq 1 "$ROTATIONS"); do
        curl -s -m 15 -X POST -H "Authorization: Bearer ${EVAL_MTD_TOKEN}" "${MTD_URL}/rotate" > /dev/null || true
        sleep 0.3
    done
    curl -s -m 5 -H "Authorization: Bearer ${EVAL_MTD_TOKEN}" "${MTD_URL}/status" | jq -r --arg c "$config" '
        .history[] | select(.trigger == "manual") |
        [$c, .seq, .duration_ms, .new.member, (.new.image // ""), (.new.variant // ""),
         (if .old.variant != .new.variant then "yes" else "no" end),
         (if (.old.image // "") != (.new.image // "") then "yes" else "no" end)] | @csv' >> "$ROT_CSV"
    kill "$MTD_PID" 2>/dev/null || true
    wait "$MTD_PID" 2>/dev/null || true
    cp "${EVAL_WORK}/mtd_events_${config}.log" "${RAW_DIR}/diversity_mtd_events_${config}.log"
    n=$(grep -c "^\"${config}\"" "$ROT_CSV" || true)
    mean=$(awk -F, -v c="\"${config}\"" '$1 == c {s += $3; n++} END {if (n) printf "%.0f", s / n}' "$ROT_CSV")
    changed=$(awk -F, -v c="\"${config}\"" '$1 == c && $7 == "\"yes\"" {n++} END {print n + 0}' "$ROT_CSV")
    log_info "  ${config}: ${n} rotations, mean ${mean:-?} ms, binary changed in ${changed}"
    if [ "${n:-0}" -lt 1 ]; then
        log_error "  ${config}: no rotation recorded (see ${EVAL_WORK}/mtd_controller_${config}.log)"
        BENCH_PASS=false
    fi
done
DIV_ROTS=$(awk -F, '$1 == "\"diversified\"" {n++} END {print n + 0}' "$ROT_CSV")
DIV_BOTH=$(awk -F, '$1 == "\"diversified\"" && $7 == "\"yes\"" && $8 == "\"yes\"" {n++} END {print n + 0}' "$ROT_CSV")
if [ "$DIV_ROTS" -gt 0 ] && [ "$DIV_ROTS" -eq "$DIV_BOTH" ]; then
    log_success "  rotations: every diversified rotation changed both the binary variant and the image label"
else
    log_error "  rotations: ${DIV_BOTH} of ${DIV_ROTS} diversified rotations changed both the binary and the image"
    BENCH_PASS=false
fi

if [ "$BENCH_PASS" = true ]; then
    log_success "Build diversification benchmark finished; CSV files in ${CSV_DIR}"
else
    log_error "Build diversification benchmark finished with errors"
    exit 1
fi
