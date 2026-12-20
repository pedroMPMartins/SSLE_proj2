#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: base image half of the build diversification (TODO section 9,
# docs/design_mtd.md section 13). Run on the Incus VM (it needs incus, curl and jq).
#
# For each base image of the ingestion pool (MTD_POOL_IMAGES of deploy.sh) and each repetition,
# it measures the cost of bringing up one pool member the way deploy.sh and the MTD controller
# do, in throw-away containers named ssle-divbench-*:
#   launch_s  incus launch until the container has an IPv4 address (the first launch of each
#             image may also download it: first_launch=yes, left out of the figure's medians)
#   push_s    incus file push of an ingestion variant
#   start_s   systemd-run of the variant until its /health answers from the host
#   rootfs_mib, packages  disk use of the root file system and installed packages
# and records the userland that differs between the images (what an exploit of the userland
# depends on): bash, glibc, OpenSSL and systemd versions, and the image size.
#
# Usage: scripts/run_diversity_incus_benchmark.sh [--reps N] [--images LIST]
#   --reps N       repetitions per image (default 5)
#   --images LIST  comma-separated images (default images:ubuntu/22.04,images:debian/12)
# Output: results/csv/diversity_incus.csv and results/csv/diversity_incus_userland.csv
#         (RESULTS_DIR overrides results/); then scripts/plot_results.py draws diversity_incus.
# ==============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RESULTS_DIR="${RESULTS_DIR:-${ROOT}/results}"
CSV_DIR="${RESULTS_DIR}/csv"
REPS=5
IMAGES="images:ubuntu/22.04,images:debian/12"
PROBE_PORT=18080

while [ $# -gt 0 ]; do
    case "$1" in
        --reps) REPS="$2"; shift 2 ;;
        --images) IMAGES="$2"; shift 2 ;;
        -h|--help) sed -n '2,23p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "[ERROR] Unknown argument: $1" >&2; exit 2 ;;
    esac
done
for tool in incus curl jq; do
    if ! command -v "$tool" &>/dev/null; then
        echo "[ERROR] '${tool}' is required (run this script on the Incus VM)" >&2
        exit 1
    fi
done
IFS=',' read -r -a IMAGE_LIST <<< "$IMAGES"
mkdir -p "$CSV_DIR"

WORK=$(mktemp -d /tmp/ssle_divbench_XXXXXX)
CONTAINERS=()
cleanup() {
    local c
    for c in "${CONTAINERS[@]}"; do
        incus delete -f "$c" &>/dev/null || true
    done
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$(now)" 'BEGIN {printf "%.3f", b - a}'; }
label_of() { # images:ubuntu/22.04 -> ubuntu-22.04
    local l="${1#*:}"
    echo "${l//\//-}"
}

echo "[INFO] Building one ingestion variant to deploy..."
"${ROOT}/scripts/build_ingestion_variants.sh" -o "${WORK}/variants" -m bench --garble off
VARIANT="${WORK}/variants/ingestion-bench"

RUN_CSV="${CSV_DIR}/diversity_incus.csv"
USER_CSV="${CSV_DIR}/diversity_incus_userland.csv"
echo "image,rep,first_launch,launch_s,push_s,start_s,rootfs_mib,packages" > "$RUN_CSV"
echo "image,image_size_mib,bash,glibc,openssl,systemd" > "$USER_CSV"

for idx in "${!IMAGE_LIST[@]}"; do
    image="${IMAGE_LIST[$idx]}"
    label=$(label_of "$image")
    # The first launch of each image in a run may include downloading it into the local cache
    first=yes
    for rep in $(seq 1 "$REPS"); do
        name="ssle-divbench-${idx}-${rep}"
        incus delete -f "$name" &>/dev/null || true
        CONTAINERS+=("$name")

        t0=$(now)
        incus launch "$image" "$name" > /dev/null
        ip=""
        for _ in $(seq 1 300); do
            ip=$(incus list "$name" --format csv -c 4 | awk '{print $1}' | grep -E '^[0-9]+\.' || true)
            [ -n "$ip" ] && break
            sleep 0.1
        done
        launch=$(elapsed "$t0")
        if [ -z "$ip" ]; then
            echo "[ERROR] ${name} (${image}) got no IPv4 address" >&2
            exit 1
        fi

        t0=$(now)
        incus file push "$VARIANT" "${name}/usr/local/bin/ingestion" --mode 0755 > /dev/null
        push=$(elapsed "$t0")

        t0=$(now)
        incus exec "$name" -- systemd-run --unit=ssle-divbench --collect \
            --setenv=PORT="$PROBE_PORT" --setenv=SERVICE_URL="http://${ip}:${PROBE_PORT}" \
            --setenv=SERVICE_ID=divbench --setenv=MTD_MANAGED=true \
            --setenv=ACCESS_LOG_PATH=/tmp/ingestion_access.log --setenv=REGISTRY_URL=http://127.0.0.1:1 \
            /usr/local/bin/ingestion > /dev/null
        started=false
        for _ in $(seq 1 500); do
            if [ "$(curl -s -o /dev/null -m 1 -w '%{http_code}' "http://${ip}:${PROBE_PORT}/health")" = "200" ]; then
                started=true
                break
            fi
            sleep 0.02
        done
        start=$(elapsed "$t0")
        if [ "$started" != true ]; then
            echo "[ERROR] ingestion did not answer in ${name} (${image})" >&2
            exit 1
        fi

        rootfs=$( (incus exec "$name" -- du -sxm / 2>/dev/null | awk '{print $1}') || true)
        packages=$( (incus exec "$name" -- sh -c 'dpkg-query -f "\${Package}\n" -W 2>/dev/null | wc -l') || true)
        echo "${label},${rep},${first},${launch},${push},${start},${rootfs},${packages}" >> "$RUN_CSV"
        echo "[INFO] ${label} rep ${rep}: launch ${launch} s (first: ${first}), push ${push} s, start ${start} s, ${rootfs} MiB, ${packages} packages"
        first=no

        if [ "$rep" = 1 ]; then
            # Version probes never stop the run: a missing tool is recorded as unknown
            bash_v=$( (incus exec "$name" -- bash --version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+[^ ]*' | head -1) || true)
            glibc_v=$( (incus exec "$name" -- sh -c 'ldd --version 2>&1 | head -1' | grep -oE '[0-9]+\.[0-9]+' | tail -1) || true)
            openssl_v=$( (incus exec "$name" -- sh -c 'openssl version 2>/dev/null || dpkg-query -f "\${Version}" -W libssl3 2>/dev/null' | awk '{print ($1 == "OpenSSL") ? $2 : $1}') || true)
            systemd_v=$( (incus exec "$name" -- systemctl --version 2>/dev/null | head -1 | awk '{print $2}') || true)
            size=$( (incus image info "$image" 2>/dev/null | awk -F': ' '/^Size:/ {print $2; exit}' | sed 's/MiB//; s/ //g') || true)
            echo "${label},${size:-unknown},${bash_v:-unknown},${glibc_v:-unknown},${openssl_v:-unknown},${systemd_v:-unknown}" >> "$USER_CSV"
        fi
        incus delete -f "$name" > /dev/null
    done
done
echo "[SUCCESS] Wrote ${RUN_CSV} and ${USER_CSV}"
column -s, -t < "$USER_CSV"
if command -v python3 &>/dev/null && python3 -c 'import matplotlib' 2>/dev/null; then
    python3 "${ROOT}/scripts/plot_results.py" --results "$RESULTS_DIR" | grep -i diversity || true
fi
