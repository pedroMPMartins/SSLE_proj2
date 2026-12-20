#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: complete evaluation (TODO sections 5 and 9)
# Builds the binaries once, runs the BFT, MTD, scalability and build diversification benchmarks,
# and writes the CSV files and figures (scripts/plot_results.py) to results/ (or RESULTS_DIR).
#
# Usage: scripts/run_evaluation.sh [--quick]
#   full run: about 35-45 minutes on one host; --quick: about 3 minutes (smoke test)
# ==============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
QUICK_FLAG=""
[ "${1:-}" = "--quick" ] && QUICK_FLAG="--quick"
export RESULTS_DIR="${RESULTS_DIR:-${ROOT}/results}"

if [ -z "${BIN_DIR:-}" ]; then
    BIN_DIR=$(mktemp -d /tmp/ssle_eval_bin_XXXXXX)
    trap 'rm -rf "$BIN_DIR"' EXIT
    echo "[INFO] Building the binaries into ${BIN_DIR}..."
    for cmd in registry storage ingestion mtd_controller attacker bft_keygen bft_bench mtd_bench diversity_bench; do
        (cd "$ROOT" && go build -o "${BIN_DIR}/${cmd}" "./cmd/${cmd}")
    done
fi
export BIN_DIR

START=$(date +%s)
STATUS=0
"${SCRIPT_DIR}/run_bft_benchmark.sh" $QUICK_FLAG || STATUS=1
"${SCRIPT_DIR}/run_mtd_benchmark.sh" $QUICK_FLAG || STATUS=1
"${SCRIPT_DIR}/run_scalability_benchmark.sh" $QUICK_FLAG || STATUS=1
"${SCRIPT_DIR}/run_diversity_benchmark.sh" $QUICK_FLAG || STATUS=1
python3 "${SCRIPT_DIR}/plot_results.py" --results "$RESULTS_DIR" || STATUS=1
echo "[INFO] Evaluation finished in $(( $(date +%s) - START )) s; results in ${RESULTS_DIR}"
exit "$STATUS"
