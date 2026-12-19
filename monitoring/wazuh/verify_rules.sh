#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: verify the custom Wazuh decoders and rules on the deployed manager.
# Feeds every sample of monitoring/wazuh/rule_samples.txt to wazuh-logtest inside the manager
# container and checks that the expected rule fires. Run by deploy.sh after the manager
# restarts; it can also be run on its own.
#
# Usage: monitoring/wazuh/verify_rules.sh [manager container] [samples file]
# Exit code: 0 if every sample fires its rule, 1 otherwise.
# ==============================================================================
set -uo pipefail

CONTAINER="${1:-wazuh-container}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SAMPLES="${2:-${SCRIPT_DIR}/rule_samples.txt}"
LOGTEST="/var/ossec/bin/wazuh-logtest"

if ! incus exec "$CONTAINER" -- test -x "$LOGTEST"; then
    echo "[ERROR] ${LOGTEST} not found in ${CONTAINER}"
    exit 1
fi

# wazuh-logtest talks to wazuh-analysisd, which needs a few seconds after a restart
for _ in $(seq 1 30); do
    if echo "probe" | incus exec "$CONTAINER" -- "$LOGTEST" 2>/dev/null | grep -q "Phase 1"; then
        break
    fi
    sleep 1
done

pass=0
fail=0
while IFS=$'\t' read -r expected line; do
    [[ -z "$expected" || "$expected" == \#* ]] && continue
    out=$(printf '%s\n' "$line" | incus exec "$CONTAINER" -- "$LOGTEST" 2>&1)
    if echo "$out" | grep -Eq "id: '?${expected}'?\$"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        got=$(echo "$out" | grep -Eo "id: '?[0-9]+'?" | tail -1)
        echo "[ERROR] expected rule ${expected}, got ${got:-no rule}: ${line}"
    fi
done < "$SAMPLES"

echo "[INFO] Wazuh rule samples: ${pass} passed, ${fail} failed"
[ "$fail" -eq 0 ]
