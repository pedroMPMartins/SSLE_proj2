#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: Master Incus Infrastructure Deployment Orchestrator
# Provisions the entire 7-tier SOA fabric + Prometheus Monitoring + Wazuh SIEM
# in isolated Linux Containers (Incus) with automated configuration and verification.
# Project 2: BFT replicated storage (ssle-storage-rN) and a Moving Target Defense
# ingestion gateway (pool ssle-ingestion-pN driven by the MTD controller on the host).
# ==============================================================================
set -euo pipefail

# ------------------------------------------------------------------------------
# Terminal Formatting & Colors
# ------------------------------------------------------------------------------
RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m' # No Color

# ------------------------------------------------------------------------------
# Default Configuration
# ------------------------------------------------------------------------------
BASE_IMAGE="${BASE_IMAGE:-images:ubuntu/22.04}"
BFT_REPLICAS="${BFT_REPLICAS:-4}"
HMAC_SECRET="ssle-demo-shared-secret-key-32b"
ADMIN_TOKEN="ssle-admin-secret-token-2026"

# Moving Target Defense (docs/design_mtd.md): ingestion pool and host-side controller
MTD_POOL_SIZE="${MTD_POOL_SIZE:-3}"
MTD_CONTROLLER_PORT="${MTD_CONTROLLER_PORT:-7070}"
MTD_STATE_DIR="${MTD_STATE_DIR:-$(pwd)/.mtd_state}"
MTD_PORT_MIN="${MTD_PORT_MIN:-20000}"
MTD_PORT_MAX="${MTD_PORT_MAX:-60000}"
MTD_INTERVAL_SECS="${MTD_INTERVAL_SECS:-60}"
MTD_JITTER_SECS="${MTD_JITTER_SECS:-20}"
MTD_OVERLAP_SECS="${MTD_OVERLAP_SECS:-10}"
MTD_DRAIN_SECS="${MTD_DRAIN_SECS:-5}"
MTD_REACTIVE_COOLDOWN_SECS="${MTD_REACTIVE_COOLDOWN_SECS:-15}"
MTD_DECOY_SECS="${MTD_DECOY_SECS:-300}"

# Build diversification of the ingestion pool (docs/design_mtd.md section 13): the pool members
# alternate base images and each runs its own ingestion binary variant
MTD_DIVERSIFY="${MTD_DIVERSIFY:-true}"
MTD_POOL_IMAGES="${MTD_POOL_IMAGES:-images:ubuntu/22.04,images:debian/12}"
VARIANT_GARBLE="${VARIANT_GARBLE:-auto}"

DEPLOY_MONITORING=true
DEPLOY_WAZUH=true

# Parse CLI Flags
for arg in "$@"; do
    case "$arg" in
        --skip-monitoring)
            DEPLOY_MONITORING=false
            ;;
        --skip-wazuh)
            DEPLOY_WAZUH=false
            ;;
        --help|-h)
            echo -e "${BOLD}SSLE Project 2: Complete Incus Infrastructure Orchestrator${NC}"
            echo -e "Usage: ./deploy.sh [OPTIONS]\n"
            echo -e "Options:"
            echo -e "  --skip-monitoring   Skip Prometheus monitoring container deployment"
            echo -e "  --skip-wazuh        Skip Wazuh SIEM manager & agent deployment"
            echo -e "  -h, --help          Show this help message and exit\n"
            echo -e "Environment Overrides:"
            echo -e "  BASE_IMAGE          Base Incus image (default: images:ubuntu/22.04)"
            echo -e "  BFT_REPLICAS        Number of BFT storage replicas n, tolerating f = (n-1)/3 (default: 4)"
            echo -e "  MTD_POOL_SIZE       Number of ingestion pool containers for the moving gateway (default: 3)"
            echo -e "  MTD_INTERVAL_SECS   Proactive MTD rotation period T, 0 disables it (default: 60)"
            echo -e "  MTD_JITTER_SECS     Proactive rotation jitter J (default: 20)"
            echo -e "  MTD_DECOY_SECS      Lifetime of the 410 Gone decoy kept on every retired endpoint, 0 disables decoys (default: 300)"
            echo -e "  MTD_STATE_DIR       Host directory for the controller key, token, PID and logs (default: ./.mtd_state)"
            echo -e "  MTD_DIVERSIFY       Build diversification of the ingestion pool: alternating images and one binary variant per member (default: true)"
            echo -e "  MTD_POOL_IMAGES     Comma-separated images the pool members alternate (default: images:ubuntu/22.04,images:debian/12)"
            echo -e "  VARIANT_GARBLE      Obfuscate the binary variants with garble: auto, on or off (default: auto, used when installed)"
            exit 0
            ;;
    esac
done

# ------------------------------------------------------------------------------
# Helper Log Functions
# ------------------------------------------------------------------------------
log_banner() {
    echo -e "\n${CYAN}${BOLD}================================================================================${NC}"
    echo -e "${CYAN}${BOLD}  $1${NC}"
    echo -e "${CYAN}${BOLD}================================================================================${NC}\n"
}

log_info() {
    echo -e " ${BLUE}[INFO]${NC} $1"
}

log_success() {
    echo -e " ${GREEN}${BOLD}[SUCCESS]${NC} $1"
}

log_warn() {
    echo -e " ${YELLOW}${BOLD}[WARNING]${NC} $1"
}

log_error() {
    echo -e " ${RED}${BOLD}[ERROR]${NC} $1"
}

# ------------------------------------------------------------------------------
# Pre-Flight Verification
# ------------------------------------------------------------------------------
log_banner "SSLE Project 2: Complete Incus Deployment"

log_info "Performing pre-flight tooling verification..."
if ! command -v incus &>/dev/null; then
    log_error "Command 'incus' not found!"
    echo -e "\n${YELLOW}Note: Incus is required to run the containerized deployment.${NC}"
    echo -e "If you are running in a restricted sandbox or local development machine,"
    echo -e "you can run the full system demonstration directly via:"
    echo -e "  ${BOLD}./run.sh${NC} (or ./test_runner.sh)\n"
    exit 1
fi

if ! incus info &>/dev/null; then
    log_error "Incus daemon is not reachable or your user lacks permissions."
    echo -e "Please ensure your user is in the 'incus-admin' group or run with sudo."
    exit 1
fi
log_success "Incus daemon is healthy and accessible."

# The MTD controller is driven and checked from the host with curl and jq
for tool in curl jq; do
    if ! command -v "$tool" &>/dev/null; then
        log_error "Command '${tool}' not found on the host (needed to start and check the MTD controller)."
        exit 1
    fi
done

# Ensure binaries are compiled, and rebuilt when the Go sources changed after them (otherwise an
# old build would be pushed to the containers without any warning)
log_info "Ensuring all static Go binaries are compiled in ./bin/..."
DEPLOYED_BINARIES=(registry storage ingestion analytics temperature health_exporter diagnostics_exporter bft_keygen mtd_controller mtd_decoy)
NEEDS_BUILD=""
for b in "${DEPLOYED_BINARIES[@]}"; do
    if [ ! -f "bin/$b" ]; then
        NEEDS_BUILD="bin/$b is missing"
        break
    fi
    newer=$(find cmd internal go.mod go.sum \( -name '*.go' -o -name 'go.mod' -o -name 'go.sum' \) -newer "bin/$b" -print -quit 2>/dev/null || true)
    if [ -n "$newer" ]; then
        NEEDS_BUILD="$newer is newer than bin/$b"
        break
    fi
done
if [ -n "$NEEDS_BUILD" ]; then
    log_info "Rebuilding the binaries ($NEEDS_BUILD)..."
    if ! ./build_binaries.sh; then
        log_error "./build_binaries.sh failed."
        exit 1
    fi
fi
log_success "All static Go binaries compiled successfully."

# ------------------------------------------------------------------------------
# Step 1: Generate the BFT Storage Membership (Static Replica Set & Ed25519 Keys)
# ------------------------------------------------------------------------------
log_banner "Step 1: Generating BFT Storage Membership (n=${BFT_REPLICAS})"

if ! [[ "$BFT_REPLICAS" =~ ^[0-9]+$ ]] || [ "$BFT_REPLICAS" -lt 4 ]; then
    log_error "BFT_REPLICAS must be an integer >= 4 (n = 3f + 1 with f >= 1), got '${BFT_REPLICAS}'."
    exit 1
fi

STORAGE_REPLICAS=()
REPLICA_URLS=()
for i in $(seq 1 "$BFT_REPLICAS"); do
    STORAGE_REPLICAS+=("ssle-storage-r${i}")
    REPLICA_URLS+=("http://ssle-storage-r${i}.incus:5002")
done

# Keys exist on the host only for the duration of the deployment: each private key is
# pushed to its own container and the temporary directory is removed on exit.
BFT_KEY_DIR=$(mktemp -d /tmp/ssle_bft_keys_XXXXXX)
trap 'rm -rf "$BFT_KEY_DIR"' EXIT
REPLICA_URL_LIST=$(IFS=,; echo "${REPLICA_URLS[*]}")
./bin/bft_keygen -urls "$REPLICA_URL_LIST" -clients ingestion -out "$BFT_KEY_DIR"
log_success "Generated static BFT membership and per-member Ed25519 keys."

# ------------------------------------------------------------------------------
# Step 1b: Moving Target Defense Controller Credentials
# ------------------------------------------------------------------------------
log_banner "Step 1b: Generating MTD Controller Key & Trigger Token (pool size ${MTD_POOL_SIZE})"

if ! [[ "$MTD_POOL_SIZE" =~ ^[0-9]+$ ]] || [ "$MTD_POOL_SIZE" -lt 2 ]; then
    log_error "MTD_POOL_SIZE must be an integer >= 2, got '${MTD_POOL_SIZE}'."
    exit 1
fi

INGESTION_POOL=()
for i in $(seq 1 "$MTD_POOL_SIZE"); do
    INGESTION_POOL+=("ssle-ingestion-p${i}")
done
INGESTION_POOL_LIST=$(IFS=,; echo "${INGESTION_POOL[*]}")

# Build diversification: member i gets image i mod k of MTD_POOL_IMAGES (all BASE_IMAGE when off)
declare -A MEMBER_IMAGE
IFS=',' read -r -a POOL_IMAGE_CHOICES <<< "$MTD_POOL_IMAGES"
for idx in "${!INGESTION_POOL[@]}"; do
    if [ "$MTD_DIVERSIFY" = true ] && [ "${#POOL_IMAGE_CHOICES[@]}" -gt 0 ]; then
        MEMBER_IMAGE["${INGESTION_POOL[$idx]}"]="${POOL_IMAGE_CHOICES[$((idx % ${#POOL_IMAGE_CHOICES[@]}))]}"
    else
        MEMBER_IMAGE["${INGESTION_POOL[$idx]}"]="$BASE_IMAGE"
    fi
done

# Stop a controller left over from a previous deployment before replacing its key
MTD_PID_FILE="${MTD_STATE_DIR}/mtd_controller.pid"
if [ -f "$MTD_PID_FILE" ] && kill -0 "$(cat "$MTD_PID_FILE")" 2>/dev/null; then
    log_info "Stopping the MTD controller from a previous deployment (PID $(cat "$MTD_PID_FILE"))..."
    kill "$(cat "$MTD_PID_FILE")" 2>/dev/null || true
    sleep 2
fi

# The controller runs on the host (it drives Incus), so its private key and the trigger token
# live in a host directory readable only by the deploying user; nothing else is pushed.
mkdir -p "$MTD_STATE_DIR"
chmod 700 "$MTD_STATE_DIR"
./bin/mtd_controller -keygen -out "$MTD_STATE_DIR" >/dev/null
MTD_TRIGGER_TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
(umask 077 && echo "$MTD_TRIGGER_TOKEN" > "${MTD_STATE_DIR}/trigger_token")
log_success "MTD controller keypair and bearer token stored in ${MTD_STATE_DIR} (mode 0700)."

# ------------------------------------------------------------------------------
# Step 1c: Build Diversification of the Ingestion Pool (one binary variant per member)
# ------------------------------------------------------------------------------
log_banner "Step 1c: Building One Ingestion Binary Variant per Pool Member"
VARIANT_DIR="bin/ingestion_variants"
if [ "$MTD_DIVERSIFY" = true ]; then
    log_info "Diversified builds (random function layout, padding and flags; garble: ${VARIANT_GARBLE}) for ${INGESTION_POOL_LIST}..."
    VARIANT_ARGS=(--garble "$VARIANT_GARBLE")
else
    log_info "MTD_DIVERSIFY=false: every pool member gets the same ordinary build."
    VARIANT_ARGS=(--identical)
fi
if ! scripts/build_ingestion_variants.sh -o "$VARIANT_DIR" -m "$INGESTION_POOL_LIST" "${VARIANT_ARGS[@]}"; then
    log_error "Failed to build the ingestion variants."
    exit 1
fi
awk -F, 'NR > 1 {printf "   %-20s variant %-10s %-9s %9.1f MiB  built in %6s s\n", $1, $2, $3, $8 / 1048576, $10}' "${VARIANT_DIR}/manifest.csv"
log_success "Ingestion variants ready in ${VARIANT_DIR} (manifest: ${VARIANT_DIR}/manifest.csv)."

# ------------------------------------------------------------------------------
# Step 2: Launch SOA Microservice Containers
# ------------------------------------------------------------------------------
log_banner "Step 2: Launching Incus Microservice Containers"

CORE_SERVICES=(
    "ssle-registry"
    "${STORAGE_REPLICAS[@]}"
    "${INGESTION_POOL[@]}"
    "ssle-analytics"
    "ssle-temperature"
    "ssle-exporter"
)

for svc in "${CORE_SERVICES[@]}"; do
    svc_image="${MEMBER_IMAGE[$svc]:-$BASE_IMAGE}"
    if incus info "$svc" &>/dev/null; then
        log_info "Container '${svc}' already exists. Skipping launch."
    else
        log_info "Launching container '${svc}' using image '${svc_image}'..."
        incus launch "$svc_image" "$svc"
    fi
done

log_info "Waiting 6 seconds for container network initialization..."
sleep 6

# The controller labels each member with the userland it really runs (ID-VERSION_ID from
# /etc/os-release, e.g. ubuntu-22.04 or debian-12), also for reused containers.
image_label() { # images:ubuntu/22.04 -> ubuntu-22.04
    local l="${1#*:}"
    echo "${l//\//-}"
}
POOL_IMAGE_LABELS=()
for member in "${INGESTION_POOL[@]}"; do
    actual=$(incus exec "$member" -- sh -c '. /etc/os-release && echo "${ID}-${VERSION_ID}"' 2>/dev/null || echo unknown)
    expected=$(image_label "${MEMBER_IMAGE[$member]}")
    if [ "$actual" != "$expected" ]; then
        log_warn "Pool member ${member} runs ${actual}, expected ${expected} (reused container? run ./cleanup.sh for a fresh pool)."
    fi
    POOL_IMAGE_LABELS+=("$actual")
done
POOL_IMAGE_LABEL_LIST=$(IFS=,; echo "${POOL_IMAGE_LABELS[*]}")
log_info "Ingestion pool userlands: ${POOL_IMAGE_LABEL_LIST}"

# ------------------------------------------------------------------------------
# Step 3: Distribute the BFT Membership & Private Keys
# ------------------------------------------------------------------------------
log_banner "Step 3: Distributing BFT Membership & Private Keys"

for replica in "${STORAGE_REPLICAS[@]}"; do
    rid="${replica#ssle-storage-}"
    log_info "Pushing bft_config.json and ${rid}.key -> ${replica}:/etc/ssle/bft/..."
    incus exec "$replica" -- mkdir -p /etc/ssle/bft
    incus file push "${BFT_KEY_DIR}/bft_config.json" "${replica}/etc/ssle/bft/bft_config.json" --mode 0644
    incus file push "${BFT_KEY_DIR}/${rid}.key" "${replica}/etc/ssle/bft/${rid}.key" --mode 0600
done

# Every pool member can host the active gateway, so each holds the ingestion BFT client key
for member in "${INGESTION_POOL[@]}"; do
    log_info "Pushing bft_config.json and ingestion.key -> ${member}:/etc/ssle/bft/..."
    incus exec "$member" -- mkdir -p /etc/ssle/bft
    incus file push "${BFT_KEY_DIR}/bft_config.json" "${member}/etc/ssle/bft/bft_config.json" --mode 0644
    incus file push "${BFT_KEY_DIR}/ingestion.key" "${member}/etc/ssle/bft/ingestion.key" --mode 0600
done

# The registry verifies signed writes: replica keys (storage-replica) and the controller key (ingestion)
log_info "Pushing bft_config.json and mtd_controller.pub -> ssle-registry:/etc/ssle/registry/ (public keys only)..."
incus exec ssle-registry -- mkdir -p /etc/ssle/registry
incus file push "${BFT_KEY_DIR}/bft_config.json" ssle-registry/etc/ssle/registry/bft_config.json --mode 0644
incus file push "${MTD_STATE_DIR}/mtd_controller.pub" ssle-registry/etc/ssle/registry/mtd_controller.pub --mode 0644

log_info "Pushing bft_config.json -> ssle-analytics:/etc/ssle/bft/ (read-only client, no private key)..."
incus exec ssle-analytics -- mkdir -p /etc/ssle/bft
incus file push "${BFT_KEY_DIR}/bft_config.json" ssle-analytics/etc/ssle/bft/bft_config.json --mode 0644
log_success "BFT membership distributed; each private key is present only in its own container."

# ------------------------------------------------------------------------------
# Step 4: Push Compiled Binaries to Containers
# ------------------------------------------------------------------------------
log_banner "Step 4: Pushing Compiled Static Binaries"

log_info "Pushing binary 'registry' -> ssle-registry..."
incus file push bin/registry ssle-registry/usr/local/bin/registry --mode 0755

for replica in "${STORAGE_REPLICAS[@]}"; do
    log_info "Pushing binary 'storage' -> ${replica}..."
    incus file push bin/storage "${replica}/usr/local/bin/storage" --mode 0755
done

for member in "${INGESTION_POOL[@]}"; do
    log_info "Pushing ingestion variant $(awk -F, -v m="$member" '$1 == m {print $2}' "${VARIANT_DIR}/manifest.csv") -> ${member}..."
    incus file push "${VARIANT_DIR}/ingestion-${member}" "${member}/usr/local/bin/ingestion" --mode 0755
    log_info "Pushing binary 'mtd_decoy' -> ${member} (decoys on retired endpoints)..."
    incus file push bin/mtd_decoy "${member}/usr/local/bin/mtd_decoy" --mode 0755
done

log_info "Pushing binary 'analytics' -> ssle-analytics..."
incus file push bin/analytics ssle-analytics/usr/local/bin/analytics --mode 0755

log_info "Pushing binary 'temperature' -> ssle-temperature..."
incus file push bin/temperature ssle-temperature/usr/local/bin/temperature --mode 0755

log_info "Pushing monitoring exporter binaries -> ssle-exporter..."
incus file push bin/health_exporter ssle-exporter/usr/local/bin/health_exporter --mode 0755
incus file push bin/diagnostics_exporter ssle-exporter/usr/local/bin/diagnostics_exporter --mode 0755

log_success "All binaries pushed successfully."

# ------------------------------------------------------------------------------
# Step 5: Provision and Start Systemd Services
# ------------------------------------------------------------------------------
log_banner "Step 5: Installing and Starting Systemd Service Units"

# --- 1. Service Registry (:5050) ---
log_info "Configuring systemd service for ssle-registry..."
incus exec ssle-registry -- mkdir -p /var/log/ssle
incus exec ssle-registry -- bash -c 'cat << "EOF" > /etc/systemd/system/ssle-registry.service
[Unit]
Description=SSLE Service Registry with Hierarchical Discovery & FQSN
After=network.target

[Service]
Type=simple
Environment="PORT=5050"
Environment="ADMIN_TOKEN=ssle-admin-secret-token-2026"
Environment="BFT_CONFIG=/etc/ssle/registry/bft_config.json"
Environment="MTD_PUBLIC_KEY=/etc/ssle/registry/mtd_controller.pub"
Environment="DISCOVERY_HMAC_KEY=ssle-demo-shared-secret-key-32b"
Environment="ACCESS_LOG_PATH=/var/log/ssle/registry_access.log"
Environment="ENABLE_RATE_LIMIT=true"
Environment="RATE_LIMIT_RPS=30.0"
Environment="SERVICE_REGION=pt-aveiro"
Environment="SERVICE_ZONE=lab-ssle"
Environment="PHYSICAL_HOST=vm-node-1"
Environment="LOGICAL_ENV=incus:ssle-registry"
ExecStart=/usr/local/bin/registry
Restart=always
RestartSec=2s

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable ssle-registry
# Restart so that a redeployment loads the newly generated MTD controller public key
systemctl restart ssle-registry
'

# --- 2. BFT Storage Replicas (:5002, one container each) ---
for i in $(seq 1 "$BFT_REPLICAS"); do
    replica="ssle-storage-r${i}"
    unit_file="${BFT_KEY_DIR}/ssle-storage-replica.service"
    log_info "Configuring systemd service for ${replica} (BFT replica r${i}, own SQLite database)..."
    incus exec "$replica" -- mkdir -p /var/log/ssle /var/lib/ssle
    # Installed as /etc/systemd/system/ssle-storage-replica.service inside each replica container
    cat > "$unit_file" << EOF
[Unit]
Description=SSLE BFT Storage Replica r${i}
After=network.target

[Service]
Type=simple
Environment="PORT=5002"
Environment="SERVICE_URL=http://${replica}.incus:5002"
Environment="REGISTRY_URL=http://ssle-registry.incus:5050/register"
Environment="DB_PATH=/var/lib/ssle/replica.db"
Environment="BFT_CONFIG=/etc/ssle/bft/bft_config.json"
Environment="BFT_REPLICA_ID=r${i}"
Environment="BFT_PRIVATE_KEY=/etc/ssle/bft/r${i}.key"
Environment="ACCESS_LOG_PATH=/var/log/ssle/storage_access.log"
Environment="BFT_EVENT_LOG=/var/log/ssle/bft_events.log"
Environment="ENABLE_RATE_LIMIT=true"
Environment="RATE_LIMIT_RPS=30.0"
Environment="SERVICE_REGION=pt-aveiro"
Environment="SERVICE_ZONE=lab-ssle"
Environment="PHYSICAL_HOST=vm-node-1"
Environment="LOGICAL_ENV=incus:${replica}"
ExecStart=/usr/local/bin/storage
Restart=always
RestartSec=2s

[Install]
WantedBy=multi-user.target
EOF
    incus file push "$unit_file" "${replica}/etc/systemd/system/ssle-storage-replica.service" --mode 0644
    incus exec "$replica" -- bash -c 'systemctl daemon-reload && systemctl enable --now ssle-storage-replica'
done

# --- 3. Ingestion Gateway Pool (moving endpoint, started by the MTD controller) ---
# No systemd unit is enabled: the controller starts ingestion on a random pool member and port
# as a transient unit (systemd-run) and stops the retired one. The settings shared by every
# instance live in /etc/ssle/ingestion.env; PORT, SERVICE_URL, SERVICE_ID, MTD_MANAGED and
# LOGICAL_ENV are set per instance by the controller.
INGESTION_ENV_FILE="${BFT_KEY_DIR}/ingestion.env"
cat > "$INGESTION_ENV_FILE" << EOF
REGISTRY_URL=http://ssle-registry.incus:5050
BFT_CONFIG=/etc/ssle/bft/bft_config.json
BFT_CLIENT_ID=ingestion
BFT_PRIVATE_KEY=/etc/ssle/bft/ingestion.key
ACCESS_LOG_PATH=/var/log/ssle/ingestion_access.log
BFT_EVENT_LOG=/var/log/ssle/bft_events.log
ENABLE_RATE_LIMIT=true
RATE_LIMIT_RPS=15.0
ENABLE_INPUT_VALIDATION=true
MIN_TEMP=-50.0
MAX_TEMP=100.0
BLOCKED_DEVICES=malicious-bot-99
ENABLE_SHELLSHOCK_DEFENSE=true
ENABLE_HMAC_VERIFICATION=true
HMAC_SECRET_KEY=${HMAC_SECRET}
MAX_TIMESTAMP_DRIFT_SECS=10
MTD_DRAIN_SECS=${MTD_DRAIN_SECS}
SERVICE_REGION=pt-aveiro
SERVICE_ZONE=lab-ssle
PHYSICAL_HOST=vm-node-1
EOF
for member in "${INGESTION_POOL[@]}"; do
    log_info "Configuring ingestion pool member ${member} (/etc/ssle/ingestion.env, no fixed endpoint)..."
    incus exec "$member" -- mkdir -p /var/log/ssle /etc/ssle
    incus file push "$INGESTION_ENV_FILE" "${member}/etc/ssle/ingestion.env" --mode 0600
    # Remove the fixed Project 1 gateway unit if this container was reused
    incus exec "$member" -- bash -c 'systemctl disable --now ssle-ingestion 2>/dev/null; rm -f /etc/systemd/system/ssle-ingestion.service; systemctl daemon-reload' || true
done

# --- 4. Analytics Service (:5003) ---
log_info "Configuring systemd service for ssle-analytics..."
incus exec ssle-analytics -- mkdir -p /var/log/ssle
incus exec ssle-analytics -- bash -c 'cat << "EOF" > /etc/systemd/system/ssle-analytics.service
[Unit]
Description=SSLE Analytics Service (BFT Snapshot Reads)
After=network.target

[Service]
Type=simple
Environment="PORT=5003"
Environment="SERVICE_URL=http://ssle-analytics.incus:5003"
Environment="REGISTRY_URL=http://ssle-registry.incus:5050"
Environment="BFT_CONFIG=/etc/ssle/bft/bft_config.json"
Environment="ACCESS_LOG_PATH=/var/log/ssle/analytics_access.log"
Environment="BFT_EVENT_LOG=/var/log/ssle/bft_events.log"
Environment="ENABLE_RATE_LIMIT=true"
Environment="RATE_LIMIT_RPS=30.0"
Environment="SERVICE_REGION=pt-aveiro"
Environment="SERVICE_ZONE=lab-ssle"
Environment="PHYSICAL_HOST=vm-node-1"
Environment="LOGICAL_ENV=incus:ssle-analytics"
ExecStart=/usr/local/bin/analytics
Restart=always
RestartSec=2s

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now ssle-analytics
'

# --- 5. Temperature Sensor (:5000) ---
log_info "Configuring systemd service for ssle-temperature (HMAC Signer)..."
incus exec ssle-temperature -- bash -c 'cat << "EOF" > /etc/systemd/system/ssle-temperature.service
[Unit]
Description=SSLE Edge Temperature Sensor
After=network.target

[Service]
Type=simple
Environment="PORT=5000"
Environment="SERVICE_URL=http://ssle-temperature.incus:5000"
Environment="REGISTRY_URL=http://ssle-registry.incus:5050"
Environment="HMAC_SECRET_KEY=ssle-demo-shared-secret-key-32b"
Environment="INGEST_CACHE_TTL_SECS=8"
Environment="SERVICE_REGION=pt-aveiro"
Environment="SERVICE_ZONE=lab-ssle"
Environment="PHYSICAL_HOST=vm-node-1"
Environment="LOGICAL_ENV=incus:ssle-temperature"
ExecStart=/usr/local/bin/temperature
Restart=always
RestartSec=2s

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now ssle-temperature
'

# --- 6. Monitoring Exporters (:8000 & :8001) ---
log_info "Configuring systemd services for ssle-exporter (Health & Diagnostics)..."
incus exec ssle-exporter -- bash -c '
cat << "EOF" > /etc/systemd/system/ssle-health-exporter.service
[Unit]
Description=SSLE Prometheus Health Exporter
After=network.target

[Service]
Type=simple
Environment="PORT=8000"
Environment="REGISTRY_URL=http://ssle-registry.incus:5050"
Environment="HMAC_SECRET_KEY=ssle-demo-shared-secret-key-32b"
ExecStart=/usr/local/bin/health_exporter
Restart=always
RestartSec=2s

[Install]
WantedBy=multi-user.target
EOF

cat << "EOF" > /etc/systemd/system/ssle-diagnostics-exporter.service
[Unit]
Description=SSLE Prometheus Diagnostics Exporter
After=network.target

[Service]
Type=simple
Environment="PORT=8001"
Environment="REGISTRY_URL=http://ssle-registry.incus:5050"
Environment="HMAC_SECRET_KEY=ssle-demo-shared-secret-key-32b"
ExecStart=/usr/local/bin/diagnostics_exporter
Restart=always
RestartSec=2s

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now ssle-health-exporter
systemctl enable --now ssle-diagnostics-exporter
'
log_success "All microservice, ${BFT_REPLICAS} storage replica and exporter systemd units installed and running."

# ------------------------------------------------------------------------------
# Step 5b: Start the Moving Target Defense Controller (host)
# ------------------------------------------------------------------------------
log_banner "Step 5b: Starting the MTD Controller (pool: ${INGESTION_POOL[*]})"

REGISTRY_IP=$(incus list ssle-registry --format csv -c 4 | awk '{print $1}')
# The host's address on the Incus bridge is the containers' default gateway. The controller
# listens only there, so Alertmanager and the Wazuh manager can reach its webhooks.
HOST_BRIDGE_IP=$(incus exec ssle-registry -- ip -4 route show default | awk '{print $3; exit}')
if [ -z "$REGISTRY_IP" ] || [ -z "$HOST_BRIDGE_IP" ]; then
    log_error "Could not determine the registry IP (${REGISTRY_IP:-none}) or the host bridge IP (${HOST_BRIDGE_IP:-none})."
    exit 1
fi
MTD_CONTROLLER_ADDR="${HOST_BRIDGE_IP}:${MTD_CONTROLLER_PORT}"
MTD_CONTROLLER_URL="http://${MTD_CONTROLLER_ADDR}"
log_info "Registry at ${REGISTRY_IP}:5050, controller API at ${MTD_CONTROLLER_URL}"

# The rotation events go to their own directory, separate from the controller key and token,
# because the Wazuh manager reads them through a read-only bind mount (Step 7).
MTD_EVENT_DIR="${MTD_STATE_DIR}/events"
mkdir -p "$MTD_EVENT_DIR"
chmod 755 "$MTD_EVENT_DIR"
touch "${MTD_EVENT_DIR}/mtd_events.log"
chmod 644 "${MTD_EVENT_DIR}/mtd_events.log"

PORT="$MTD_CONTROLLER_PORT" \
MTD_LISTEN_ADDR="$HOST_BRIDGE_IP" \
MTD_BACKEND="incus" \
MTD_POOL="$INGESTION_POOL_LIST" \
MTD_POOL_IMAGES="$POOL_IMAGE_LABEL_LIST" \
MTD_INGESTION_ENV_FILE="/etc/ssle/ingestion.env" \
REGISTRY_URL="http://${REGISTRY_IP}:5050" \
MTD_PRIVATE_KEY="${MTD_STATE_DIR}/mtd_controller.key" \
MTD_TRIGGER_TOKEN="$MTD_TRIGGER_TOKEN" \
MTD_PORT_MIN="$MTD_PORT_MIN" \
MTD_PORT_MAX="$MTD_PORT_MAX" \
MTD_INTERVAL_SECS="$MTD_INTERVAL_SECS" \
MTD_JITTER_SECS="$MTD_JITTER_SECS" \
MTD_OVERLAP_SECS="$MTD_OVERLAP_SECS" \
MTD_DRAIN_SECS="$MTD_DRAIN_SECS" \
MTD_REACTIVE_COOLDOWN_SECS="$MTD_REACTIVE_COOLDOWN_SECS" \
MTD_DECOY_SECS="$MTD_DECOY_SECS" \
MTD_DECOY_BINARY="/usr/local/bin/mtd_decoy" \
MTD_DECOY_LOG="/var/log/ssle/mtd_decoy.log" \
MTD_EVENT_LOG="${MTD_EVENT_DIR}/mtd_events.log" \
SERVICE_REGION="pt-aveiro" \
SERVICE_ZONE="lab-ssle" \
PHYSICAL_HOST="vm-node-1" \
nohup ./bin/mtd_controller > "${MTD_STATE_DIR}/mtd_controller.log" 2>&1 &
echo $! > "$MTD_PID_FILE"
(umask 077 && echo "$MTD_CONTROLLER_URL" > "${MTD_STATE_DIR}/controller_url")

MTD_ACTIVE_URL=""
for _ in $(seq 1 60); do
    MTD_ACTIVE_URL=$(curl -s -m 2 -H "Authorization: Bearer ${MTD_TRIGGER_TOKEN}" "${MTD_CONTROLLER_URL}/status" 2>/dev/null | jq -r '.active.url // empty' 2>/dev/null || true)
    if [ -n "$MTD_ACTIVE_URL" ]; then
        break
    fi
    sleep 1
done
if [ -n "$MTD_ACTIVE_URL" ]; then
    log_success "MTD controller running (PID $(cat "$MTD_PID_FILE")); active ingestion endpoint: ${MTD_ACTIVE_URL}"
else
    log_error "The MTD controller did not bring up an ingestion instance. See ${MTD_STATE_DIR}/mtd_controller.log"
    exit 1
fi

# ------------------------------------------------------------------------------
# Step 6: Deploy Prometheus Monitoring Container
# ------------------------------------------------------------------------------
if [ "$DEPLOY_MONITORING" = true ]; then
    log_banner "Step 6: Deploying Prometheus Monitoring Server"
    PROM_CONTAINER="prometheus-container"

    if incus info "$PROM_CONTAINER" &>/dev/null; then
        log_info "Container '${PROM_CONTAINER}' already exists."
    else
        log_info "Launching container '${PROM_CONTAINER}'..."
        incus launch "$BASE_IMAGE" "$PROM_CONTAINER"
        sleep 5
    fi

    log_info "Checking Prometheus installation inside ${PROM_CONTAINER}..."
    if ! incus exec "$PROM_CONTAINER" -- which prometheus &>/dev/null; then
        log_info "Installing prometheus package..."
        incus exec "$PROM_CONTAINER" -- apt-get update
        incus exec "$PROM_CONTAINER" -- apt-get install -y prometheus
    fi

    if ! incus exec "$PROM_CONTAINER" -- which prometheus-alertmanager &>/dev/null; then
        log_info "Installing prometheus-alertmanager package (MTD reactive trigger)..."
        incus exec "$PROM_CONTAINER" -- apt-get install -y prometheus-alertmanager
    fi

    # The controller address and the bearer token are filled in on the host; the rendered
    # files live in the temporary key directory, which is removed on exit.
    log_info "Pushing Prometheus configuration, alerting rules and Alertmanager webhook (-> ${MTD_CONTROLLER_URL})..."
    sed -e "s|__MTD_CONTROLLER_ADDR__|${MTD_CONTROLLER_ADDR}|g" -e "s|__MTD_TRIGGER_TOKEN__|${MTD_TRIGGER_TOKEN}|g" \
        monitoring/prometheus.yml > "${BFT_KEY_DIR}/prometheus.yml"
    sed -e "s|__MTD_CONTROLLER_ADDR__|${MTD_CONTROLLER_ADDR}|g" -e "s|__MTD_TRIGGER_TOKEN__|${MTD_TRIGGER_TOKEN}|g" \
        monitoring/alertmanager.yml > "${BFT_KEY_DIR}/alertmanager.yml"
    incus file push "${BFT_KEY_DIR}/prometheus.yml" "${PROM_CONTAINER}/etc/prometheus/prometheus.yml" --mode 0640
    incus exec "$PROM_CONTAINER" -- chown root:prometheus /etc/prometheus/prometheus.yml
    # BFT replica targets (file_sd): one per replica, so the alerts derive n and f = (n-1)/3
    BFT_TARGETS_JSON=$(printf '"%s.incus:5002",' "${STORAGE_REPLICAS[@]}")
    printf '[{"targets": [%s], "labels": {"service": "storage", "tier": "bft", "environment": "ssle-lab"}}]\n' \
        "${BFT_TARGETS_JSON%,}" > "${BFT_KEY_DIR}/bft_targets.json"
    incus file push "${BFT_KEY_DIR}/bft_targets.json" "${PROM_CONTAINER}/etc/prometheus/bft_targets.json" --mode 0644
    if [ -f "monitoring/prometheus_alerts.yml" ]; then
        incus file push monitoring/prometheus_alerts.yml "${PROM_CONTAINER}/etc/prometheus/prometheus_alerts.yml"
    fi
    incus file push "${BFT_KEY_DIR}/alertmanager.yml" "${PROM_CONTAINER}/etc/prometheus/alertmanager.yml" --mode 0640
    incus exec "$PROM_CONTAINER" -- chown root:prometheus /etc/prometheus/alertmanager.yml

    incus exec "$PROM_CONTAINER" -- systemctl restart prometheus-alertmanager
    incus exec "$PROM_CONTAINER" -- systemctl restart prometheus
    log_success "Prometheus monitoring (BFT replicas, MTD controller, moving gateway) and Alertmanager (MTD webhook) deployed and active."
else
    log_warn "Skipping Prometheus monitoring deployment (--skip-monitoring set)."
fi

# ------------------------------------------------------------------------------
# Step 7: Deploy Wazuh SIEM Manager
# ------------------------------------------------------------------------------
if [ "$DEPLOY_WAZUH" = true ]; then
    log_banner "Step 7: Deploying Wazuh SIEM Manager (Guide 4)"
    WAZUH_CONTAINER="wazuh-container"

    if incus info "$WAZUH_CONTAINER" &>/dev/null; then
        log_info "Container '${WAZUH_CONTAINER}' already exists."
    else
        log_info "Launching '${WAZUH_CONTAINER}' with resource limits (2 CPUs, 2GiB RAM)..."
        incus launch images:ubuntu/22.04 "$WAZUH_CONTAINER" \
            -c limits.cpu=2 \
            -c limits.memory=2GiB
        sleep 8
    fi

    log_info "Checking Wazuh Manager installation inside ${WAZUH_CONTAINER}..."
    if ! incus exec "$WAZUH_CONTAINER" -- which wazuh-control &>/dev/null; then
        log_info "Installing wazuh-manager from official repository..."
        incus exec "$WAZUH_CONTAINER" -- bash -c '
            apt-get update && apt-get install -y curl apt-transport-https lsb-release gnupg2
            curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg
            echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
            apt-get update
            apt-get install -y wazuh-manager python3
        '
    fi

    # Project 2: the manager reads the MTD controller events (host) through a read-only bind
    # mount of their directory; it holds no key or token.
    log_info "Mounting ${MTD_EVENT_DIR} read-only into ${WAZUH_CONTAINER} at /var/log/ssle/mtd..."
    incus config device remove "$WAZUH_CONTAINER" mtd-events >/dev/null 2>&1 || true
    incus config device add "$WAZUH_CONTAINER" mtd-events disk source="$MTD_EVENT_DIR" path=/var/log/ssle/mtd readonly=true

    log_info "Pushing custom detection rules, decoders, and IP reputation list..."
    incus file push monitoring/wazuh/rules/local_rules.xml "${WAZUH_CONTAINER}/var/ossec/etc/rules/local_rules.xml"
    incus file push monitoring/wazuh/decoders/local_decoder.xml "${WAZUH_CONTAINER}/var/ossec/etc/decoders/local_decoder.xml"

    incus exec "$WAZUH_CONTAINER" -- mkdir -p /var/ossec/etc/lists
    incus file push monitoring/wazuh/lists/alienvault_reputation "${WAZUH_CONTAINER}/var/ossec/etc/lists/alienvault_reputation"

    log_info "Configuring ruleset list and Active Response inside ossec.conf..."
    incus exec "$WAZUH_CONTAINER" -- python3 -c '
import re

conf_path = "/var/ossec/etc/ossec.conf"
with open(conf_path, "r") as f:
    content = f.read()

# 1. Declare AlienVault reputation list inside <ruleset>
if "alienvault_reputation" not in content and "</ruleset>" in content:
    content = content.replace("</ruleset>", "    <list>etc/lists/alienvault_reputation</list>\n  </ruleset>")

# 2. Insert or replace Active Response for Cluster-Wide Global SIEM Quarantine
ar_block = """  <!-- SSLE Active Response for Cluster-Wide Global SIEM Quarantine -->
  <active-response>
    <command>firewall-drop</command>
    <location>all</location>
    <rules_id>100100, 100101, 100102, 100104, 100106, 100108</rules_id>
    <timeout>60</timeout>
  </active-response>"""

if re.search(r"<active-response>[\s\S]*?<command>firewall-drop</command>[\s\S]*?</active-response>", content):
    content = re.sub(r"<active-response>[\s\S]*?<command>firewall-drop</command>[\s\S]*?</active-response>", ar_block, content)
elif "</ossec_config>" in content:
    content = content.replace("</ossec_config>", ar_block + "\n</ossec_config>")

# 3. Project 2: Moving Target Defense rotation on the same detections (runs on the manager)
mtd_command = """  <!-- SSLE Project 2: Moving Target Defense rotation command -->
  <command>
    <name>mtd-rotate</name>
    <executable>mtd_rotate.py</executable>
    <timeout_allowed>no</timeout_allowed>
  </command>"""
mtd_ar = """  <!-- SSLE Project 2: rotate the ingestion gateway endpoint on attack detection -->
  <active-response>
    <command>mtd-rotate</command>
    <location>server</location>
    <rules_id>100100, 100101, 100102, 100104, 100106, 100108</rules_id>
  </active-response>"""
content = re.sub(r"\s*<!-- SSLE Project 2: Moving Target Defense rotation command -->\s*<command>[\s\S]*?</command>", "", content)
content = re.sub(r"\s*<!-- SSLE Project 2: rotate the ingestion gateway endpoint on attack detection -->\s*<active-response>[\s\S]*?</active-response>", "", content)
content = content.replace("</ossec_config>", mtd_command + "\n" + mtd_ar + "\n</ossec_config>", 1)

# 4. Project 2: MTD controller events, read by the manager itself (decoder ssle-mtd-event)
mtd_localfile = """  <!-- SSLE Project 2: MTD controller events (read-only bind mount from the host) -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/ssle/mtd/mtd_events.log</location>
  </localfile>"""
content = re.sub(r"\s*<!-- SSLE Project 2: MTD controller events \(read-only bind mount from the host\) -->\s*<localfile>[\s\S]*?</localfile>", "", content)
content = content.replace("</ossec_config>", mtd_localfile + "\n</ossec_config>", 1)

with open(conf_path, "w") as f:
    f.write(content)
'

    log_info "Installing the MTD active-response script and controller webhook settings..."
    incus file push monitoring/wazuh/active-response/mtd_rotate.py "${WAZUH_CONTAINER}/var/ossec/active-response/bin/mtd_rotate.py" --mode 0750
    printf '{"url": "%s", "token": "%s"}\n' "$MTD_CONTROLLER_URL" "$MTD_TRIGGER_TOKEN" > "${BFT_KEY_DIR}/mtd_controller.json"
    incus file push "${BFT_KEY_DIR}/mtd_controller.json" "${WAZUH_CONTAINER}/var/ossec/etc/mtd_controller.json" --mode 0640
    incus exec "$WAZUH_CONTAINER" -- bash -c '
        chown root:wazuh /var/ossec/active-response/bin/mtd_rotate.py /var/ossec/etc/mtd_controller.json 2>/dev/null || \
        chown root:ossec /var/ossec/active-response/bin/mtd_rotate.py /var/ossec/etc/mtd_controller.json 2>/dev/null || true
    '

    log_info "Compiling CDB reputation list with wazuh-makelists..."
    incus exec "$WAZUH_CONTAINER" -- bash -c '
        if [ -x /var/ossec/bin/wazuh-makelists ]; then
            /var/ossec/bin/wazuh-makelists
        elif [ -x /var/ossec/bin/ossec-makelists ]; then
            /var/ossec/bin/ossec-makelists
        fi
    '

    log_info "Setting Wazuh ownership and file permissions..."
    incus exec "$WAZUH_CONTAINER" -- bash -c '
        chown -R wazuh:wazuh /var/ossec/etc/ 2>/dev/null || chown -R ossec:ossec /var/ossec/etc/ 2>/dev/null || true
        chmod 640 /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/decoders/local_decoder.xml 2>/dev/null || true
        chmod 640 /var/ossec/etc/lists/alienvault_reputation* 2>/dev/null || true
    '

    log_info "Testing Wazuh Manager configuration (/var/ossec/bin/wazuh-analysisd -t)..."
    incus exec "$WAZUH_CONTAINER" -- /var/ossec/bin/wazuh-analysisd -t

    log_info "Restarting wazuh-manager..."
    incus exec "$WAZUH_CONTAINER" -- systemctl restart wazuh-manager
    log_success "Wazuh SIEM Manager deployed and active."

    log_info "Verifying the custom decoders and rules with wazuh-logtest (monitoring/wazuh/rule_samples.txt)..."
    if ./monitoring/wazuh/verify_rules.sh "$WAZUH_CONTAINER"; then
        log_success "Every Wazuh rule sample (Project 1, registry, BFT and MTD) fires its expected rule."
    else
        log_error "Some Wazuh rule samples did not fire their expected rule (see above); the deployment continues."
    fi

    # --------------------------------------------------------------------------
    # Step 8: Deploy Wazuh Agents & Kernel Firewall (iptables) across All Core Microservices
    # --------------------------------------------------------------------------
    log_banner "Step 8: Deploying Wazuh Agents & Kernel Firewalls (iptables) across All Core Microservices"
    WAZUH_IP=$(incus list "$WAZUH_CONTAINER" --format csv -c 4 | awk '{print $1}')
    if [ -z "$WAZUH_IP" ]; then
        WAZUH_IP="wazuh-container.incus"
    fi
    log_info "Detected Wazuh Manager address: ${WAZUH_IP}"

    CORE_SERVICES=("${INGESTION_POOL[@]}" "ssle-registry" "${STORAGE_REPLICAS[@]}" "ssle-analytics")
    declare -A SERVICE_PORTS=(
        ["ssle-registry"]="5050"
        ["ssle-analytics"]="5003"
    )
    for replica in "${STORAGE_REPLICAS[@]}"; do
        SERVICE_PORTS["$replica"]="5002"
    done
    # Pool members serve the moving gateway on any port of the MTD range
    for member in "${INGESTION_POOL[@]}"; do
        SERVICE_PORTS["$member"]="${MTD_PORT_MIN}:${MTD_PORT_MAX}"
    done

    for svc in "${CORE_SERVICES[@]}"; do
        short_name="${svc#ssle-}"
        short_name="${short_name%-r[0-9]*}" # storage replicas log to storage_access.log
        short_name="${short_name%-p[0-9]*}" # ingestion pool members log to ingestion_access.log
        svc_port="${SERVICE_PORTS[$svc]}"
        # Every core service except the registry writes BFT events (replicas, ingestion, analytics)
        bft_events="yes"
        if [ "$svc" = "ssle-registry" ]; then
            bft_events="no"
        fi
        # Pool members also host the decoys on their retired endpoints
        decoy_log="no"
        if [[ " ${INGESTION_POOL[*]} " == *" ${svc} "* ]]; then
            decoy_log="yes"
        fi
        log_info "Hardening container '${svc}' (iptables firewall + wazuh-agent + ${short_name}_access.log)..."

        incus exec "$svc" -- bash -c "
            mkdir -p /var/log/ssle
            # python3 edits ossec.conf below; the Debian pool members do not ship it
            apt-get update && apt-get install -y curl apt-transport-https lsb-release gnupg2 iptables python3
            curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg
            echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
            apt-get update
            WAZUH_MANAGER='${WAZUH_IP}' apt-get install -y wazuh-agent

            # Baseline iptables firewall protection: allow loopback, established, and service port
            iptables -C INPUT -i lo -j ACCEPT 2>/dev/null || iptables -A INPUT -i lo -j ACCEPT
            iptables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
            iptables -C INPUT -p tcp --dport ${svc_port} -j ACCEPT 2>/dev/null || iptables -A INPUT -p tcp --dport ${svc_port} -j ACCEPT
        "

        log_info "Configuring access log (and BFT event log) ingestion for ${svc} in ossec.conf..."
        incus exec "$svc" -- python3 -c "
conf_path = '/var/ossec/etc/ossec.conf'
with open(conf_path, 'r') as f:
    content = f.read()

localfile_block = '''
  <!-- SSLE ${svc} Apache-Compatible Access Log Ingestion -->
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/ssle/${short_name}_access.log</location>
  </localfile>
'''

if '/var/log/ssle/${short_name}_access.log' not in content:
    if '</ossec_config>' in content:
        content = content.replace('</ossec_config>', localfile_block + '\n</ossec_config>')

# Project 2: BFT events of the replicas and of the BFT clients (ingestion pool, analytics)
bft_block = '''
  <!-- SSLE Project 2: BFT storage events -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/ssle/bft_events.log</location>
  </localfile>
'''
if '${bft_events}' == 'yes' and '/var/log/ssle/bft_events.log' not in content:
    if '</ossec_config>' in content:
        content = content.replace('</ossec_config>', bft_block + '\n</ossec_config>')

# Project 2: hits on the decoys of retired endpoints (ingestion pool members)
decoy_block = '''
  <!-- SSLE Project 2: MTD decoys on retired endpoints -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/ssle/mtd_decoy.log</location>
  </localfile>
'''
if '${decoy_log}' == 'yes' and '/var/log/ssle/mtd_decoy.log' not in content:
    if '</ossec_config>' in content:
        content = content.replace('</ossec_config>', decoy_block + '\n</ossec_config>')

with open(conf_path, 'w') as f:
    f.write(content)
"

        incus exec "$svc" -- systemctl daemon-reload
        incus exec "$svc" -- systemctl enable --now wazuh-agent
        if [ "$bft_events" = "yes" ]; then
            log_success "Wazuh Agent & iptables firewall active on '${svc}' forwarding /var/log/ssle/${short_name}_access.log and bft_events.log."
        else
            log_success "Wazuh Agent & iptables firewall active on '${svc}' forwarding /var/log/ssle/${short_name}_access.log."
        fi
    done
else
    log_warn "Skipping Wazuh SIEM deployment (--skip-wazuh set)."
fi

# ------------------------------------------------------------------------------
# Step 9: Post-Deployment Verification & System Inspection
# ------------------------------------------------------------------------------
log_banner "Step 9: Post-Deployment Verification & Cluster Status"

log_info "Allowing services to complete initial discovery registration (8s)..."
sleep 8

echo -e "\n${BOLD}=== Incus Container Roster ===${NC}"
incus list "ssle-|prometheus-|wazuh-"

echo -e "\n${BOLD}=== Service Registry Catalog, unsigned view (GET http://ssle-registry.incus:5050/services) ===${NC}"
incus exec ssle-registry -- curl -s http://localhost:5050/services | (command -v jq &>/dev/null && jq . || cat) || true

echo -e "\n${BOLD}=== MTD Controller Status (GET ${MTD_CONTROLLER_URL}/status) ===${NC}"
curl -s -m 3 -H "Authorization: Bearer ${MTD_TRIGGER_TOKEN}" "${MTD_CONTROLLER_URL}/status" | jq '{backend, pool, pool_images, active, interval_secs, overlap_secs, next_proactive_rotation}' || true

echo -e "\n${BOLD}=== BFT Storage Replicas (GET http://ssle-storage-rN.incus:5002/health) ===${NC}"
for replica in "${STORAGE_REPLICAS[@]}"; do
    incus exec "$replica" -- curl -s http://localhost:5002/health | (command -v jq &>/dev/null && jq -c '{replica_id, view, primary, last_executed, stable_seq}' || cat) || true
done

echo -e "\n${BOLD}=== Analytics Calculated Average (GET http://ssle-analytics.incus:5003/average) ===${NC}"
incus exec ssle-analytics -- curl -s http://localhost:5003/average | (command -v jq &>/dev/null && jq . || cat) || true

echo -e "\n${BOLD}=== Health Exporter Scrape Sample (GET http://ssle-exporter.incus:8000/metrics) ===${NC}"
incus exec ssle-exporter -- curl -s http://localhost:8000/metrics | grep -E '^service_health|^service_response_time' | head -n 10 || true

# ------------------------------------------------------------------------------
# Deployment Summary
# ------------------------------------------------------------------------------
log_banner "SSLE Infrastructure Successfully Deployed!"

PROM_IP=$(incus list prometheus-container --format csv -c 4 2>/dev/null | awk '{print $1}' || echo "N/A")
WAZUH_IP=$(incus list wazuh-container --format csv -c 4 2>/dev/null | awk '{print $1}' || echo "N/A")
REG_IP=$(incus list ssle-registry --format csv -c 4 2>/dev/null | awk '{print $1}' || echo "N/A")

printf "%-22s | %-18s | %-12s | %-26s\n" "Container Name" "IPv4 Address" "Port(s)" "Role"
echo "--------------------------------------------------------------------------------"
printf "%-22s | %-18s | %-12s | %-26s\n" "ssle-registry" "$REG_IP" "5050" "FQSN Service Registry"
for replica in "${STORAGE_REPLICAS[@]}"; do
    printf "%-22s | %-18s | %-12s | %-26s\n" "$replica" "$(incus list "$replica" --format csv -c 4 | awk '{print $1}')" "5002" "BFT Storage Replica ${replica#ssle-storage-}"
done
for member in "${INGESTION_POOL[@]}"; do
    printf "%-22s | %-18s | %-12s | %-26s\n" "$member" "$(incus list "$member" --format csv -c 4 | awk '{print $1}')" "moving" "MTD Pool $(incus exec "$member" -- sh -c '. /etc/os-release && echo "${ID}-${VERSION_ID}"' 2>/dev/null) $(awk -F, -v m="$member" '$1 == m {print $2}' "${VARIANT_DIR}/manifest.csv")"
done
printf "%-22s | %-18s | %-12s | %-26s\n" "mtd_controller (host)" "$HOST_BRIDGE_IP" "$MTD_CONTROLLER_PORT" "MTD Controller (PID $(cat "$MTD_PID_FILE"))"
printf "%-22s | %-18s | %-12s | %-26s\n" "ssle-analytics" "$(incus list ssle-analytics --format csv -c 4 | awk '{print $1}')" "5003" "Math Average Worker"
printf "%-22s | %-18s | %-12s | %-26s\n" "ssle-temperature" "$(incus list ssle-temperature --format csv -c 4 | awk '{print $1}')" "5000" "Edge HMAC Telemetry Sensor"
printf "%-22s | %-18s | %-12s | %-26s\n" "ssle-exporter" "$(incus list ssle-exporter --format csv -c 4 | awk '{print $1}')" "8000, 8001" "Prometheus Exporters"
if [ "$DEPLOY_MONITORING" = true ]; then
    printf "%-22s | %-18s | %-12s | %-26s\n" "prometheus-container" "$PROM_IP" "9090" "Prometheus Server & Alerts"
fi
if [ "$DEPLOY_WAZUH" = true ]; then
    printf "%-22s | %-18s | %-12s | %-26s\n" "wazuh-container" "$WAZUH_IP" "1514, 1515" "Wazuh SIEM Manager"
fi
echo "--------------------------------------------------------------------------------"

echo -e "\n${GREEN}${BOLD}Useful Access Endpoints:${NC}"
echo -e "  - Prometheus Dashboard:     ${CYAN}http://${PROM_IP}:9090${NC}"
echo -e "  - Prometheus Targets:       ${CYAN}http://${PROM_IP}:9090/classic/targets${NC} (or API: ${CYAN}/api/v1/targets${NC})"
echo -e "  - Service Registry:         ${CYAN}http://${REG_IP}:5050/services${NC}"
echo -e "  - Incident Localization:    ${CYAN}http://${REG_IP}:5050/services/locate/ingestion${NC}"
echo -e "  - Active Ingestion Gateway: ${CYAN}curl -H \"Authorization: Bearer \$(cat ${MTD_STATE_DIR}/trigger_token)\" ${MTD_CONTROLLER_URL}/status${NC}"
echo -e "  - Manual MTD Rotation:      ${CYAN}curl -X POST -H \"Authorization: Bearer \$(cat ${MTD_STATE_DIR}/trigger_token)\" ${MTD_CONTROLLER_URL}/rotate${NC}"
echo -e "  - MTD Rotation Events:      ${DIM}tail -f ${MTD_EVENT_DIR}/mtd_events.log${NC}"
echo -e "  - BFT Events (replica r1):  ${DIM}incus exec ssle-storage-r1 -- tail -f /var/log/ssle/bft_events.log${NC}"
echo -e "  - Ingestion Access Log:     ${DIM}incus exec ssle-ingestion-p1 -- tail -f /var/log/ssle/ingestion_access.log${NC}"
echo -e "  - Wazuh Alerts Log:         ${DIM}incus exec wazuh-container -- tail -f /var/ossec/logs/alerts/alerts.log${NC}"
echo -e "\n${YELLOW}To tear down all containers and shared data when done, execute:${NC}"
echo -e "  ${BOLD}./cleanup.sh${NC}\n"
