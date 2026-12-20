#!/usr/bin/env bash
# ==============================================================================
# SSLE Project 2: build diversification of the moving gateway (docs/design_mtd.md section 13)
#
# Builds one ingestion binary per MTD pool member, each different from the others, so that an
# exploit tuned to the code layout of one gateway instance does not work after a rotation (the
# controller always moves the gateway to another member, so consecutive endpoints always run
# different binaries). Every variant is a static, non-PIE build with:
#   - a random function layout (linker flag -randlayout with a random seed): every function of
#     the program, runtime included, moves to another address;
#   - random filler of random length in the read-only data (-X main.buildPadding), which moves
#     the data that follows it;
#   - a random choice of flags: symbol table stripped or not (-s -w), inlining on or off
#     (-gcflags=all=-l), which changes the code itself;
#   - its own build ID and variant ID (-buildid, -X main.buildVariant), reported in /health;
#   - when garble is available (--garble auto|on), garble obfuscation with a random seed on top
#     of the above: symbol names and package paths are replaced and the code changes further.
#
# Usage: scripts/build_ingestion_variants.sh [-o DIR] [-m MEMBERS] [--garble auto|on|off] [--identical]
#   -o DIR         output directory (default bin/ingestion_variants)
#   -m MEMBERS     comma-separated pool members (default p1,p2,p3)
#   --garble MODE  auto (default): use garble when it is on PATH and can build, else warn and
#                  build Go-native variants; on: fail without garble; off: never use garble
#   --identical    baseline without diversification: every member gets the same ordinary build
#
# Environment: GO (go command, default go), VARIANT_GARBLE (default for --garble),
#              VARIANT_GARBLE_FLAGS (extra garble flags, e.g. -literals)
#
# Output: DIR/ingestion-<member> for every member, and DIR/manifest.csv:
#   member,variant,method,layout_seed,strip,noinline,padding_bytes,size_bytes,sha256,build_secs
# ==============================================================================
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${ROOT}/bin/ingestion_variants"
MEMBERS="p1,p2,p3"
GARBLE_MODE="${VARIANT_GARBLE:-auto}"
IDENTICAL=false
GO="${GO:-go}"

while [ $# -gt 0 ]; do
    case "$1" in
        -o) OUT_DIR="$2"; shift 2 ;;
        -m) MEMBERS="$2"; shift 2 ;;
        --garble) GARBLE_MODE="$2"; shift 2 ;;
        --identical) IDENTICAL=true; shift ;;
        -h|--help) sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "[ERROR] Unknown argument: $1" >&2; exit 2 ;;
    esac
done
case "$GARBLE_MODE" in
    auto|on|off) ;;
    *) echo "[ERROR] --garble must be auto, on or off (got '${GARBLE_MODE}')" >&2; exit 2 ;;
esac
IFS=',' read -r -a MEMBER_LIST <<< "$MEMBERS"
if [ "${#MEMBER_LIST[@]}" -lt 1 ]; then
    echo "[ERROR] No pool members given" >&2
    exit 2
fi

log() { echo "[INFO] $*" >&2; }
warn() { echo "[WARNING] $*" >&2; }

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
MANIFEST="${OUT_DIR}/manifest.csv"
echo "member,variant,method,layout_seed,strip,noinline,padding_bytes,size_bytes,sha256,build_secs" > "$MANIFEST"

now() { date +%s.%N; }
elapsed() { awk -v a="$1" -v b="$(now)" 'BEGIN {printf "%.2f", b - a}'; }
record() { # record <member> <variant> <method> <layout_seed> <strip> <noinline> <padding> <secs>
    local bin="${OUT_DIR}/ingestion-$1"
    echo "$1,$2,$3,$4,$5,$6,$7,$(stat -c %s "$bin"),$(sha256sum "$bin" | cut -d' ' -f1),$8" >> "$MANIFEST"
}

cd "$ROOT"

if [ "$IDENTICAL" = true ]; then
    t0=$(now)
    CGO_ENABLED=0 "$GO" build -trimpath -o "${OUT_DIR}/ingestion-${MEMBER_LIST[0]}" ./cmd/ingestion
    secs=$(elapsed "$t0")
    record "${MEMBER_LIST[0]}" default identical 0 false false 0 "$secs"
    for m in "${MEMBER_LIST[@]:1}"; do
        cp "${OUT_DIR}/ingestion-${MEMBER_LIST[0]}" "${OUT_DIR}/ingestion-${m}"
        record "$m" default identical 0 false false 0 0.00
    done
    log "Built one ordinary ingestion binary for ${#MEMBER_LIST[@]} members (no diversification) in ${OUT_DIR}"
    exit 0
fi

# garble rewrites the toolchain's linker sources at build time, which it refuses to do when
# the toolchain lives in the module cache (a toolchain downloaded through GOTOOLCHAIN).
USE_GARBLE=false
if [ "$GARBLE_MODE" != "off" ]; then
    reason=""
    if ! command -v garble &>/dev/null; then
        reason="garble is not on PATH (install it with: go install mvdan.cc/garble@<version matching your Go>)"
    else
        goroot=$("$GO" env GOROOT)
        modcache=$("$GO" env GOMODCACHE)
        if [ -n "$modcache" ] && [[ "$goroot" == "$modcache"* ]]; then
            reason="the Go toolchain (${goroot}) is in the module cache, which garble cannot patch; use a Go installation outside it (GOTOOLCHAIN=local)"
        fi
    fi
    if [ -z "$reason" ]; then
        USE_GARBLE=true
    elif [ "$GARBLE_MODE" = "on" ]; then
        echo "[ERROR] --garble on: ${reason}" >&2
        exit 1
    else
        warn "garble not used: ${reason}. Building Go-native variants."
    fi
fi

rand_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

for m in "${MEMBER_LIST[@]}"; do
    seed=$(rand_hex 16)
    variant="v${seed:0:8}"
    # -randlayout takes a non-zero integer seed
    layout_seed=$(( (16#${seed:8:7}) + 1 ))
    flags_byte=$(( 16#${seed:16:2} ))
    strip=false
    noinline=false
    (( flags_byte & 1 )) && strip=true
    (( flags_byte & 2 )) && noinline=true
    padding_bytes=$(( 16#${seed:18:4} % 16384 ))
    padding=""
    if [ "$padding_bytes" -gt 0 ]; then
        padding=$(rand_hex $(( (padding_bytes + 1) / 2 )))
        padding="${padding:0:$padding_bytes}"
    fi

    ldflags="-randlayout=${layout_seed} -buildid=${variant} -X main.buildVariant=${variant} -X main.buildPadding=${padding}"
    [ "$strip" = true ] && ldflags="-s -w ${ldflags}"
    build_args=(-trimpath "-ldflags=${ldflags}" -o "${OUT_DIR}/ingestion-${m}")
    [ "$noinline" = true ] && build_args+=("-gcflags=all=-l")

    method=native
    t0=$(now)
    if [ "$USE_GARBLE" = true ]; then
        garble_seed=$(printf '%s' "${seed}" | xxd -r -p | base64 | tr -d '=\n')
        # shellcheck disable=SC2086
        if CGO_ENABLED=0 garble -seed="${garble_seed}" ${VARIANT_GARBLE_FLAGS:-} build "${build_args[@]}" ./cmd/ingestion; then
            method=garble
        elif [ "$GARBLE_MODE" = "on" ]; then
            echo "[ERROR] garble failed to build the variant of ${m}" >&2
            exit 1
        else
            warn "garble failed for ${m}; building Go-native variants from now on"
            USE_GARBLE=false
            t0=$(now)
        fi
    fi
    if [ "$method" = native ]; then
        CGO_ENABLED=0 "$GO" build "${build_args[@]}" ./cmd/ingestion
    fi
    secs=$(elapsed "$t0")
    record "$m" "$variant" "$method" "$layout_seed" "$strip" "$noinline" "$padding_bytes" "$secs"
    log "Variant ${variant} for ${m}: ${method}, layout seed ${layout_seed}, strip ${strip}, noinline ${noinline}, ${padding_bytes} padding bytes (${secs} s)"
done
log "Built ${#MEMBER_LIST[@]} ingestion variants in ${OUT_DIR} (manifest: ${MANIFEST})"
