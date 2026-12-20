#!/usr/bin/env bash
set -euo pipefail

echo "==> Compiling static Go binaries into ./bin/..."
mkdir -p bin

CGO_ENABLED=0 go build -o bin/registry ./cmd/registry
CGO_ENABLED=0 go build -o bin/storage ./cmd/storage
CGO_ENABLED=0 go build -o bin/ingestion ./cmd/ingestion
CGO_ENABLED=0 go build -o bin/analytics ./cmd/analytics
CGO_ENABLED=0 go build -o bin/temperature ./cmd/temperature
CGO_ENABLED=0 go build -o bin/attacker ./cmd/attacker
CGO_ENABLED=0 go build -o bin/health_exporter ./cmd/health_exporter
CGO_ENABLED=0 go build -o bin/diagnostics_exporter ./cmd/diagnostics_exporter
CGO_ENABLED=0 go build -o bin/pushgateway_publisher ./cmd/pushgateway_publisher
CGO_ENABLED=0 go build -o bin/bft_keygen ./cmd/bft_keygen
CGO_ENABLED=0 go build -o bin/mtd_controller ./cmd/mtd_controller
CGO_ENABLED=0 go build -o bin/mtd_decoy ./cmd/mtd_decoy
CGO_ENABLED=0 go build -o bin/bft_bench ./cmd/bft_bench
CGO_ENABLED=0 go build -o bin/mtd_bench ./cmd/mtd_bench
CGO_ENABLED=0 go build -o bin/diversity_bench ./cmd/diversity_bench

# Build diversification of the moving gateway (docs/design_mtd.md section 13): one ingestion
# variant per local pool member (run.sh); deploy.sh builds its own for the Incus pool
echo "==> Building the diversified ingestion variants (local pool p1, p2, p3)..."
scripts/build_ingestion_variants.sh -o bin/ingestion_variants -m p1,p2,p3

echo "==> Build complete:"
ls -lh bin/
