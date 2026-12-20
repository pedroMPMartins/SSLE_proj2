package main

// Build diversification of the moving gateway (docs/design_mtd.md section 13).
// scripts/build_ingestion_variants.sh builds one variant per pool member and sets these with
// -ldflags -X:
//
//	buildVariant  variant ID, reported in /health so the MTD controller can log which binary
//	              serves each endpoint ("default" for an ordinary build)
//	buildPadding  random filler of random length that shifts the read-only data of each variant
//
// The function layout itself is shuffled by the linker (-randlayout) and, when available,
// garble obfuscates the code; neither needs anything here.
var (
	buildVariant = "default"
	buildPadding = ""
)
