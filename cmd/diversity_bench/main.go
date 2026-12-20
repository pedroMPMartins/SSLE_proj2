// Command diversity_bench measures the build diversification of the moving gateway
// (docs/design_mtd.md section 13). It is driven by scripts/run_diversity_benchmark.sh.
//
// Modes:
//
//	analyze  compares binaries given as LABEL=PATH arguments, where LABEL is KIND/NAME (for
//	         example native/p1 or baseline/b2). -binaries-csv gets one row per binary (size,
//	         .text size, gadgets, SHA-256) and -pairs-csv one row per unordered pair with the
//	         ROP gadget survival of the first in the second (internal/diversity): at the same
//	         virtual address, and anywhere. Prints a JSON summary with the mean survival per
//	         pair of kinds.
//	startup  starts -binary -reps times on 127.0.0.1:-port with the KEY=VALUE settings of
//	         -env-file and measures the time until /health answers 200 (polled every 2 ms).
//	         Appends one row per start to -csv (label,rep,startup_ms) and prints a JSON summary.
package main

import (
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"simple_soa/internal/diversity"
	"simple_soa/internal/mtd"
	"sort"
	"strconv"
	"strings"
	"time"
)

type options struct {
	mode        string
	window      int
	binariesCSV string
	pairsCSV    string
	binary      string
	reps        int
	port        int
	envFile     string
	csvPath     string
	label       string
}

func main() {
	var o options
	flag.StringVar(&o.mode, "mode", "analyze", "analyze or startup")
	flag.IntVar(&o.window, "window", diversity.DefaultWindow, "analyze: gadget length in bytes, return included")
	flag.StringVar(&o.binariesCSV, "binaries-csv", "", "analyze: CSV file with one row per binary")
	flag.StringVar(&o.pairsCSV, "pairs-csv", "", "analyze: CSV file with one row per pair of binaries")
	flag.StringVar(&o.binary, "binary", "", "startup: ingestion binary to start")
	flag.IntVar(&o.reps, "reps", 10, "startup: number of starts")
	flag.IntVar(&o.port, "port", 16300, "startup: port the binary listens on")
	flag.StringVar(&o.envFile, "env-file", "", "startup: KEY=VALUE settings of the binary")
	flag.StringVar(&o.csvPath, "csv", "", "startup: CSV file the rows are appended to")
	flag.StringVar(&o.label, "label", "", "Free label copied into the CSV rows and the JSON summary")
	flag.Parse()

	var summary map[string]any
	var err error
	switch o.mode {
	case "analyze":
		summary, err = runAnalyze(o, flag.Args())
	case "startup":
		summary, err = runStartup(o)
	default:
		err = fmt.Errorf("unknown -mode %q (analyze or startup)", o.mode)
	}
	if err != nil {
		log.Fatalf("[diversity_bench] %v", err)
	}
	summary["mode"] = o.mode
	summary["label"] = o.label
	out, _ := json.Marshal(summary)
	fmt.Println(string(out))
}

// ---------------------------------------------------------------------------
// analyze
// ---------------------------------------------------------------------------

type labeled struct {
	label, kind string
	bin         *diversity.Binary
	gadgets     diversity.GadgetSet
}

func writeCSV(path string, header []string, rows [][]string) error {
	if path == "" {
		return nil
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.Write(header)
	w.WriteAll(rows)
	return w.Error()
}

func runAnalyze(o options, args []string) (map[string]any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("analyze needs at least two LABEL=PATH arguments")
	}
	var bins []labeled
	for _, a := range args {
		label, path, ok := strings.Cut(a, "=")
		if !ok || label == "" || path == "" {
			return nil, fmt.Errorf("argument %q is not LABEL=PATH", a)
		}
		kind, _, _ := strings.Cut(label, "/")
		b, err := diversity.Load(path)
		if err != nil {
			return nil, err
		}
		bins = append(bins, labeled{label: label, kind: kind, bin: b, gadgets: b.Gadgets(o.window)})
	}

	var binRows [][]string
	for _, b := range bins {
		binRows = append(binRows, []string{b.label, b.kind, strconv.FormatInt(b.bin.Size, 10),
			strconv.Itoa(len(b.bin.Text)), strconv.Itoa(len(b.bin.GadgetOffsets(o.window))),
			strconv.Itoa(len(b.gadgets)), b.bin.SHA256})
	}
	if err := writeCSV(o.binariesCSV, []string{"label", "kind", "size_bytes", "text_bytes", "gadgets", "distinct_gadgets", "sha256"}, binRows); err != nil {
		return nil, err
	}

	type agg struct {
		pairs              int
		sameSum, anySum    float64
		identicalHashPairs int
	}
	byKind := map[string]*agg{}
	var pairRows [][]string
	for i := 0; i < len(bins); i++ {
		for j := i + 1; j < len(bins); j++ {
			a, b := bins[i], bins[j]
			s := diversity.Compare(a.bin, b.bin, b.gadgets, o.window)
			identical := a.bin.SHA256 == b.bin.SHA256
			pairRows = append(pairRows, []string{a.label, b.label, a.kind, b.kind,
				strconv.FormatBool(identical), strconv.Itoa(s.Gadgets), strconv.Itoa(s.SameAddress), strconv.Itoa(s.Anywhere),
				strconv.FormatFloat(s.SameAddressRate(), 'f', 6, 64), strconv.FormatFloat(s.AnywhereRate(), 'f', 6, 64)})
			key := a.kind + "-" + b.kind
			if b.kind < a.kind {
				key = b.kind + "-" + a.kind
			}
			g := byKind[key]
			if g == nil {
				g = &agg{}
				byKind[key] = g
			}
			g.pairs++
			g.sameSum += s.SameAddressRate()
			g.anySum += s.AnywhereRate()
			if identical {
				g.identicalHashPairs++
			}
		}
	}
	if err := writeCSV(o.pairsCSV, []string{"a", "b", "kind_a", "kind_b", "identical_sha256", "gadgets_a",
		"same_address", "anywhere", "same_address_rate", "anywhere_rate"}, pairRows); err != nil {
		return nil, err
	}

	kinds := map[string]any{}
	for k, g := range byKind {
		kinds[k] = map[string]any{
			"pairs":                g.pairs,
			"identical_hash_pairs": g.identicalHashPairs,
			"same_address_mean":    round(g.sameSum/float64(g.pairs), 4),
			"anywhere_mean":        round(g.anySum/float64(g.pairs), 4),
		}
	}
	return map[string]any{"binaries": len(bins), "window": o.window, "pairs": len(pairRows), "by_kind": kinds}, nil
}

// ---------------------------------------------------------------------------
// startup
// ---------------------------------------------------------------------------

func runStartup(o options) (map[string]any, error) {
	if o.binary == "" {
		return nil, fmt.Errorf("startup needs -binary")
	}
	shared, err := mtd.LoadEnvFile(o.envFile)
	if err != nil {
		return nil, err
	}
	var out *csv.Writer
	if o.csvPath != "" {
		_, statErr := os.Stat(o.csvPath)
		f, err := os.OpenFile(o.csvPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		out = csv.NewWriter(f)
		defer out.Flush()
		if os.IsNotExist(statErr) {
			out.Write([]string{"label", "rep", "startup_ms"})
		}
	}

	url := fmt.Sprintf("http://127.0.0.1:%d/health", o.port)
	client := &http.Client{Timeout: 200 * time.Millisecond}
	var samples []float64
	for rep := 1; rep <= o.reps; rep++ {
		ms, err := startOnce(o, shared, client, url)
		if err != nil {
			return nil, fmt.Errorf("start %d of %s: %w", rep, o.binary, err)
		}
		samples = append(samples, ms)
		if out != nil {
			out.Write([]string{o.label, strconv.Itoa(rep), strconv.FormatFloat(ms, 'f', 2, 64)})
		}
	}
	sort.Float64s(samples)
	sum := 0.0
	for _, v := range samples {
		sum += v
	}
	return map[string]any{
		"binary":          o.binary,
		"reps":            len(samples),
		"startup_ms_p50":  round(samples[len(samples)/2], 2),
		"startup_ms_mean": round(sum/float64(len(samples)), 2),
		"startup_ms_max":  round(samples[len(samples)-1], 2),
	}, nil
}

// startOnce starts the binary, waits for /health and stops it again.
func startOnce(o options, shared []string, client *http.Client, url string) (float64, error) {
	cmd := exec.Command(o.binary)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}, shared...)
	cmd.Env = append(cmd.Env, "PORT="+strconv.Itoa(o.port), "SERVICE_URL=http://127.0.0.1:"+strconv.Itoa(o.port),
		"SERVICE_ID=diversity-startup", "MTD_MANAGED=true", "MTD_DRAIN_SECS=0")
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	defer func() {
		cmd.Process.Kill()
		<-done
	}()
	deadline := start.Add(10 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return 0, fmt.Errorf("the process exited before /health answered")
		default:
		}
		if resp, err := client.Get(url); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return float64(time.Since(start).Microseconds()) / 1000, nil
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	return 0, fmt.Errorf("/health did not answer within 10s")
}

func round(v float64, digits int) float64 {
	p := 1.0
	for i := 0; i < digits; i++ {
		p *= 10
	}
	return float64(int64(v*p+0.5)) / p
}
