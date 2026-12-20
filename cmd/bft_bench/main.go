// Command bft_bench measures the BFT replicated storage directly through the internal/bft
// client (signed requests, f + 1 matching replies), bypassing the ingestion gateway and its
// per-IP rate limit. It is driven by scripts/run_bft_benchmark.sh (TODO section 5).
//
// Modes:
//
//	load           closed-loop write load: -concurrency clients each submit one write after
//	               another for -duration seconds (after -warmup). Prints a JSON summary with
//	               throughput, latency percentiles and the protocol messages per committed
//	               request (from the replicas' bft_messages_sent_total counters).
//	               With -single-url the same load goes to one non-replicated storage
//	               instance (POST /store, Project 1) instead, as the baseline.
//	effectiveness  -writes sequential writes with known temperatures and a snapshot read every
//	               -read-every writes. Each operation is classified as correct (the accepted
//	               result is the true one), wrong (f + 1 replicas agreed on a false result),
//	               failed (no f + 1 matching replies in time) or skipped (not attempted after
//	               -stop-after consecutive failures: the replica set is stalled).
//
// Both modes can write one CSV row per operation with -csv.
package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"regexp"
	"simple_soa/internal/bft"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type options struct {
	mode        string
	configPath  string
	clientID    string
	keyPath     string
	timeout     time.Duration
	concurrency int
	duration    time.Duration
	warmup      time.Duration
	writes      int
	readEvery   int
	stopAfter   int
	csvPath     string
	label       string
	singleURL   string
}

func main() {
	var o options
	flag.StringVar(&o.mode, "mode", "load", "load or effectiveness")
	flag.StringVar(&o.configPath, "config", "bft_keys/bft_config.json", "BFT membership (bft_config.json)")
	flag.StringVar(&o.clientID, "client-id", "ingestion", "BFT client ID allowed to write")
	flag.StringVar(&o.keyPath, "key", "", "Private key of the client (default <config dir>/<client-id>.key)")
	flag.DurationVar(&o.timeout, "timeout", 4500*time.Millisecond, "Timeout of one operation (as in the ingestion gateway)")
	flag.IntVar(&o.concurrency, "concurrency", 8, "load: concurrent closed-loop clients")
	flag.DurationVar(&o.duration, "duration", 20*time.Second, "load: measured duration")
	flag.DurationVar(&o.warmup, "warmup", 3*time.Second, "load: unmeasured warm-up before the measurement")
	flag.IntVar(&o.writes, "writes", 200, "effectiveness: number of writes")
	flag.IntVar(&o.readEvery, "read-every", 10, "effectiveness: one snapshot read every N writes (0 = no reads)")
	flag.IntVar(&o.stopAfter, "stop-after", 5, "effectiveness: stop after N consecutive failed operations (0 = never)")
	flag.StringVar(&o.csvPath, "csv", "", "Optional CSV file with one row per operation")
	flag.StringVar(&o.label, "label", "", "Free label copied into the JSON summary (e.g. the scenario name)")
	flag.StringVar(&o.singleURL, "single-url", "", "load: send the writes to this single (non-replicated) storage instance's POST /store instead")
	flag.Parse()

	if o.singleURL != "" {
		if o.mode != "load" {
			log.Fatalf("[bft_bench] -single-url only applies to -mode load")
		}
		summary := runLoad(singleWriter(strings.TrimSuffix(o.singleURL, "/"), o.timeout), nil, o)
		summary["mode"] = "load-single"
		summary["label"] = o.label
		summary["n"] = 1
		summary["f"] = 0
		out, _ := json.Marshal(summary)
		fmt.Println(string(out))
		return
	}

	cfg, err := bft.LoadConfig(o.configPath)
	if err != nil {
		log.Fatalf("[bft_bench] %v", err)
	}
	if o.keyPath == "" {
		o.keyPath = strings.TrimSuffix(o.configPath, "bft_config.json") + o.clientID + ".key"
	}
	priv, err := bft.LoadPrivateKey(o.keyPath)
	if err != nil {
		log.Fatalf("[bft_bench] %v", err)
	}
	client, err := bft.NewClient(cfg, o.clientID, priv)
	if err != nil {
		log.Fatalf("[bft_bench] %v", err)
	}
	client.Timeout = o.timeout

	var summary map[string]any
	switch o.mode {
	case "load":
		summary = runLoad(func(ctx context.Context, device string, temp float64) error {
			_, err := client.Store(ctx, device, temp)
			return err
		}, cfg, o)
	case "effectiveness":
		summary = runEffectiveness(client, o)
	default:
		log.Fatalf("[bft_bench] unknown -mode %q (load or effectiveness)", o.mode)
	}
	summary["mode"] = o.mode
	summary["label"] = o.label
	summary["n"] = cfg.N
	summary["f"] = cfg.F
	out, _ := json.Marshal(summary)
	fmt.Println(string(out))
}

// ---------------------------------------------------------------------------
// load
// ---------------------------------------------------------------------------

type sample struct {
	start   time.Time
	latency time.Duration
	ok      bool
	err     string
}

// writer performs one write and returns its error.
type writer func(ctx context.Context, device string, temp float64) error

// singleWriter writes to a single storage instance with POST /store.
func singleWriter(base string, timeout time.Duration) writer {
	hc := &http.Client{Timeout: timeout}
	return func(ctx context.Context, device string, temp float64) error {
		body := fmt.Sprintf(`{"device_id":%q,"temperature":%g}`, device, temp)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/store", strings.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := hc.Do(req)
		if err != nil {
			return err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("storage returned HTTP %d", resp.StatusCode)
		}
		return nil
	}
}

// runLoad runs the closed-loop load with write. cfg is nil for the single-node baseline
// (no replicas, no message counters).
func runLoad(write writer, cfg *bft.Config, o options) map[string]any {
	ctx := context.Background()
	var (
		mu      sync.Mutex
		samples []sample
		wg      sync.WaitGroup
	)
	begin := time.Now()
	measureFrom := begin.Add(o.warmup)
	end := measureFrom.Add(o.duration)
	var (
		before       map[string]float64
		measureStart time.Time
	)

	// Snapshot the message counters when the measurement starts. Scraping every replica takes
	// a while under load, and the messages of a request that started meanwhile would be split
	// between the snapshot and the measurement: the measured window therefore starts only
	// once the snapshot is complete (requests are counted from measureStart, not measureFrom).
	snapDone := make(chan struct{})
	go func() {
		time.Sleep(time.Until(measureFrom))
		before = scrapeMessages(cfg)
		measureStart = time.Now()
		close(snapDone)
	}()
	measuring := func() bool {
		select {
		case <-snapDone:
			return true
		default:
			return false
		}
	}

	for w := 0; w < o.concurrency; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			device := fmt.Sprintf("bench-%d", w)
			for i := 0; ; i++ {
				start := time.Now()
				if !start.Before(end) {
					return
				}
				counted := measuring()
				temp := 20.0 + float64((w*7919+i)%1000)/100
				err := write(ctx, device, temp)
				s := sample{start: start, latency: time.Since(start), ok: err == nil}
				if err != nil {
					s.err = err.Error()
				}
				if counted {
					mu.Lock()
					samples = append(samples, s)
					mu.Unlock()
				}
			}
		}(w)
	}
	wg.Wait()
	<-snapDone
	elapsed := time.Since(measureStart).Seconds()
	after := settledMessages(cfg)

	var lat []float64
	okCount := 0
	for _, s := range samples {
		if s.ok {
			okCount++
			lat = append(lat, ms(s.latency))
		}
	}
	sort.Float64s(lat)

	if o.csvPath != "" {
		rows := [][]string{{"start_unix_ms", "latency_ms", "ok", "error"}}
		for _, s := range samples {
			rows = append(rows, []string{strconv.FormatInt(s.start.UnixMilli(), 10), fmt.Sprintf("%.3f", ms(s.latency)), strconv.FormatBool(s.ok), s.err})
		}
		writeCSV(o.csvPath, rows)
	}

	msgs := map[string]float64{}
	totalMsgs := 0.0
	for _, t := range bft.MessageTypes {
		d := after[t] - before[t]
		msgs[t] = d
		totalMsgs += d
	}
	perReq := map[string]any{}
	if okCount > 0 {
		for t, d := range msgs {
			perReq[t] = round(d/float64(okCount), 2)
		}
	}
	model := 0
	if cfg != nil {
		model = 2 * cfg.N * (cfg.N - 1) // normal case: PRE-PREPARE + PREPARE + COMMIT
	}
	return map[string]any{
		"concurrency":             o.concurrency,
		"duration_s":              round(elapsed, 3),
		"requests":                len(samples),
		"committed":               okCount,
		"failed":                  len(samples) - okCount,
		"throughput_rps":          round(float64(okCount)/elapsed, 2),
		"latency_mean_ms":         round(mean(lat), 3),
		"latency_p50_ms":          round(percentile(lat, 50), 3),
		"latency_p95_ms":          round(percentile(lat, 95), 3),
		"latency_p99_ms":          round(percentile(lat, 99), 3),
		"messages_total":          totalMsgs,
		"messages_per_request":    round(safeDiv(totalMsgs, float64(okCount)), 2),
		"messages_per_request_by": perReq,
		"messages_model":          model,
		"replicas_scraped":        len(after) > 0,
	}
}

var msgLine = regexp.MustCompile(`^bft_messages_sent_total\{[^}]*type="([A-Z-]+)"\} (\d+)`)

// settledMessages scrapes the message counters once the replicas have stopped sending. A
// client returns after f + 1 matching replies, so when the load ends the slower replicas may
// still be sending COMMIT messages for the last requests: scraping at once undercounted them
// (down to 0.995 of the model at n = 7). It scrapes until two readings 200 ms apart agree,
// for at most 3 s.
func settledMessages(cfg *bft.Config) map[string]float64 {
	cur := scrapeMessages(cfg)
	if cfg == nil {
		return cur
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		next := scrapeMessages(cfg)
		same := true
		for _, t := range bft.MessageTypes {
			if next[t] != cur[t] {
				same = false
				break
			}
		}
		cur = next
		if same {
			break
		}
	}
	return cur
}

// scrapeMessages sums bft_messages_sent_total by type over every reachable replica.
func scrapeMessages(cfg *bft.Config) map[string]float64 {
	total := map[string]float64{}
	if cfg == nil {
		return total
	}
	// All replicas are scraped in parallel, so that the snapshot is as close to one instant
	// as possible.
	hc := &http.Client{Timeout: 2 * time.Second}
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for _, r := range cfg.Replicas {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			resp, err := hc.Get(url + "/metrics")
			if err != nil {
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			mu.Lock()
			defer mu.Unlock()
			for _, line := range strings.Split(string(body), "\n") {
				if m := msgLine.FindStringSubmatch(line); m != nil {
					v, _ := strconv.ParseFloat(m[2], 64)
					total[m[1]] += v
				}
			}
		}(r.URL)
	}
	wg.Wait()
	return total
}

// ---------------------------------------------------------------------------
// effectiveness
// ---------------------------------------------------------------------------

const (
	outcomeCorrect = "correct"
	outcomeWrong   = "wrong"
	outcomeFailed  = "failed"
	outcomeSkipped = "skipped"
)

type opRow struct {
	index     int
	op        string
	expected  float64
	got       float64
	outcome   string
	latency   time.Duration
	seq       uint64
	agreeing  []string
	divergent []string
	err       string
}

func runEffectiveness(client *bft.Client, o options) map[string]any {
	ctx := context.Background()
	var rows []opRow
	var sent []float64 // temperatures of every attempted write, in order
	consecutiveFail := 0
	stalledAt := -1
	counts := map[string]map[string]int{"write": {}, "read": {}}

	record := func(r opRow) {
		rows = append(rows, r)
		counts[r.op][r.outcome]++
		if r.outcome == outcomeFailed {
			consecutiveFail++
		} else if r.outcome != outcomeSkipped {
			consecutiveFail = 0
		}
		if o.stopAfter > 0 && consecutiveFail >= o.stopAfter && stalledAt < 0 {
			stalledAt = len(rows)
		}
	}

	for i := 1; i <= o.writes; i++ {
		temp := math.Round((20.0+float64((i*37)%1000)/100)*100) / 100
		if stalledAt >= 0 {
			record(opRow{index: i, op: "write", expected: temp, outcome: outcomeSkipped})
		} else {
			sent = append(sent, temp)
			start := time.Now()
			res, err := client.Store(ctx, "bench-sensor", temp)
			r := opRow{index: i, op: "write", expected: temp, latency: time.Since(start)}
			switch {
			case err != nil:
				r.outcome, r.err = outcomeFailed, err.Error()
			case res.Reply.Result == bft.ResultStored && res.Reply.Temperature == temp:
				r.outcome = outcomeCorrect
			default:
				r.outcome = outcomeWrong
			}
			if res != nil {
				r.got, r.seq, r.agreeing, r.divergent = res.Reply.Temperature, res.Reply.Seq, res.Agreeing, res.Divergent
			}
			record(r)
		}

		if o.readEvery > 0 && i%o.readEvery == 0 {
			if stalledAt >= 0 {
				record(opRow{index: i, op: "read", outcome: outcomeSkipped})
				continue
			}
			start := time.Now()
			read, err := client.ReadAverage(ctx)
			r := opRow{index: i, op: "read", latency: time.Since(start)}
			switch {
			case err != nil:
				r.outcome, r.err = outcomeFailed, err.Error()
			case read.Average == nil || read.Count <= 0 || int(read.Count) > len(sent):
				r.outcome, r.err = outcomeWrong, fmt.Sprintf("count %d with %d writes sent", read.Count, len(sent))
			default:
				// Writes are sequential, so the first Count readings are the first Count sent.
				r.expected = round(mean(sent[:read.Count]), 4)
				r.got = round(*read.Average, 4)
				r.outcome = outcomeCorrect
				if math.Abs(r.got-r.expected) > 0.01 { // replicas round the average to 2 decimals
					r.outcome = outcomeWrong
				}
			}
			if read != nil {
				r.seq, r.agreeing, r.divergent = read.Upto, read.Agreeing, read.Divergent
			}
			record(r)
		}
	}

	if o.csvPath != "" {
		out := [][]string{{"index", "op", "expected", "got", "outcome", "latency_ms", "seq", "agreeing", "divergent", "error"}}
		for _, r := range rows {
			out = append(out, []string{strconv.Itoa(r.index), r.op, fmt.Sprintf("%.4f", r.expected), fmt.Sprintf("%.4f", r.got),
				r.outcome, fmt.Sprintf("%.3f", ms(r.latency)), strconv.FormatUint(r.seq, 10),
				strings.Join(r.agreeing, " "), strings.Join(r.divergent, " "), r.err})
		}
		writeCSV(o.csvPath, out)
	}

	firstWrong := -1
	for _, r := range rows {
		if r.outcome == outcomeWrong {
			firstWrong = r.index
			break
		}
	}
	return map[string]any{
		"writes":          counts["write"],
		"reads":           counts["read"],
		"stalled":         stalledAt >= 0,
		"stalled_after":   stalledAfterWrites(rows, stalledAt),
		"first_wrong_at":  firstWrong,
		"writes_planned":  o.writes,
		"read_every":      o.readEvery,
		"stop_after_fail": o.stopAfter,
	}
}

// stalledAfterWrites is the index of the last write attempted before the stall, or -1.
func stalledAfterWrites(rows []opRow, stalledAt int) int {
	if stalledAt < 0 {
		return -1
	}
	last := 0
	for _, r := range rows[:stalledAt] {
		if r.op == "write" && r.outcome != outcomeFailed {
			last = r.index
		}
	}
	return last
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func writeCSV(path string, rows [][]string) {
	f, err := os.Create(path)
	if err != nil {
		log.Fatalf("[bft_bench] %v", err)
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.WriteAll(rows)
	if err := w.Error(); err != nil {
		log.Fatalf("[bft_bench] writing %s: %v", path, err)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := 0.0
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}

// percentile of an ascending slice (nearest rank).
func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	return sorted[idx]
}

func safeDiv(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return a / b
}

func round(v float64, digits int) float64 {
	p := math.Pow(10, float64(digits))
	return math.Round(v*p) / p
}
