// Command mtd_bench measures the Moving Target Defense of the ingestion gateway. It is driven
// by scripts/run_mtd_benchmark.sh and scripts/run_scalability_benchmark.sh (TODO section 5).
//
// Modes:
//
//	client         -clients legitimate sensors, each sending one signed reading every -interval
//	               for -duration with exactly the sensors' MTD behavior (function.SendReading:
//	               signed registry lookup cached for -ttl, re-resolve and retry once when the
//	               endpoint has moved). One CSV row per reading (-csv) and a JSON summary:
//	               readings lost, retried and their latency.
//	registry-load  offered load of -clients sensors resolving the gateway once per -ttl and
//	               -services rotating ingestion services, each re-registered every
//	               -rotation-interval (signed register of the new entry, signed deregister of
//	               the old one, as the controller does). Prints a JSON summary with the offered
//	               and achieved rates, lookup latency percentiles, errors and, with -pid, the
//	               registry's CPU use.
package main

import (
	"crypto/ed25519"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand"
	"net/http"
	"os"
	"simple_soa/internal/bft"
	"simple_soa/internal/function"
	"simple_soa/internal/models"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type options struct {
	mode       string
	registry   string
	hmacKey    string
	ttl        time.Duration
	clients    int
	interval   time.Duration
	duration   time.Duration
	warmup     time.Duration
	csvPath    string
	label      string
	services   int
	rotation   time.Duration
	mtdKeyPath string
	mtdKeyID   string
	pid        int
}

func main() {
	var o options
	flag.StringVar(&o.mode, "mode", "client", "client or registry-load")
	flag.StringVar(&o.registry, "registry", "http://127.0.0.1:5050", "Registry base URL")
	flag.StringVar(&o.hmacKey, "hmac-key", os.Getenv("HMAC_SECRET_KEY"), "Sensors' shared key: signs readings and registry lookups")
	flag.DurationVar(&o.ttl, "ttl", 8*time.Second, "Cache TTL of the resolved endpoint (sensor default 8s)")
	flag.IntVar(&o.clients, "clients", 1, "Number of simulated sensors")
	flag.DurationVar(&o.interval, "interval", time.Second, "client: send interval of each sensor")
	flag.DurationVar(&o.duration, "duration", 30*time.Second, "Measured duration")
	flag.DurationVar(&o.warmup, "warmup", 0, "registry-load: unmeasured warm-up")
	flag.StringVar(&o.csvPath, "csv", "", "client: CSV file with one row per reading")
	flag.StringVar(&o.label, "label", "", "Free label copied into the JSON summary")
	flag.IntVar(&o.services, "services", 1, "registry-load: rotating ingestion services")
	flag.DurationVar(&o.rotation, "rotation-interval", 30*time.Second, "registry-load: rotation period of each service")
	flag.StringVar(&o.mtdKeyPath, "mtd-key", "", "registry-load: MTD controller private key (signs the ingestion registrations)")
	flag.StringVar(&o.mtdKeyID, "mtd-key-id", "mtd-controller", "registry-load: key ID of the MTD controller key")
	flag.IntVar(&o.pid, "pid", 0, "registry-load: registry process ID, to measure its CPU use from /proc")
	flag.Parse()

	var summary map[string]any
	switch o.mode {
	case "client":
		summary = runClients(o)
	case "registry-load":
		summary = runRegistryLoad(o)
	default:
		log.Fatalf("[mtd_bench] unknown -mode %q (client or registry-load)", o.mode)
	}
	summary["mode"] = o.mode
	summary["label"] = o.label
	out, _ := json.Marshal(summary)
	fmt.Println(string(out))
}

// ---------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------

type reading struct {
	start         time.Time
	client        int
	firstEndpoint string
	endpoint      string
	code          int
	latency       time.Duration
	retried       bool
	accepted      bool
	err           string
}

func runClients(o options) map[string]any {
	key := []byte(o.hmacKey)
	httpClient := &http.Client{Timeout: 5 * time.Second} // as cmd/temperature
	var (
		mu       sync.Mutex
		readings []reading
		wg       sync.WaitGroup
		lookups  atomic.Uint64
	)
	end := time.Now().Add(o.duration)
	for c := 0; c < o.clients; c++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			resolver := function.NewIngestResolver(o.registry, key, o.ttl, "")
			defer func() { lookups.Add(resolver.Resolutions()) }()
			device := fmt.Sprintf("mtd-bench-%d", c)
			// Spread the sensors over one interval, as independent devices would be.
			time.Sleep(time.Duration(float64(o.interval) * float64(c) / float64(o.clients)))
			for i := 0; time.Now().Before(end); i++ {
				tick := time.Now()
				body := []byte(fmt.Sprintf(`{"device_id":%q,"temperature":%.2f}`, device, 20.0+float64((c*31+i)%1000)/100))
				r := reading{start: tick, client: c}
				endpoint, err := resolver.URL()
				if err != nil {
					r.err = "discovery: " + err.Error()
				} else {
					out := function.SendReading(resolver, httpClient, key, endpoint, body)
					r.firstEndpoint, r.endpoint, r.code, r.retried, r.accepted = out.FirstEndpoint, out.Endpoint, out.Code, out.Retried, out.Accepted()
					if out.Err != nil {
						r.err = out.Err.Error()
					}
				}
				r.latency = time.Since(tick)
				mu.Lock()
				readings = append(readings, r)
				mu.Unlock()
				if d := o.interval - time.Since(tick); d > 0 {
					time.Sleep(d)
				}
			}
		}(c)
	}
	wg.Wait()
	sort.Slice(readings, func(i, j int) bool { return readings[i].start.Before(readings[j].start) })

	if o.csvPath != "" {
		rows := [][]string{{"start_unix_ms", "client", "first_endpoint", "endpoint", "code", "latency_ms", "retried", "accepted", "error"}}
		for _, r := range readings {
			rows = append(rows, []string{strconv.FormatInt(r.start.UnixMilli(), 10), strconv.Itoa(r.client), r.firstEndpoint, r.endpoint,
				strconv.Itoa(r.code), fmt.Sprintf("%.3f", ms(r.latency)), strconv.FormatBool(r.retried), strconv.FormatBool(r.accepted), r.err})
		}
		writeCSV(o.csvPath, rows)
	}

	var lat, retriedLat []float64
	accepted, retried, lost := 0, 0, 0
	for _, r := range readings {
		if r.accepted {
			accepted++
			lat = append(lat, ms(r.latency))
		} else {
			lost++
		}
		if r.retried {
			retried++
			if r.accepted {
				retriedLat = append(retriedLat, ms(r.latency))
			}
		}
	}
	sort.Float64s(lat)
	sort.Float64s(retriedLat)
	return map[string]any{
		"clients":                 o.clients,
		"interval_ms":             o.interval.Milliseconds(),
		"duration_s":              o.duration.Seconds(),
		"readings":                len(readings),
		"accepted":                accepted,
		"lost":                    lost,
		"retried":                 retried,
		"registry_lookups":        lookups.Load(),
		"latency_p50_ms":          round(percentile(lat, 50), 3),
		"latency_p95_ms":          round(percentile(lat, 95), 3),
		"latency_p99_ms":          round(percentile(lat, 99), 3),
		"latency_max_ms":          round(percentile(lat, 100), 3),
		"retried_latency_p50_ms":  round(percentile(retriedLat, 50), 3),
		"retried_latency_max_ms":  round(percentile(retriedLat, 100), 3),
		"loss_rate":               round(safeDiv(float64(lost), float64(len(readings))), 6),
		"retry_rate":              round(safeDiv(float64(retried), float64(len(readings))), 6),
		"distinct_endpoints_used": distinctEndpoints(readings),
	}
}

func distinctEndpoints(rs []reading) int {
	seen := map[string]bool{}
	for _, r := range rs {
		if r.accepted {
			seen[r.endpoint] = true
		}
	}
	return len(seen)
}

// ---------------------------------------------------------------------------
// registry-load
// ---------------------------------------------------------------------------

func runRegistryLoad(o options) map[string]any {
	key := []byte(o.hmacKey)
	priv, err := loadEd25519Key(o.mtdKeyPath)
	if err != nil {
		log.Fatalf("[mtd_bench] %v", err)
	}
	base := strings.TrimSuffix(strings.TrimSuffix(o.registry, "/register"), "/")
	transport := &http.Transport{MaxIdleConns: 4096, MaxIdleConnsPerHost: 4096, IdleConnTimeout: 90 * time.Second}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	writer := &function.RegistryWriter{RegistryURL: base, KeyID: o.mtdKeyID, PrivateKey: priv, Client: hc}

	// Initial entries of the rotating services.
	gen := make([]int, o.services)
	for s := 0; s < o.services; s++ {
		if err := writer.Register(benchService(s, 0)); err != nil {
			log.Fatalf("[mtd_bench] initial registration of service %d failed: %v", s, err)
		}
	}

	stop := make(chan struct{})
	measureFrom := time.Now().Add(o.warmup)
	end := measureFrom.Add(o.duration)
	var (
		mu          sync.Mutex
		lookupLat   []float64
		lookupErr   int
		respBytes   int64
		writeLat    []float64
		writeErr    int
		wg          sync.WaitGroup
		cpuBefore   float64
		cpuMeasured bool
	)
	measuring := func(t time.Time) bool { return !t.Before(measureFrom) && t.Before(end) }

	// Rotating services: register the next generation, then deregister the previous one.
	for s := 0; s < o.services; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			first := time.Duration(rand.Int63n(int64(o.rotation)))
			timer := time.NewTimer(first)
			defer timer.Stop()
			for {
				select {
				case <-stop:
					return
				case <-timer.C:
				}
				old := gen[s]
				for _, op := range []func() error{
					func() error { return writer.Register(benchService(s, old+1)) },
					func() error { return writer.Deregister(benchService(s, old).ID) },
				} {
					t0 := time.Now()
					err := op()
					if measuring(t0) {
						mu.Lock()
						if err != nil {
							writeErr++
						} else {
							writeLat = append(writeLat, ms(time.Since(t0)))
						}
						mu.Unlock()
					}
				}
				gen[s] = old + 1
				timer.Reset(o.rotation)
			}
		}(s)
	}

	// Sensors: one signed lookup per TTL each, with random phases.
	for c := 0; c < o.clients; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			timer := time.NewTimer(time.Duration(rand.Int63n(int64(o.ttl))))
			defer timer.Stop()
			for {
				select {
				case <-stop:
					return
				case <-timer.C:
				}
				t0 := time.Now()
				resp, err := function.SignedGet(hc, base+"/services/ingestion", key)
				var n int64
				ok := false
				if err == nil {
					n, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
					ok = resp.StatusCode == http.StatusOK
				}
				if measuring(t0) {
					mu.Lock()
					if ok {
						lookupLat = append(lookupLat, ms(time.Since(t0)))
						respBytes += n
					} else {
						lookupErr++
					}
					mu.Unlock()
				}
				timer.Reset(o.ttl)
			}
		}()
	}

	time.Sleep(time.Until(measureFrom))
	if o.pid > 0 {
		if v, err := processCPUSeconds(o.pid); err == nil {
			cpuBefore, cpuMeasured = v, true
		}
	}
	time.Sleep(time.Until(end))
	cpuPct := -1.0
	if cpuMeasured {
		if v, err := processCPUSeconds(o.pid); err == nil {
			cpuPct = 100 * (v - cpuBefore) / o.duration.Seconds()
		}
	}
	close(stop)
	wg.Wait()

	// Remove the bench entries so that the next sweep point starts from a clean registry.
	for s := 0; s < o.services; s++ {
		writer.Deregister(benchService(s, gen[s]).ID)
	}

	sort.Float64s(lookupLat)
	sort.Float64s(writeLat)
	secs := o.duration.Seconds()
	return map[string]any{
		"clients":              o.clients,
		"services":             o.services,
		"ttl_s":                o.ttl.Seconds(),
		"rotation_interval_s":  o.rotation.Seconds(),
		"duration_s":           secs,
		"offered_lookup_rps":   round(float64(o.clients)/o.ttl.Seconds(), 3),
		"offered_write_rps":    round(2*float64(o.services)/o.rotation.Seconds(), 3),
		"achieved_lookup_rps":  round(float64(len(lookupLat))/secs, 3),
		"achieved_write_rps":   round(float64(len(writeLat))/secs, 3),
		"lookup_errors":        lookupErr,
		"write_errors":         writeErr,
		"lookup_p50_ms":        round(percentile(lookupLat, 50), 3),
		"lookup_p95_ms":        round(percentile(lookupLat, 95), 3),
		"lookup_p99_ms":        round(percentile(lookupLat, 99), 3),
		"write_p50_ms":         round(percentile(writeLat, 50), 3),
		"write_p95_ms":         round(percentile(writeLat, 95), 3),
		"lookup_response_kib":  round(safeDiv(float64(respBytes), float64(len(lookupLat)))/1024, 3),
		"registry_cpu_percent": round(cpuPct, 2),
	}
}

func benchService(s, generation int) models.Service {
	return models.Service{
		ID:   fmt.Sprintf("eval-ingestion-s%d-g%d", s, generation),
		Kind: "ingestion",
		URL:  fmt.Sprintf("http://127.0.0.%d:%d", 2+s%250, 27000+(s*131+generation*17)%1000),
		Location: models.ServiceLocation{
			Region: "pt-aveiro", Zone: "lab-ssle", PhysicalHost: fmt.Sprintf("p%d", 1+s%3), LogicalEnv: "local:mtd-bench",
		},
		Timestamp: time.Now().UTC(),
	}
}

func loadEd25519Key(path string) (ed25519.PrivateKey, error) {
	if path == "" {
		return nil, fmt.Errorf("-mtd-key is required for -mode registry-load")
	}
	return bft.LoadPrivateKey(path) // same key format as the controller
}

// processCPUSeconds returns the user + system CPU time of a process (Linux /proc).
func processCPUSeconds(pid int) (float64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	// Fields after the command name, which is in parentheses and may contain spaces.
	s := string(data)
	fields := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(fields) < 13 {
		return 0, fmt.Errorf("unexpected /proc/%d/stat format", pid)
	}
	utime, _ := strconv.ParseFloat(fields[11], 64)
	stime, _ := strconv.ParseFloat(fields[12], 64)
	return (utime + stime) / 100, nil // USER_HZ is 100 on Linux
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func writeCSV(path string, rows [][]string) {
	f, err := os.Create(path)
	if err != nil {
		log.Fatalf("[mtd_bench] %v", err)
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.WriteAll(rows)
	if err := w.Error(); err != nil {
		log.Fatalf("[mtd_bench] writing %s: %v", path, err)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// percentile of an ascending slice (nearest rank); 0 when empty.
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
