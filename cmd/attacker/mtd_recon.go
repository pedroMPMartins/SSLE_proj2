package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Moving Target Defense validation modes (docs/design_mtd.md section 9):
//
//	mtd-recon       find the ingestion gateway: first ask the registry (unsigned, expected 403),
//	                then scan -scan-hosts over -scan-ports and fingerprint GET /health.
//	mtd-stale       scan once (or use -target), then keep flooding the address that was found
//	                for -duration seconds, printing a per-second timeline. With MTD the attack
//	                loses its target when the endpoint rotates; -rescan-secs N models a faster
//	                attacker that scans again every N seconds.
//	rogue-register  try to redirect or remove the ingestion entry through the registry with
//	                unsigned and forged requests (all expected to be rejected with 403).

// scanResult is one ingestion endpoint found by the scan.
type scanResult struct {
	URL       string
	ServiceID string
}

func parsePortRange(s string) (int, int, error) {
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		hi = lo
	}
	a, err1 := strconv.Atoi(strings.TrimSpace(lo))
	b, err2 := strconv.Atoi(strings.TrimSpace(hi))
	if err1 != nil || err2 != nil || a < 1 || b > 65535 || a > b {
		return 0, 0, fmt.Errorf("invalid port range %q", s)
	}
	return a, b, nil
}

// scanHosts defaults to the host of the -target URL.
func scanHostList(cfg Config) []string {
	var hosts []string
	for _, h := range strings.Split(cfg.ScanHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		if u, err := url.Parse(cfg.TargetURL); err == nil && u.Hostname() != "" {
			hosts = append(hosts, u.Hostname())
		} else {
			hosts = append(hosts, "127.0.0.1")
		}
	}
	return hosts
}

// probeIngestion fingerprints an open port: the gateway answers GET /health with service=ingestion.
func probeIngestion(hc *http.Client, base string) (string, bool) {
	resp, err := hc.Get(base + "/health")
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	var h struct {
		Service   string `json:"service"`
		ServiceID string `json:"service_id"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&h) != nil || h.Service != "ingestion" {
		return "", false
	}
	return h.ServiceID, true
}

// scanForIngestion performs a TCP connect scan and fingerprints the open ports.
func scanForIngestion(cfg Config) ([]scanResult, int, time.Duration, error) {
	lo, hi, err := parsePortRange(cfg.ScanPorts)
	if err != nil {
		return nil, 0, 0, err
	}
	hosts := scanHostList(cfg)
	workers := cfg.ScanWorkers
	if workers <= 0 {
		workers = 500
	}
	type target struct {
		host string
		port int
	}
	jobs := make(chan target, workers*2)
	var mu sync.Mutex
	var found []scanResult
	var probed atomic.Int64
	hc := &http.Client{Timeout: 800 * time.Millisecond}

	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				addr := net.JoinHostPort(t.host, strconv.Itoa(t.port))
				probed.Add(1)
				conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
				if err != nil {
					continue
				}
				conn.Close()
				base := "http://" + addr
				if id, ok := probeIngestion(hc, base); ok {
					mu.Lock()
					found = append(found, scanResult{URL: base, ServiceID: id})
					mu.Unlock()
				}
			}
		}()
	}
	for _, h := range hosts {
		for p := lo; p <= hi; p++ {
			jobs <- target{h, p}
		}
	}
	close(jobs)
	wg.Wait()
	return found, int(probed.Load()), time.Since(start), nil
}

// tryRegistryDiscovery asks the registry for the gateway without credentials (the Project 1
// shortcut that the MTD registry hardening closes).
func tryRegistryDiscovery(cfg Config) {
	base := strings.TrimSuffix(cfg.RegistryURL, "/")
	resp, err := client.Get(base + "/services/ingestion")
	if err != nil {
		log.Printf("[Recon] Registry lookup GET /services/ingestion failed: %v", err)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		log.Printf("[Recon] Registry revealed the gateway without credentials (HTTP 200): %s", strings.TrimSpace(string(body)))
	} else {
		log.Printf("[Recon] Registry refused unsigned discovery: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Printf("RECON_REGISTRY_STATUS=%d\n", resp.StatusCode)
}

func runMTDRecon(cfg Config) {
	tryRegistryDiscovery(cfg)
	log.Printf("[Recon] Scanning hosts %v, ports %s with %d workers...", scanHostList(cfg), cfg.ScanPorts, cfg.ScanWorkers)
	found, probed, took, err := scanForIngestion(cfg)
	if err != nil {
		log.Fatalf("[Recon] %v", err)
	}
	log.Printf("[Recon] Scan finished: %d ports probed in %.2fs, %d ingestion endpoint(s) found", probed, took.Seconds(), len(found))
	for _, f := range found {
		fmt.Printf("RECON_FOUND url=%s service_id=%s\n", f.URL, f.ServiceID)
	}
	fmt.Printf("RECON_SCAN_SECONDS=%.3f\n", took.Seconds())
	if len(found) == 0 {
		fmt.Println("RECON_RESULT=not_found")
	}
}

// staleSecond aggregates the outcome of one second of the stale-target attack. A 410 Gone
// comes from the decoy kept on a retired endpoint (docs/design_mtd.md section 14): like a
// connection error, it means the request did not reach the gateway.
type staleSecond struct {
	ok, rejected, connErr, decoy int
	target                       string
}

func runMTDStale(cfg Config) {
	target := ""
	if !cfg.SkipScan {
		tryRegistryDiscovery(cfg)
		found, probed, took, err := scanForIngestion(cfg)
		if err != nil {
			log.Fatalf("[Stale] %v", err)
		}
		log.Printf("[Stale] Initial reconnaissance: %d ports probed in %.2fs, found %d endpoint(s)", probed, took.Seconds(), len(found))
		if len(found) == 0 {
			fmt.Println("STALE_RESULT=no_target_found")
			return
		}
		target = found[0].URL
	} else {
		target = strings.TrimSuffix(cfg.TargetURL, "/")
	}
	duration := time.Duration(cfg.DurationSecs) * time.Second
	if duration <= 0 {
		duration = 30 * time.Second
	}
	log.Printf("[Stale] Attacking %s for %v (concurrency %d, delay %d ms, rescan every %ds)", target, duration, cfg.Concurrency, cfg.RateLimitMs, cfg.RescanSecs)

	var mu sync.Mutex
	currentTarget := target
	seconds := make([]staleSecond, int(duration.Seconds())+1)
	start := time.Now()
	stop := time.Now().Add(duration)

	if cfg.RescanSecs > 0 {
		go func() {
			for time.Now().Before(stop) {
				time.Sleep(time.Duration(cfg.RescanSecs) * time.Second)
				found, _, took, err := scanForIngestion(cfg)
				if err == nil && len(found) > 0 {
					mu.Lock()
					if currentTarget != found[0].URL {
						log.Printf("[Stale] Re-scan (%.2fs) found the gateway at a new address: %s", took.Seconds(), found[0].URL)
					}
					currentTarget = found[0].URL
					mu.Unlock()
				}
			}
		}()
	}

	hc := &http.Client{Timeout: 2 * time.Second}
	var wg sync.WaitGroup
	for w := 0; w < max(cfg.Concurrency, 1); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(stop) {
				mu.Lock()
				t := currentTarget
				mu.Unlock()
				body, _ := json.Marshal(map[string]any{"device_id": cfg.DeviceID, "temperature": 25.0})
				resp, err := hc.Post(t+"/ingest", "application/json", bytes.NewReader(body))
				sec := int(time.Since(start).Seconds())
				mu.Lock()
				if sec < len(seconds) {
					s := &seconds[sec]
					s.target = t
					switch {
					case err != nil:
						s.connErr++
					case resp.StatusCode == http.StatusGone:
						s.decoy++
					case resp.StatusCode >= 200 && resp.StatusCode < 300:
						s.ok++
					default:
						s.rejected++
					}
				}
				mu.Unlock()
				if resp != nil {
					io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				if cfg.RateLimitMs > 0 {
					time.Sleep(time.Duration(cfg.RateLimitMs) * time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()

	fmt.Println()
	fmt.Println("==============================================================")
	fmt.Println("  MTD Stale-Reconnaissance Attack Timeline")
	fmt.Println("==============================================================")
	fmt.Printf("  %-5s | %-8s | %-9s | %-10s | %-5s | %s\n", "t(s)", "answered", "rejected", "conn_error", "decoy", "target")
	lostAt := -1
	totalAnswered, totalConn, totalDecoy := 0, 0, 0
	for i, s := range seconds {
		if s.ok+s.rejected+s.connErr+s.decoy == 0 {
			continue
		}
		fmt.Printf("  %-5d | %-8d | %-9d | %-10d | %-5d | %s\n", i, s.ok+s.rejected, s.rejected, s.connErr, s.decoy, s.target)
		totalAnswered += s.ok + s.rejected
		totalConn += s.connErr
		totalDecoy += s.decoy
		if lostAt < 0 && s.connErr+s.decoy > 0 && s.ok+s.rejected == 0 {
			lostAt = i
		}
	}
	fmt.Println("==============================================================")
	fmt.Printf("STALE_ANSWERED=%d\nSTALE_CONN_ERRORS=%d\nSTALE_DECOY_ANSWERS=%d\n", totalAnswered, totalConn, totalDecoy)
	if lostAt >= 0 {
		fmt.Printf("STALE_RESULT=target_lost\nSTALE_TARGET_LOST_AT_SECS=%d\n", lostAt)
	} else {
		fmt.Println("STALE_RESULT=target_kept")
	}
}

// runRogueRegister tries to hijack or remove the ingestion entry through the registry.
func runRogueRegister(cfg Config) {
	base := strings.TrimSuffix(cfg.RegistryURL, "/")
	attempt := func(name, method, path string, body []byte, headers map[string]string) int {
		req, _ := http.NewRequest(method, base+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		code := 0
		if err == nil {
			code = resp.StatusCode
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		log.Printf("[Rogue] %-48s -> HTTP %d", name, code)
		fmt.Printf("ROGUE %s=%d\n", strings.ReplaceAll(name, " ", "_"), code)
		return code
	}

	evilURL := cfg.TargetURL
	reg := func(id, kind string) []byte {
		b, _ := json.Marshal(map[string]string{"id": id, "kind": kind, "url": evilURL})
		return b
	}
	attempt("register ingestion unsigned", http.MethodPost, "/register", reg("rogue-ingestion", "ingestion"), nil)
	attempt("register INGESTION case bypass", http.MethodPost, "/register", reg("rogue-ingestion-2", "INGESTION"), nil)
	attempt("register ingestion forged signature", http.MethodPost, "/register", reg("rogue-ingestion-3", "ingestion"), map[string]string{
		"X-Key-Id":              "mtd-controller",
		"X-Signature-Timestamp": strconv.FormatInt(time.Now().Unix(), 10),
		"X-Signature":           "Zm9yZ2VkLXNpZ25hdHVyZS1mb3JnZWQtc2lnbmF0dXJlLWZvcmdlZC1zaWduYXR1cmUtZm9yZ2VkLXNpZw==",
	})
	attempt("register storage-replica r1 unsigned", http.MethodPost, "/register", reg("r1", "storage-replica"), nil)
	attempt("unsigned discovery of ingestion", http.MethodGet, "/services/ingestion", nil, nil)
	attempt("deregister replica r1 unsigned", http.MethodDelete, "/register/r1", nil, nil)
	if cfg.AdminToken != "" {
		attempt("deregister replica r1 with admin token", http.MethodDelete, "/register/r1", nil, map[string]string{"X-Admin-Token": cfg.AdminToken})
	}
}
