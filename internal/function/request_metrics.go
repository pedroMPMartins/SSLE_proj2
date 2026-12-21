package function

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// RequestCounter counts HTTP requests by path and status code and exposes them in the
// Prometheus text format. Paths outside KnownPaths are counted as "other", so a scanner
// probing random URLs cannot blow up the number of series.
type RequestCounter struct {
	Metric     string   // metric name, e.g. ingestion_requests_total
	KnownPaths []string // paths reported with their own label

	mu     sync.Mutex
	counts map[[2]string]uint64 // {path, code} -> count
}

// NewRequestCounter creates a counter for the given metric name and known paths.
func NewRequestCounter(metric string, knownPaths ...string) *RequestCounter {
	return &RequestCounter{Metric: metric, KnownPaths: knownPaths, counts: make(map[[2]string]uint64)}
}

func (c *RequestCounter) pathLabel(p string) string {
	for _, k := range c.KnownPaths {
		if p == k {
			return k
		}
	}
	return "other"
}

// Preset exports the given status codes of a known path from the start, at 0. A counter series
// that first appears already above zero has no increase in Prometheus, so a short burst (a
// flood blocked within one scrape interval) would be invisible to rate() and increase().
func (c *RequestCounter) Preset(path string, codes ...int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, code := range codes {
		key := [2]string{c.pathLabel(path), strconv.Itoa(code)}
		if _, ok := c.counts[key]; !ok {
			c.counts[key] = 0
		}
	}
}

// Add records one request.
func (c *RequestCounter) Add(path string, code int) {
	key := [2]string{c.pathLabel(path), strconv.Itoa(code)}
	c.mu.Lock()
	c.counts[key]++
	c.mu.Unlock()
}

// Count returns the number of requests recorded for a path label and status code.
func (c *RequestCounter) Count(path string, code int) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.counts[[2]string{c.pathLabel(path), strconv.Itoa(code)}]
}

// Middleware counts every request served by next (including the ones rejected by middleware
// further in, such as 429 from the rate limiter).
func (c *RequestCounter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		status := rec.status
		if status == 0 {
			status = http.StatusOK
		}
		c.Add(r.URL.Path, status)
	})
}

// WritePrometheus writes the counter in the Prometheus text exposition format.
func (c *RequestCounter) WritePrometheus(sb *strings.Builder, extraLabels string) {
	c.mu.Lock()
	keys := make([][2]string, 0, len(c.counts))
	for k := range c.counts {
		keys = append(keys, k)
	}
	snapshot := make(map[[2]string]uint64, len(c.counts))
	for k, v := range c.counts {
		snapshot[k] = v
	}
	c.mu.Unlock()
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] == keys[j][0] {
			return keys[i][1] < keys[j][1]
		}
		return keys[i][0] < keys[j][0]
	})

	fmt.Fprintf(sb, "# HELP %s HTTP requests served, by path and status code\n", c.Metric)
	fmt.Fprintf(sb, "# TYPE %s counter\n", c.Metric)
	for _, k := range keys {
		labels := fmt.Sprintf("code=%q,path=%q", k[1], k[0])
		if extraLabels != "" {
			labels += "," + extraLabels
		}
		fmt.Fprintf(sb, "%s{%s} %d\n", c.Metric, labels, snapshot[k])
	}
}
