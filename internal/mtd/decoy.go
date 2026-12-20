package mtd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Decoy events (docs/design_mtd.md section 14). A decoy listens on a retired endpoint (the
// pool member and port an ingestion instance just left) and records who still uses it:
//
//	MTD_DECOY_HIT ts=... kind=request method=POST path=/ingest src=10.0.0.66 endpoint=http://... member=... service_id=... retired_secs=12.3 device=bot-1 suppressed=0
//	MTD_DECOY_HIT ts=... kind=probe method=- path=- src=10.0.0.66 endpoint=... (a connection without any request: a port scan)
//	MTD_DECOY_CLOSED ts=... endpoint=... member=... service_id=... open_secs=300.0 requests=42 probes=3 sources=2
//
// Every request is answered with 410 Gone. The decoy runs none of the ingestion code.

// DecoyConfig describes the retired endpoint a decoy stands in for.
type DecoyConfig struct {
	Endpoint  string    // URL of the retired endpoint
	Member    string    // pool member
	ServiceID string    // service ID of the retired instance
	RetiredAt time.Time // when the instance was stopped
	// MaxLinesPerSec caps the hit lines logged per source and second (default 20); the
	// requests over the cap are counted and reported in the next line (suppressed=N).
	MaxLinesPerSec int
	Log            io.Writer
	Now            func() time.Time
}

type decoySource struct {
	second     int64
	lines      int
	suppressed int
}

// DecoyServer answers 410 Gone and logs every request and every connection without a request.
type DecoyServer struct {
	cfg     DecoyConfig
	started time.Time

	mu       sync.Mutex
	sources  map[string]*decoySource
	conns    map[net.Conn]bool // connection -> served at least one request
	requests int
	probes   int
}

// NewDecoyServer creates a decoy for one retired endpoint.
func NewDecoyServer(cfg DecoyConfig) *DecoyServer {
	if cfg.MaxLinesPerSec <= 0 {
		cfg.MaxLinesPerSec = 20
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	return &DecoyServer{cfg: cfg, started: cfg.Now(), sources: map[string]*decoySource{}, conns: map[net.Conn]bool{}}
}

func hostOf(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

// token keeps a logged value on one field: no spaces, quotes or control characters.
func token(s string, max int) string {
	if s == "" {
		return "-"
	}
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= max {
			break
		}
		if r > ' ' && r < 0x7f && r != '"' && r != '\\' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// logHit writes one hit line unless the source is over its per-second cap.
func (d *DecoyServer) logHit(kind, method, path, src, device string) {
	now := d.cfg.Now()
	d.mu.Lock()
	if kind == "probe" {
		d.probes++
	} else {
		d.requests++
	}
	s := d.sources[src]
	if s == nil {
		s = &decoySource{}
		d.sources[src] = s
	}
	if sec := now.Unix(); sec != s.second {
		s.second, s.lines = sec, 0
	}
	if s.lines >= d.cfg.MaxLinesPerSec {
		s.suppressed++
		d.mu.Unlock()
		return
	}
	s.lines++
	suppressed := s.suppressed
	s.suppressed = 0
	retired := now.Sub(d.cfg.RetiredAt).Seconds()
	line := fmt.Sprintf("MTD_DECOY_HIT ts=%s kind=%s method=%s path=%s src=%s endpoint=%s member=%s service_id=%s retired_secs=%.1f device=%s suppressed=%d\n",
		now.UTC().Format(time.RFC3339), kind, token(method, 16), token(path, 200), token(src, 64), token(d.cfg.Endpoint, 200),
		token(d.cfg.Member, 64), token(d.cfg.ServiceID, 64), retired, token(device, 64), suppressed)
	io.WriteString(d.cfg.Log, line)
	d.mu.Unlock()
}

// deviceOf returns the device_id a JSON body claims, if any (only the first 4 KiB are read).
func deviceOf(r *http.Request) string {
	if r.Body == nil {
		return ""
	}
	data, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	var body struct {
		DeviceID string `json:"device_id"`
	}
	if json.NewDecoder(bytes.NewReader(data)).Decode(&body) != nil {
		return ""
	}
	return body.DeviceID
}

// ServeHTTP answers every request with 410 Gone.
func (d *DecoyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.logHit("request", r.Method, r.URL.EscapedPath(), hostOf(r.RemoteAddr), deviceOf(r))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusGone)
	w.Write([]byte(`{"error":"gone","detail":"this endpoint no longer exists"}` + "\n"))
}

// ConnState is the http.Server ConnState hook: a connection closed without any request is a
// probe (a TCP connect scan) and is logged as such.
func (d *DecoyServer) ConnState(c net.Conn, state http.ConnState) {
	d.mu.Lock()
	switch state {
	case http.StateNew:
		d.conns[c] = false
		d.mu.Unlock()
		return
	case http.StateActive:
		d.conns[c] = true
		d.mu.Unlock()
		return
	case http.StateClosed, http.StateHijacked:
		served, known := d.conns[c]
		delete(d.conns, c)
		d.mu.Unlock()
		if known && !served {
			d.logHit("probe", "", "", hostOf(c.RemoteAddr().String()), "")
		}
		return
	}
	d.mu.Unlock()
}

// Close writes the closing summary line.
func (d *DecoyServer) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	fmt.Fprintf(d.cfg.Log, "MTD_DECOY_CLOSED ts=%s endpoint=%s member=%s service_id=%s open_secs=%.1f requests=%d probes=%d sources=%d\n",
		d.cfg.Now().UTC().Format(time.RFC3339), token(d.cfg.Endpoint, 200), token(d.cfg.Member, 64), token(d.cfg.ServiceID, 64),
		d.cfg.Now().Sub(d.started).Seconds(), d.requests, d.probes, len(d.sources))
}

// Counts returns the number of requests and probes seen so far.
func (d *DecoyServer) Counts() (requests, probes int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.requests, d.probes
}

// ParseRetiredAt accepts a Unix time in seconds (with a fraction) or an RFC 3339 time.
func ParseRetiredAt(s string) (time.Time, error) {
	if s == "" {
		return time.Now(), nil
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		sec := int64(f)
		return time.Unix(sec, int64((f-float64(sec))*1e9)), nil
	}
	return time.Parse(time.RFC3339Nano, s)
}
