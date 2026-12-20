package mtd

import (
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newTestDecoy(now func() time.Time) (*DecoyServer, *lockedBuffer) {
	out := &lockedBuffer{}
	d := NewDecoyServer(DecoyConfig{
		Endpoint:  "http://10.0.0.5:31337",
		Member:    "ssle-ingestion-p2",
		ServiceID: "ingestion-abc",
		RetiredAt: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC),
		Log:       out,
		Now:       now,
	})
	return d, out
}

func TestDecoyAnswersGoneAndLogsRequests(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 42, 500e6, time.UTC)
	d, out := newTestDecoy(func() time.Time { return now })
	req := httptest.NewRequest(http.MethodPost, "/ingest", strings.NewReader(`{"device_id":"bot \"1\"","temperature":25}`))
	req.RemoteAddr = "10.0.0.66:51234"
	rec := httptest.NewRecorder()
	d.ServeHTTP(rec, req)
	if rec.Code != http.StatusGone || !strings.Contains(rec.Body.String(), `"error":"gone"`) {
		t.Fatalf("Expected 410 Gone, got %d %q", rec.Code, rec.Body.String())
	}
	want := "MTD_DECOY_HIT ts=2026-12-20T12:00:42Z kind=request method=POST path=/ingest src=10.0.0.66 endpoint=http://10.0.0.5:31337 member=ssle-ingestion-p2 service_id=ingestion-abc retired_secs=42.5 device=bot__1_ suppressed=0\n"
	if out.String() != want {
		t.Errorf("Unexpected hit line:\n got %q\nwant %q", out.String(), want)
	}
	// Wazuh's MTD decoder reads " path=(\S+) src=(\S+)": both must be present, in that order.
	if !regexp.MustCompile(` path=\S+ src=10\.0\.0\.66 `).MatchString(out.String()) {
		t.Errorf("Hit line does not carry path and src in decoder order: %q", out.String())
	}
}

// Over 20 lines per source and second, hits are counted and reported in the next line.
func TestDecoyCapsLogLinesPerSource(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
	d, out := newTestDecoy(func() time.Time { return now })
	hit := func(src string) {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.RemoteAddr = src + ":4000"
		d.ServeHTTP(httptest.NewRecorder(), req)
	}
	for i := 0; i < 25; i++ {
		hit("10.0.0.66")
	}
	hit("10.0.0.77") // another source has its own budget
	if n := strings.Count(out.String(), "src=10.0.0.66 "); n != 20 {
		t.Errorf("Expected 20 logged lines for the flooding source, got %d", n)
	}
	now = now.Add(time.Second)
	hit("10.0.0.66")
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if last := lines[len(lines)-1]; !strings.HasSuffix(last, "src=10.0.0.66 endpoint=http://10.0.0.5:31337 member=ssle-ingestion-p2 service_id=ingestion-abc retired_secs=61.0 device=- suppressed=5") {
		t.Errorf("Expected the next line to report 5 suppressed hits, got %q", last)
	}
	if req, probes := d.Counts(); req != 27 || probes != 0 {
		t.Errorf("Expected 27 requests counted (logged or not), got %d requests and %d probes", req, probes)
	}
	d.Close()
	if !regexp.MustCompile(`(?m)^MTD_DECOY_CLOSED ts=\S+Z endpoint=http://10\.0\.0\.5:31337 member=ssle-ingestion-p2 service_id=ingestion-abc open_secs=1\.0 requests=27 probes=0 sources=2$`).MatchString(out.String()) {
		t.Errorf("Unexpected closing line:\n%s", out.String())
	}
}

// A connection that sends no request (a TCP connect scan) is logged as a probe.
func TestDecoyLogsPortScanProbes(t *testing.T) {
	d, out := newTestDecoy(nil)
	srv := httptest.NewUnstartedServer(d)
	srv.Config.ConnState = d.ConnState
	srv.Start()
	defer srv.Close()

	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	resp, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Errorf("Expected 410 Gone over HTTP, got %d", resp.StatusCode)
	}
	waitFor(t, "the probe line", 2*time.Second, func() bool {
		return strings.Contains(out.String(), "kind=probe method=- path=- src=127.0.0.1 ")
	})
	if req, probes := d.Counts(); req != 1 || probes != 1 {
		t.Errorf("Expected 1 request and 1 probe, got %d and %d", req, probes)
	}
}

func TestParseRetiredAt(t *testing.T) {
	ts, err := ParseRetiredAt("1797768000.250")
	if err != nil || ts.Unix() != 1797768000 || ts.Nanosecond()/1e6 != 250 {
		t.Errorf("Unix seconds: got %v, %v", ts, err)
	}
	ts, err = ParseRetiredAt("2026-12-20T12:00:00Z")
	if err != nil || !ts.Equal(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("RFC 3339: got %v, %v", ts, err)
	}
	if _, err := ParseRetiredAt("yesterday"); err == nil {
		t.Errorf("Expected an error for an invalid time")
	}
}
