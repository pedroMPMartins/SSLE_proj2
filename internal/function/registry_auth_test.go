package function_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"simple_soa/internal/function"
	"simple_soa/internal/models"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}
	return pub, priv
}

func TestRegistryWriteSignatureVerification(t *testing.T) {
	pub, priv := newKey(t)
	otherPub, _ := newKey(t)
	body := []byte(`{"id":"ing-1","kind":"ingestion","url":"http://10.0.0.5:31337"}`)
	lookup := func(id string) (ed25519.PublicKey, bool) {
		if id == "mtd-controller" {
			return pub, true
		}
		return nil, false
	}

	signed := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/register", bytes.NewReader(body))
		function.SignRegistryWrite(req, "mtd-controller", priv, body, time.Now())
		return req
	}

	// 1. Valid signature
	if keyID, sig, err := function.VerifyRegistryWrite(signed(), body, lookup, time.Now(), 30*time.Second); err != nil || keyID != "mtd-controller" || sig == "" {
		t.Fatalf("Expected a valid signature, got keyID=%q err=%v", keyID, err)
	}

	// 2. Body changed after signing (redirect to an attacker URL)
	tampered := []byte(strings.Replace(string(body), "10.0.0.5", "6.6.6.6", 1))
	if _, _, err := function.VerifyRegistryWrite(signed(), tampered, lookup, time.Now(), 30*time.Second); err == nil {
		t.Errorf("Expected a signature mismatch for a modified body")
	}

	// 3. Path changed (signature for POST /register reused on another path)
	req := signed()
	req.URL.Path = "/register/other"
	if _, _, err := function.VerifyRegistryWrite(req, body, lookup, time.Now(), 30*time.Second); err == nil {
		t.Errorf("Expected a signature mismatch for a different path")
	}

	// 4. Key ID not authorized
	req = signed()
	req.Header.Set(function.HeaderKeyID, "attacker")
	if _, _, err := function.VerifyRegistryWrite(req, body, lookup, time.Now(), 30*time.Second); err == nil {
		t.Errorf("Expected rejection of an unauthorized key ID")
	}

	// 5. Signed with a different key than the one registered for the key ID
	wrongLookup := func(string) (ed25519.PublicKey, bool) { return otherPub, true }
	if _, _, err := function.VerifyRegistryWrite(signed(), body, wrongLookup, time.Now(), 30*time.Second); err == nil {
		t.Errorf("Expected rejection of a signature made with another key")
	}

	// 6. Timestamp outside the drift window (replayed old request)
	if _, _, err := function.VerifyRegistryWrite(signed(), body, lookup, time.Now().Add(2*time.Minute), 30*time.Second); err == nil {
		t.Errorf("Expected rejection of a stale timestamp")
	}

	// 7. Missing headers
	unsigned := httptest.NewRequest(http.MethodPost, "/register", bytes.NewReader(body))
	if _, _, err := function.VerifyRegistryWrite(unsigned, body, lookup, time.Now(), 30*time.Second); err == nil {
		t.Errorf("Expected rejection of an unsigned request")
	}
}

func TestDiscoveryRequestSigning(t *testing.T) {
	key := []byte("sensor-shared-key")

	req := httptest.NewRequest(http.MethodGet, "/services/ingestion?region=pt-aveiro", nil)
	function.SignDiscoveryRequest(req, key, time.Now())
	if ok, reason := function.VerifyDiscoveryRequest(req, key, 30*time.Second); !ok {
		t.Fatalf("Expected a valid discovery signature, got: %s", reason)
	}

	// The signature covers the request URI: it cannot be reused for another lookup
	req.URL.RawQuery = "region=other"
	if ok, _ := function.VerifyDiscoveryRequest(req, key, 30*time.Second); ok {
		t.Errorf("Expected a discovery signature to be bound to its request URI")
	}

	// Wrong key
	req = httptest.NewRequest(http.MethodGet, "/services/ingestion", nil)
	function.SignDiscoveryRequest(req, []byte("guessed-key"), time.Now())
	if ok, _ := function.VerifyDiscoveryRequest(req, key, 30*time.Second); ok {
		t.Errorf("Expected rejection of a lookup signed with the wrong key")
	}

	// An empty key leaves the request unsigned (Project 1 clients)
	req = httptest.NewRequest(http.MethodGet, "/services/ingestion", nil)
	function.SignDiscoveryRequest(req, nil, time.Now())
	if req.Header.Get(function.HeaderSignature) != "" {
		t.Errorf("Expected no signature header without a key")
	}
}

func TestRegistryWriterSignsRegisterAndDeregister(t *testing.T) {
	pub, priv := newKey(t)
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		lookup := func(id string) (ed25519.PublicKey, bool) { return pub, id == "mtd-controller" }
		if _, _, err := function.VerifyRegistryWrite(r, body, lookup, time.Now(), 30*time.Second); err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	writer := &function.RegistryWriter{RegistryURL: server.URL + "/register", KeyID: "mtd-controller", PrivateKey: priv}
	if err := writer.Register(models.Service{ID: "ing-1", Kind: "ingestion", URL: "http://127.0.0.1:20001"}); err != nil {
		t.Fatalf("Signed registration failed: %v", err)
	}
	if err := writer.Deregister("ing-1"); err != nil {
		t.Fatalf("Signed deregistration failed: %v", err)
	}
	if len(seen) != 2 || seen[0] != "POST /register" || seen[1] != "DELETE /register/ing-1" {
		t.Errorf("Unexpected requests seen by the registry: %v", seen)
	}

	_, otherPriv := newKey(t)
	rogue := &function.RegistryWriter{RegistryURL: server.URL, KeyID: "mtd-controller", PrivateKey: otherPriv}
	if err := rogue.Register(models.Service{ID: "evil", Kind: "ingestion", URL: "http://6.6.6.6:1"}); err == nil {
		t.Errorf("Expected a registration signed with the wrong key to be rejected")
	}
}

func TestEndpointResolverCachesAndReresolves(t *testing.T) {
	key := []byte("sensor-shared-key")
	var lookups atomic.Int32
	current := atomic.Value{}
	current.Store("http://127.0.0.1:20001")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, _ := function.VerifyDiscoveryRequest(r, key, 30*time.Second); !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		lookups.Add(1)
		json.NewEncoder(w).Encode([]models.Service{{ID: "ing", Kind: "ingestion", URL: current.Load().(string)}})
	}))
	defer server.Close()

	r := function.NewIngestResolver(server.URL, key, 200*time.Millisecond, "")
	u1, err := r.URL()
	if err != nil || u1 != "http://127.0.0.1:20001" {
		t.Fatalf("Expected the first endpoint, got %q (%v)", u1, err)
	}

	// Within the TTL the cached endpoint is used, even if the registry moved
	current.Store("http://127.0.0.1:20002")
	if u, _ := r.URL(); u != u1 || lookups.Load() != 1 {
		t.Errorf("Expected a cached endpoint within the TTL, got %q after %d lookups", u, lookups.Load())
	}

	// Invalidate (after a failed send) forces an immediate re-resolution
	r.Invalidate()
	if u, _ := r.URL(); u != "http://127.0.0.1:20002" {
		t.Errorf("Expected the new endpoint after Invalidate, got %q", u)
	}

	// After the TTL the endpoint is resolved again
	current.Store("http://127.0.0.1:20003")
	time.Sleep(250 * time.Millisecond)
	if u, _ := r.URL(); u != "http://127.0.0.1:20003" {
		t.Errorf("Expected the endpoint to be re-resolved after the TTL, got %q", u)
	}
	if r.Resolutions() != 3 {
		t.Errorf("Expected 3 registry resolutions, got %d", r.Resolutions())
	}

	// Unsigned resolver is refused by a hardened registry
	if _, err := function.NewIngestResolver(server.URL, nil, time.Second, "").URL(); err == nil {
		t.Errorf("Expected an unsigned lookup to fail")
	}

	// A pinned endpoint never queries the registry
	pinned := function.NewIngestResolver("http://127.0.0.1:1", nil, time.Second, "http://fixed:5001/")
	if u, err := pinned.URL(); err != nil || u != "http://fixed:5001" {
		t.Errorf("Expected the pinned endpoint, got %q (%v)", u, err)
	}
}

func TestRequestCounterMiddleware(t *testing.T) {
	counter := function.NewRequestCounter("ingestion_requests_total", "/ingest", "/health")
	handler := counter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ingest" {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte("ok"))
	}))

	for _, p := range []string{"/ingest", "/ingest", "/health", "/random-scan-1", "/random-scan-2"} {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, p, nil))
	}

	if got := counter.Count("/ingest", 429); got != 2 {
		t.Errorf("Expected 2 throttled /ingest requests, got %d", got)
	}
	if got := counter.Count("/whatever", 200); got != 2 {
		t.Errorf("Expected unknown paths to be folded into 'other' (2), got %d", got)
	}

	// Preset codes are exported at 0 before they happen, and Preset keeps existing counts
	counter.Preset("/ingest", 401, 429)
	if got := counter.Count("/ingest", 429); got != 2 {
		t.Errorf("Preset reset an existing count: %d throttled /ingest requests, expected 2", got)
	}
	var pre strings.Builder
	counter.WritePrometheus(&pre, "")
	if !strings.Contains(pre.String(), `ingestion_requests_total{code="401",path="/ingest"} 0`) {
		t.Errorf("Preset code 401 not exported at 0:\n%s", pre.String())
	}
	if got := counter.Count("/whatever", 200); got != 2 {
		t.Errorf("Expected unknown paths to be folded into 'other' (2), got %d", got)
	}

	var sb strings.Builder
	counter.WritePrometheus(&sb, "")
	out := sb.String()
	for _, want := range []string{
		"# TYPE ingestion_requests_total counter",
		`ingestion_requests_total{code="429",path="/ingest"} 2`,
		`ingestion_requests_total{code="200",path="/health"} 1`,
		`ingestion_requests_total{code="200",path="other"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Metrics output missing %q:\n%s", want, out)
		}
	}
}
