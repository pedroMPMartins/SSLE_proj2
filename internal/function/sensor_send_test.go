package function_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"simple_soa/internal/function"
	"simple_soa/internal/models"
	"sync/atomic"
	"testing"
	"time"
)

// TestSendReadingFollowsRotation checks the sensors' MTD client behavior shared by
// cmd/temperature and cmd/mtd_bench: a send to a moved endpoint re-resolves it through the
// registry and retries once; other errors and pinned endpoints are not retried.
func TestSendReadingFollowsRotation(t *testing.T) {
	key := []byte("sensor-shared-key")
	var received atomic.Int32
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if ok, reason := function.VerifyPayload(key, r.Header.Get("X-Signature-Timestamp"), r.Header.Get("X-Signature"), body, 10*time.Second); !ok {
			t.Errorf("Gateway got an unsigned or badly signed reading: %s", reason)
		}
		received.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer gateway.Close()
	storageTimeout := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusGatewayTimeout)
	}))
	defer storageTimeout.Close()

	// An endpoint that has been retired: its port is closed
	retired := httptest.NewServer(http.NotFoundHandler())
	retiredURL := retired.URL
	retired.Close()

	current := atomic.Value{}
	current.Store(retiredURL)
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]models.Service{{ID: "ing", Kind: "ingestion", URL: current.Load().(string)}})
	}))
	defer registry.Close()

	client := &http.Client{Timeout: 2 * time.Second}
	body := []byte(`{"device_id":"s1","temperature":21.5}`)
	resolver := function.NewIngestResolver(registry.URL, key, time.Minute, "")
	endpoint, err := resolver.URL()
	if err != nil || endpoint != retiredURL {
		t.Fatalf("Expected the cached (retired) endpoint, got %q (%v)", endpoint, err)
	}

	// 1. The cached endpoint was rotated away: re-resolve and retry once on the new one
	current.Store(gateway.URL)
	out := function.SendReading(resolver, client, key, endpoint, body)
	if !out.Accepted() || !out.Retried || out.Endpoint != gateway.URL || out.FirstEndpoint != retiredURL || out.FirstErr == nil {
		t.Errorf("Expected an accepted retry on the new endpoint, got %+v", out)
	}
	if received.Load() != 1 {
		t.Errorf("Expected exactly one reading at the new gateway, got %d", received.Load())
	}

	// 1b. The cached endpoint is now a decoy (410 Gone): also a moved endpoint
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusGone)
	}))
	defer decoy.Close()
	out = function.SendReading(resolver, client, key, decoy.URL, body)
	if !out.Accepted() || !out.Retried || out.Endpoint != gateway.URL || out.FirstCode != http.StatusGone {
		t.Errorf("Expected a 410 from a decoy to be retried on the new endpoint, got %+v", out)
	}
	if received.Load() != 2 {
		t.Errorf("Expected the reading to reach the new gateway after the decoy, got %d readings", received.Load())
	}

	// 2. A 2xx on the first attempt is not retried
	out = function.SendReading(resolver, client, key, gateway.URL, body)
	if !out.Accepted() || out.Retried || out.Code != http.StatusOK {
		t.Errorf("Expected a single accepted attempt, got %+v", out)
	}

	// 3. A 504 from the BFT storage is not a moved endpoint: no retry (the reading may commit)
	out = function.SendReading(resolver, client, key, storageTimeout.URL, body)
	if out.Accepted() || out.Retried || out.Code != http.StatusGatewayTimeout {
		t.Errorf("Expected a 504 without retry, got %+v", out)
	}

	// 4. If the registry cannot be reached either, the reading is lost with the discovery error
	current.Store(retiredURL)
	registry.Close()
	out = function.SendReading(resolver, client, key, retiredURL, body)
	if out.Accepted() || out.Retried || out.Err == nil {
		t.Errorf("Expected a lost reading with a discovery error, got %+v", out)
	}

	// 5. A pinned endpoint (Project 1 INGEST_URL) is never re-resolved
	pinned := function.NewIngestResolver("http://127.0.0.1:1", key, time.Minute, retiredURL)
	out = function.SendReading(pinned, client, key, retiredURL, body)
	if out.Accepted() || out.Retried {
		t.Errorf("Expected no retry for a pinned endpoint, got %+v", out)
	}
	if received.Load() != 3 {
		t.Errorf("Expected 3 readings at the gateway in total, got %d", received.Load())
	}
}
