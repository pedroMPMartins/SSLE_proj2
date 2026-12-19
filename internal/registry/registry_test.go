package registry_test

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
	"simple_soa/internal/registry"
	"testing"
	"time"
)

const adminToken = "test-admin-token"

var discoveryKey = []byte("sensor-shared-key")

type keys struct {
	mtdPriv ed25519.PrivateKey
	r1Priv  ed25519.PrivateKey
	r2Priv  ed25519.PrivateKey
}

func genKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("Failed to generate key: %v", err)
	}
	return pub, priv
}

// newHardenedRegistry serves a registry with the Project 2 hardening on.
func newHardenedRegistry(t *testing.T) (*httptest.Server, keys) {
	t.Helper()
	mtdPub, mtdPriv := genKey(t)
	r1Pub, r1Priv := genKey(t)
	r2Pub, r2Priv := genKey(t)
	reg := registry.New(registry.Config{
		AdminToken: adminToken,
		Hardened:   true,
		WriterKeys: map[string]map[string]ed25519.PublicKey{
			"ingestion":       {"mtd-controller": mtdPub},
			"storage-replica": {"r1": r1Pub, "r2": r2Pub},
		},
		DiscoveryKey: discoveryKey,
	})
	server := httptest.NewServer(reg.Handler())
	t.Cleanup(server.Close)
	return server, keys{mtdPriv: mtdPriv, r1Priv: r1Priv, r2Priv: r2Priv}
}

func do(t *testing.T, req *http.Request) (int, string) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", req.Method, req.URL, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func registerReq(t *testing.T, base string, svc models.Service, keyID string, priv ed25519.PrivateKey) *http.Request {
	t.Helper()
	body, _ := json.Marshal(svc)
	req, _ := http.NewRequest(http.MethodPost, base+"/register", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if priv != nil {
		function.SignRegistryWrite(req, keyID, priv, body, time.Now())
	}
	return req
}

func deleteReq(t *testing.T, base, id, keyID string, priv ed25519.PrivateKey) *http.Request {
	t.Helper()
	req, _ := http.NewRequest(http.MethodDelete, base+"/register/"+id, nil)
	if priv != nil {
		function.SignRegistryWrite(req, keyID, priv, nil, time.Now())
	}
	return req
}

func signedGet(t *testing.T, url string) *http.Request {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	function.SignDiscoveryRequest(req, discoveryKey, time.Now())
	return req
}

func TestHardenedRegistryRejectsUnauthenticatedIngestionUpdates(t *testing.T) {
	server, k := newHardenedRegistry(t)
	ingestion := models.Service{ID: "ing-1", Kind: "ingestion", URL: "http://10.0.0.5:31337"}
	evil := models.Service{ID: "ing-1", Kind: "ingestion", URL: "http://6.6.6.6:80"}

	// Unsigned registration of the protected kind: rejected
	if code, _ := do(t, registerReq(t, server.URL, evil, "", nil)); code != http.StatusForbidden {
		t.Errorf("Expected 403 for an unsigned ingestion registration, got %d", code)
	}
	// Case variation of the kind must not bypass the protection
	evilCase := evil
	evilCase.Kind = "INGESTION"
	if code, _ := do(t, registerReq(t, server.URL, evilCase, "", nil)); code != http.StatusForbidden {
		t.Errorf("Expected 403 for an unsigned 'INGESTION' registration, got %d", code)
	}
	// Signed by a replica key: not authorized for kind ingestion
	if code, _ := do(t, registerReq(t, server.URL, evil, "r1", k.r1Priv)); code != http.StatusForbidden {
		t.Errorf("Expected 403 for an ingestion registration signed by a replica key, got %d", code)
	}

	// Signed by the controller: accepted
	if code, body := do(t, registerReq(t, server.URL, ingestion, "mtd-controller", k.mtdPriv)); code != http.StatusOK {
		t.Fatalf("Expected 200 for the controller's signed registration, got %d: %s", code, body)
	}

	// Replaying the exact signed request is rejected
	body, _ := json.Marshal(evil)
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/register", bytes.NewReader(body))
	function.SignRegistryWrite(req, "mtd-controller", k.mtdPriv, body, time.Now())
	replay := req.Clone(req.Context())
	replay.Body = io.NopCloser(bytes.NewReader(body))
	if code, _ := do(t, req); code != http.StatusOK {
		t.Fatalf("Expected the first use of a signed request to succeed, got %d", code)
	}
	if code, _ := do(t, replay); code != http.StatusForbidden {
		t.Errorf("Expected 403 for a replayed signature, got %d", code)
	}
	// Restore the legitimate endpoint (a new registration: Ed25519 signatures are deterministic,
	// so an identical body signed in the same second would itself be rejected as a replay)
	ingestion.Timestamp = time.Now().UTC()
	if code, _ := do(t, registerReq(t, server.URL, ingestion, "mtd-controller", k.mtdPriv)); code != http.StatusOK {
		t.Fatalf("Re-registration failed with %d", code)
	}

	// An unprotected registration cannot take over the protected ID
	takeover := models.Service{ID: "ing-1", Kind: "temperature", URL: "http://6.6.6.6:80"}
	if code, _ := do(t, registerReq(t, server.URL, takeover, "", nil)); code != http.StatusForbidden {
		t.Errorf("Expected 403 for an unsigned overwrite of a protected entry, got %d", code)
	}

	// Deregistration needs the controller signature; the Project 1 admin token is not enough
	if code, _ := do(t, deleteReq(t, server.URL, "ing-1", "", nil)); code != http.StatusForbidden {
		t.Errorf("Expected 403 for an unsigned deregistration of ingestion, got %d", code)
	}
	withToken := deleteReq(t, server.URL, "ing-1", "", nil)
	withToken.Header.Set("X-Admin-Token", adminToken)
	if code, _ := do(t, withToken); code != http.StatusForbidden {
		t.Errorf("Expected 403 for an admin-token deregistration of a protected entry, got %d", code)
	}

	// The legitimate endpoint survived every attempt
	code, list := do(t, signedGet(t, server.URL+"/services/ingestion"))
	var services []models.Service
	json.Unmarshal([]byte(list), &services)
	if code != http.StatusOK || len(services) != 1 || services[0].URL != ingestion.URL {
		t.Fatalf("Expected the controller's endpoint to remain registered, got %d %s", code, list)
	}

	if code, _ := do(t, deleteReq(t, server.URL, "ing-1", "mtd-controller", k.mtdPriv)); code != http.StatusOK {
		t.Errorf("Expected 200 for the controller's signed deregistration, got %d", code)
	}
}

func TestHardenedRegistryBindsReplicaKeysToTheirOwnEntry(t *testing.T) {
	server, k := newHardenedRegistry(t)
	r1 := models.Service{ID: "r1", Kind: "storage-replica", URL: "http://10.0.0.11:5002"}

	if code, _ := do(t, registerReq(t, server.URL, r1, "", nil)); code != http.StatusForbidden {
		t.Errorf("Expected 403 for an unsigned replica registration, got %d", code)
	}
	// Replica r2 cannot register (or redirect) r1's entry
	if code, _ := do(t, registerReq(t, server.URL, r1, "r2", k.r2Priv)); code != http.StatusForbidden {
		t.Errorf("Expected 403 when r2 signs r1's registration, got %d", code)
	}
	if code, body := do(t, registerReq(t, server.URL, r1, "r1", k.r1Priv)); code != http.StatusOK {
		t.Fatalf("Expected 200 for r1's own signed registration, got %d: %s", code, body)
	}
	// Replicas stay visible to unsigned lookups (incident localization)
	if code, _ := do(t, mustGet(t, server.URL+"/services/locate/r1")); code != http.StatusOK {
		t.Errorf("Expected an unsigned locate of a replica to succeed, got %d", code)
	}
	if code, _ := do(t, deleteReq(t, server.URL, "r1", "r2", k.r2Priv)); code != http.StatusForbidden {
		t.Errorf("Expected 403 when r2 deregisters r1, got %d", code)
	}
	// An ID owned by a replica cannot be re-registered as another protected kind
	asIngestion := models.Service{ID: "r1", Kind: "ingestion", URL: "http://6.6.6.6:80"}
	if code, _ := do(t, registerReq(t, server.URL, asIngestion, "mtd-controller", k.mtdPriv)); code != http.StatusConflict {
		t.Errorf("Expected 409 when changing the kind of a protected entry, got %d", code)
	}
}

func mustGet(t *testing.T, url string) *http.Request {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	return req
}

func TestHardenedRegistryConcealsIngestionFromUnsignedLookups(t *testing.T) {
	server, k := newHardenedRegistry(t)
	do(t, registerReq(t, server.URL, models.Service{ID: "ing-1", Kind: "ingestion", URL: "http://10.0.0.5:31337"}, "mtd-controller", k.mtdPriv))
	do(t, registerReq(t, server.URL, models.Service{ID: "sensor-1", Kind: "temperature", URL: "http://10.0.0.9:5000"}, "", nil))

	// Unsigned discovery of the gateway: refused
	if code, _ := do(t, mustGet(t, server.URL+"/services/ingestion")); code != http.StatusForbidden {
		t.Errorf("Expected 403 for unsigned GET /services/ingestion, got %d", code)
	}
	if code, _ := do(t, mustGet(t, server.URL+"/services/Ingestion")); code != http.StatusForbidden {
		t.Errorf("Expected 403 for unsigned GET /services/Ingestion, got %d", code)
	}
	// Unsigned catalog: the gateway is filtered out, the rest is visible
	_, body := do(t, mustGet(t, server.URL+"/services"))
	var catalog map[string]models.Service
	json.Unmarshal([]byte(body), &catalog)
	if _, leaked := catalog["ing-1"]; leaked {
		t.Errorf("Unsigned GET /services leaked the ingestion endpoint: %s", body)
	}
	if _, ok := catalog["sensor-1"]; !ok {
		t.Errorf("Unsigned GET /services should still list unprotected services: %s", body)
	}
	_, body = do(t, mustGet(t, server.URL+"/services?kind=ingestion"))
	if body != "{}" && body != "{}\n" {
		t.Errorf("Unsigned GET /services?kind=ingestion leaked the gateway: %s", body)
	}
	// Unsigned locate of the gateway (by kind or by its URL): refused
	if code, _ := do(t, mustGet(t, server.URL+"/services/locate/ingestion")); code != http.StatusForbidden {
		t.Errorf("Expected 403 for an unsigned locate of ingestion, got %d", code)
	}
	if code, _ := do(t, mustGet(t, server.URL+"/services/locate/31337")); code != http.StatusForbidden {
		t.Errorf("Expected 403 for an unsigned locate by the gateway port, got %d", code)
	}
	// A lookup signed with the wrong key is treated as unsigned
	wrong, _ := http.NewRequest(http.MethodGet, server.URL+"/services/ingestion", nil)
	function.SignDiscoveryRequest(wrong, []byte("guessed"), time.Now())
	if code, _ := do(t, wrong); code != http.StatusForbidden {
		t.Errorf("Expected 403 for a lookup signed with the wrong key, got %d", code)
	}

	// Signed lookups see the gateway
	if code, _ := do(t, signedGet(t, server.URL+"/services/ingestion")); code != http.StatusOK {
		t.Errorf("Expected 200 for signed GET /services/ingestion, got %d", code)
	}
	_, body = do(t, signedGet(t, server.URL+"/services"))
	catalog = nil
	json.Unmarshal([]byte(body), &catalog)
	if _, ok := catalog["ing-1"]; !ok {
		t.Errorf("Signed GET /services should include the gateway: %s", body)
	}
	if code, body := do(t, signedGet(t, server.URL+"/services/locate/ingestion")); code != http.StatusOK {
		t.Errorf("Expected 200 for a signed locate of ingestion, got %d: %s", code, body)
	}
}

func TestRegistryWithoutHardeningKeepsProject1Behavior(t *testing.T) {
	server := httptest.NewServer(registry.New(registry.Config{AdminToken: adminToken}).Handler())
	defer server.Close()

	svc := models.Service{ID: "ing-1", Kind: "ingestion", URL: "http://127.0.0.1:5001"}
	if code, _ := do(t, registerReq(t, server.URL, svc, "", nil)); code != http.StatusOK {
		t.Fatalf("Expected unsigned registration to work without hardening, got %d", code)
	}
	if code, _ := do(t, mustGet(t, server.URL+"/services/ingestion")); code != http.StatusOK {
		t.Errorf("Expected unsigned discovery to work without hardening, got %d", code)
	}
	if code, _ := do(t, deleteReq(t, server.URL, "ing-1", "", nil)); code != http.StatusForbidden {
		t.Errorf("Expected the admin token to still protect DELETE, got %d", code)
	}
	withToken := deleteReq(t, server.URL, "ing-1", "", nil)
	withToken.Header.Set("X-Admin-Token", adminToken)
	if code, _ := do(t, withToken); code != http.StatusOK {
		t.Errorf("Expected an admin-token DELETE to succeed, got %d", code)
	}
}

func TestHardenedRegistryFailsClosedWithoutKeys(t *testing.T) {
	// Hardening on but no controller key and no discovery key configured
	reg := registry.New(registry.Config{Hardened: true, WriterKeys: map[string]map[string]ed25519.PublicKey{}})
	server := httptest.NewServer(reg.Handler())
	defer server.Close()
	_, priv := genKey(t)

	if code, _ := do(t, registerReq(t, server.URL, models.Service{ID: "x", Kind: "ingestion", URL: "http://a:1"}, "mtd-controller", priv)); code != http.StatusForbidden {
		t.Errorf("Expected 403 when no key is authorized for ingestion, got %d", code)
	}
	if code, _ := do(t, signedGet(t, server.URL+"/services/ingestion")); code != http.StatusForbidden {
		t.Errorf("Expected 403 for every lookup when no discovery key is configured, got %d", code)
	}
}
