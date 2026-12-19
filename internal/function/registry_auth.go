package function

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"simple_soa/internal/models"
	"strconv"
	"strings"
	"time"
)

// Registry hardening (Project 2, docs/design_mtd.md section 6).
//
// Writes (POST /register, DELETE /register/{id}) for protected kinds carry an Ed25519
// signature from the key authorized for that kind. Lookups that would reveal a concealed
// endpoint (the ingestion gateway) carry an HMAC-SHA256 signature made with the sensors' key.

// Header names used by signed registry requests.
const (
	HeaderKeyID            = "X-Key-Id"
	HeaderSignatureTS      = "X-Signature-Timestamp"
	HeaderSignature        = "X-Signature"
	RegistrySignatureDrift = 30 * time.Second
)

// registryWriteMessage is the canonical byte string signed for a registry write.
func registryWriteMessage(method, path, timestamp string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte("SSLE-REGISTRY-WRITE-v1\n" + method + "\n" + path + "\n" + timestamp + "\n" + hex.EncodeToString(sum[:]))
}

// SignRegistryWrite sets the signature headers of a registry write request whose body is body.
func SignRegistryWrite(req *http.Request, keyID string, priv ed25519.PrivateKey, body []byte, now time.Time) {
	ts := strconv.FormatInt(now.Unix(), 10)
	sig := ed25519.Sign(priv, registryWriteMessage(req.Method, req.URL.EscapedPath(), ts, body))
	req.Header.Set(HeaderKeyID, keyID)
	req.Header.Set(HeaderSignatureTS, ts)
	req.Header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sig))
}

// VerifyRegistryWrite checks the signature of a registry write against the public key of the
// claimed key ID. It returns the key ID, the raw signature (for replay detection) and an error.
func VerifyRegistryWrite(r *http.Request, body []byte, lookup func(keyID string) (ed25519.PublicKey, bool), now time.Time, maxDrift time.Duration) (string, string, error) {
	keyID := r.Header.Get(HeaderKeyID)
	ts := r.Header.Get(HeaderSignatureTS)
	sigB64 := r.Header.Get(HeaderSignature)
	if keyID == "" || ts == "" || sigB64 == "" {
		return keyID, "", fmt.Errorf("missing %s, %s or %s header", HeaderKeyID, HeaderSignatureTS, HeaderSignature)
	}
	tsUnix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return keyID, "", fmt.Errorf("malformed timestamp header")
	}
	drift := now.Sub(time.Unix(tsUnix, 0))
	if drift < 0 {
		drift = -drift
	}
	if drift > maxDrift {
		return keyID, "", fmt.Errorf("timestamp drift %.0fs exceeds %.0fs", drift.Seconds(), maxDrift.Seconds())
	}
	pub, ok := lookup(keyID)
	if !ok {
		return keyID, "", fmt.Errorf("key %q is not authorized for this kind", keyID)
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return keyID, "", fmt.Errorf("malformed signature")
	}
	if !ed25519.Verify(pub, registryWriteMessage(r.Method, r.URL.EscapedPath(), ts, body), sig) {
		return keyID, "", fmt.Errorf("signature mismatch")
	}
	return keyID, sigB64, nil
}

// discoveryMessage is the input signed for an authenticated lookup: "<method> <request URI>".
func discoveryMessage(method, requestURI string) []byte {
	return []byte(method + " " + requestURI)
}

// SignDiscoveryRequest sets the HMAC headers of a registry lookup. A nil or empty key leaves the
// request unsigned (Project 1 behavior).
func SignDiscoveryRequest(req *http.Request, key []byte, now time.Time) {
	if len(key) == 0 {
		return
	}
	ts, sig := SignPayload(key, now, discoveryMessage(req.Method, req.URL.RequestURI()))
	req.Header.Set(HeaderSignatureTS, ts)
	req.Header.Set(HeaderSignature, sig)
}

// VerifyDiscoveryRequest reports whether a lookup carries a valid HMAC signature.
func VerifyDiscoveryRequest(r *http.Request, key []byte, maxDrift time.Duration) (bool, string) {
	return VerifyPayload(key, r.Header.Get(HeaderSignatureTS), r.Header.Get(HeaderSignature),
		discoveryMessage(r.Method, r.URL.RequestURI()), maxDrift)
}

// SignedGet performs a GET on the registry, signed with key when key is not empty.
func SignedGet(client *http.Client, targetURL string, key []byte) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	SignDiscoveryRequest(req, key, time.Now())
	if client == nil {
		client = http.DefaultClient
	}
	return client.Do(req)
}

// DiscoverServicesSigned queries GET /services/{kind}, signing the lookup with key.
func DiscoverServicesSigned(client *http.Client, registryURL, kind string, key []byte) ([]models.Service, error) {
	baseURL := strings.TrimSuffix(strings.TrimSuffix(registryURL, "/register"), "/")
	resp, err := SignedGet(client, baseURL+"/services/"+url.PathEscape(kind), key)
	if err != nil {
		return nil, fmt.Errorf("failed to query registry: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry returned status %d", resp.StatusCode)
	}
	var services []models.Service
	if err := json.NewDecoder(resp.Body).Decode(&services); err != nil {
		return nil, fmt.Errorf("failed to decode services list: %w", err)
	}
	return services, nil
}

// RegistryWriter performs Ed25519-signed registrations and deregistrations.
type RegistryWriter struct {
	RegistryURL string // base URL, with or without the /register suffix
	KeyID       string
	PrivateKey  ed25519.PrivateKey
	Client      *http.Client
}

func (w *RegistryWriter) base() string {
	return strings.TrimSuffix(strings.TrimSuffix(w.RegistryURL, "/register"), "/")
}

func (w *RegistryWriter) do(method, target string, body []byte) (int, string, error) {
	req, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	SignRegistryWrite(req, w.KeyID, w.PrivateKey, body, time.Now())
	client := w.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(respBody), nil
}

// Register registers svc with a signed POST /register.
func (w *RegistryWriter) Register(svc models.Service) error {
	body, err := json.Marshal(svc)
	if err != nil {
		return err
	}
	code, msg, err := w.do(http.MethodPost, w.base()+"/register", body)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("registry returned status %d: %s", code, strings.TrimSpace(msg))
	}
	return nil
}

// Deregister removes the entry id with a signed DELETE /register/{id}.
func (w *RegistryWriter) Deregister(id string) error {
	code, msg, err := w.do(http.MethodDelete, w.base()+"/register/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK && code != http.StatusNotFound {
		return fmt.Errorf("registry returned status %d: %s", code, strings.TrimSpace(msg))
	}
	return nil
}
