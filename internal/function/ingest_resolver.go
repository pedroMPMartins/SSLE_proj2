package function

import (
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// EndpointResolver follows a moving service endpoint (the MTD ingestion gateway) through the
// registry (docs/design_mtd.md section 7):
//
//   - the endpoint obtained from a signed lookup is cached for TTL;
//   - after TTL it is resolved again, so clients move to a new endpoint before the old one
//     closes (TTL is kept below the controller's overlap window);
//   - Invalidate forces the next call to resolve again, after a failed request.
//
// When Pinned is set the registry is never queried (Project 1 behavior with a fixed URL).
type EndpointResolver struct {
	RegistryURL string
	Kind        string
	Key         []byte // HMAC key that signs the lookup
	TTL         time.Duration
	Pinned      string
	Client      *http.Client

	mu      sync.Mutex
	current string
	expires time.Time

	resolutions atomic.Uint64
}

// NewIngestResolver creates a resolver for the ingestion gateway.
func NewIngestResolver(registryURL string, key []byte, ttl time.Duration, pinned string) *EndpointResolver {
	return &EndpointResolver{
		RegistryURL: registryURL,
		Kind:        "ingestion",
		Key:         key,
		TTL:         ttl,
		Pinned:      strings.TrimSuffix(pinned, "/"),
		Client:      &http.Client{Timeout: 3 * time.Second},
	}
}

// URL returns the cached endpoint, resolving it again when the cache has expired.
func (r *EndpointResolver) URL() (string, error) {
	if r.Pinned != "" {
		return r.Pinned, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.current != "" && time.Now().Before(r.expires) {
		return r.current, nil
	}
	services, err := DiscoverServicesSigned(r.Client, r.RegistryURL, r.Kind, r.Key)
	if err != nil {
		return "", err
	}
	if len(services) == 0 {
		return "", fmt.Errorf("no active service of kind %q found", r.Kind)
	}
	r.resolutions.Add(1)
	r.current = strings.TrimSuffix(services[rand.Intn(len(services))].URL, "/")
	r.expires = time.Now().Add(r.TTL)
	return r.current, nil
}

// Invalidate drops the cached endpoint.
func (r *EndpointResolver) Invalidate() {
	r.mu.Lock()
	r.current = ""
	r.expires = time.Time{}
	r.mu.Unlock()
}

// Current returns the cached endpoint without resolving.
func (r *EndpointResolver) Current() string {
	if r.Pinned != "" {
		return r.Pinned
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.current
}

// Resolutions returns how many times the endpoint was resolved through the registry.
func (r *EndpointResolver) Resolutions() uint64 { return r.resolutions.Load() }
