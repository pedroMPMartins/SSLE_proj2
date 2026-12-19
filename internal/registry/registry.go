// Package registry implements the hierarchical service registry (FQSN naming, locality-aware
// discovery and incident localization from Project 1) together with the Project 2 hardening
// described in docs/design_mtd.md section 6:
//
//   - Protected kinds (ingestion, storage-replica) can only be registered or deregistered with
//     an Ed25519 signature from the key authorized for that kind. Storage replicas sign with
//     their own BFT key and may only write their own entry.
//   - Concealed kinds (ingestion) are only revealed to lookups signed with the sensors' HMAC
//     key, so the registry cannot be used to skip reconnaissance of the moving gateway.
package registry

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"simple_soa/internal/function"
	"simple_soa/internal/models"
	"strings"
	"sync"
	"time"
)

// Default protected and concealed kinds.
var (
	DefaultProtectedKinds = []string{"ingestion", "storage-replica"}
	DefaultConcealedKinds = []string{"ingestion"}
)

// Config configures the registry. With Hardened false the registry behaves exactly as in
// Project 1 (only DELETE is protected, by AdminToken).
type Config struct {
	AdminToken string // optional token protecting DELETE of unprotected entries

	Hardened bool
	// WriterKeys holds, per protected kind, the public keys allowed to write entries of that
	// kind, by key ID. A protected kind without keys cannot be written at all (fail closed).
	WriterKeys map[string]map[string]ed25519.PublicKey
	// BoundKinds are protected kinds whose entries may only be written by the key whose ID
	// equals the entry ID (a storage replica may only register itself).
	BoundKinds     []string
	ProtectedKinds []string
	ConcealedKinds []string
	// DiscoveryKey is the HMAC key that signs lookups of concealed kinds. Empty means concealed
	// kinds are never revealed.
	DiscoveryKey []byte
	MaxDrift     time.Duration
}

// Registry is the in-memory service catalog.
type Registry struct {
	cfg Config

	mu       sync.RWMutex
	services map[string]models.Service

	replayMu sync.Mutex
	seenSigs map[string]time.Time
}

// New creates a registry.
func New(cfg Config) *Registry {
	if cfg.MaxDrift <= 0 {
		cfg.MaxDrift = function.RegistrySignatureDrift
	}
	if cfg.Hardened {
		if cfg.ProtectedKinds == nil {
			cfg.ProtectedKinds = DefaultProtectedKinds
		}
		if cfg.ConcealedKinds == nil {
			cfg.ConcealedKinds = DefaultConcealedKinds
		}
		if cfg.BoundKinds == nil {
			cfg.BoundKinds = []string{"storage-replica"}
		}
	}
	return &Registry{
		cfg:      cfg,
		services: make(map[string]models.Service),
		seenSigs: make(map[string]time.Time),
	}
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

func canonicalKind(list []string, s string) string {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return v
		}
	}
	return s
}

// IsProtected reports whether entries of kind need signed writes.
func (g *Registry) IsProtected(kind string) bool {
	return g.cfg.Hardened && containsFold(g.cfg.ProtectedKinds, kind)
}

// IsConcealed reports whether entries of kind are hidden from unsigned lookups.
func (g *Registry) IsConcealed(kind string) bool {
	return g.cfg.Hardened && containsFold(g.cfg.ConcealedKinds, kind)
}

// Snapshot returns a copy of the catalog (used by tests and benchmarks).
func (g *Registry) Snapshot() map[string]models.Service {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make(map[string]models.Service, len(g.services))
	for k, v := range g.services {
		out[k] = v
	}
	return out
}

// securityEvent logs a structured REGISTRY_EVENT line for Wazuh and keeps the Project 1
// "[Security Alert]" prefix used by existing log searches.
func securityEvent(eventType string, r *http.Request, format string, args ...any) {
	args = append([]any{eventType, function.ExtractClientIP(r)}, args...)
	log.Printf("[Security Alert] REGISTRY_EVENT type=%s src=%s "+format+"\n", args...)
}

// verifyWrite checks the Ed25519 signature of a write to an entry of the given kind and ID.
func (g *Registry) verifyWrite(r *http.Request, body []byte, kind, id string) (string, bool, string) {
	kind = canonicalKind(g.cfg.ProtectedKinds, kind)
	keys := g.cfg.WriterKeys[kind]
	bound := containsFold(g.cfg.BoundKinds, kind)
	lookup := func(keyID string) (ed25519.PublicKey, bool) {
		if bound && keyID != id {
			return nil, false
		}
		k, ok := keys[keyID]
		return k, ok
	}
	now := time.Now()
	keyID, sig, err := function.VerifyRegistryWrite(r, body, lookup, now, g.cfg.MaxDrift)
	if err != nil {
		return keyID, false, err.Error()
	}
	// Replay protection: a signature is accepted once within the drift window.
	g.replayMu.Lock()
	defer g.replayMu.Unlock()
	for s, exp := range g.seenSigs {
		if now.After(exp) {
			delete(g.seenSigs, s)
		}
	}
	if _, seen := g.seenSigs[sig]; seen {
		return keyID, false, "replayed signature"
	}
	g.seenSigs[sig] = now.Add(2 * g.cfg.MaxDrift)
	return keyID, true, ""
}

// discoverySigned reports whether a lookup is signed with the discovery key.
func (g *Registry) discoverySigned(r *http.Request) bool {
	if len(g.cfg.DiscoveryKey) == 0 || r.Header.Get(function.HeaderSignature) == "" {
		return false
	}
	ok, _ := function.VerifyDiscoveryRequest(r, g.cfg.DiscoveryKey, g.cfg.MaxDrift)
	return ok
}

// Handler returns the registry HTTP API.
func (g *Registry) Handler() http.Handler {
	mux := http.NewServeMux()

	// GET /health
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		g.mu.RLock()
		count := len(g.services)
		regions := make(map[string]int)
		zones := make(map[string]int)
		for _, s := range g.services {
			if s.Location.Region != "" {
				regions[s.Location.Region]++
			}
			if s.Location.Zone != "" {
				zones[s.Location.Zone]++
			}
		}
		g.mu.RUnlock()

		function.RespondJSON(w, http.StatusOK, map[string]any{
			"status":              "UP",
			"service":             "registry",
			"registered_services": count,
			"regions":             regions,
			"zones":               zones,
			"hardened":            g.cfg.Hardened,
		})
	})

	// POST /register
	mux.HandleFunc("POST /register", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		var req models.Service
		if err != nil || json.Unmarshal(body, &req) != nil || req.ID == "" || req.URL == "" || req.Kind == "" {
			function.RespondJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing id, kind, or url"})
			return
		}

		g.mu.RLock()
		existing, exists := g.services[req.ID]
		g.mu.RUnlock()

		if g.IsProtected(req.Kind) {
			if exists && !strings.EqualFold(existing.Kind, req.Kind) {
				securityEvent("rogue_register", r, "kind=%s id=%s reason=%q", req.Kind, req.ID, "id already used by a different kind")
				function.RespondJSON(w, http.StatusConflict, map[string]string{"error": "Service ID already registered with a different kind"})
				return
			}
			keyID, ok, reason := g.verifyWrite(r, body, req.Kind, req.ID)
			if !ok {
				securityEvent("rogue_register", r, "kind=%s id=%s url=%s key=%q reason=%q", req.Kind, req.ID, req.URL, keyID, reason)
				function.RespondJSON(w, http.StatusForbidden, map[string]string{"error": "Unauthorized: a valid signature from the key authorized for kind '" + req.Kind + "' is required"})
				return
			}
			req.Kind = canonicalKind(g.cfg.ProtectedKinds, req.Kind)
			log.Printf("[Registry] REGISTRY_EVENT type=signed_register kind=%s id=%s url=%s key=%s\n", req.Kind, req.ID, req.URL, keyID)
		} else if exists && g.IsProtected(existing.Kind) {
			securityEvent("rogue_register", r, "kind=%s id=%s reason=%q", req.Kind, req.ID, "unsigned overwrite of a protected entry")
			function.RespondJSON(w, http.StatusForbidden, map[string]string{"error": "Unauthorized: service ID belongs to a protected entry"})
			return
		}

		if req.Timestamp.IsZero() {
			req.Timestamp = time.Now().UTC()
		}

		// Ensure location defaults if missing
		if req.Location.Region == "" || req.Location.Zone == "" {
			defaultLoc := function.BuildDefaultLocation(req.Kind)
			if req.Location.Region == "" {
				req.Location.Region = defaultLoc.Region
			}
			if req.Location.Zone == "" {
				req.Location.Zone = defaultLoc.Zone
			}
			if req.Location.PhysicalHost == "" {
				req.Location.PhysicalHost = defaultLoc.PhysicalHost
			}
			if req.Location.LogicalEnv == "" {
				req.Location.LogicalEnv = defaultLoc.LogicalEnv
			}
		}

		// Build canonical hierarchical FQSN if not specified
		if req.Name == "" {
			req.Name = req.BuildFQSN()
		}

		g.mu.Lock()
		g.services[req.ID] = req
		g.mu.Unlock()

		log.Printf("[Registry] Registered service '%s' (FQSN: %s) at %s [Region: %s, Zone: %s, Host: %s, Env: %s]\n",
			req.ID, req.Name, req.URL, req.Location.Region, req.Location.Zone, req.Location.PhysicalHost, req.Location.LogicalEnv)

		function.RespondJSON(w, http.StatusOK, map[string]any{
			"message":  req.ID + " registered",
			"id":       req.ID,
			"fqsn":     req.Name,
			"location": req.Location,
		})
	})

	// DELETE /register/{id}
	mux.HandleFunc("DELETE /register/{id}", func(w http.ResponseWriter, r *http.Request) {
		target := r.PathValue("id")
		body, _ := io.ReadAll(r.Body)

		// Allow deletion by ID or FQSN
		g.mu.RLock()
		var foundKey string
		var found models.Service
		if s, exists := g.services[target]; exists {
			foundKey, found = target, s
		} else {
			for k, v := range g.services {
				if v.Name == target {
					foundKey, found = k, v
					break
				}
			}
		}
		g.mu.RUnlock()

		if foundKey != "" && g.IsProtected(found.Kind) {
			// Protected entries can only be removed by their authorized key; the admin token is not enough.
			keyID, ok, reason := g.verifyWrite(r, body, found.Kind, found.ID)
			if !ok {
				securityEvent("rogue_deregister", r, "kind=%s id=%s key=%q reason=%q", found.Kind, found.ID, keyID, reason)
				function.RespondJSON(w, http.StatusForbidden, map[string]string{"error": "Unauthorized: a valid signature from the key authorized for kind '" + found.Kind + "' is required"})
				return
			}
			log.Printf("[Registry] REGISTRY_EVENT type=signed_deregister kind=%s id=%s key=%s\n", found.Kind, found.ID, keyID)
		} else if g.cfg.AdminToken != "" {
			// Defense mechanism: if ADMIN_TOKEN is set, enforce token authentication
			reqToken := r.Header.Get("X-Admin-Token")
			if reqToken == "" {
				authHeader := r.Header.Get("Authorization")
				reqToken = strings.TrimPrefix(authHeader, "Bearer ")
			}
			if reqToken != g.cfg.AdminToken {
				log.Printf("[Security Alert] Unauthorized unregister attempt on '%s' from %s\n", target, r.RemoteAddr)
				function.RespondJSON(w, http.StatusForbidden, map[string]string{"error": "Unauthorized: admin token required to unregister"})
				return
			}
		}

		if foundKey == "" {
			function.RespondJSON(w, http.StatusNotFound, map[string]string{"error": "Not found"})
			return
		}

		g.mu.Lock()
		deleted, stillThere := g.services[foundKey]
		if stillThere {
			delete(g.services, foundKey)
		}
		g.mu.Unlock()
		if !stillThere {
			function.RespondJSON(w, http.StatusNotFound, map[string]string{"error": "Not found"})
			return
		}

		log.Printf("[Registry] Unregistered service '%s' (FQSN: %s)\n", deleted.ID, deleted.Name)
		function.RespondJSON(w, http.StatusOK, map[string]string{
			"message": foundKey + " unregistered",
			"fqsn":    deleted.Name,
		})
	})

	// GET /services/locate/{query}
	// Rapid Incident Localization endpoint (FCAPS & Project Guideline Mandate):
	// Instantly resolves an incident source (by ID, FQSN, or endpoint URL) to its exact physical machine,
	// logical container, zone, region, and remediation target. Concealed entries are only
	// resolved for signed lookups.
	mux.HandleFunc("GET /services/locate/{query}", func(w http.ResponseWriter, r *http.Request) {
		query := r.PathValue("query")
		if query == "" {
			function.RespondJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing query parameter"})
			return
		}
		signed := g.discoverySigned(r)

		g.mu.RLock()
		defer g.mu.RUnlock()

		hidden := false
		visible := func(s models.Service) bool {
			if g.IsConcealed(s.Kind) && !signed {
				hidden = true
				return false
			}
			return true
		}

		// 1. Direct match by ID
		if s, ok := g.services[query]; ok && visible(s) {
			function.RespondJSON(w, http.StatusOK, map[string]any{
				"status":   "FOUND",
				"query":    query,
				"incident": s.LocateIncidentDetails(),
			})
			return
		}

		// 2. Match by Kind, FQSN (exact or substring), or URL
		for _, s := range g.services {
			if strings.EqualFold(s.Kind, query) || strings.EqualFold(s.Name, query) || strings.Contains(strings.ToLower(s.Name), strings.ToLower(query)) || strings.Contains(s.URL, query) {
				if !visible(s) {
					continue
				}
				function.RespondJSON(w, http.StatusOK, map[string]any{
					"status":   "FOUND",
					"query":    query,
					"incident": s.LocateIncidentDetails(),
				})
				return
			}
		}

		if hidden {
			securityEvent("unsigned_discovery", r, "path=%q", r.URL.RequestURI())
			function.RespondJSON(w, http.StatusForbidden, map[string]any{
				"status": "FORBIDDEN",
				"query":  query,
				"error":  "Locating a protected service requires a signed lookup",
			})
			return
		}

		function.RespondJSON(w, http.StatusNotFound, map[string]any{
			"status": "NOT_FOUND",
			"query":  query,
			"error":  "Service or incident source not found in registry",
		})
	})

	// GET /services/{kind}
	// Supports location query parameters: ?region=...&zone=...&physical_host=...&logical_env=...
	mux.HandleFunc("GET /services/{kind}", func(w http.ResponseWriter, r *http.Request) {
		kind := r.PathValue("kind")
		if g.IsConcealed(kind) && !g.discoverySigned(r) {
			securityEvent("unsigned_discovery", r, "path=%q", r.URL.RequestURI())
			function.RespondJSON(w, http.StatusForbidden, map[string]string{"error": "Discovery of kind '" + kind + "' requires a signed lookup"})
			return
		}
		q := r.URL.Query()
		region := q.Get("region")
		zone := q.Get("zone")
		phys := q.Get("physical_host")
		logic := q.Get("logical_env")

		g.mu.RLock()
		defer g.mu.RUnlock()
		var servicesToReturn []models.Service
		for _, serv := range g.services {
			if serv.MatchesFilter(region, zone, phys, logic, kind) {
				servicesToReturn = append(servicesToReturn, serv)
			}
		}

		function.RespondJSON(w, http.StatusOK, servicesToReturn)
	})

	// GET /services
	// Supports filtering by query parameters: ?region=...&zone=...&physical_host=...&logical_env=...&kind=...&prefix=...
	// Concealed kinds are left out of unsigned responses.
	mux.HandleFunc("GET /services", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		region := q.Get("region")
		zone := q.Get("zone")
		phys := q.Get("physical_host")
		logic := q.Get("logical_env")
		kind := q.Get("kind")
		prefix := q.Get("prefix")
		signed := g.discoverySigned(r)

		g.mu.RLock()
		defer g.mu.RUnlock()

		filteredMap := make(map[string]models.Service)
		for id, s := range g.services {
			if g.IsConcealed(s.Kind) && !signed {
				continue
			}
			if !s.MatchesFilter(region, zone, phys, logic, kind) {
				continue
			}
			if prefix != "" && !strings.HasPrefix(s.Name, prefix) {
				continue
			}
			filteredMap[id] = s
		}

		function.RespondJSON(w, http.StatusOK, filteredMap)
	})

	return mux
}
