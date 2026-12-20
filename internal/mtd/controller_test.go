package mtd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"simple_soa/internal/function"
	"simple_soa/internal/models"
	"simple_soa/internal/registry"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const testToken = "test-trigger-token"

var testDiscoveryKey = []byte("sensor-shared-key")

// fakeBackend runs a minimal ingestion gateway in-process for every instance: /health answers
// with the instance's service ID and the build variant of its member ("build-<member>"), and
// /ingest counts accepted readings.
type fakeBackend struct {
	pool     []string
	failNext atomic.Int32 // number of upcoming Start calls that produce an unhealthy instance

	mu       sync.Mutex
	servers  map[string]*http.Server
	stopped  []string
	accepted atomic.Int64

	decoyLog      lockedBuffer
	decoysStarted int
	decoysRunning int
}

func newFakeBackend(pool ...string) *fakeBackend {
	return &fakeBackend{pool: pool, servers: make(map[string]*http.Server)}
}

func (b *fakeBackend) Name() string      { return "fake" }
func (b *fakeBackend) Members() []string { return b.pool }

func (b *fakeBackend) Start(member string, _ int, serviceID string) (*Instance, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	healthy := true
	if b.failNext.Load() > 0 {
		b.failNext.Add(-1)
		healthy = false
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		if !healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		function.RespondJSON(w, http.StatusOK, map[string]string{"status": "UP", "service": "ingestion", "service_id": serviceID, "build_variant": "build-" + member})
	})
	mux.HandleFunc("POST /ingest", func(w http.ResponseWriter, r *http.Request) {
		b.accepted.Add(1)
		function.RespondJSON(w, http.StatusOK, map[string]string{"status": "stored"})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(l)
	port := l.Addr().(*net.TCPAddr).Port
	b.mu.Lock()
	b.servers[serviceID] = srv
	b.mu.Unlock()
	return &Instance{
		ServiceID:  serviceID,
		Member:     member,
		Host:       "127.0.0.1",
		Port:       port,
		URL:        fmt.Sprintf("http://127.0.0.1:%d", port),
		LogicalEnv: "test:" + member,
		StartedAt:  time.Now(),
	}, nil
}

func (b *fakeBackend) Stop(inst *Instance, drain time.Duration) error {
	b.mu.Lock()
	srv := b.servers[inst.ServiceID]
	delete(b.servers, inst.ServiceID)
	b.stopped = append(b.stopped, inst.ServiceID)
	b.mu.Unlock()
	if srv != nil {
		ctx, cancel := contextWithTimeout(drain)
		defer cancel()
		srv.Shutdown(ctx)
	}
	return nil
}

// StartDecoy implements DecoyBackend with a real decoy server on the port the instance left.
func (b *fakeBackend) StartDecoy(inst *Instance, retiredAt time.Time, ttl time.Duration) (*Decoy, error) {
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", inst.Port))
	if err != nil {
		return nil, err
	}
	ds := NewDecoyServer(DecoyConfig{Endpoint: inst.URL, Member: inst.Member, ServiceID: inst.ServiceID, RetiredAt: retiredAt, Log: &b.decoyLog})
	srv := &http.Server{Handler: ds, ConnState: ds.ConnState}
	go srv.Serve(l)
	b.mu.Lock()
	b.decoysStarted++
	b.decoysRunning++
	b.mu.Unlock()
	now := time.Now()
	return &Decoy{ServiceID: inst.ServiceID, Member: inst.Member, Host: inst.Host, Port: inst.Port, URL: inst.URL,
		StartedAt: now, Expires: now.Add(ttl), handle: srv}, nil
}

// StopDecoy implements DecoyBackend.
func (b *fakeBackend) StopDecoy(d *Decoy) {
	if srv, ok := d.handle.(*http.Server); ok {
		srv.Close()
		b.mu.Lock()
		b.decoysRunning--
		b.mu.Unlock()
	}
}

func (b *fakeBackend) decoyCounts() (started, running int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.decoysStarted, b.decoysRunning
}

func (b *fakeBackend) running() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.servers)
}

type testEnv struct {
	ctrl     *Controller
	backend  *fakeBackend
	registry *httptest.Server
	api      *httptest.Server
}

// newTestEnv wires a controller to a hardened registry that trusts only the controller key.
func newTestEnv(t *testing.T, mutate func(*Config)) *testEnv {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	reg := registry.New(registry.Config{
		Hardened:     true,
		WriterKeys:   map[string]map[string]ed25519.PublicKey{"ingestion": {"mtd-controller": pub}},
		DiscoveryKey: testDiscoveryKey,
	})
	regServer := httptest.NewServer(reg.Handler())
	t.Cleanup(regServer.Close)

	backend := newFakeBackend("p1", "p2", "p3")
	cfg := Config{
		Backend:       backend,
		Registry:      &function.RegistryWriter{RegistryURL: regServer.URL, KeyID: "mtd-controller", PrivateKey: priv},
		Location:      models.ServiceLocation{Region: "pt-aveiro", Zone: "lab-ssle", PhysicalHost: "test-host"},
		Overlap:       300 * time.Millisecond,
		Drain:         100 * time.Millisecond,
		Cooldown:      time.Second,
		HealthTimeout: time.Second,
		Token:         testToken,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	ctrl := New(cfg)
	api := httptest.NewServer(ctrl.Handler())
	t.Cleanup(api.Close)
	if err := ctrl.Start(); err != nil {
		t.Fatalf("Controller failed to start: %v", err)
	}
	t.Cleanup(ctrl.Stop)
	return &testEnv{ctrl: ctrl, backend: backend, registry: regServer, api: api}
}

func (e *testEnv) registeredIngestion(t *testing.T) []models.Service {
	t.Helper()
	services, err := function.DiscoverServicesSigned(nil, e.registry.URL, "ingestion", testDiscoveryKey)
	if err != nil {
		t.Fatalf("Signed discovery failed: %v", err)
	}
	return services
}

func (e *testEnv) post(t *testing.T, path, token string, body any) (int, map[string]any) {
	t.Helper()
	data, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, e.api.URL+path, bytes.NewReader(data))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func waitFor(t *testing.T, what string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("Timed out waiting for %s", what)
}

func reachable(url string) bool {
	c := &http.Client{Timeout: 300 * time.Millisecond}
	resp, err := c.Get(url + "/health")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

func TestControllerStartRegistersFirstEndpoint(t *testing.T) {
	env := newTestEnv(t, nil)
	active := env.ctrl.Active()
	if active == nil {
		t.Fatalf("Expected an active endpoint after Start")
	}
	services := env.registeredIngestion(t)
	if len(services) != 1 || services[0].URL != active.URL || services[0].ID != active.ServiceID {
		t.Fatalf("Expected the registry to hold exactly the active endpoint %s, got %+v", active.URL, services)
	}
	if !strings.Contains(services[0].Name, "test:"+active.Member) || !strings.HasSuffix(services[0].Name, ".ingestion") {
		t.Errorf("Expected an FQSN naming the pool member, got %q", services[0].Name)
	}
	if h := env.ctrl.History(); len(h) != 1 || h[0].Trigger != TriggerInitial {
		t.Errorf("Expected one initial rotation in the history, got %+v", h)
	}
}

func TestRotationMovesRegistryEntryAndClosesOldEndpoint(t *testing.T) {
	env := newTestEnv(t, nil)
	old := env.ctrl.Active()

	rot, err := env.ctrl.Rotate(TriggerManual, "test")
	if err != nil {
		t.Fatalf("Rotation failed: %v", err)
	}
	if rot.Old == nil || rot.Old.URL != old.URL || rot.New.URL == old.URL {
		t.Fatalf("Unexpected rotation record: %+v", rot)
	}
	if rot.New.Member == old.Member {
		t.Errorf("Expected the new endpoint on a different pool member, both on %s", old.Member)
	}

	// The registry switched immediately
	services := env.registeredIngestion(t)
	if len(services) != 1 || services[0].URL != rot.New.URL {
		t.Fatalf("Expected only the new endpoint in the registry, got %+v", services)
	}
	// The old endpoint keeps serving during the overlap window...
	if !reachable(old.URL) {
		t.Errorf("Expected the old endpoint to keep serving during the overlap window")
	}
	// ...and is closed after overlap + drain
	waitFor(t, "the old endpoint to close", 2*time.Second, func() bool { return !reachable(old.URL) })
	if !reachable(rot.New.URL) {
		t.Errorf("Expected the new endpoint to be serving")
	}
	if env.backend.running() != 1 {
		t.Errorf("Expected exactly one running instance after the overlap, got %d", env.backend.running())
	}
}

func TestRotationKeepsLegitimateTrafficFlowing(t *testing.T) {
	env := newTestEnv(t, nil)

	// A sensor-like client: cached signed discovery (TTL below the overlap), re-resolve and
	// retry once on a connection error.
	resolver := function.NewIngestResolver(env.registry.URL, testDiscoveryKey, 150*time.Millisecond, "")
	client := &http.Client{Timeout: time.Second}
	send := func(url string) bool {
		resp, err := client.Post(url+"/ingest", "application/json", strings.NewReader(`{"device_id":"s1","temperature":21.5}`))
		if err != nil {
			return false
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}

	var sent, lost int
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			sent++
			url, err := resolver.URL()
			ok := err == nil && send(url)
			if !ok {
				resolver.Invalidate()
				if url, err = resolver.URL(); err == nil {
					ok = send(url)
				}
			}
			if !ok {
				lost++
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	for i := 0; i < 4; i++ {
		time.Sleep(250 * time.Millisecond)
		if _, err := env.ctrl.Rotate(TriggerManual, fmt.Sprintf("rotation %d", i)); err != nil {
			t.Fatalf("Rotation %d failed: %v", i, err)
		}
	}
	time.Sleep(600 * time.Millisecond) // let the last old endpoint close
	close(stop)
	<-done

	if sent < 50 {
		t.Fatalf("Client sent too few readings to be meaningful: %d", sent)
	}
	if lost != 0 {
		t.Errorf("Expected no lost readings across 4 rotations, lost %d of %d", lost, sent)
	}
	if got := env.backend.accepted.Load(); got != int64(sent) {
		t.Errorf("Expected every reading to be accepted by some instance, accepted %d of %d", got, sent)
	}
}

func TestReactiveTriggersCooldownAndCoalescing(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.Cooldown = 500 * time.Millisecond })

	// Right after the initial rotation the cooldown applies
	if action := env.ctrl.ReactiveTrigger(TriggerPrometheus, "flood"); action != ActionSuppressed {
		t.Errorf("Expected a trigger within the cooldown to be suppressed, got %s", action)
	}
	time.Sleep(550 * time.Millisecond)
	before := len(env.ctrl.History())
	if action := env.ctrl.ReactiveTrigger(TriggerPrometheus, "flood"); action != ActionRotating {
		t.Fatalf("Expected a trigger after the cooldown to rotate, got %s", action)
	}
	// A burst of triggers during the rotation or the next cooldown is coalesced
	for i := 0; i < 5; i++ {
		if action := env.ctrl.ReactiveTrigger(TriggerWazuh, "burst"); action != ActionSuppressed {
			t.Errorf("Expected burst trigger %d to be suppressed, got %s", i, action)
		}
	}
	waitFor(t, "the reactive rotation", 2*time.Second, func() bool { return len(env.ctrl.History()) == before+1 })
	time.Sleep(100 * time.Millisecond)
	if got := len(env.ctrl.History()); got != before+1 {
		t.Errorf("Expected exactly one reactive rotation for the burst, got %d", got-before)
	}
	metrics := env.ctrl.metricsText()
	if !strings.Contains(metrics, `mtd_rotations_total{trigger="prometheus"} 1`) {
		t.Errorf("Expected one prometheus-triggered rotation in the metrics:\n%s", metrics)
	}
	if !strings.Contains(metrics, `mtd_triggers_suppressed_total{reason="cooldown"}`) {
		t.Errorf("Expected suppressed triggers in the metrics:\n%s", metrics)
	}
}

func TestTriggerEndpointsRequireTokenAndFilterAlerts(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.Cooldown = 0 })
	active := env.ctrl.Active()
	activeHostPort := strings.TrimPrefix(active.URL, "http://")

	// Token required on every control endpoint
	for _, path := range []string{"/rotate", "/trigger/alertmanager", "/trigger/wazuh"} {
		if code, _ := env.post(t, path, "", map[string]any{}); code != http.StatusUnauthorized {
			t.Errorf("Expected 401 without a token on %s, got %d", path, code)
		}
		if code, _ := env.post(t, path, "wrong-token", map[string]any{}); code != http.StatusUnauthorized {
			t.Errorf("Expected 401 with a wrong token on %s, got %d", path, code)
		}
	}
	for _, path := range []string{"/status", "/sd"} {
		resp, _ := http.Get(env.api.URL + path)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("Expected 401 without a token on GET %s, got %d", path, resp.StatusCode)
		}
		resp.Body.Close()
	}

	alert := func(instance, service, status string) map[string]any {
		return map[string]any{"status": status, "alerts": []map[string]any{{
			"status": status,
			"labels": map[string]string{"alertname": "IngestionRequestFlood", "service": service, "instance": instance},
		}}}
	}
	// Alerts that must not rotate: other service, resolved, and a retired (stale) endpoint
	if _, out := env.post(t, "/trigger/alertmanager", testToken, alert(activeHostPort, "analytics", "firing")); out["action"] != ActionIgnored {
		t.Errorf("Expected an alert on another service to be ignored, got %v", out)
	}
	if _, out := env.post(t, "/trigger/alertmanager", testToken, alert(activeHostPort, "ingestion", "resolved")); out["action"] != ActionIgnored {
		t.Errorf("Expected a resolved alert to be ignored, got %v", out)
	}
	if _, out := env.post(t, "/trigger/alertmanager", testToken, alert("127.0.0.1:1", "ingestion", "firing")); out["action"] != ActionIgnored {
		t.Errorf("Expected an alert on a stale endpoint to be ignored, got %v", out)
	}
	// Alert on the active endpoint: rotation
	code, out := env.post(t, "/trigger/alertmanager", testToken, alert(activeHostPort, "ingestion", "firing"))
	if code != http.StatusAccepted || out["action"] != ActionRotating {
		t.Fatalf("Expected an alert on the active endpoint to rotate, got %d %v", code, out)
	}
	waitFor(t, "the alert-triggered rotation", 2*time.Second, func() bool { return env.ctrl.Active().URL != active.URL })

	// Wazuh: rule filter, pool agent filter, active member filter
	active = env.ctrl.Active()
	var other string
	for _, m := range env.backend.pool {
		if m != active.Member {
			other = m
		}
	}
	cases := []struct {
		name string
		body map[string]any
		want string
	}{
		{"rule not enabled", map[string]any{"rule_id": "100105", "agent_name": active.Member}, ActionIgnored},
		{"agent outside the pool", map[string]any{"rule_id": "100100", "agent_name": "ssle-registry"}, ActionIgnored},
		{"retired pool member", map[string]any{"rule_id": "100100", "agent_name": other}, ActionIgnored},
		{"active pool member", map[string]any{"rule_id": 100102, "agent_name": active.Member, "srcip": "10.0.0.66"}, ActionRotating},
	}
	for _, tc := range cases {
		if _, out := env.post(t, "/trigger/wazuh", testToken, tc.body); out["action"] != tc.want {
			t.Errorf("Wazuh %s: expected %s, got %v", tc.name, tc.want, out)
		}
	}
	waitFor(t, "the Wazuh-triggered rotation", 2*time.Second, func() bool { return env.ctrl.Active().ServiceID != active.ServiceID })
}

func TestManualRotateAndServiceDiscoveryEndpoints(t *testing.T) {
	env := newTestEnv(t, nil)
	code, out := env.post(t, "/rotate", testToken, map[string]string{"reason": "demo"})
	if code != http.StatusOK || out["action"] != "rotated" {
		t.Fatalf("Expected a synchronous manual rotation, got %d %v", code, out)
	}

	req, _ := http.NewRequest(http.MethodGet, env.api.URL+"/sd", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var groups []struct {
		Targets []string          `json:"targets"`
		Labels  map[string]string `json:"labels"`
	}
	json.NewDecoder(resp.Body).Decode(&groups)
	resp.Body.Close()
	roles := map[string]string{}
	for _, g := range groups {
		if len(g.Targets) != 1 || g.Labels["service"] != "ingestion" {
			t.Errorf("Malformed http_sd target group: %+v", g)
		}
		roles[g.Labels["mtd_role"]] = g.Targets[0]
	}
	active := env.ctrl.Active()
	if roles["active"] != strings.TrimPrefix(active.URL, "http://") || roles["draining"] == "" {
		t.Errorf("Expected the active and the draining instance in http_sd, got %v", roles)
	}
}

func TestFailedHealthCheckKeepsOldEndpointAndRetries(t *testing.T) {
	env := newTestEnv(t, nil)
	old := env.ctrl.Active()

	env.backend.failNext.Store(1) // the next instance never reports UP
	rot, err := env.ctrl.Rotate(TriggerManual, "with one bad target")
	if err != nil {
		t.Fatalf("Expected the rotation to succeed on another target, got %v", err)
	}
	if rot.Attempts != 2 {
		t.Errorf("Expected 2 attempts, got %d", rot.Attempts)
	}
	if !strings.Contains(env.ctrl.metricsText(), "mtd_rotation_failures_total 1") {
		t.Errorf("Expected one failed attempt in the metrics")
	}

	env.backend.failNext.Store(10) // every attempt fails
	if _, err := env.ctrl.Rotate(TriggerManual, "all targets bad"); err == nil {
		t.Fatalf("Expected the rotation to fail when every target is unhealthy")
	}
	if env.ctrl.Active().URL != rot.New.URL {
		t.Errorf("A failed rotation must keep the current endpoint")
	}
	if services := env.registeredIngestion(t); len(services) != 1 || services[0].URL != rot.New.URL {
		t.Errorf("A failed rotation must not touch the registry, got %+v", services)
	}
	_ = old
}

func TestProactiveRotationTimer(t *testing.T) {
	env := newTestEnv(t, func(c *Config) {
		c.Interval = 1200 * time.Millisecond
		c.Jitter = 200 * time.Millisecond
	})
	waitFor(t, "two proactive rotations", 4*time.Second, func() bool {
		n := 0
		for _, r := range env.ctrl.History() {
			if r.Trigger == TriggerProactive {
				n++
			}
		}
		return n >= 2
	})
	h := env.ctrl.History()
	for i := 1; i < len(h); i++ {
		gap := h[i].At.Sub(h[i-1].At)
		if gap < 900*time.Millisecond {
			t.Errorf("Proactive rotations closer than T - J: %v", gap)
		}
	}
}

// lockedBuffer is a goroutine-safe event sink.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestEventLogAndMonitoringMetrics verifies the inputs of the Wazuh MTD rules and of the
// MTDEndpointNotRotated alert: event lines start with the event name and a UTC timestamp,
// and the metrics expose both T and J.
func TestEventLogAndMonitoringMetrics(t *testing.T) {
	events := &lockedBuffer{}
	env := newTestEnv(t, func(c *Config) {
		c.EventLog = events
		c.Interval = 60 * time.Second
		c.Jitter = 20 * time.Second
	})
	if _, err := env.ctrl.Rotate(TriggerManual, "event log test"); err != nil {
		t.Fatalf("Rotation failed: %v", err)
	}
	waitFor(t, "the old endpoint to be retired", 2*time.Second, func() bool {
		return strings.Contains(events.String(), "MTD_RETIRED ")
	})

	text := events.String()
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`(?m)^MTD_ROTATION ts=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ seq=1 trigger=initial `),
		regexp.MustCompile(`(?m)^MTD_ROTATION ts=\S+Z seq=2 trigger=manual reason="event log test" old=http://\S+ old_fqsn=\S+ new=http://\S+ new_fqsn=\S+ duration_ms=\d+ attempts=1 new_image=none new_variant=build-p\d$`),
		regexp.MustCompile(`(?m)^MTD_RETIRED ts=\S+Z service_id=\S+ url=http://\S+ member=p\d alive_secs=`),
	} {
		if !re.MatchString(text) {
			t.Errorf("Event log does not match %s:\n%s", re, text)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if !strings.HasPrefix(line, "MTD_") {
			t.Errorf("Event line does not start with the event name: %q", line)
		}
	}

	metrics := env.ctrl.metricsText()
	for _, want := range []string{"mtd_proactive_interval_seconds 60.000", "mtd_proactive_jitter_seconds 20.000", "# TYPE mtd_proactive_jitter_seconds gauge"} {
		if !strings.Contains(metrics, want) {
			t.Errorf("Metrics missing %q:\n%s", want, metrics)
		}
	}
}

func TestStopDeregistersAndStopsEveryInstance(t *testing.T) {
	env := newTestEnv(t, nil)
	env.ctrl.Rotate(TriggerManual, "make a draining instance")
	env.ctrl.Stop()
	if n := env.backend.running(); n != 0 {
		t.Errorf("Expected no running instance after Stop, got %d", n)
	}
	if services := env.registeredIngestion(t); len(services) != 0 {
		t.Errorf("Expected the registry entry to be removed on Stop, got %+v", services)
	}
	if _, err := env.ctrl.Rotate(TriggerManual, "after stop"); err == nil {
		t.Errorf("Expected rotations to be refused after Stop")
	}
}

func TestIncusBackendCommands(t *testing.T) {
	var calls []string
	b := &IncusBackend{
		Pool: []string{"ssle-ingestion-p1", "ssle-ingestion-p2"},
		Run: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if len(args) > 0 && args[0] == "list" {
				return []byte("10.180.39.12 (eth0)\n"), nil
			}
			return nil, nil
		},
	}
	inst, err := b.Start("ssle-ingestion-p2", 31337, "ingestion-abc")
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if inst.URL != "http://10.180.39.12:31337" || inst.LogicalEnv != "incus:ssle-ingestion-p2" {
		t.Errorf("Unexpected instance: %+v", inst)
	}
	start := calls[1]
	for _, want := range []string{
		"incus exec ssle-ingestion-p2 -- systemd-run",
		"--unit=ssle-ingestion-mtd-31337",
		"--property=EnvironmentFile=/etc/ssle/ingestion.env",
		"--setenv=PORT=31337",
		"--setenv=SERVICE_URL=http://10.180.39.12:31337",
		"--setenv=SERVICE_ID=ingestion-abc",
		"--setenv=MTD_MANAGED=true",
		"--setenv=LOGICAL_ENV=incus:ssle-ingestion-p2",
		"/usr/local/bin/ingestion",
	} {
		if !strings.Contains(start, want) {
			t.Errorf("systemd-run command missing %q: %s", want, start)
		}
	}
	b.Stop(inst, 5*time.Second)
	if last := calls[len(calls)-1]; !strings.Contains(last, "systemctl stop ssle-ingestion-mtd-31337") {
		t.Errorf("Expected the transient unit to be stopped, got %s", last)
	}
}

func TestLoadEnvFile(t *testing.T) {
	path := t.TempDir() + "/ingestion.env"
	content := "# shared settings\nREGISTRY_URL=http://r:5050\n\nRATE_LIMIT_RPS=\"15.0\"\nnot a pair\n"
	if err := writeFile(path, content); err != nil {
		t.Fatal(err)
	}
	env, err := LoadEnvFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(env) != 2 || env[0] != "REGISTRY_URL=http://r:5050" || env[1] != "RATE_LIMIT_RPS=15.0" {
		t.Errorf("Unexpected parsed environment: %v", env)
	}
}

// TestRotationRecordsBuildVariant checks that the controller records the build variant each
// instance reports in /health (build diversification, docs/design_mtd.md section 13).
func TestRotationRecordsBuildVariant(t *testing.T) {
	env := newTestEnv(t, nil)
	for i := 0; i < 3; i++ {
		rot, err := env.ctrl.Rotate(TriggerManual, "variant test")
		if err != nil {
			t.Fatalf("Rotation failed: %v", err)
		}
		if rot.New.Variant != "build-"+rot.New.Member {
			t.Errorf("Expected variant build-%s for the new endpoint, got %q", rot.New.Member, rot.New.Variant)
		}
		if rot.Old.Variant == rot.New.Variant {
			t.Errorf("Consecutive endpoints run the same build variant %q", rot.New.Variant)
		}
		if rot.New.Image != "" {
			t.Errorf("Expected no image label without Config.Images, got %q", rot.New.Image)
		}
	}
}

// TestRotationAlternatesBaseImages checks that, with image labels, every rotation moves the
// gateway to a member with another base image, also when the pool has two members of the
// same image.
func TestRotationAlternatesBaseImages(t *testing.T) {
	images := map[string]string{"p1": "ubuntu-22.04", "p2": "debian-12", "p3": "ubuntu-22.04"}
	events := &lockedBuffer{}
	env := newTestEnv(t, func(c *Config) {
		c.Images = images
		c.EventLog = events
		c.Overlap = 50 * time.Millisecond
		c.Rand = mrand.New(mrand.NewSource(7)) // deterministic choice between p1 and p3
	})
	seenUbuntu := map[string]bool{}
	for i := 0; i < 20; i++ {
		rot, err := env.ctrl.Rotate(TriggerManual, "image test")
		if err != nil {
			t.Fatalf("Rotation %d failed: %v", i+1, err)
		}
		if rot.New.Image != images[rot.New.Member] || rot.Old.Image != images[rot.Old.Member] {
			t.Fatalf("Image labels do not match the members: %+v", rot)
		}
		if rot.New.Image == rot.Old.Image {
			t.Errorf("Rotation %d stayed on image %s (%s -> %s)", i+1, rot.New.Image, rot.Old.Member, rot.New.Member)
		}
		if rot.New.Image == "ubuntu-22.04" {
			seenUbuntu[rot.New.Member] = true
		}
	}
	if !seenUbuntu["p1"] || !seenUbuntu["p3"] {
		t.Errorf("Expected both ubuntu members to be used, got %v", seenUbuntu)
	}
	if !regexp.MustCompile(`(?m)^MTD_ROTATION .* new_image=(ubuntu-22\.04|debian-12) new_variant=build-p\d$`).MatchString(events.String()) {
		t.Errorf("Rotation events lack the image and variant fields:\n%s", events.String())
	}

	// The status reports the image labels of the pool and of the active endpoint.
	req, _ := http.NewRequest(http.MethodGet, env.api.URL+"/status", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /status failed: %v", err)
	}
	defer resp.Body.Close()
	var status struct {
		PoolImages map[string]string `json:"pool_images"`
		Active     EndpointInfo      `json:"active"`
	}
	json.NewDecoder(resp.Body).Decode(&status)
	if status.PoolImages["p2"] != "debian-12" || status.Active.Image == "" || status.Active.Variant == "" {
		t.Errorf("Status lacks the image labels or the active variant: %+v", status)
	}
}

// A pool with a single image falls back to the ordinary choice of another member.
func TestRotationWithOneImageStillMovesMember(t *testing.T) {
	env := newTestEnv(t, func(c *Config) {
		c.Images = map[string]string{"p1": "ubuntu-22.04", "p2": "ubuntu-22.04", "p3": "ubuntu-22.04"}
	})
	for i := 0; i < 3; i++ {
		rot, err := env.ctrl.Rotate(TriggerManual, "one image")
		if err != nil {
			t.Fatalf("Rotation failed: %v", err)
		}
		if rot.New.Member == rot.Old.Member {
			t.Errorf("Expected another member, stayed on %s", rot.New.Member)
		}
	}
}

// TestLocalBackendRunsMemberVariant checks that the local backend starts the member's own
// binary from VariantDir, and refuses a member without one.
func TestLocalBackendRunsMemberVariant(t *testing.T) {
	dir := t.TempDir()
	marks := dir + "/started"
	for _, m := range []string{"p1", "p2"} {
		script := "#!/bin/sh\necho " + m + " >> \"$MARK_FILE\"\nexec sleep 30\n"
		if err := os.WriteFile(dir+"/ingestion-"+m, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b := &LocalBackend{Binary: "/nonexistent/ingestion", VariantDir: dir, Pool: []string{"p1", "p2", "p3"}, Env: []string{"MARK_FILE=" + marks}}
	for i, m := range []string{"p2", "p1"} {
		inst, err := b.Start(m, freePort(t), "ingestion-variant-"+m)
		if err != nil {
			t.Fatalf("Start on %s failed: %v", m, err)
		}
		waitFor(t, "the variant of "+m+" to start", 2*time.Second, func() bool {
			data, _ := os.ReadFile(marks)
			return len(strings.Fields(string(data))) == i+1
		})
		b.Stop(inst, 100*time.Millisecond)
	}
	if data, _ := os.ReadFile(marks); strings.Join(strings.Fields(string(data)), ",") != "p2,p1" {
		t.Errorf("Expected the variants of p2 then p1 to run, got %q", data)
	}
	if _, err := b.Start("p3", freePort(t), "ingestion-variant-p3"); err == nil || !strings.Contains(err.Error(), "no ingestion variant for member p3") {
		t.Errorf("Expected a missing variant to be refused, got %v", err)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// TestRetiredEndpointGetsDecoy checks the decoy lifecycle (docs/design_mtd.md section 14): the
// retired endpoint answers 410 Gone and logs hits until the decoy expires, then closes.
func TestRetiredEndpointGetsDecoy(t *testing.T) {
	events := &lockedBuffer{}
	env := newTestEnv(t, func(c *Config) {
		c.EventLog = events
		c.DecoyTTL = 700 * time.Millisecond
	})
	old := env.ctrl.Active()
	if _, err := env.ctrl.Rotate(TriggerManual, "decoy test"); err != nil {
		t.Fatalf("Rotation failed: %v", err)
	}
	waitFor(t, "the decoy on the retired endpoint", 2*time.Second, func() bool {
		return hasEvent(events.String(), "MTD_DECOY_STARTED", " url="+old.URL+" ")
	})
	resp, err := http.Post(old.URL+"/ingest", "application/json", strings.NewReader(`{"device_id":"stale-bot"}`))
	if err != nil {
		t.Fatalf("The decoy does not answer: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusGone {
		t.Errorf("Expected 410 Gone from the decoy, got %d", resp.StatusCode)
	}
	if !strings.Contains(env.backend.decoyLog.String(), "kind=request method=POST path=/ingest src=127.0.0.1 endpoint="+old.URL) ||
		!strings.Contains(env.backend.decoyLog.String(), "device=stale-bot") {
		t.Errorf("The decoy did not log the hit:\n%s", env.backend.decoyLog.String())
	}
	if ds := env.ctrl.Decoys(); len(ds) != 1 || ds[0].URL != old.URL {
		t.Errorf("Expected one decoy on %s, got %+v", old.URL, ds)
	}
	if m := env.ctrl.metricsText(); !strings.Contains(m, "mtd_decoys_active 1") || !strings.Contains(m, "mtd_decoys_started_total 1") {
		t.Errorf("Decoy metrics missing:\n%s", m)
	}

	waitFor(t, "the decoy to expire", 3*time.Second, func() bool {
		return hasEvent(events.String(), "MTD_DECOY_STOPPED", " url="+old.URL+" ")
	})
	if reachable(old.URL) {
		t.Errorf("The retired endpoint must be closed once its decoy expired")
	}
	if !hasEvent(events.String(), "MTD_DECOY_STOPPED", " reason=expired") || len(env.ctrl.Decoys()) != 0 {
		t.Errorf("Expected the decoy to be removed as expired:\n%s", events.String())
	}
	if _, running := env.backend.decoyCounts(); running != 0 {
		t.Errorf("Expected no running decoy, got %d", running)
	}
}

// hasEvent reports whether an event line with the given name contains substr.
func hasEvent(log, name, substr string) bool {
	for _, line := range strings.Split(log, "\n") {
		if strings.HasPrefix(line, name+" ") && strings.Contains(line, substr) {
			return true
		}
	}
	return false
}

// A port held by a decoy is never chosen for a new instance.
func TestPickTargetSkipsDecoyPorts(t *testing.T) {
	c := New(Config{Backend: newFakeBackend("p1", "p2"), PortMin: 30000, PortMax: 30002})
	c.decoys[&Decoy{Port: 30000}] = true
	c.decoys[&Decoy{Port: 30002}] = true
	for i := 0; i < 50; i++ {
		if _, port := c.pickTarget(nil); port != 30001 {
			t.Fatalf("Picked port %d, held by a decoy", port)
		}
	}
}

// Stop removes every decoy and puts none on the endpoints it closes at shutdown.
func TestStopRemovesDecoys(t *testing.T) {
	env := newTestEnv(t, func(c *Config) { c.DecoyTTL = time.Minute })
	env.ctrl.Rotate(TriggerManual, "first")
	waitFor(t, "the first decoy", 2*time.Second, func() bool { return len(env.ctrl.Decoys()) == 1 })
	env.ctrl.Rotate(TriggerManual, "second (leaves a draining instance)")
	env.ctrl.Stop()
	started, running := env.backend.decoyCounts()
	if started != 1 || running != 0 {
		t.Errorf("Expected exactly the first decoy, stopped at shutdown; got %d started, %d running", started, running)
	}
}

func TestLocalBackendStartsDecoyOnRetiredPort(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nenv | grep -E '^(PORT|DECOY_)' | sort > " + dir + "/env\nexec sleep 30\n"
	if err := os.WriteFile(dir+"/mtd_decoy", []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	b := &LocalBackend{DecoyBinary: dir + "/mtd_decoy", DecoyLog: dir + "/decoy.log", DecoyMaxLinesPerSec: 500}
	inst := &Instance{ServiceID: "ingestion-old", Member: "p2", Host: "127.0.0.1", Port: 31337, URL: "http://127.0.0.1:31337"}
	d, err := b.StartDecoy(inst, time.Unix(1797768000, 0), 90*time.Second)
	if err != nil {
		t.Fatalf("StartDecoy failed: %v", err)
	}
	defer b.StopDecoy(d)
	waitFor(t, "the decoy environment", 2*time.Second, func() bool {
		data, _ := os.ReadFile(dir + "/env")
		return strings.Contains(string(data), "PORT=31337")
	})
	data, _ := os.ReadFile(dir + "/env")
	for _, want := range []string{"DECOY_ENDPOINT=http://127.0.0.1:31337", "DECOY_LOG=" + dir + "/decoy.log", "DECOY_MEMBER=p2",
		"DECOY_RETIRED_AT=1797768000.000", "DECOY_SECS=90.0", "DECOY_SERVICE_ID=ingestion-old", "DECOY_MAX_LINES_PER_SEC=500"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("Decoy environment missing %q:\n%s", want, data)
		}
	}
	if d.Port != 31337 || d.Expires.Sub(d.StartedAt) != 90*time.Second {
		t.Errorf("Unexpected decoy record: %+v", d)
	}
}

func TestIncusBackendDecoyCommands(t *testing.T) {
	var calls []string
	b := &IncusBackend{Run: func(name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}}
	inst := &Instance{ServiceID: "ingestion-old", Member: "ssle-ingestion-p3", Port: 41000, URL: "http://10.0.0.7:41000"}
	d, err := b.StartDecoy(inst, time.Unix(1797768000, 0), 300*time.Second)
	if err != nil {
		t.Fatalf("StartDecoy failed: %v", err)
	}
	for _, want := range []string{
		"incus exec ssle-ingestion-p3 -- systemd-run", "--unit=ssle-mtd-decoy-41000", "--property=RuntimeMaxSec=305",
		"--setenv=PORT=41000", "--setenv=DECOY_LOG=/var/log/ssle/mtd_decoy.log", "--setenv=DECOY_ENDPOINT=http://10.0.0.7:41000",
		"/usr/local/bin/mtd_decoy",
	} {
		if !strings.Contains(calls[0], want) {
			t.Errorf("Decoy command missing %q: %s", want, calls[0])
		}
	}
	b.StopDecoy(d)
	if !strings.Contains(calls[1], "systemctl stop ssle-mtd-decoy-41000") {
		t.Errorf("Expected the decoy unit to be stopped, got %s", calls[1])
	}
}
