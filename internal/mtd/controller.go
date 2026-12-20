package mtd

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
	"net/http"
	"simple_soa/internal/function"
	"simple_soa/internal/models"
	"sort"
	"strings"
	"sync"
	"time"
)

// Trigger names used in logs and metrics.
const (
	TriggerInitial    = "initial"
	TriggerProactive  = "proactive"
	TriggerManual     = "manual"
	TriggerPrometheus = "prometheus"
	TriggerWazuh      = "wazuh"
)

// DefaultWazuhRules are the Wazuh rules that trigger a rotation: the rules that also trigger
// the firewall-drop active response (Shellshock, AlienVault IP, HTTP flood, MitM tampering,
// repeated 429, repeated 413).
var DefaultWazuhRules = []string{"100100", "100101", "100102", "100104", "100106", "100108"}

// Config configures a Controller. Zero durations take the defaults of docs/design_mtd.md.
type Config struct {
	Backend  Backend
	Registry *function.RegistryWriter // signs registry writes with the controller's key
	Location models.ServiceLocation   // region, zone and physical host of registered entries

	PortMin, PortMax int           // default 20000-60000
	Interval         time.Duration // proactive period T (0 disables proactive rotations)
	Jitter           time.Duration // J: the next rotation is uniform in [T-J, T+J]
	Overlap          time.Duration // old endpoint keeps serving after the switch (default 10 s)
	Drain            time.Duration // in-flight requests get this long after SIGTERM (default 5 s)
	Cooldown         time.Duration // minimum time between a rotation and a reactive one (default 15 s)
	HealthTimeout    time.Duration // how long a new instance has to report UP (default 10 s)
	MaxAttempts      int           // targets tried per rotation (default 3)

	// Images labels the base image of each pool member (build diversification, docs/design_mtd.md
	// section 13). When set, a rotation moves the gateway to a member with another image
	// whenever the pool has one, so consecutive endpoints also differ in their userland.
	Images map[string]string

	// DecoyTTL keeps a decoy listener (cmd/mtd_decoy) on every retired endpoint for this long,
	// to log who still uses it (docs/design_mtd.md section 14). 0 disables decoys; the backend
	// must implement DecoyBackend.
	DecoyTTL time.Duration

	Token      string   // bearer token for the trigger, rotate, status and sd endpoints
	WazuhRules []string // rule IDs accepted by /trigger/wazuh (default DefaultWazuhRules)

	EventLog   io.Writer // optional extra sink for MTD_ROTATION / MTD_TRIGGER lines
	HTTPClient *http.Client
	Rand       *mrand.Rand
}

// EndpointInfo describes an endpoint in the rotation history and status.
type EndpointInfo struct {
	ServiceID string    `json:"service_id"`
	URL       string    `json:"url"`
	Member    string    `json:"member"`
	FQSN      string    `json:"fqsn"`
	Image     string    `json:"image,omitempty"`   // base image label of the member (Config.Images)
	Variant   string    `json:"variant,omitempty"` // build variant reported by the instance's /health
	StartedAt time.Time `json:"started_at"`
}

// Rotation records one completed rotation.
type Rotation struct {
	Seq        int           `json:"seq"`
	Trigger    string        `json:"trigger"`
	Reason     string        `json:"reason"`
	Old        *EndpointInfo `json:"old,omitempty"`
	New        *EndpointInfo `json:"new"`
	At         time.Time     `json:"at"`
	DurationMs int64         `json:"duration_ms"`
	Attempts   int           `json:"attempts"`
}

// Controller performs and schedules rotations.
type Controller struct {
	cfg Config

	rotMu sync.Mutex // serializes rotations

	mu           sync.Mutex
	active       *Instance
	activeInfo   *EndpointInfo
	draining     *Instance
	lastRotation time.Time
	nextDue      time.Time
	history      []Rotation
	seq          int
	retired      map[*Instance]bool
	decoys       map[*Decoy]bool
	stopping     bool

	resetCh  chan struct{}
	stopCh   chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	metricsMu        sync.Mutex
	rotationsTotal   map[string]uint64
	failuresTotal    uint64
	suppressedTotal  map[string]uint64
	triggersTotal    map[[2]string]uint64 // {source, action}
	durationSum      float64
	durationCount    uint64
	lastDurationSecs float64
	retirementsTotal uint64
	decoysStarted    uint64
	decoyFailures    uint64
	randMu           sync.Mutex
}

// New creates a controller; call Start to launch the first instance.
func New(cfg Config) *Controller {
	if cfg.PortMin <= 0 {
		cfg.PortMin = 20000
	}
	if cfg.PortMax < cfg.PortMin {
		cfg.PortMax = 60000
	}
	if cfg.Overlap <= 0 {
		cfg.Overlap = 10 * time.Second
	}
	if cfg.Drain <= 0 {
		cfg.Drain = 5 * time.Second
	}
	if cfg.Cooldown < 0 {
		cfg.Cooldown = 0
	}
	if cfg.HealthTimeout <= 0 {
		cfg.HealthTimeout = 10 * time.Second
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 3
	}
	if cfg.WazuhRules == nil {
		cfg.WazuhRules = DefaultWazuhRules
	}
	if cfg.Jitter > cfg.Interval {
		cfg.Jitter = cfg.Interval
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 2 * time.Second}
	}
	if cfg.Rand == nil {
		cfg.Rand = mrand.New(mrand.NewSource(time.Now().UnixNano()))
	}
	return &Controller{
		cfg:             cfg,
		retired:         make(map[*Instance]bool),
		decoys:          make(map[*Decoy]bool),
		resetCh:         make(chan struct{}, 1),
		stopCh:          make(chan struct{}),
		rotationsTotal:  make(map[string]uint64),
		suppressedTotal: make(map[string]uint64),
		triggersTotal:   make(map[[2]string]uint64),
	}
}

// event writes a structured event line to the log and the optional event sink. Lines in the
// sink start with the event name, followed by a UTC timestamp and the fields:
//
//	MTD_ROTATION ts=2026-12-19T12:00:00Z seq=3 trigger=manual reason="..." old=... new=...
//
// Starting with the event name keeps the line intact through the Wazuh pre-decoder (a leading
// timestamp would make it parse the event name as a syslog host name).
func (c *Controller) event(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	log.Println(line)
	if c.cfg.EventLog != nil {
		name, fields, _ := strings.Cut(line, " ")
		fmt.Fprintf(c.cfg.EventLog, "%s ts=%s %s\n", name, time.Now().UTC().Format(time.RFC3339), fields)
	}
}

func (c *Controller) randIntn(n int) int {
	c.randMu.Lock()
	defer c.randMu.Unlock()
	return c.cfg.Rand.Intn(n)
}

func randomID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// pickTarget chooses a pool member and port different from the current ones. With image
// labels (Config.Images) it prefers the members whose image differs from the current one.
func (c *Controller) pickTarget(old *Instance) (string, int) {
	members := c.cfg.Backend.Members()
	candidates := members
	if old != nil && len(members) > 1 {
		candidates = nil
		for _, m := range members {
			if m != old.Member {
				candidates = append(candidates, m)
			}
		}
		if len(c.cfg.Images) > 0 {
			var otherImage []string
			for _, m := range candidates {
				if c.cfg.Images[m] != c.cfg.Images[old.Member] {
					otherImage = append(otherImage, m)
				}
			}
			if len(otherImage) > 0 {
				candidates = otherImage
			}
		}
	}
	member := candidates[c.randIntn(len(candidates))]
	// A port held by a decoy is never reused (on any member: the local backend shares one host).
	held := c.decoyPorts()
	span := c.cfg.PortMax - c.cfg.PortMin + 1
	port := c.cfg.PortMin + c.randIntn(span)
	for tries := 0; tries < 64 && ((old != nil && port == old.Port && span > 1) || held[port]); tries++ {
		port = c.cfg.PortMin + c.randIntn(span)
	}
	return member, port
}

// decoyPorts returns the ports held by running decoys.
func (c *Controller) decoyPorts() map[int]bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	held := make(map[int]bool, len(c.decoys))
	for d := range c.decoys {
		held[d.Port] = true
	}
	return held
}

// startDecoy puts a decoy on the endpoint inst just left, unless decoys are off or the
// controller is shutting down. The decoy is stopped when its lifetime ends.
func (c *Controller) startDecoy(inst *Instance) {
	db, ok := c.cfg.Backend.(DecoyBackend)
	if !ok || c.cfg.DecoyTTL <= 0 {
		return
	}
	c.mu.Lock()
	stopping := c.stopping
	c.mu.Unlock()
	if stopping {
		return
	}
	d, err := db.StartDecoy(inst, time.Now(), c.cfg.DecoyTTL)
	if err != nil {
		c.metricsMu.Lock()
		c.decoyFailures++
		c.metricsMu.Unlock()
		c.event("MTD_DECOY_FAILED url=%s member=%s service_id=%s error=%q", inst.URL, inst.Member, inst.ServiceID, err.Error())
		return
	}
	c.mu.Lock()
	c.decoys[d] = true
	c.mu.Unlock()
	c.metricsMu.Lock()
	c.decoysStarted++
	c.metricsMu.Unlock()
	c.event("MTD_DECOY_STARTED url=%s member=%s service_id=%s ttl_secs=%.0f", d.URL, d.Member, d.ServiceID, c.cfg.DecoyTTL.Seconds())

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		reason := "expired"
		select {
		case <-time.After(time.Until(d.Expires)):
		case <-c.stopCh:
			reason = "shutdown"
		}
		db.StopDecoy(d)
		c.mu.Lock()
		delete(c.decoys, d)
		c.mu.Unlock()
		c.event("MTD_DECOY_STOPPED url=%s member=%s service_id=%s reason=%s", d.URL, d.Member, d.ServiceID, reason)
	}()
}

// Decoys returns the running decoys.
func (c *Controller) Decoys() []Decoy {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Decoy, 0, len(c.decoys))
	for d := range c.decoys {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.Before(out[j].StartedAt) })
	return out
}

// waitHealthy polls /health until the new instance reports UP with its own service ID, and
// records the build variant it reports.
func (c *Controller) waitHealthy(inst *Instance) error {
	deadline := time.Now().Add(c.cfg.HealthTimeout)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := c.cfg.HTTPClient.Get(inst.URL + "/health")
		if err == nil {
			var h struct {
				Status       string `json:"status"`
				ServiceID    string `json:"service_id"`
				BuildVariant string `json:"build_variant"`
			}
			decErr := json.NewDecoder(resp.Body).Decode(&h)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK && decErr == nil && h.Status == "UP" && h.ServiceID == inst.ServiceID {
				inst.Variant = h.BuildVariant
				return nil
			}
			lastErr = fmt.Errorf("health check returned status %d (service_id %q)", resp.StatusCode, h.ServiceID)
		} else {
			lastErr = err
		}
		select {
		case <-c.stopCh:
			return fmt.Errorf("controller stopping")
		case <-time.After(100 * time.Millisecond):
		}
	}
	return fmt.Errorf("instance %s did not become healthy within %v: %v", inst.URL, c.cfg.HealthTimeout, lastErr)
}

func (c *Controller) register(inst *Instance) (string, error) {
	loc := c.cfg.Location
	loc.LogicalEnv = inst.LogicalEnv
	svc := models.Service{ID: inst.ServiceID, Kind: "ingestion", URL: inst.URL, Location: loc}
	function.FillServiceDefaults(&svc)
	if err := c.cfg.Registry.Register(svc); err != nil {
		return "", err
	}
	return svc.Name, nil
}

// retire stops an instance once (overlap already elapsed, or shutdown).
func (c *Controller) retire(inst *Instance, drain time.Duration) {
	c.mu.Lock()
	if inst == nil || c.retired[inst] {
		c.mu.Unlock()
		return
	}
	c.retired[inst] = true
	if c.draining == inst {
		c.draining = nil
	}
	c.mu.Unlock()

	c.cfg.Backend.Stop(inst, drain)
	c.metricsMu.Lock()
	c.retirementsTotal++
	c.metricsMu.Unlock()
	c.event("MTD_RETIRED service_id=%s url=%s member=%s alive_secs=%.1f", inst.ServiceID, inst.URL, inst.Member, time.Since(inst.StartedAt).Seconds())
	c.startDecoy(inst)
}

// rotateLocked performs one rotation; the caller holds rotMu.
func (c *Controller) rotateLocked(trigger, reason string) (*Rotation, error) {
	select {
	case <-c.stopCh:
		return nil, fmt.Errorf("controller stopped")
	default:
	}
	start := time.Now()
	c.mu.Lock()
	old, oldInfo := c.active, c.activeInfo
	c.mu.Unlock()

	var inst *Instance
	var fqsn string
	var lastErr error
	attempts := 0
	for attempts < c.cfg.MaxAttempts {
		attempts++
		member, port := c.pickTarget(old)
		id := "ingestion-" + randomID()
		var err error
		inst, err = c.cfg.Backend.Start(member, port, id)
		if err == nil {
			if err = c.waitHealthy(inst); err == nil {
				fqsn, err = c.register(inst)
			}
			if err != nil {
				c.cfg.Backend.Stop(inst, 0)
			}
		}
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
		inst = nil
		c.metricsMu.Lock()
		c.failuresTotal++
		c.metricsMu.Unlock()
		c.event("MTD_ROTATION_FAILED trigger=%s attempt=%d member=%s port=%d error=%q", trigger, attempts, member, port, err.Error())
	}
	if lastErr != nil {
		return nil, fmt.Errorf("rotation failed after %d attempts: %w", attempts, lastErr)
	}

	// Switch: the registry now returns only the new endpoint.
	if old != nil {
		if err := c.cfg.Registry.Deregister(old.ServiceID); err != nil {
			c.event("MTD_DEREGISTER_FAILED service_id=%s error=%q", old.ServiceID, err.Error())
		}
	}

	newInfo := &EndpointInfo{ServiceID: inst.ServiceID, URL: inst.URL, Member: inst.Member, FQSN: fqsn,
		Image: c.cfg.Images[inst.Member], Variant: inst.Variant, StartedAt: inst.StartedAt}
	duration := time.Since(start)

	c.mu.Lock()
	prevDraining := c.draining
	c.draining = old
	c.active = inst
	c.activeInfo = newInfo
	c.lastRotation = time.Now()
	c.seq++
	rot := Rotation{Seq: c.seq, Trigger: trigger, Reason: reason, Old: oldInfo, New: newInfo, At: c.lastRotation, DurationMs: duration.Milliseconds(), Attempts: attempts}
	c.history = append(c.history, rot)
	if len(c.history) > 50 {
		c.history = c.history[len(c.history)-50:]
	}
	c.mu.Unlock()

	// At most one instance drains at a time: an older draining instance is retired now.
	if prevDraining != nil {
		c.retire(prevDraining, c.cfg.Drain)
	}
	// Overlap, then drain and close the old endpoint.
	if old != nil {
		c.wg.Add(1)
		go func(o *Instance) {
			defer c.wg.Done()
			select {
			case <-time.After(c.cfg.Overlap):
			case <-c.stopCh:
			}
			c.retire(o, c.cfg.Drain)
		}(old)
	}

	c.metricsMu.Lock()
	c.rotationsTotal[trigger]++
	c.durationSum += duration.Seconds()
	c.durationCount++
	c.lastDurationSecs = duration.Seconds()
	c.metricsMu.Unlock()

	oldURL, oldFQSN := "none", "none"
	if oldInfo != nil {
		oldURL, oldFQSN = oldInfo.URL, oldInfo.FQSN
	}
	newImage, newVariant := orDefault(newInfo.Image, "none"), orDefault(newInfo.Variant, "unknown")
	c.event("MTD_ROTATION seq=%d trigger=%s reason=%q old=%s old_fqsn=%s new=%s new_fqsn=%s duration_ms=%d attempts=%d new_image=%s new_variant=%s",
		rot.Seq, trigger, reason, oldURL, oldFQSN, inst.URL, fqsn, rot.DurationMs, attempts, newImage, newVariant)

	// Any rotation resets the proactive timer.
	select {
	case c.resetCh <- struct{}{}:
	default:
	}
	return &rot, nil
}

// Rotate performs a rotation now, waiting for a rotation in progress to finish.
func (c *Controller) Rotate(trigger, reason string) (*Rotation, error) {
	c.rotMu.Lock()
	defer c.rotMu.Unlock()
	return c.rotateLocked(trigger, reason)
}

// TryRotate performs a rotation now unless one is already in progress.
func (c *Controller) TryRotate(trigger, reason string) (*Rotation, bool, error) {
	if !c.rotMu.TryLock() {
		return nil, false, nil
	}
	defer c.rotMu.Unlock()
	rot, err := c.rotateLocked(trigger, reason)
	return rot, true, err
}

// Trigger outcomes.
const (
	ActionRotating   = "rotating"
	ActionSuppressed = "suppressed"
	ActionIgnored    = "ignored"
)

func (c *Controller) countTrigger(source, action string) {
	c.metricsMu.Lock()
	c.triggersTotal[[2]string{source, action}]++
	c.metricsMu.Unlock()
}

func (c *Controller) suppress(source, reason, why string) string {
	c.metricsMu.Lock()
	c.suppressedTotal[why]++
	c.metricsMu.Unlock()
	c.countTrigger(source, ActionSuppressed)
	c.event("MTD_TRIGGER source=%s reason=%q action=suppressed why=%s", source, reason, why)
	return ActionSuppressed
}

// ReactiveTrigger handles a detection-driven trigger. The rotation runs in the background so
// the alert webhook returns quickly. Triggers within the cooldown, or during a rotation, are
// coalesced into the rotation that already happened or is happening.
func (c *Controller) ReactiveTrigger(source, reason string) string {
	c.mu.Lock()
	last := c.lastRotation
	c.mu.Unlock()
	if c.cfg.Cooldown > 0 && !last.IsZero() && time.Since(last) < c.cfg.Cooldown {
		return c.suppress(source, reason, "cooldown")
	}
	if !c.rotMu.TryLock() {
		return c.suppress(source, reason, "rotation_in_progress")
	}
	c.countTrigger(source, ActionRotating)
	c.event("MTD_TRIGGER source=%s reason=%q action=rotating", source, reason)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer c.rotMu.Unlock()
		if _, err := c.rotateLocked(source, reason); err != nil {
			c.event("MTD_ROTATION_FAILED trigger=%s error=%q", source, err.Error())
		}
	}()
	return ActionRotating
}

// ignore records a trigger that does not concern the active endpoint.
func (c *Controller) ignore(source, reason, why string) string {
	c.countTrigger(source, ActionIgnored)
	c.event("MTD_TRIGGER source=%s reason=%q action=ignored why=%s", source, reason, why)
	return ActionIgnored
}

// Start launches the first instance (retrying until it succeeds or Stop is called) and the
// proactive rotation loop.
func (c *Controller) Start() error {
	for {
		_, err := c.Rotate(TriggerInitial, "controller start")
		if err == nil {
			break
		}
		log.Printf("[MTD] Initial rotation failed (%v), retrying in 2s...", err)
		select {
		case <-c.stopCh:
			return fmt.Errorf("controller stopped before the first instance started")
		case <-time.After(2 * time.Second):
		}
	}
	if c.cfg.Interval > 0 {
		c.wg.Add(1)
		go c.proactiveLoop()
	}
	return nil
}

func (c *Controller) nextDelay() time.Duration {
	if c.cfg.Jitter <= 0 {
		return c.cfg.Interval
	}
	span := int64(2 * c.cfg.Jitter)
	c.randMu.Lock()
	off := time.Duration(c.cfg.Rand.Int63n(span + 1))
	c.randMu.Unlock()
	d := c.cfg.Interval - c.cfg.Jitter + off
	if d < time.Second {
		d = time.Second
	}
	return d
}

func (c *Controller) proactiveLoop() {
	defer c.wg.Done()
	for {
		d := c.nextDelay()
		c.mu.Lock()
		c.nextDue = time.Now().Add(d)
		c.mu.Unlock()
		timer := time.NewTimer(d)
		select {
		case <-c.stopCh:
			timer.Stop()
			return
		case <-c.resetCh:
			timer.Stop()
			continue
		case <-timer.C:
			reason := fmt.Sprintf("interval %.1fs", d.Seconds())
			if _, started, err := c.TryRotate(TriggerProactive, reason); !started {
				c.suppress(TriggerProactive, reason, "rotation_in_progress")
			} else if err != nil {
				c.event("MTD_ROTATION_FAILED trigger=%s error=%q", TriggerProactive, err.Error())
			}
		}
	}
}

// Stop stops the proactive loop, deregisters the active endpoint and stops every instance and
// decoy (no decoy is left on the endpoints closed at shutdown).
func (c *Controller) Stop() {
	c.mu.Lock()
	c.stopping = true
	c.mu.Unlock()
	c.stopOnce.Do(func() { close(c.stopCh) })
	c.rotMu.Lock()
	defer c.rotMu.Unlock()
	c.mu.Lock()
	active, draining := c.active, c.draining
	c.mu.Unlock()
	if active != nil {
		if err := c.cfg.Registry.Deregister(active.ServiceID); err != nil {
			log.Printf("[MTD] Failed to deregister %s on shutdown: %v", active.ServiceID, err)
		}
	}
	c.retire(draining, c.cfg.Drain)
	c.retire(active, c.cfg.Drain)
	c.wg.Wait()
}

// Active returns the current endpoint.
func (c *Controller) Active() *EndpointInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.activeInfo == nil {
		return nil
	}
	info := *c.activeInfo
	return &info
}

// History returns the recorded rotations, oldest first.
func (c *Controller) History() []Rotation {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Rotation(nil), c.history...)
}

// isActiveTarget reports whether target (a pool member or a host:port) is the active endpoint.
func (c *Controller) isActiveTarget(member, hostPort string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active == nil {
		return false
	}
	if member != "" {
		return member == c.active.Member
	}
	return hostPort == fmt.Sprintf("%s:%d", c.active.Host, c.active.Port)
}

func orDefault(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func (c *Controller) isPoolMember(name string) bool {
	for _, m := range c.cfg.Backend.Members() {
		if strings.EqualFold(m, name) {
			return true
		}
	}
	return false
}
