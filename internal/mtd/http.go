package mtd

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"simple_soa/internal/function"
	"sort"
	"strings"
	"time"
)

// authorized checks the bearer token in constant time.
func (c *Controller) authorized(r *http.Request) bool {
	if c.cfg.Token == "" {
		return false
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return subtle.ConstantTimeCompare([]byte(got), []byte(c.cfg.Token)) == 1
}

func (c *Controller) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !c.authorized(r) {
			c.event("MTD_TRIGGER source=api path=%s src=%s action=rejected why=bad_token", r.URL.Path, function.ExtractClientIP(r))
			function.RespondJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or invalid bearer token"})
			return
		}
		next(w, r)
	}
}

// alertmanagerPayload is the part of the Alertmanager webhook body the controller reads.
type alertmanagerPayload struct {
	Status string `json:"status"`
	Alerts []struct {
		Status string            `json:"status"`
		Labels map[string]string `json:"labels"`
	} `json:"alerts"`
}

// Handler returns the controller HTTP API:
//
//	GET  /health                  liveness (no token)
//	GET  /metrics                 Prometheus metrics (no token, no endpoint addresses)
//	GET  /status                  current endpoint and rotation history (token)
//	GET  /sd                      Prometheus http_sd target list of the live instances (token)
//	POST /rotate                  manual rotation, synchronous (token)
//	POST /trigger/alertmanager    Alertmanager webhook receiver (token)
//	POST /trigger/wazuh           Wazuh active-response receiver (token)
func (c *Controller) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		function.RespondJSON(w, http.StatusOK, map[string]any{
			"status":  "UP",
			"service": "mtd_controller",
			"backend": c.cfg.Backend.Name(),
			"active":  c.Active() != nil,
		})
	})

	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Write([]byte(c.metricsText()))
	})

	mux.HandleFunc("GET /status", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		var draining *EndpointInfo
		if c.draining != nil {
			draining = &EndpointInfo{ServiceID: c.draining.ServiceID, URL: c.draining.URL, Member: c.draining.Member,
				Image: c.cfg.Images[c.draining.Member], Variant: c.draining.Variant, StartedAt: c.draining.StartedAt}
		}
		next := c.nextDue
		c.mu.Unlock()
		resp := map[string]any{
			"backend":           c.cfg.Backend.Name(),
			"pool":              c.cfg.Backend.Members(),
			"pool_images":       c.cfg.Images,
			"active":            c.Active(),
			"draining":          draining,
			"history":           c.History(),
			"interval_secs":     c.cfg.Interval.Seconds(),
			"jitter_secs":       c.cfg.Jitter.Seconds(),
			"overlap_secs":      c.cfg.Overlap.Seconds(),
			"drain_secs":        c.cfg.Drain.Seconds(),
			"cooldown_secs":     c.cfg.Cooldown.Seconds(),
			"port_range":        []int{c.cfg.PortMin, c.cfg.PortMax},
			"wazuh_rules":       c.cfg.WazuhRules,
			"proactive_enabled": c.cfg.Interval > 0,
			"decoy_secs":        c.cfg.DecoyTTL.Seconds(),
			"decoys":            decoyInfos(c.Decoys()),
		}
		if c.cfg.Interval > 0 && !next.IsZero() {
			resp["next_proactive_rotation"] = next.UTC().Format(time.RFC3339)
		}
		function.RespondJSON(w, http.StatusOK, resp)
	}))

	mux.HandleFunc("GET /sd", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		type group struct {
			Targets []string          `json:"targets"`
			Labels  map[string]string `json:"labels"`
		}
		groups := []group{}
		c.mu.Lock()
		for _, entry := range []struct {
			inst *Instance
			role string
		}{{c.active, "active"}, {c.draining, "draining"}} {
			if entry.inst == nil {
				continue
			}
			groups = append(groups, group{
				Targets: []string{fmt.Sprintf("%s:%d", entry.inst.Host, entry.inst.Port)},
				Labels: map[string]string{
					"service":     "ingestion",
					"mtd_role":    entry.role,
					"pool_member": entry.inst.Member,
					"service_id":  entry.inst.ServiceID,
				},
			})
		}
		c.mu.Unlock()
		function.RespondJSON(w, http.StatusOK, groups)
	}))

	mux.HandleFunc("POST /rotate", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Reason string `json:"reason"`
		}
		json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body)
		if body.Reason == "" {
			body.Reason = "manual request"
		}
		rot, started, err := c.TryRotate(TriggerManual, body.Reason)
		if !started {
			c.suppress(TriggerManual, body.Reason, "rotation_in_progress")
			function.RespondJSON(w, http.StatusConflict, map[string]string{"action": ActionSuppressed, "error": "a rotation is already in progress"})
			return
		}
		if err != nil {
			function.RespondJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		c.countTrigger(TriggerManual, ActionRotating)
		function.RespondJSON(w, http.StatusOK, map[string]any{"action": "rotated", "rotation": rot})
	}))

	mux.HandleFunc("POST /trigger/alertmanager", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		var p alertmanagerPayload
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&p); err != nil {
			function.RespondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Alertmanager payload"})
			return
		}
		var activeAlert, staleAlert string
		for _, a := range p.Alerts {
			if a.Status != "firing" || a.Labels["service"] != "ingestion" {
				continue
			}
			name := a.Labels["alertname"]
			if c.isActiveTarget("", a.Labels["instance"]) {
				activeAlert = name
				break
			}
			staleAlert = name + "@" + a.Labels["instance"]
		}
		var action string
		switch {
		case activeAlert != "":
			action = c.ReactiveTrigger(TriggerPrometheus, activeAlert)
		case staleAlert != "":
			// An alert on a retired endpoint: the attacker is still hitting a stale address.
			action = c.ignore(TriggerPrometheus, staleAlert, "not_active_endpoint")
		default:
			action = c.ignore(TriggerPrometheus, "no firing ingestion alert", "no_matching_alert")
		}
		code := http.StatusOK
		if action == ActionRotating {
			code = http.StatusAccepted
		}
		function.RespondJSON(w, code, map[string]string{"action": action})
	}))

	mux.HandleFunc("POST /trigger/wazuh", c.requireToken(func(w http.ResponseWriter, r *http.Request) {
		var raw map[string]any
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&raw); err != nil {
			function.RespondJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Wazuh payload"})
			return
		}
		str := func(k string) string {
			if v, ok := raw[k]; ok && v != nil {
				return strings.TrimSpace(fmt.Sprint(v))
			}
			return ""
		}
		ruleID, agent, srcip := str("rule_id"), str("agent_name"), str("srcip")
		reason := fmt.Sprintf("rule %s on %s from %s", ruleID, agent, srcip)
		var action string
		switch {
		case !contains(c.cfg.WazuhRules, ruleID):
			action = c.ignore(TriggerWazuh, reason, "rule_not_enabled")
		case !c.isPoolMember(agent):
			action = c.ignore(TriggerWazuh, reason, "not_pool_agent")
		case !c.isActiveTarget(agent, ""):
			action = c.ignore(TriggerWazuh, reason, "not_active_endpoint")
		default:
			action = c.ReactiveTrigger(TriggerWazuh, reason)
		}
		code := http.StatusOK
		if action == ActionRotating {
			code = http.StatusAccepted
		}
		function.RespondJSON(w, code, map[string]string{"action": action})
	}))

	return mux
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

type decoyInfo struct {
	URL       string    `json:"url"`
	Member    string    `json:"member"`
	ServiceID string    `json:"service_id"`
	StartedAt time.Time `json:"started_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func decoyInfos(ds []Decoy) []decoyInfo {
	out := make([]decoyInfo, 0, len(ds))
	for _, d := range ds {
		out = append(out, decoyInfo{URL: d.URL, Member: d.Member, ServiceID: d.ServiceID, StartedAt: d.StartedAt, ExpiresAt: d.Expires})
	}
	return out
}

// metricsText renders the controller metrics (docs/design_mtd.md section 8).
func (c *Controller) metricsText() string {
	var sb strings.Builder
	c.metricsMu.Lock()
	defer c.metricsMu.Unlock()

	sb.WriteString("# HELP mtd_rotations_total Completed endpoint rotations, by trigger\n")
	sb.WriteString("# TYPE mtd_rotations_total counter\n")
	for _, t := range []string{TriggerInitial, TriggerProactive, TriggerManual, TriggerPrometheus, TriggerWazuh} {
		fmt.Fprintf(&sb, "mtd_rotations_total{trigger=%q} %d\n", t, c.rotationsTotal[t])
	}

	sb.WriteString("# HELP mtd_rotation_duration_seconds Time from rotation start to the registry switch\n")
	sb.WriteString("# TYPE mtd_rotation_duration_seconds summary\n")
	fmt.Fprintf(&sb, "mtd_rotation_duration_seconds_sum %.6f\n", c.durationSum)
	fmt.Fprintf(&sb, "mtd_rotation_duration_seconds_count %d\n", c.durationCount)
	sb.WriteString("# HELP mtd_last_rotation_duration_seconds Duration of the most recent rotation\n")
	sb.WriteString("# TYPE mtd_last_rotation_duration_seconds gauge\n")
	fmt.Fprintf(&sb, "mtd_last_rotation_duration_seconds %.6f\n", c.lastDurationSecs)

	sb.WriteString("# HELP mtd_rotation_failures_total Failed rotation attempts (start, health check or registration)\n")
	sb.WriteString("# TYPE mtd_rotation_failures_total counter\n")
	fmt.Fprintf(&sb, "mtd_rotation_failures_total %d\n", c.failuresTotal)

	sb.WriteString("# HELP mtd_retirements_total Old endpoints drained and closed\n")
	sb.WriteString("# TYPE mtd_retirements_total counter\n")
	fmt.Fprintf(&sb, "mtd_retirements_total %d\n", c.retirementsTotal)

	sb.WriteString("# HELP mtd_triggers_suppressed_total Triggers coalesced by the cooldown or an ongoing rotation\n")
	sb.WriteString("# TYPE mtd_triggers_suppressed_total counter\n")
	for _, why := range []string{"cooldown", "rotation_in_progress"} {
		fmt.Fprintf(&sb, "mtd_triggers_suppressed_total{reason=%q} %d\n", why, c.suppressedTotal[why])
	}

	sb.WriteString("# HELP mtd_triggers_total Triggers received, by source and outcome\n")
	sb.WriteString("# TYPE mtd_triggers_total counter\n")
	keys := make([][2]string, 0, len(c.triggersTotal))
	for k := range c.triggersTotal {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i][0]+keys[i][1] < keys[j][0]+keys[j][1] })
	for _, k := range keys {
		fmt.Fprintf(&sb, "mtd_triggers_total{source=%q,action=%q} %d\n", k[0], k[1], c.triggersTotal[k])
	}

	sb.WriteString("# HELP mtd_decoys_started_total Decoys started on retired endpoints\n")
	sb.WriteString("# TYPE mtd_decoys_started_total counter\n")
	fmt.Fprintf(&sb, "mtd_decoys_started_total %d\n", c.decoysStarted)
	sb.WriteString("# HELP mtd_decoy_failures_total Decoys that failed to start\n")
	sb.WriteString("# TYPE mtd_decoy_failures_total counter\n")
	fmt.Fprintf(&sb, "mtd_decoy_failures_total %d\n", c.decoyFailures)

	c.mu.Lock()
	age := 0.0
	if c.active != nil {
		age = time.Since(c.active.StartedAt).Seconds()
	}
	activeDecoys := len(c.decoys)
	c.mu.Unlock()
	sb.WriteString("# HELP mtd_decoys_active Decoys currently listening on retired endpoints\n")
	sb.WriteString("# TYPE mtd_decoys_active gauge\n")
	fmt.Fprintf(&sb, "mtd_decoys_active %d\n", activeDecoys)
	sb.WriteString("# HELP mtd_current_endpoint_age_seconds Time since the active endpoint started\n")
	sb.WriteString("# TYPE mtd_current_endpoint_age_seconds gauge\n")
	fmt.Fprintf(&sb, "mtd_current_endpoint_age_seconds %.3f\n", age)
	sb.WriteString("# HELP mtd_proactive_interval_seconds Configured proactive rotation period T (0 = disabled)\n")
	sb.WriteString("# TYPE mtd_proactive_interval_seconds gauge\n")
	fmt.Fprintf(&sb, "mtd_proactive_interval_seconds %.3f\n", c.cfg.Interval.Seconds())
	sb.WriteString("# HELP mtd_proactive_jitter_seconds Configured proactive rotation jitter J (next rotation in [T-J, T+J])\n")
	sb.WriteString("# TYPE mtd_proactive_jitter_seconds gauge\n")
	fmt.Fprintf(&sb, "mtd_proactive_jitter_seconds %.3f\n", c.cfg.Jitter.Seconds())
	return sb.String()
}
