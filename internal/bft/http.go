package bft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// PeerPaths are the replica-to-replica endpoints. Their traffic is authenticated by
// signatures and grows with n, so the storage service exempts them from per-IP rate limiting.
var PeerPaths = []string{"/bft/message", "/bft/forward", "/bft/state", "/bft/checkpoint", "/bft/status"}

// IsPeerPath reports whether the request path is a replica-to-replica endpoint.
func IsPeerPath(path string) bool {
	for _, p := range PeerPaths {
		if path == p {
			return true
		}
	}
	return false
}

// guard makes a silent replica drop every BFT connection without answering.
func (r *Replica) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		if r.opts.Byzantine == ByzantineSilent {
			panic(http.ErrAbortHandler)
		}
		h(w, req)
	}
}

// Register installs the BFT endpoints on mux.
func (r *Replica) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /bft/request", r.guard(r.handleRequest))
	mux.HandleFunc("POST /bft/forward", r.guard(r.handleForward))
	mux.HandleFunc("POST /bft/message", r.guard(r.handleMessage))
	mux.HandleFunc("GET /bft/status", r.guard(r.handleStatus))
	mux.HandleFunc("GET /bft/query", r.guard(r.handleQuery))
	mux.HandleFunc("GET /bft/state", r.guard(r.handleState))
	mux.HandleFunc("GET /bft/checkpoint", r.guard(r.handleCheckpoint))
	mux.HandleFunc("GET /metrics", r.handleMetrics)
}

func (r *Replica) handleRequest(w http.ResponseWriter, req *http.Request) {
	var cr Request
	if err := json.NewDecoder(req.Body).Decode(&cr); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	ctx, cancel := context.WithTimeout(req.Context(), r.opts.ClientWait)
	defer cancel()
	rep, err := r.SubmitRequest(ctx, &cr)
	switch {
	case errors.Is(err, ErrForbidden):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusGatewayTimeout, map[string]string{"error": "request not executed in time: " + err.Error()})
	default:
		writeJSON(w, http.StatusOK, rep)
	}
}

func (r *Replica) handleForward(w http.ResponseWriter, req *http.Request) {
	var cr Request
	if err := json.NewDecoder(req.Body).Decode(&cr); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}
	if err := r.Forward(&cr); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
}

func (r *Replica) handleMessage(w http.ResponseWriter, req *http.Request) {
	var m Message
	if err := json.NewDecoder(req.Body).Decode(&m); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid message body"})
		return
	}
	switch err := r.Receive(&m); {
	case errors.Is(err, ErrForbidden):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusAccepted, map[string]string{"status": "accepted"})
	}
}

func (r *Replica) handleStatus(w http.ResponseWriter, req *http.Request) {
	writeJSON(w, http.StatusOK, r.Status(req.URL.Query().Get("nonce")))
}

func (r *Replica) handleQuery(w http.ResponseWriter, req *http.Request) {
	upto, err := strconv.ParseUint(req.URL.Query().Get("upto"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid upto parameter"})
		return
	}
	q, err := r.Query(upto, req.URL.Query().Get("nonce"))
	switch {
	case errors.Is(err, ErrNotReady):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
	default:
		writeJSON(w, http.StatusOK, q)
	}
}

func (r *Replica) handleState(w http.ResponseWriter, req *http.Request) {
	from, err1 := strconv.ParseUint(req.URL.Query().Get("from"), 10, 64)
	to, err2 := strconv.ParseUint(req.URL.Query().Get("to"), 10, 64)
	if err1 != nil || err2 != nil || to < from {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid from/to parameters"})
		return
	}
	entries, err := r.Entries(from, to)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if entries == nil {
		entries = []LogEntry{}
	}
	writeJSON(w, http.StatusOK, entries)
}

func (r *Replica) handleCheckpoint(w http.ResponseWriter, req *http.Request) {
	writeJSON(w, http.StatusOK, r.StableCheckpoint())
}

func boolMetric(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RejectReasons lists the reasons a replica rejects a message or request for (rejectLocked).
var RejectReasons = []string{
	"bad_signature", "conflicting_commit", "conflicting_prepare", "conflicts_with_executed",
	"digest_mismatch", "invalid_client_request", "invalid_forwarded_request", "invalid_new_view",
	"invalid_primary_signature", "invalid_request", "invalid_state_transfer", "invalid_view_change",
	"new_view_not_from_primary", "outside_watermarks", "pre_prepare_not_from_primary",
	"prepare_from_primary", "unknown_sender",
}

// handleMetrics exposes consensus health in the Prometheus text format.
func (r *Replica) handleMetrics(w http.ResponseWriter, req *http.Request) {
	r.mu.Lock()
	var sb strings.Builder
	lbl := fmt.Sprintf(`replica="%s",fqsn="%s"`, r.id, r.opts.FQSN)
	gauge := func(name, help string, value any) {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s gauge\n%s{%s} %v\n", name, help, name, name, lbl, value)
	}
	counter := func(name, help string, value any) {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s counter\n%s{%s} %v\n", name, help, name, name, lbl, value)
	}
	gauge("bft_view", "Current view number.", r.view)
	gauge("bft_is_primary", "1 if this replica is the primary of the current view.", boolMetric(r.cfg.Primary(r.view) == r.id))
	gauge("bft_in_view_change", "1 while a view change is in progress.", boolMetric(r.inViewChange))
	gauge("bft_last_executed_seq", "Last executed (committed) sequence number.", r.lastExecuted)
	gauge("bft_stable_checkpoint_seq", "Sequence number of the last stable checkpoint.", r.stableSeq)
	gauge("bft_pending_requests", "Known requests not yet executed.", len(r.pending))
	counter("bft_executed_requests_total", "Requests executed by this replica.", r.executedTotal)
	counter("bft_view_changes_total", "View changes started by this replica.", r.viewChangesTotal)
	counter("bft_equivocations_detected_total", "Primary equivocations detected with signed evidence.", r.equivocationsTotal)
	counter("bft_state_transfers_total", "Successful state transfers.", r.stateTransfersTotal)
	counter("bft_state_repairs_total", "Local states discarded after disagreeing with a stable checkpoint.", r.repairsTotal)

	// Every known reason is exported from the start, at 0: a counter series that first appears
	// already above zero has no increase in Prometheus, so the alerts on its increase (such as
	// BFTForgedMessages) would miss the first burst of rejections.
	seen := make(map[string]bool, len(RejectReasons)+len(r.rejected))
	reasons := make([]string, 0, len(RejectReasons)+len(r.rejected))
	for _, k := range RejectReasons {
		seen[k] = true
		reasons = append(reasons, k)
	}
	for k := range r.rejected {
		if !seen[k] {
			reasons = append(reasons, k)
		}
	}
	sort.Strings(reasons)
	fmt.Fprintf(&sb, "# HELP bft_rejected_messages_total Rejected messages and requests by reason.\n# TYPE bft_rejected_messages_total counter\n")
	for _, k := range reasons {
		fmt.Fprintf(&sb, "bft_rejected_messages_total{%s,reason=\"%s\"} %d\n", lbl, k, r.rejected[k])
	}
	r.mu.Unlock()

	sent, received := r.MessageCounts()
	for _, m := range []struct {
		name, help string
		counts     map[string]uint64
	}{
		{"bft_messages_sent_total", "Protocol messages sent to other replicas (one per recipient), by type.", sent},
		{"bft_messages_received_total", "Protocol messages received from other replicas, by type.", received},
	} {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s counter\n", m.name, m.help, m.name)
		for _, t := range MessageTypes {
			fmt.Fprintf(&sb, "%s{%s,type=\"%s\"} %d\n", m.name, lbl, t, m.counts[t])
		}
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	w.Write([]byte(sb.String()))
}

// NewPeerTransport returns the HTTP transport of replicas and clients. Every replica sends
// each protocol message to every other replica in its own goroutine, so bursts of concurrent
// requests go to the same few hosts. The default transport keeps only 2 idle connections per
// host, so the other connections of a burst were closed after one request and opened again
// for the next: a larger idle pool halved the sockets left in TIME_WAIT during the benchmark
// (scripts/run_bft_benchmark.sh).
func NewPeerTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns = 512
	t.MaxIdleConnsPerHost = 64
	t.IdleConnTimeout = 90 * time.Second
	return t
}
