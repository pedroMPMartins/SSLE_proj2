package bft

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strconv"
	"time"
)

var errChainMismatch = errors.New("replayed state does not match the stable checkpoint")

func randomNonce() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (r *Replica) peers() []string {
	ids := make([]string, 0, r.cfg.N-1)
	for _, rep := range r.cfg.Replicas {
		if rep.ID != r.id {
			ids = append(ids, rep.ID)
		}
	}
	// Shuffle so that a faulty peer is not always asked first.
	for i := len(ids) - 1; i > 0; i-- {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		j := int(n.Int64())
		ids[i], ids[j] = ids[j], ids[i]
	}
	return ids
}

func (r *Replica) getJSON(url string, out any) error {
	resp, err := r.client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// syncLoop lets a replica that crashed or missed messages catch up: it adopts a newer
// view reported by f + 1 peers and the highest valid stable checkpoint it can find.
func (r *Replica) syncLoop() {
	ticker := time.NewTicker(r.opts.SyncInterval)
	defer ticker.Stop()
	// A replica that restarts learns at once how far behind it is (see behindLocked)
	r.syncOnce()
	for {
		select {
		case <-r.stopCh:
			return
		case <-ticker.C:
		}
		r.syncOnce()
	}
}

func (r *Replica) syncOnce() {
	var views, executed []uint64
	var best *CheckpointProof
	for _, id := range r.peers() {
		base := r.cfg.ReplicaURL(id)
		nonce := randomNonce()
		var st StatusReply
		if err := r.getJSON(base+"/bft/status?nonce="+nonce, &st); err == nil {
			key, _ := r.cfg.ReplicaKey(id)
			if st.ReplicaID == id && st.Nonce == nonce && st.VerifySig(key) {
				executed = append(executed, st.LastExecuted)
				if !st.InViewChange {
					views = append(views, st.View)
				}
			}
		}
		var cp CheckpointProof
		if err := r.getJSON(base+"/bft/checkpoint", &cp); err == nil && cp.Seq > 0 {
			if r.validateCheckpointProof(&cp) == nil && (best == nil || cp.Seq > best.Seq) {
				c := cp
				best = &c
			}
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if best != nil && best.Seq > r.stableSeq {
		r.setStableLocked(best.Seq, best.StateDigest, best.Proof)
	}
	if len(executed) >= r.cfg.F+1 {
		r.peersSynced = true
		sort.Slice(executed, func(i, j int) bool { return executed[i] > executed[j] })
		if e := executed[r.cfg.F]; e > r.peersExecuted {
			r.peersExecuted = e
		}
	}
	if len(views) >= r.cfg.F+1 {
		sort.Slice(views, func(i, j int) bool { return views[i] > views[j] })
		target := views[r.cfg.F] // at least one correct replica is in this view or later
		if target > r.view && !(r.inViewChange && r.targetView > target) {
			if r.cfg.Primary(target) == r.id {
				// We lost our primary state while away: hand the role to the next replica.
				r.view = target
				r.startViewChangeLocked(target + 1)
				return
			}
			from := r.view
			r.view = target
			r.inViewChange = false
			r.targetView = target
			r.store.SetMeta("view", strconv.FormatUint(target, 10))
			now := time.Now()
			for _, p := range r.pending {
				p.since = now
				r.forwardToPrimary(p.req)
			}
			r.event("view_adopted", "from_view=%d to_view=%d primary=%s", from, target, r.cfg.Primary(target))
		}
	}
}

// stateTransfer fetches the executed entries up to the stable checkpoint from a peer and
// accepts them only if replaying them reproduces the digest signed by 2f + 1 replicas.
func (r *Replica) stateTransfer() {
	r.mu.Lock()
	if r.transferring {
		r.mu.Unlock()
		return
	}
	r.transferring = true
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.transferring = false
		r.mu.Unlock()
	}()

	for attempt := 0; attempt < 5; attempt++ {
		select {
		case <-r.stopCh:
			return
		default:
		}
		r.mu.Lock()
		target, digest := r.stableSeq, r.stableDigest
		from, start := r.lastExecuted+1, r.stateDigest
		r.mu.Unlock()
		if from > target {
			return
		}
		mismatches := 0
		for _, id := range r.peers() {
			var entries []LogEntry
			url := fmt.Sprintf("%s/bft/state?from=%d&to=%d", r.cfg.ReplicaURL(id), from, target)
			if err := r.getJSON(url, &entries); err != nil {
				continue
			}
			if err := r.verifyEntries(entries, from, target, start, digest); err != nil {
				r.mu.Lock()
				r.rejectLocked("invalid_state_transfer", nil)
				r.event("state_transfer_rejected", "peer=%s reason=%q", id, err.Error())
				if errors.Is(err, errChainMismatch) {
					mismatches++
					// f + 1 peers cannot all be faulty: our own state is the corrupted one.
					if mismatches >= r.cfg.F+1 && r.opts.Byzantine == ByzantineNone && r.lastExecuted+1 == from && from > 1 {
						r.repairLocked()
						r.mu.Unlock()
						break
					}
				}
				r.mu.Unlock()
				continue
			}
			r.mu.Lock()
			if r.lastExecuted+1 != from {
				r.mu.Unlock()
				break
			}
			ok := true
			for _, en := range entries {
				if err := r.executeLocked(en.Seq, r.view, en.Request, en.Request.Digest()); err != nil {
					r.logger.Printf("[BFT] replica %s failed to apply transferred seq %d: %v", r.id, en.Seq, err)
					ok = false
					break
				}
			}
			if ok {
				r.stateTransfersTotal++
				r.event("state_transfer", "peer=%s from_seq=%d to_seq=%d", id, from, target)
				for s := range r.log {
					if s <= r.lastExecuted {
						delete(r.log, s)
					}
				}
				r.executeReadyLocked()
			}
			r.mu.Unlock()
			if ok {
				return
			}
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (r *Replica) verifyEntries(entries []LogEntry, from, to uint64, start, digest string) error {
	if uint64(len(entries)) != to-from+1 {
		return fmt.Errorf("expected %d entries, got %d", to-from+1, len(entries))
	}
	state := start
	seen := make(map[string]bool)
	for i, en := range entries {
		if en.Seq != from+uint64(i) || en.Request == nil {
			return fmt.Errorf("entries are not contiguous")
		}
		if err := en.Request.Validate(r.cfg); err != nil {
			return fmt.Errorf("seq %d: %v", en.Seq, err)
		}
		d := en.Request.Digest()
		executed := seen[d]
		if !executed && !en.Request.IsNoop() {
			if rec, err := r.store.FindExecuted(d); err == nil && rec != nil {
				executed = true
			}
		}
		result, stored := outcome(en.Request, executed)
		state = ChainDigest(state, StateElement(d, result, stored))
		if !en.Request.IsNoop() {
			seen[d] = true
		}
	}
	if state != digest {
		return errChainMismatch
	}
	return nil
}

// ---------------------------------------------------------------------------
// Read-side API used by the HTTP layer
// ---------------------------------------------------------------------------

// Status returns the signed progress report.
func (r *Replica) Status(nonce string) *StatusReply {
	r.mu.Lock()
	st := &StatusReply{
		ReplicaID:    r.id,
		View:         r.view,
		InViewChange: r.inViewChange,
		LastExecuted: r.lastExecuted,
		StateDigest:  r.stateDigest,
		StableSeq:    r.stableSeq,
		Nonce:        nonce,
	}
	r.mu.Unlock()
	st.Sign(r.priv)
	return st
}

// Query answers a snapshot read over every reading with seq <= upto.
func (r *Replica) Query(upto uint64, nonce string) (*QueryReply, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if upto > r.lastExecuted {
		return nil, ErrNotReady
	}
	state, err := r.store.StateAt(upto)
	if err != nil {
		return nil, err
	}
	count, avg, err := r.store.Aggregate(upto)
	if err != nil {
		return nil, err
	}
	q := &QueryReply{ReplicaID: r.id, Upto: upto, StateDigest: state, Count: count, Average: avg, Nonce: nonce}
	q.Sign(r.priv)
	return q, nil
}

// Entries returns executed entries for state transfer (bounded to 10000 per call).
func (r *Replica) Entries(from, to uint64) ([]LogEntry, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if to > r.lastExecuted {
		to = r.lastExecuted
	}
	if from == 0 {
		from = 1
	}
	if to >= from && to-from >= 10000 {
		to = from + 9999
	}
	return r.store.Entries(from, to)
}

// StableCheckpoint returns the current stable checkpoint and its proof.
func (r *Replica) StableCheckpoint() *CheckpointProof {
	r.mu.Lock()
	defer r.mu.Unlock()
	return &CheckpointProof{Seq: r.stableSeq, StateDigest: r.stableDigest, Proof: r.stableProof}
}

// Health returns a summary for the /health endpoint.
func (r *Replica) Health() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	status := "UP"
	if err := r.store.Ping(); err != nil {
		status = "DOWN"
	}
	return map[string]any{
		"status":         status,
		"service":        "storage",
		"mode":           "bft",
		"replica_id":     r.id,
		"fqsn":           r.opts.FQSN,
		"view":           r.view,
		"primary":        r.cfg.Primary(r.view),
		"in_view_change": r.inViewChange,
		"last_executed":  r.lastExecuted,
		"stable_seq":     r.stableSeq,
		"n":              r.cfg.N,
		"f":              r.cfg.F,
	}
}

// ---------------------------------------------------------------------------
// Byzantine behaviors (validation only)
// ---------------------------------------------------------------------------

// equivocateLocked sends the real pre-prepare to one backup and a conflicting one (a null
// request for the same sequence number) to every other backup.
func (r *Replica) equivocateLocked(pp *Message) {
	noop := NoopRequest(pp.Seq)
	alt := &Message{Type: MsgPrePrepare, View: pp.View, Seq: pp.Seq, Digest: noop.Digest(), ReplicaID: r.id, Request: noop}
	alt.Sign(r.priv)
	first := true
	for _, rep := range r.cfg.Replicas {
		if rep.ID == r.id {
			continue
		}
		if first {
			r.sendRaw(rep.ID, pp)
			first = false
		} else {
			r.sendRaw(rep.ID, alt)
		}
	}
	r.logger.Printf("[BYZANTINE] replica %s equivocating at view=%d seq=%d (real=%s, conflicting=%s)", r.id, pp.View, pp.Seq, shortDigest(pp.Digest), shortDigest(alt.Digest))
}

// forgeLoop periodically sends consensus messages that impersonate other replicas.
func (r *Replica) forgeLoop() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-ticker.C:
		}
		r.mu.Lock()
		view, seq := r.view, r.lastExecuted+1
		r.mu.Unlock()
		// Impersonate a backup other than ourselves and the primary (fall back to the primary).
		victim := r.cfg.Primary(view)
		for _, rep := range r.cfg.Replicas {
			if rep.ID != r.id && rep.ID != r.cfg.Primary(view) {
				victim = rep.ID
				break
			}
		}
		fake := Digest([]byte("forged-" + randomNonce()))
		// A COMMIT claiming to come from another replica, signed with our own key.
		impersonated := &Message{Type: MsgCommit, View: view, Seq: seq, Digest: fake, ReplicaID: victim}
		impersonated.Sign(r.priv)
		// A PRE-PREPARE claiming to come from the primary, with a garbage signature.
		noop := NoopRequest(seq)
		garbage := &Message{Type: MsgPrePrepare, View: view, Seq: seq, Digest: noop.Digest(), ReplicaID: r.cfg.Primary(view), Request: noop, Sig: "Zm9yZ2VkLXNpZ25hdHVyZQ=="}
		for _, rep := range r.cfg.Replicas {
			if rep.ID == r.id {
				continue
			}
			r.sendRaw(rep.ID, impersonated)
			r.sendRaw(rep.ID, garbage)
		}
		r.logger.Printf("[BYZANTINE] replica %s sent forged messages impersonating %s and %s", r.id, victim, r.cfg.Primary(view))
	}
}
