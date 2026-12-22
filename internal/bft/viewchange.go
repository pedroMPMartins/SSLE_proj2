package bft

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"time"
)

const maxViewChangeBackoff = 16

// timerLoop suspects the primary when a known request is not executed in time, and moves
// on to the next view when a view change does not complete in time.
func (r *Replica) timerLoop() {
	tick := r.opts.ViewChangeTimeout / 10
	if tick > 100*time.Millisecond {
		tick = 100 * time.Millisecond
	}
	if tick < 10*time.Millisecond {
		tick = 10 * time.Millisecond
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-ticker.C:
		}
		r.mu.Lock()
		now := time.Now()
		if r.inViewChange {
			if now.Sub(r.vcStarted) > r.vcTimeout {
				r.event("view_change_timeout", "target_view=%d", r.targetView)
				r.startViewChangeLocked(r.targetView + 1)
			}
		} else if r.behindLocked() {
			// The primary is ordering requests: they wait for this replica's own catch-up
			// (next stable checkpoint). Their timers start again once it has caught up.
			for _, p := range r.pending {
				p.since = now
			}
		} else {
			for d, p := range r.pending {
				if now.Sub(p.since) > r.vcTimeout {
					r.event("request_timeout", "view=%d primary=%s request=%s", r.view, r.cfg.Primary(r.view), shortDigest(d))
					r.startViewChangeLocked(r.view + 1)
					break
				}
			}
		}
		r.mu.Unlock()
	}
}

// behindLocked reports whether this replica's execution may be behind the others: it has not
// yet heard from f + 1 peers since it started (so it cannot tell), it is transferring state, a
// stable checkpoint is above its last executed request, or f + 1 peers (at least one of them
// correct) executed more than it did. A request that is not executed then waits for the
// replica itself, not for the primary. A primary that withholds requests cannot use this: no
// correct replica gets ahead, so the timers of all of them run. Waiting for f + 1 peers costs
// no liveness: a view change needs 2f + 1 live replicas anyway.
func (r *Replica) behindLocked() bool {
	return !r.peersSynced || r.transferring || r.lastExecuted < r.stableSeq || r.lastExecuted < r.peersExecuted
}

// preparedCertsLocked collects prepared certificates above the stable checkpoint.
func (r *Replica) preparedCertsLocked() []*PreparedCert {
	var certs []*PreparedCert
	for seq, e := range r.log {
		if seq <= r.stableSeq || !e.prepared || e.prePrepare == nil {
			continue
		}
		prepares := r.matchingPreparesLocked(e)
		if len(prepares) < 2*r.cfg.F {
			continue
		}
		certs = append(certs, &PreparedCert{PrePrepare: e.prePrepare, Prepares: prepares[:2*r.cfg.F]})
	}
	sort.Slice(certs, func(i, j int) bool { return certs[i].PrePrepare.Seq < certs[j].PrePrepare.Seq })
	return certs
}

func (r *Replica) startViewChangeLocked(nv uint64) {
	if nv <= r.view || (r.inViewChange && nv <= r.targetView) {
		return
	}
	from := r.view
	r.inViewChange = true
	r.targetView = nv
	r.vcStarted = time.Now()
	if r.vcTimeout < r.opts.ViewChangeTimeout*maxViewChangeBackoff {
		r.vcTimeout *= 2
	}
	r.viewChangesTotal++

	vc := &Message{
		Type:        MsgViewChange,
		View:        nv,
		Seq:         r.stableSeq,
		StateDigest: r.stableDigest,
		Checkpoints: r.stableProof,
		Prepared:    r.preparedCertsLocked(),
		ReplicaID:   r.id,
	}
	vc.Sign(r.priv)
	r.storeViewChangeLocked(vc)
	r.broadcast(vc)
	r.event("view_change", "from_view=%d to_view=%d suspected_primary=%s new_primary=%s", from, nv, r.cfg.Primary(from), r.cfg.Primary(nv))
	r.tryNewViewLocked(nv)
}

func (r *Replica) storeViewChangeLocked(m *Message) {
	set, ok := r.viewChanges[m.View]
	if !ok {
		set = make(map[string]*Message)
		r.viewChanges[m.View] = set
	}
	set[m.ReplicaID] = m
}

func (r *Replica) onViewChangeLocked(m *Message) {
	if m.View <= r.view {
		return
	}
	if err := r.validateViewChange(m); err != nil {
		r.rejectLocked("invalid_view_change", m)
		return
	}
	r.storeViewChangeLocked(m)

	// Liveness rule: join a view change once f + 1 replicas ask for a view above ours.
	current := r.view
	if r.inViewChange {
		current = r.targetView
	}
	senders := make(map[string]bool)
	minView := uint64(math.MaxUint64)
	for v, set := range r.viewChanges {
		if v <= current {
			continue
		}
		for id := range set {
			senders[id] = true
		}
		if v < minView {
			minView = v
		}
	}
	if len(senders) >= r.cfg.F+1 && minView != math.MaxUint64 {
		r.startViewChangeLocked(minView)
	}
	if r.cfg.Primary(m.View) == r.id {
		r.tryNewViewLocked(m.View)
	}
}

// validateViewChange checks the stable checkpoint proof and every prepared certificate.
func (r *Replica) validateViewChange(m *Message) error {
	if m.Type != MsgViewChange {
		return fmt.Errorf("not a view change")
	}
	if err := r.validateCheckpointProof(&CheckpointProof{Seq: m.Seq, StateDigest: m.StateDigest, Proof: m.Checkpoints}); err != nil {
		return err
	}
	for _, c := range m.Prepared {
		if err := r.validatePreparedCert(c, m.Seq, m.View); err != nil {
			return err
		}
	}
	return nil
}

func (r *Replica) validatePreparedCert(c *PreparedCert, low, newView uint64) error {
	if c == nil || c.PrePrepare == nil {
		return fmt.Errorf("empty prepared certificate")
	}
	pp := c.PrePrepare
	if pp.Type != MsgPrePrepare || pp.View >= newView || pp.Seq <= low || pp.Seq > low+r.window() {
		return fmt.Errorf("prepared certificate has an invalid pre-prepare")
	}
	primary := r.cfg.Primary(pp.View)
	pk, _ := r.cfg.ReplicaKey(primary)
	if pp.ReplicaID != primary || !pp.VerifySig(pk) {
		return fmt.Errorf("prepared certificate pre-prepare is not signed by the primary")
	}
	if pp.Request == nil || pp.Request.Digest() != pp.Digest || pp.Request.Validate(r.cfg) != nil {
		return fmt.Errorf("prepared certificate carries an invalid request")
	}
	seen := make(map[string]bool)
	for _, p := range c.Prepares {
		if p == nil || p.Type != MsgPrepare || p.View != pp.View || p.Seq != pp.Seq || p.Digest != pp.Digest || p.ReplicaID == primary || seen[p.ReplicaID] {
			continue
		}
		key, ok := r.cfg.ReplicaKey(p.ReplicaID)
		if !ok || !p.VerifySig(key) {
			continue
		}
		seen[p.ReplicaID] = true
	}
	if len(seen) < 2*r.cfg.F {
		return fmt.Errorf("prepared certificate has %d valid prepares, need %d", len(seen), 2*r.cfg.F)
	}
	return nil
}

// computeNewView derives, deterministically from a set of view changes, the pre-prepares
// of the new view, the stable checkpoint it starts from, and the highest prepared sequence.
func (r *Replica) computeNewView(nv uint64, vcs []*Message) (pps []*Message, minS, maxS uint64, best *Message) {
	for _, vc := range vcs {
		if best == nil || vc.Seq > minS {
			minS = vc.Seq
			best = vc
		}
	}
	maxS = minS
	chosen := make(map[uint64]*Message)
	for _, vc := range vcs {
		for _, c := range vc.Prepared {
			pp := c.PrePrepare
			if pp.Seq <= minS {
				continue
			}
			if pp.Seq > maxS {
				maxS = pp.Seq
			}
			if cur, ok := chosen[pp.Seq]; !ok || pp.View > cur.View {
				chosen[pp.Seq] = pp
			}
		}
	}
	primary := r.cfg.Primary(nv)
	for s := minS + 1; s <= maxS; s++ {
		req := NoopRequest(s)
		digest := req.Digest()
		if pp, ok := chosen[s]; ok {
			req, digest = pp.Request, pp.Digest
		}
		pps = append(pps, &Message{Type: MsgPrePrepare, View: nv, Seq: s, Digest: digest, ReplicaID: primary, Request: req})
	}
	return pps, minS, maxS, best
}

func (r *Replica) tryNewViewLocked(nv uint64) {
	if r.cfg.Primary(nv) != r.id || r.view >= nv || r.newViewSent[nv] {
		return
	}
	set := r.viewChanges[nv]
	if len(set) < r.cfg.Quorum() {
		return
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	vcs := make([]*Message, 0, r.cfg.Quorum())
	for _, id := range ids[:r.cfg.Quorum()] {
		vcs = append(vcs, set[id])
	}
	pps, _, _, _ := r.computeNewView(nv, vcs)
	for _, pp := range pps {
		pp.Sign(r.priv)
	}
	nvMsg := &Message{Type: MsgNewView, View: nv, ReplicaID: r.id, ViewChanges: vcs, PrePrepares: pps}
	nvMsg.Sign(r.priv)
	r.newViewSent[nv] = true
	r.broadcast(nvMsg)
	r.installNewViewLocked(nv, vcs, pps)
}

func (r *Replica) onNewViewLocked(m *Message) {
	if m.View <= r.view {
		return
	}
	if m.ReplicaID != r.cfg.Primary(m.View) {
		r.rejectLocked("new_view_not_from_primary", m)
		return
	}
	seen := make(map[string]bool)
	for _, vc := range m.ViewChanges {
		if vc == nil || vc.View != m.View || seen[vc.ReplicaID] {
			r.rejectLocked("invalid_new_view", m)
			return
		}
		key, ok := r.cfg.ReplicaKey(vc.ReplicaID)
		if !ok || !vc.VerifySig(key) || r.validateViewChange(vc) != nil {
			r.rejectLocked("invalid_new_view", m)
			return
		}
		seen[vc.ReplicaID] = true
	}
	if len(seen) < r.cfg.Quorum() {
		r.rejectLocked("invalid_new_view", m)
		return
	}
	expected, _, _, _ := r.computeNewView(m.View, m.ViewChanges)
	if len(expected) != len(m.PrePrepares) {
		r.rejectLocked("invalid_new_view", m)
		return
	}
	pk, _ := r.cfg.ReplicaKey(m.ReplicaID)
	for i, got := range m.PrePrepares {
		exp := expected[i]
		if got == nil || got.Type != MsgPrePrepare || got.View != m.View || got.Seq != exp.Seq || got.Digest != exp.Digest ||
			got.ReplicaID != m.ReplicaID || got.Request == nil || got.Request.Digest() != got.Digest || !got.VerifySig(pk) {
			r.rejectLocked("invalid_new_view", m)
			return
		}
	}
	r.installNewViewLocked(m.View, m.ViewChanges, m.PrePrepares)
}

func (r *Replica) installNewViewLocked(nv uint64, vcs []*Message, pps []*Message) {
	_, minS, maxS, best := r.computeNewView(nv, vcs)
	r.view = nv
	r.inViewChange = false
	r.targetView = nv
	r.store.SetMeta("view", strconv.FormatUint(nv, 10))

	if best != nil && minS > r.stableSeq {
		r.setStableLocked(minS, best.StateDigest, best.Checkpoints)
	}
	for _, pp := range pps {
		r.acceptPrePrepareLocked(pp)
	}
	next := maxS
	if r.lastExecuted > next {
		next = r.lastExecuted
	}
	r.nextSeq = next + 1

	for v := range r.viewChanges {
		if v <= nv {
			delete(r.viewChanges, v)
		}
	}
	now := time.Now()
	for _, p := range r.pending {
		p.since = now
	}
	r.event("new_view", "view=%d primary=%s reproposed=%d", nv, r.cfg.Primary(nv), len(pps))

	buffered := r.future
	r.future = nil
	for _, m := range buffered {
		if m.View == nv {
			r.dispatchLocked(m)
		} else if m.View > nv {
			r.future = append(r.future, m)
		}
	}

	for d, p := range r.pending {
		if r.assignedLocked(d) != nil {
			continue
		}
		if r.cfg.Primary(nv) == r.id {
			r.proposeLocked(p.req, d)
		} else {
			r.forwardToPrimary(p.req)
		}
	}
}
