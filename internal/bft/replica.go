package bft

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Byzantine behaviors a replica can be started with (validation only).
const (
	ByzantineNone       = ""
	ByzantineTamper     = "tamper"
	ByzantineEquivocate = "equivocate"
	ByzantineSilent     = "silent"
	ByzantineForge      = "forge"
)

// TamperOffset is added to every temperature a tampering replica stores and reports.
const TamperOffset = 50.0

var (
	// ErrForbidden is returned for messages or requests with invalid authentication.
	ErrForbidden = errors.New("forbidden: invalid authentication")
	// ErrMalformed is returned for structurally invalid messages.
	ErrMalformed = errors.New("malformed message")
	// ErrNotReady is returned by snapshot reads above the replica's last executed sequence.
	ErrNotReady = errors.New("replica has not executed the requested sequence yet")
)

// Options configures a replica.
type Options struct {
	ID                 string
	Config             *Config
	PrivateKey         ed25519.PrivateKey
	DBPath             string
	FQSN               string        // registry name, included in every BFT_EVENT for incident localization
	ViewChangeTimeout  time.Duration // base timeout before suspecting the primary (default 2s)
	CheckpointInterval uint64        // K: checkpoint every K executed requests (default 50)
	ClientWait         time.Duration // how long a client request waits for execution (default 4s)
	SyncInterval       time.Duration // how often to look for newer views and checkpoints (default 2s)
	RetransmitInterval time.Duration // minimum time between two transmissions of this replica's votes for one entry (default 500ms)
	Byzantine          string        // one of the Byzantine* modes
	Logger             *log.Logger
	EventLog           *EventLog // optional BFT_EVENT file for the SIEM (nil: process log only)
	HTTPClient         *http.Client
}

type pendingReq struct {
	req   *Request
	since time.Time
}

type entry struct {
	seq        uint64
	view       uint64
	prePrepare *Message
	request    *Request
	digest     string
	prepares   map[string]*Message // key: view/replica
	commits    map[string]*Message // key: view/replica
	headers    map[uint64]map[string]string
	reported   map[uint64]bool
	prepared   bool
	committed  bool
	lastSent   time.Time // last (re)transmission of this replica's own votes for the entry
}

func msgKey(view uint64, replica string) string {
	return strconv.FormatUint(view, 10) + "/" + replica
}

// reset prepares the entry for a pre-prepare in a new view, keeping votes for that view or later.
func (e *entry) reset(view uint64) {
	e.view = view
	e.prePrepare = nil
	e.request = nil
	e.digest = ""
	e.prepared = false
	e.committed = false
	e.lastSent = time.Time{}
	for k, m := range e.prepares {
		if m.View < view {
			delete(e.prepares, k)
		}
	}
	for k, m := range e.commits {
		if m.View < view {
			delete(e.commits, k)
		}
	}
}

// Replica is one member of the BFT storage cluster.
type Replica struct {
	opts   Options
	cfg    *Config
	id     string
	priv   ed25519.PrivateKey
	store  *Store
	logger *log.Logger
	client *http.Client

	mu           sync.Mutex
	view         uint64
	inViewChange bool
	targetView   uint64
	vcStarted    time.Time
	vcTimeout    time.Duration
	lastExecuted uint64
	stateDigest  string
	nextSeq      uint64
	log          map[uint64]*entry
	stableSeq    uint64
	stableDigest string
	stableProof  []*Message
	checkpoints  map[uint64]map[string]*Message
	pending      map[string]*pendingReq
	waiters      map[string][]chan *Reply
	viewChanges  map[uint64]map[string]*Message
	newViewSent  map[uint64]bool
	future       []*Message
	transferring bool
	// peersExecuted is the highest request that f + 1 peers report as executed (so at least
	// one correct replica executed it): above lastExecuted, this replica is the one behind.
	peersExecuted uint64
	peersSynced   bool // f + 1 peers answered a sync since the replica started

	// metrics
	executedTotal       uint64
	viewChangesTotal    uint64
	equivocationsTotal  uint64
	stateTransfersTotal uint64
	repairsTotal        uint64
	rejected            map[string]uint64
	sentMsgs            msgCounter
	recvMsgs            msgCounter

	stopOnce sync.Once
	stopCh   chan struct{}
}

// NewReplica creates a replica, restoring its executed state from its own database.
func NewReplica(opts Options) (*Replica, error) {
	if opts.Config == nil {
		return nil, fmt.Errorf("missing BFT config")
	}
	pub, ok := opts.Config.ReplicaKey(opts.ID)
	if !ok {
		return nil, fmt.Errorf("replica %q is not in the BFT config", opts.ID)
	}
	if len(opts.PrivateKey) != ed25519.PrivateKeySize || !bytes.Equal(opts.PrivateKey.Public().(ed25519.PublicKey), pub) {
		return nil, fmt.Errorf("private key does not match the public key of replica %q", opts.ID)
	}
	switch opts.Byzantine {
	case ByzantineNone, ByzantineTamper, ByzantineEquivocate, ByzantineSilent, ByzantineForge:
	default:
		return nil, fmt.Errorf("unknown Byzantine mode %q", opts.Byzantine)
	}
	if opts.ViewChangeTimeout <= 0 {
		opts.ViewChangeTimeout = 2 * time.Second
	}
	if opts.CheckpointInterval == 0 {
		opts.CheckpointInterval = 50
	}
	if opts.ClientWait <= 0 {
		opts.ClientWait = 4 * time.Second
	}
	if opts.SyncInterval <= 0 {
		opts.SyncInterval = 2 * time.Second
	}
	if opts.RetransmitInterval <= 0 {
		opts.RetransmitInterval = 500 * time.Millisecond
	}
	if opts.Logger == nil {
		opts.Logger = log.Default()
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 2 * time.Second, Transport: NewPeerTransport()}
	}
	if opts.DBPath == "" {
		opts.DBPath = "replica_" + opts.ID + ".db"
	}

	store, err := OpenStore(opts.DBPath)
	if err != nil {
		return nil, err
	}
	lastExec, state, err := store.LastExecuted()
	if err != nil {
		store.Close()
		return nil, fmt.Errorf("failed to read replica state: %w", err)
	}

	r := &Replica{
		opts:         opts,
		cfg:          opts.Config,
		id:           opts.ID,
		priv:         opts.PrivateKey,
		store:        store,
		logger:       opts.Logger,
		client:       opts.HTTPClient,
		vcTimeout:    opts.ViewChangeTimeout,
		lastExecuted: lastExec,
		stateDigest:  state,
		stableDigest: GenesisDigest,
		log:          make(map[uint64]*entry),
		checkpoints:  make(map[uint64]map[string]*Message),
		pending:      make(map[string]*pendingReq),
		waiters:      make(map[string][]chan *Reply),
		viewChanges:  make(map[uint64]map[string]*Message),
		newViewSent:  make(map[uint64]bool),
		rejected:     make(map[string]uint64),
		stopCh:       make(chan struct{}),
	}
	r.view = store.GetView()
	r.targetView = r.view
	if raw, ok, _ := store.GetMeta("stable_proof"); ok {
		var cp CheckpointProof
		if json.Unmarshal([]byte(raw), &cp) == nil && r.validateCheckpointProof(&cp) == nil {
			r.stableSeq, r.stableDigest, r.stableProof = cp.Seq, cp.StateDigest, cp.Proof
		}
	}
	r.nextSeq = r.lastExecuted + 1
	return r, nil
}

// Start checks the restored state against the persisted stable checkpoint, then launches
// the view-change timer and the synchronization loop.
func (r *Replica) Start() {
	if r.opts.Byzantine == ByzantineSilent {
		return
	}
	r.mu.Lock()
	if r.stableSeq > 0 && r.stableSeq <= r.lastExecuted {
		if own, err := r.store.StateAt(r.stableSeq); err == nil && own != r.stableDigest {
			r.event("state_divergence", "seq=%d own_digest=%s stable_digest=%s detected_at=startup", r.stableSeq, shortDigest(own), shortDigest(r.stableDigest))
			if r.opts.Byzantine == ByzantineNone {
				r.repairLocked()
			}
		}
	}
	if r.lastExecuted < r.stableSeq {
		go r.stateTransfer()
	}
	r.mu.Unlock()
	go r.timerLoop()
	go r.syncLoop()
	if r.opts.Byzantine == ByzantineForge {
		go r.forgeLoop()
	}
}

// Stop stops background loops and closes the database.
func (r *Replica) Stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
		r.mu.Lock()
		r.store.Close()
		r.mu.Unlock()
	})
}

// ID returns the replica ID.
func (r *Replica) ID() string { return r.id }

// event writes a structured BFT_EVENT line for the SIEM (process log and optional event file).
func (r *Replica) event(kind, format string, args ...any) {
	EmitEvent(r.logger, r.opts.EventLog, kind, "replica=%s fqsn=%s %s", r.id, r.opts.FQSN, fmt.Sprintf(format, args...))
}

func (r *Replica) rejectLocked(reason string, m *Message) {
	r.rejected[reason]++
	if m != nil {
		r.event("rejected_message", "reason=%s msg_type=%s claimed_sender=%s view=%d seq=%d", reason, m.Type, m.ReplicaID, m.View, m.Seq)
	} else {
		r.event("rejected_message", "reason=%s", reason)
	}
}

func (r *Replica) window() uint64 { return 2 * r.opts.CheckpointInterval }

func (r *Replica) inWatermarks(seq uint64) bool {
	return seq > r.stableSeq && seq <= r.stableSeq+r.window()
}

func (r *Replica) entryLocked(seq uint64) *entry {
	e, ok := r.log[seq]
	if !ok {
		e = &entry{
			seq:      seq,
			prepares: make(map[string]*Message),
			commits:  make(map[string]*Message),
			headers:  make(map[uint64]map[string]string),
			reported: make(map[uint64]bool),
		}
		r.log[seq] = e
	}
	return e
}

// ---------------------------------------------------------------------------
// Networking
// ---------------------------------------------------------------------------

func (r *Replica) post(url string, body []byte) {
	resp, err := r.client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func (r *Replica) sendRaw(id string, m *Message) {
	body := mustMarshal(m)
	r.sentMsgs.add(m.Type, 1)
	go r.post(r.cfg.ReplicaURL(id)+"/bft/message", body)
}

func (r *Replica) sendTo(id string, m *Message) {
	if r.opts.Byzantine == ByzantineSilent {
		return
	}
	r.sendRaw(id, m)
}

func (r *Replica) broadcast(m *Message) {
	if r.opts.Byzantine == ByzantineSilent {
		return
	}
	body := mustMarshal(m)
	for _, rep := range r.cfg.Replicas {
		if rep.ID == r.id {
			continue
		}
		r.sentMsgs.add(m.Type, 1)
		go r.post(r.cfg.ReplicaURL(rep.ID)+"/bft/message", body)
	}
}

func (r *Replica) forwardToPrimary(req *Request) {
	if r.opts.Byzantine == ByzantineSilent {
		return
	}
	primary := r.cfg.Primary(r.view)
	if primary == r.id {
		return
	}
	body := mustMarshal(req)
	go r.post(r.cfg.ReplicaURL(primary)+"/bft/forward", body)
}

// ---------------------------------------------------------------------------
// Client requests
// ---------------------------------------------------------------------------

// SubmitRequest handles a client request and blocks until it is executed (or ctx ends),
// returning this replica's signed reply.
func (r *Replica) SubmitRequest(ctx context.Context, req *Request) (*Reply, error) {
	if req == nil || req.IsNoop() || req.Validate(r.cfg) != nil {
		r.mu.Lock()
		r.rejectLocked("invalid_client_request", nil)
		r.mu.Unlock()
		return nil, ErrForbidden
	}
	d := req.Digest()

	r.mu.Lock()
	if rep := r.replyForLocked(req, d); rep != nil {
		r.mu.Unlock()
		return rep, nil
	}
	ch := make(chan *Reply, 1)
	r.waiters[d] = append(r.waiters[d], ch)
	r.addPendingLocked(req, d)
	r.handleRequestLocked(req, d)
	r.mu.Unlock()

	select {
	case rep := <-ch:
		return rep, nil
	case <-ctx.Done():
		r.mu.Lock()
		ws := r.waiters[d]
		for i, w := range ws {
			if w == ch {
				r.waiters[d] = append(ws[:i], ws[i+1:]...)
				break
			}
		}
		if len(r.waiters[d]) == 0 {
			delete(r.waiters, d)
		}
		r.mu.Unlock()
		return nil, ctx.Err()
	}
}

// Forward handles a request forwarded by a backup to the primary.
func (r *Replica) Forward(req *Request) error {
	if req == nil || req.IsNoop() || req.Validate(r.cfg) != nil {
		r.mu.Lock()
		r.rejectLocked("invalid_forwarded_request", nil)
		r.mu.Unlock()
		return ErrForbidden
	}
	d := req.Digest()
	r.mu.Lock()
	defer r.mu.Unlock()
	if rec, _ := r.store.FindExecuted(d); rec != nil {
		return nil
	}
	if r.cfg.Primary(r.view) == r.id {
		r.addPendingLocked(req, d)
		r.proposeLocked(req, d)
	}
	return nil
}

func (r *Replica) addPendingLocked(req *Request, d string) {
	if _, ok := r.pending[d]; !ok {
		r.pending[d] = &pendingReq{req: req, since: time.Now()}
	}
}

func (r *Replica) handleRequestLocked(req *Request, d string) {
	if r.inViewChange {
		return
	}
	if r.cfg.Primary(r.view) == r.id {
		r.proposeLocked(req, d)
	} else {
		r.forwardToPrimary(req)
	}
}

func (r *Replica) assignedLocked(d string) *entry {
	for _, e := range r.log {
		if e.prePrepare != nil && e.view == r.view && e.digest == d && e.seq > r.lastExecuted {
			return e
		}
	}
	return nil
}

// proposeLocked assigns the next sequence number to a request (primary only).
func (r *Replica) proposeLocked(req *Request, d string) {
	if r.inViewChange || r.cfg.Primary(r.view) != r.id {
		return
	}
	if e := r.assignedLocked(d); e != nil {
		if !e.committed && r.retransmitDueLocked(e) {
			r.broadcast(e.prePrepare) // retransmission for a retried request
		}
		return
	}
	if rec, _ := r.store.FindExecuted(d); rec != nil {
		return
	}
	if r.nextSeq <= r.lastExecuted {
		r.nextSeq = r.lastExecuted + 1
	}
	if r.nextSeq > r.stableSeq+r.window() {
		return // outside the high watermark: stays pending until the next stable checkpoint
	}
	seq := r.nextSeq
	r.nextSeq++

	pp := &Message{Type: MsgPrePrepare, View: r.view, Seq: seq, Digest: d, ReplicaID: r.id, Request: req}
	pp.Sign(r.priv)
	e := r.entryLocked(seq)
	e.reset(r.view)
	e.prePrepare, e.request, e.digest = pp, req, d
	r.recordHeaderLocked(e, pp.View, pp.Digest, pp.Sig)

	e.lastSent = time.Now()
	if r.opts.Byzantine == ByzantineEquivocate {
		r.equivocateLocked(pp)
	} else {
		r.broadcast(pp)
	}
	r.checkPreparedLocked(e)
}

func (r *Replica) proposePendingLocked() {
	if r.inViewChange || r.cfg.Primary(r.view) != r.id {
		return
	}
	list := make([]*pendingReq, 0, len(r.pending))
	for _, p := range r.pending {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].since.Before(list[j].since) })
	for _, p := range list {
		r.proposeLocked(p.req, p.req.Digest())
	}
}

// ---------------------------------------------------------------------------
// Replica-to-replica messages
// ---------------------------------------------------------------------------

// Receive authenticates and processes a consensus message.
func (r *Replica) Receive(m *Message) error {
	if m == nil || m.ReplicaID == "" {
		return ErrMalformed
	}
	switch m.Type {
	case MsgPrePrepare, MsgPrepare, MsgCommit, MsgCheckpoint, MsgViewChange, MsgNewView:
	default:
		return ErrMalformed
	}
	r.recvMsgs.add(m.Type, 1)
	key, ok := r.cfg.ReplicaKey(m.ReplicaID)
	if !ok || m.ReplicaID == r.id {
		r.mu.Lock()
		r.rejectLocked("unknown_sender", m)
		r.mu.Unlock()
		return ErrForbidden
	}
	if !m.VerifySig(key) {
		r.mu.Lock()
		r.rejectLocked("bad_signature", m)
		r.event("forged_message", "msg_type=%s claimed_sender=%s view=%d seq=%d", m.Type, m.ReplicaID, m.View, m.Seq)
		r.mu.Unlock()
		return ErrForbidden
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dispatchLocked(m)
	return nil
}

func (r *Replica) dispatchLocked(m *Message) {
	switch m.Type {
	case MsgPrePrepare:
		r.onPrePrepareLocked(m)
	case MsgPrepare:
		r.onPrepareLocked(m)
	case MsgCommit:
		r.onCommitLocked(m)
	case MsgCheckpoint:
		r.onCheckpointLocked(m)
	case MsgViewChange:
		r.onViewChangeLocked(m)
	case MsgNewView:
		r.onNewViewLocked(m)
	}
}

// bufferLocked keeps normal-case messages for a future view until its NEW-VIEW arrives.
func (r *Replica) bufferLocked(m *Message) {
	const maxFuture = 4096
	if len(r.future) >= maxFuture {
		r.future = r.future[1:]
	}
	r.future = append(r.future, m)
}

// recordHeaderLocked remembers primary-signed pre-prepare headers; two different digests
// for the same (view, seq) are proof that the primary equivocated.
func (r *Replica) recordHeaderLocked(e *entry, view uint64, digest, sig string) {
	hs, ok := e.headers[view]
	if !ok {
		hs = make(map[string]string)
		e.headers[view] = hs
	}
	if _, seen := hs[digest]; !seen {
		hs[digest] = sig
	}
	if len(hs) > 1 && !e.reported[view] {
		e.reported[view] = true
		digests := make([]string, 0, len(hs))
		for d := range hs {
			digests = append(digests, shortDigest(d))
		}
		sort.Strings(digests)
		r.equivocationsTotal++
		primary := r.cfg.Primary(view)
		r.event("equivocation", "primary=%s view=%d seq=%d conflicting_digests=%v evidence=signed_pre_prepare_headers", primary, view, e.seq, digests)
		if view == r.view {
			r.startViewChangeLocked(view + 1)
		}
	}
}

func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

func (r *Replica) onPrePrepareLocked(m *Message) {
	if m.ReplicaID != r.cfg.Primary(m.View) {
		r.rejectLocked("pre_prepare_not_from_primary", m)
		return
	}
	if m.View > r.view {
		r.bufferLocked(m)
		return
	}
	if m.View < r.view || r.inViewChange {
		return
	}
	if !r.inWatermarks(m.Seq) {
		if m.Seq > r.lastExecuted {
			r.rejectLocked("outside_watermarks", m)
		}
		return
	}
	if m.Request == nil || m.Request.Digest() != m.Digest {
		r.rejectLocked("digest_mismatch", m)
		return
	}
	if err := m.Request.Validate(r.cfg); err != nil {
		r.rejectLocked("invalid_request", m)
		return
	}
	r.acceptPrePrepareLocked(m)
}

// acceptPrePrepareLocked installs a valid pre-prepare and, on a backup, sends PREPARE.
// A replica still votes for a re-proposed seq it has already executed (as long as the digest
// matches what it executed), so that lagging replicas can gather a 2f + 1 quorum in a new
// view; the request is never executed twice because execution only advances lastExecuted + 1.
func (r *Replica) acceptPrePrepareLocked(m *Message) {
	if m.Seq <= r.lastExecuted {
		executed, err := r.store.DigestAt(m.Seq)
		if err != nil {
			return
		}
		if executed != m.Digest {
			r.rejectLocked("conflicts_with_executed", m)
			return
		}
	}
	e := r.entryLocked(m.Seq)
	r.recordHeaderLocked(e, m.View, m.Digest, m.Sig)
	if e.prePrepare != nil && e.view == m.View {
		if e.digest == m.Digest {
			r.retransmitLocked(e)
		}
		return
	}
	e.reset(m.View)
	e.prePrepare, e.request, e.digest = m, m.Request, m.Digest
	if !m.Request.IsNoop() && m.Seq > r.lastExecuted {
		r.addPendingLocked(m.Request, m.Digest)
	}
	if r.id != r.cfg.Primary(m.View) {
		p := &Message{Type: MsgPrepare, View: m.View, Seq: m.Seq, Digest: m.Digest, ReplicaID: r.id, PrimarySig: m.Sig}
		p.Sign(r.priv)
		e.prepares[msgKey(p.View, r.id)] = p
		e.lastSent = time.Now()
		r.broadcast(p)
	}
	r.checkPreparedLocked(e)
}

// retransmitDueLocked reports whether this replica may send its votes for e again, and if so
// records the transmission. The client sends every request to all n replicas and each backup
// forwards it to the primary, so near-simultaneous copies of one request reach the primary
// (and duplicate PRE-PREPAREs reach the backups). Retransmitting on each copy multiplied the
// normal-case cost of 2n(n - 1) messages per request (3x at n = 4, 4.8x at n = 7, measured by
// scripts/run_bft_benchmark.sh); a retry that arrives later than RetransmitInterval, after a
// real message loss, is still answered.
func (r *Replica) retransmitDueLocked(e *entry) bool {
	now := time.Now()
	if !e.lastSent.IsZero() && now.Sub(e.lastSent) < r.opts.RetransmitInterval {
		return false
	}
	e.lastSent = now
	return true
}

// retransmitLocked resends this replica's votes for an entry (used when a request is retried).
func (r *Replica) retransmitLocked(e *entry) {
	if !r.retransmitDueLocked(e) {
		return
	}
	if r.id == r.cfg.Primary(e.view) {
		r.broadcast(e.prePrepare)
	} else if p, ok := e.prepares[msgKey(e.view, r.id)]; ok {
		r.broadcast(p)
	}
	if c, ok := e.commits[msgKey(e.view, r.id)]; ok {
		r.broadcast(c)
	}
}

func (r *Replica) onPrepareLocked(m *Message) {
	primary := r.cfg.Primary(m.View)
	if m.ReplicaID == primary {
		r.rejectLocked("prepare_from_primary", m)
		return
	}
	if m.View > r.view {
		r.bufferLocked(m)
		return
	}
	if m.View < r.view || r.inViewChange {
		return
	}
	if !r.inWatermarks(m.Seq) {
		return
	}
	pk, _ := r.cfg.ReplicaKey(primary)
	header := prePrepareHeader(m.View, m.Seq, m.Digest, primary)
	if !verify(pk, header.signingBytes(), m.PrimarySig) {
		r.rejectLocked("invalid_primary_signature", m)
		return
	}
	e := r.entryLocked(m.Seq)
	k := msgKey(m.View, m.ReplicaID)
	if old, ok := e.prepares[k]; ok && old.Digest != m.Digest {
		r.rejectLocked("conflicting_prepare", m)
		return
	}
	e.prepares[k] = m
	r.recordHeaderLocked(e, m.View, m.Digest, m.PrimarySig)
	r.checkPreparedLocked(e)
}

func (r *Replica) onCommitLocked(m *Message) {
	if m.View > r.view {
		r.bufferLocked(m)
		return
	}
	if m.View < r.view || r.inViewChange {
		return
	}
	if !r.inWatermarks(m.Seq) {
		return
	}
	e := r.entryLocked(m.Seq)
	k := msgKey(m.View, m.ReplicaID)
	if old, ok := e.commits[k]; ok && old.Digest != m.Digest {
		r.rejectLocked("conflicting_commit", m)
		return
	}
	e.commits[k] = m
	r.checkCommittedLocked(e)
}

func (r *Replica) matchingPreparesLocked(e *entry) []*Message {
	primary := r.cfg.Primary(e.view)
	var out []*Message
	for _, p := range e.prepares {
		if p.View == e.view && p.Digest == e.digest && p.ReplicaID != primary {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ReplicaID < out[j].ReplicaID })
	return out
}

func (r *Replica) checkPreparedLocked(e *entry) {
	if e.prePrepare == nil || e.view != r.view || r.inViewChange {
		return
	}
	if !e.prepared && len(r.matchingPreparesLocked(e)) >= 2*r.cfg.F {
		e.prepared = true
		c := &Message{Type: MsgCommit, View: e.view, Seq: e.seq, Digest: e.digest, ReplicaID: r.id}
		c.Sign(r.priv)
		e.commits[msgKey(c.View, r.id)] = c
		e.lastSent = time.Now()
		r.broadcast(c)
	}
	r.checkCommittedLocked(e)
}

func (r *Replica) checkCommittedLocked(e *entry) {
	if !e.prepared || e.committed {
		return
	}
	count := 0
	for _, c := range e.commits {
		if c.View == e.view && c.Digest == e.digest {
			count++
		}
	}
	if count >= r.cfg.Quorum() {
		e.committed = true
		r.executeReadyLocked()
	}
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

func (r *Replica) executeReadyLocked() {
	for {
		e, ok := r.log[r.lastExecuted+1]
		if !ok || !e.committed {
			return
		}
		if err := r.executeLocked(e.seq, e.view, e.request, e.digest); err != nil {
			r.logger.Printf("[BFT] replica %s failed to execute seq %d: %v", r.id, e.seq, err)
			return
		}
	}
}

func tamperTemperature(t float64) float64 {
	return math.Round((t+TamperOffset)*100) / 100
}

// outcome is the deterministic effect of executing a request: the result and the stored value.
func outcome(req *Request, alreadyExecuted bool) (string, float64) {
	switch {
	case req.IsNoop():
		return ResultNoop, 0
	case alreadyExecuted:
		return ResultDuplicate, 0
	default:
		return ResultStored, req.Temperature
	}
}

// executeLocked applies the request at seq (which must be lastExecuted + 1).
func (r *Replica) executeLocked(seq, view uint64, req *Request, d string) error {
	rec, err := r.store.FindExecuted(d)
	if err != nil {
		return err
	}
	result, stored := outcome(req, !req.IsNoop() && rec != nil)
	if result == ResultStored && r.opts.Byzantine == ByzantineTamper {
		stored = tamperTemperature(req.Temperature)
	}
	newState := ChainDigest(r.stateDigest, StateElement(d, result, stored))
	if err := r.store.Apply(appliedEntry{Seq: seq, View: view, Request: req, Digest: d, StateDigest: newState, Result: result, StoredTemp: stored}); err != nil {
		return err
	}
	r.lastExecuted = seq
	r.stateDigest = newState
	r.executedTotal++
	r.vcTimeout = r.opts.ViewChangeTimeout
	delete(r.pending, d)

	if ws := r.waiters[d]; len(ws) > 0 {
		rep := r.replyForLocked(req, d)
		for _, ch := range ws {
			select {
			case ch <- rep:
			default:
			}
		}
		delete(r.waiters, d)
	}

	if seq%r.opts.CheckpointInterval == 0 {
		cp := &Message{Type: MsgCheckpoint, Seq: seq, StateDigest: newState, ReplicaID: r.id}
		cp.Sign(r.priv)
		r.broadcast(cp)
		r.recordCheckpointLocked(cp)
	}
	return nil
}

// replyForLocked builds the signed reply for an already executed request (nil otherwise).
func (r *Replica) replyForLocked(req *Request, d string) *Reply {
	rec, err := r.store.FindExecuted(d)
	if err != nil || rec == nil {
		return nil
	}
	rep := &Reply{
		ReplicaID:   r.id,
		View:        r.view,
		ClientID:    req.ClientID,
		ClientSeq:   req.ClientSeq,
		Seq:         rec.Seq,
		Result:      rec.Result,
		DeviceID:    rec.DeviceID,
		Temperature: rec.Temperature,
		StateDigest: rec.StateDigest,
	}
	rep.Sign(r.priv)
	return rep
}

// ---------------------------------------------------------------------------
// Checkpoints
// ---------------------------------------------------------------------------

func (r *Replica) onCheckpointLocked(m *Message) {
	r.recordCheckpointLocked(m)
}

func (r *Replica) recordCheckpointLocked(m *Message) {
	if m.Seq <= r.stableSeq || m.Seq%r.opts.CheckpointInterval != 0 {
		return
	}
	set, ok := r.checkpoints[m.Seq]
	if !ok {
		set = make(map[string]*Message)
		r.checkpoints[m.Seq] = set
	}
	set[m.ReplicaID] = m

	groups := make(map[string][]*Message)
	for _, cp := range set {
		groups[cp.StateDigest] = append(groups[cp.StateDigest], cp)
	}
	for digest, msgs := range groups {
		if len(msgs) >= r.cfg.Quorum() {
			sort.Slice(msgs, func(i, j int) bool { return msgs[i].ReplicaID < msgs[j].ReplicaID })
			r.setStableLocked(m.Seq, digest, msgs[:r.cfg.Quorum()])
			return
		}
	}
}

func (r *Replica) setStableLocked(seq uint64, digest string, proof []*Message) {
	if seq <= r.stableSeq {
		return
	}
	if seq <= r.lastExecuted {
		if own, err := r.store.StateAt(seq); err == nil && own != digest {
			r.event("state_divergence", "seq=%d own_digest=%s stable_digest=%s", seq, shortDigest(own), shortDigest(digest))
			if r.opts.Byzantine == ByzantineNone {
				r.repairLocked()
			}
		}
	}
	r.stableSeq, r.stableDigest, r.stableProof = seq, digest, proof
	if raw, err := json.Marshal(CheckpointProof{Seq: seq, StateDigest: digest, Proof: proof}); err == nil {
		r.store.SetMeta("stable_proof", string(raw))
	}
	for s := range r.log {
		if s <= seq {
			delete(r.log, s)
		}
	}
	for s := range r.checkpoints {
		if s <= seq {
			delete(r.checkpoints, s)
		}
	}
	if r.lastExecuted < seq {
		go r.stateTransfer()
	}
	r.proposePendingLocked()
}

// repairLocked discards a local state that disagrees with a stable checkpoint signed by
// 2f + 1 replicas (for example, after the replica was compromised and restored) and rebuilds
// it through state transfer. Committed entries still in the message log are re-executed.
func (r *Replica) repairLocked() {
	if err := r.store.Reset(); err != nil {
		r.logger.Printf("[BFT] replica %s failed to reset its corrupted state: %v", r.id, err)
		return
	}
	r.lastExecuted = 0
	r.stateDigest = GenesisDigest
	r.repairsTotal++
	r.event("state_repair", "reason=state_divergence action=reset_and_state_transfer")
}

// validateCheckpointProof checks 2f + 1 distinct, correctly signed, matching CHECKPOINTs.
func (r *Replica) validateCheckpointProof(cp *CheckpointProof) error {
	if cp.Seq == 0 {
		if cp.StateDigest != GenesisDigest {
			return fmt.Errorf("checkpoint 0 must carry the genesis digest")
		}
		return nil
	}
	seen := make(map[string]bool)
	for _, m := range cp.Proof {
		if m == nil || m.Type != MsgCheckpoint || m.Seq != cp.Seq || m.StateDigest != cp.StateDigest || seen[m.ReplicaID] {
			continue
		}
		key, ok := r.cfg.ReplicaKey(m.ReplicaID)
		if !ok || !m.VerifySig(key) {
			continue
		}
		seen[m.ReplicaID] = true
	}
	if len(seen) < r.cfg.Quorum() {
		return fmt.Errorf("checkpoint proof for seq %d has %d valid signatures, need %d", cp.Seq, len(seen), r.cfg.Quorum())
	}
	return nil
}
