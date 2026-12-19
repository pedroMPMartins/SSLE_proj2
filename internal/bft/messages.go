package bft

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
)

// Consensus message types.
const (
	MsgPrePrepare = "PRE-PREPARE"
	MsgPrepare    = "PREPARE"
	MsgCommit     = "COMMIT"
	MsgCheckpoint = "CHECKPOINT"
	MsgViewChange = "VIEW-CHANGE"
	MsgNewView    = "NEW-VIEW"
)

// Operation types carried by a request.
const (
	OpStore = "store"
	OpNoop  = "noop"
)

// Execution results returned in replies.
const (
	ResultStored    = "stored"
	ResultDuplicate = "duplicate"
	ResultNoop      = "noop"
)

// GenesisDigest is the state digest before any request has been executed.
var GenesisDigest = Digest([]byte("ssle-bft-genesis"))

// Digest returns the hex SHA-256 digest of data.
func Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ChainDigest extends the state hash chain: state_s = H(state_{s-1} || element_s), where the
// element describes what executing seq s did to the state (see StateElement).
func ChainDigest(prev, element string) string {
	return Digest([]byte(prev + element))
}

// StateElement describes one execution step: the request digest, the result, and the value
// actually stored. Including the stored value makes the state digest cover the telemetry
// table itself, so a replica that stores altered values diverges at the next checkpoint.
func StateElement(requestDigest, result string, stored float64) string {
	return requestDigest + "|" + result + "|" + strconv.FormatFloat(stored, 'g', -1, 64)
}

func mustMarshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		// Only plain structs are marshalled here, so this cannot happen.
		panic(fmt.Sprintf("bft: canonical encoding failed: %v", err))
	}
	return b
}

func sign(priv ed25519.PrivateKey, data []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, data))
}

func verify(pub ed25519.PublicKey, data []byte, sig string) bool {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, data, raw)
}

// Request is a client operation submitted for ordering. The timestamp is chosen by the
// client so that execution is deterministic on every replica.
type Request struct {
	ClientID    string  `json:"client_id"`
	ClientSeq   uint64  `json:"client_seq"`
	Timestamp   int64   `json:"timestamp"` // Unix milliseconds
	Op          string  `json:"op"`
	DeviceID    string  `json:"device_id,omitempty"`
	Temperature float64 `json:"temperature"`
	Sig         string  `json:"sig,omitempty"`
}

func (r *Request) signingBytes() []byte {
	c := *r
	c.Sig = ""
	return mustMarshal(c)
}

// Digest is the request digest (signature excluded), used for ordering and deduplication.
func (r *Request) Digest() string { return Digest(r.signingBytes()) }

// Sign signs the request with the client's key.
func (r *Request) Sign(priv ed25519.PrivateKey) { r.Sig = sign(priv, r.signingBytes()) }

// IsNoop reports whether the request is a null request.
func (r *Request) IsNoop() bool { return r.Op == OpNoop }

// Validate checks the request structure and, for client requests, the client signature.
func (r *Request) Validate(cfg *Config) error {
	if r.IsNoop() {
		if r.ClientID != "" || r.DeviceID != "" || r.Temperature != 0 || r.Timestamp != 0 || r.Sig != "" {
			return fmt.Errorf("malformed null request")
		}
		return nil
	}
	if r.Op != OpStore {
		return fmt.Errorf("unknown operation %q", r.Op)
	}
	if r.DeviceID == "" {
		return fmt.Errorf("missing device_id")
	}
	key, ok := cfg.ClientKey(r.ClientID)
	if !ok {
		return fmt.Errorf("unknown client %q", r.ClientID)
	}
	if !verify(key, r.signingBytes(), r.Sig) {
		return fmt.Errorf("invalid client signature")
	}
	return nil
}

// NoopRequest is the null request used by a new primary to fill sequence gaps.
func NoopRequest(seq uint64) *Request {
	return &Request{Op: OpNoop, ClientSeq: seq}
}

// Message is the envelope for every replica-to-replica consensus message.
type Message struct {
	Type      string `json:"type"`
	View      uint64 `json:"view"`
	Seq       uint64 `json:"seq"`
	Digest    string `json:"digest,omitempty"`
	ReplicaID string `json:"replica_id"`

	// PREPARE: the primary's signature on the PRE-PREPARE header the backup accepted.
	// Two such headers with different digests for the same (view, seq) prove equivocation.
	PrimarySig string `json:"primary_sig,omitempty"`

	// PRE-PREPARE: the request itself (bound by Digest, not covered by the signature).
	Request *Request `json:"request,omitempty"`

	// CHECKPOINT: state digest at Seq. VIEW-CHANGE: digest of the stable checkpoint.
	StateDigest string `json:"state_digest,omitempty"`

	// VIEW-CHANGE: proof of the stable checkpoint and prepared certificates above it.
	Checkpoints []*Message      `json:"checkpoints,omitempty"`
	Prepared    []*PreparedCert `json:"prepared,omitempty"`

	// NEW-VIEW: the view changes used and the pre-prepares for the new view.
	ViewChanges []*Message `json:"view_changes,omitempty"`
	PrePrepares []*Message `json:"pre_prepares,omitempty"`

	Sig string `json:"sig,omitempty"`
}

// PreparedCert proves that a request was prepared: a pre-prepare plus 2f matching prepares.
type PreparedCert struct {
	PrePrepare *Message   `json:"pre_prepare"`
	Prepares   []*Message `json:"prepares"`
}

func (m *Message) signingBytes() []byte {
	c := *m
	c.Sig = ""
	c.Request = nil
	return mustMarshal(c)
}

// Sign signs the message with the replica's key.
func (m *Message) Sign(priv ed25519.PrivateKey) { m.Sig = sign(priv, m.signingBytes()) }

// VerifySig checks the message signature against the given public key.
func (m *Message) VerifySig(pub ed25519.PublicKey) bool { return verify(pub, m.signingBytes(), m.Sig) }

// prePrepareHeader rebuilds the signed part of a pre-prepare, so that the primary signature
// carried by a PREPARE can be checked without the request itself.
func prePrepareHeader(view, seq uint64, digest, primary string) *Message {
	return &Message{Type: MsgPrePrepare, View: view, Seq: seq, Digest: digest, ReplicaID: primary}
}

// Reply is a replica's signed answer to a client write request.
type Reply struct {
	ReplicaID   string  `json:"replica_id"`
	View        uint64  `json:"view"`
	ClientID    string  `json:"client_id"`
	ClientSeq   uint64  `json:"client_seq"`
	Seq         uint64  `json:"seq"`
	Result      string  `json:"result"`
	DeviceID    string  `json:"device_id,omitempty"`
	Temperature float64 `json:"temperature"`
	StateDigest string  `json:"state_digest"`
	Sig         string  `json:"sig,omitempty"`
}

func (r *Reply) signingBytes() []byte {
	c := *r
	c.Sig = ""
	return mustMarshal(c)
}

// Sign signs the reply.
func (r *Reply) Sign(priv ed25519.PrivateKey) { r.Sig = sign(priv, r.signingBytes()) }

// VerifySig checks the reply signature.
func (r *Reply) VerifySig(pub ed25519.PublicKey) bool { return verify(pub, r.signingBytes(), r.Sig) }

// MatchKey identifies the content that f + 1 replicas must agree on.
func (r *Reply) MatchKey() string {
	return fmt.Sprintf("%s|%d|%d|%s|%s|%v|%s", r.ClientID, r.ClientSeq, r.Seq, r.Result, r.DeviceID, r.Temperature, r.StateDigest)
}

// StatusReply is a replica's signed progress report, used to choose the snapshot sequence.
type StatusReply struct {
	ReplicaID    string `json:"replica_id"`
	View         uint64 `json:"view"`
	InViewChange bool   `json:"in_view_change"`
	LastExecuted uint64 `json:"last_executed"`
	StateDigest  string `json:"state_digest"`
	StableSeq    uint64 `json:"stable_seq"`
	Nonce        string `json:"nonce"`
	Sig          string `json:"sig,omitempty"`
}

func (s *StatusReply) signingBytes() []byte {
	c := *s
	c.Sig = ""
	return mustMarshal(c)
}

// Sign signs the status.
func (s *StatusReply) Sign(priv ed25519.PrivateKey) { s.Sig = sign(priv, s.signingBytes()) }

// VerifySig checks the status signature.
func (s *StatusReply) VerifySig(pub ed25519.PublicKey) bool {
	return verify(pub, s.signingBytes(), s.Sig)
}

// QueryReply is a replica's signed answer to a snapshot read.
type QueryReply struct {
	ReplicaID   string  `json:"replica_id"`
	Upto        uint64  `json:"upto"`
	StateDigest string  `json:"state_digest"`
	Count       int64   `json:"count"`
	Average     float64 `json:"average"`
	Nonce       string  `json:"nonce"`
	Sig         string  `json:"sig,omitempty"`
}

func (q *QueryReply) signingBytes() []byte {
	c := *q
	c.Sig = ""
	return mustMarshal(c)
}

// Sign signs the query reply.
func (q *QueryReply) Sign(priv ed25519.PrivateKey) { q.Sig = sign(priv, q.signingBytes()) }

// VerifySig checks the query reply signature.
func (q *QueryReply) VerifySig(pub ed25519.PublicKey) bool {
	return verify(pub, q.signingBytes(), q.Sig)
}

// MatchKey identifies the content that f + 1 replicas must agree on.
func (q *QueryReply) MatchKey() string {
	return fmt.Sprintf("%d|%s|%d|%v", q.Upto, q.StateDigest, q.Count, q.Average)
}

// LogEntry is one executed sequence number, served during state transfer.
type LogEntry struct {
	Seq     uint64   `json:"seq"`
	Request *Request `json:"request"`
}

// CheckpointProof is a stable checkpoint: 2f + 1 matching signed CHECKPOINT messages.
type CheckpointProof struct {
	Seq         uint64     `json:"seq"`
	StateDigest string     `json:"state_digest"`
	Proof       []*Message `json:"proof"`
}
