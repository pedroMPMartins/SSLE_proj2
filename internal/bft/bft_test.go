package bft

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Configuration and cryptography
// ---------------------------------------------------------------------------

// TestConfigValidation verifies quorum sizes and rejection of invalid memberships.
func TestConfigValidation(t *testing.T) {
	dep, err := GenerateDeployment([]string{"http://a", "http://b", "http://c", "http://d"}, []string{"ingestion"})
	if err != nil {
		t.Fatalf("GenerateDeployment failed: %v", err)
	}
	cfg := dep.Config
	if cfg.N != 4 || cfg.F != 1 || cfg.Quorum() != 3 || cfg.ReplyQuorum() != 2 {
		t.Errorf("Expected n=4 f=1 quorum=3 reply quorum=2, got n=%d f=%d quorum=%d reply=%d", cfg.N, cfg.F, cfg.Quorum(), cfg.ReplyQuorum())
	}
	if cfg.Primary(0) != "r1" || cfg.Primary(1) != "r2" || cfg.Primary(5) != "r2" {
		t.Errorf("Expected primary rotation r1, r2 and view 5 -> r2, got %s, %s, %s", cfg.Primary(0), cfg.Primary(1), cfg.Primary(5))
	}

	// Round trip through JSON
	raw, _ := cfg.Marshal()
	parsed, err := ParseConfig(raw)
	if err != nil || parsed.N != 4 || parsed.F != 1 {
		t.Fatalf("Config JSON round trip failed: %v", err)
	}

	// n = 7 tolerates f = 2
	dep7, _ := GenerateDeployment([]string{"1", "2", "3", "4", "5", "6", "7"}, nil)
	if dep7.Config.F != 2 || dep7.Config.Quorum() != 5 {
		t.Errorf("Expected n=7 to give f=2 and quorum=5, got f=%d quorum=%d", dep7.Config.F, dep7.Config.Quorum())
	}

	// Invalid memberships
	bad := []string{
		`{"n":4,"f":2,"replicas":[]}`,
		strings.Replace(string(raw), `"f": 1`, `"f": 2`, 1),
		strings.Replace(string(raw), `"id": "r2"`, `"id": "r1"`, 1),
		strings.Replace(string(raw), cfg.Replicas[0].PublicKey, "bm90LWEta2V5", 1),
	}
	for i, b := range bad {
		if _, err := ParseConfig([]byte(b)); err == nil {
			t.Errorf("Invalid config #%d was accepted", i)
		}
	}

	// A replica refuses to start with a key that does not match its public key
	_, wrongKey, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := NewReplica(Options{ID: "r1", Config: cfg, PrivateKey: wrongKey, DBPath: filepath.Join(t.TempDir(), "x.db")}); err == nil {
		t.Errorf("Replica started with a mismatched private key")
	}
	if _, err := NewClient(cfg, "ingestion", wrongKey); err == nil {
		t.Errorf("Client created with a mismatched private key")
	}
}

// TestMessageSigning verifies signatures over messages, requests and replies.
func TestMessageSigning(t *testing.T) {
	dep, _ := GenerateDeployment([]string{"http://a", "http://b", "http://c", "http://d"}, []string{"ingestion"})
	cfg := dep.Config

	req := &Request{ClientID: "ingestion", ClientSeq: 7, Timestamp: 1700000000000, Op: OpStore, DeviceID: "dev", Temperature: 21.5}
	before := req.Digest()
	req.Sign(dep.ClientKeys["ingestion"])
	if req.Digest() != before {
		t.Errorf("Request digest must not depend on the signature")
	}
	if err := req.Validate(cfg); err != nil {
		t.Errorf("Valid client request rejected: %v", err)
	}
	tampered := *req
	tampered.Temperature = 99.9
	if err := tampered.Validate(cfg); err == nil {
		t.Errorf("Tampered client request accepted")
	}
	unknown := *req
	unknown.ClientID = "intruder"
	if err := unknown.Validate(cfg); err == nil {
		t.Errorf("Request from an unknown client accepted")
	}

	m := &Message{Type: MsgPrepare, View: 0, Seq: 1, Digest: req.Digest(), ReplicaID: "r2"}
	m.Sign(dep.ReplicaKeys["r2"])
	pk2, _ := cfg.ReplicaKey("r2")
	pk3, _ := cfg.ReplicaKey("r3")
	if !m.VerifySig(pk2) {
		t.Errorf("Valid message signature rejected")
	}
	if m.VerifySig(pk3) {
		t.Errorf("Message signature verified with another replica's key")
	}
	m.Seq = 2
	if m.VerifySig(pk2) {
		t.Errorf("Modified message still verified")
	}

	// The pre-prepare signature covers the header only, so a PREPARE can carry it as evidence
	pp := &Message{Type: MsgPrePrepare, View: 3, Seq: 9, Digest: req.Digest(), ReplicaID: "r4", Request: req}
	pp.Sign(dep.ReplicaKeys["r4"])
	pk4, _ := cfg.ReplicaKey("r4")
	header := prePrepareHeader(3, 9, req.Digest(), "r4")
	if !verify(pk4, header.signingBytes(), pp.Sig) {
		t.Errorf("Pre-prepare signature does not verify against its header")
	}

	if ChainDigest(GenesisDigest, "a") == ChainDigest(GenesisDigest, "b") {
		t.Errorf("State chain must depend on the request digest")
	}
}

// TestStoreDeterminism verifies the replica database: deduplication, aggregation and log entries.
func TestStoreDeterminism(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatalf("OpenStore failed: %v", err)
	}
	defer s.Close()

	seq, state, err := s.LastExecuted()
	if err != nil || seq != 0 || state != GenesisDigest {
		t.Fatalf("Empty store should be at seq 0 with the genesis digest, got %d %s %v", seq, state, err)
	}

	state = GenesisDigest
	temps := []float64{20.0, 21.5, 23.25}
	for i, temp := range temps {
		req := &Request{ClientID: "c", ClientSeq: uint64(i + 1), Op: OpStore, DeviceID: "d", Temperature: temp}
		d := req.Digest()
		state = ChainDigest(state, StateElement(d, ResultStored, temp))
		if err := s.Apply(appliedEntry{Seq: uint64(i + 1), Request: req, Digest: d, StateDigest: state, Result: ResultStored, StoredTemp: temp}); err != nil {
			t.Fatalf("Apply failed: %v", err)
		}
	}
	count, avg, err := s.Aggregate(3)
	if err != nil || count != 3 || avg != 21.58 {
		t.Errorf("Expected count 3 and average 21.58, got %d %v (%v)", count, avg, err)
	}
	count, avg, _ = s.Aggregate(2)
	if count != 2 || avg != 20.75 {
		t.Errorf("Expected snapshot at seq 2 to give count 2 and average 20.75, got %d %v", count, avg)
	}
	entries, _ := s.Entries(2, 3)
	if len(entries) != 2 || entries[0].Seq != 2 || entries[1].Request.Temperature != 23.25 {
		t.Errorf("Entries(2,3) returned unexpected data: %+v", entries)
	}
	first := &Request{ClientID: "c", ClientSeq: 1, Op: OpStore, DeviceID: "d", Temperature: 20.0}
	rec, _ := s.FindExecuted(first.Digest())
	if rec == nil || rec.Seq != 1 || rec.Result != ResultStored {
		t.Errorf("FindExecuted did not return the first execution: %+v", rec)
	}
	last, lastState, _ := s.LastExecuted()
	if last != 3 || lastState != state {
		t.Errorf("LastExecuted mismatch: %d %s", last, lastState)
	}
}

// ---------------------------------------------------------------------------
// Normal operation
// ---------------------------------------------------------------------------

// TestNormalCaseCommitAndSnapshotRead verifies that writes commit on every replica with
// identical state, and that the snapshot read returns the correct average.
func TestNormalCaseCommitAndSnapshotRead(t *testing.T) {
	c := newTestCluster(t, 4, nil)

	temps := []float64{20.0, 22.0, 24.0, 26.0}
	for i, temp := range temps {
		res := c.mustStore(temp)
		if res.Reply.Seq != uint64(i+1) || res.Reply.Result != ResultStored || res.Reply.Temperature != temp {
			t.Errorf("Unexpected reply for write %d: %+v", i+1, res.Reply)
		}
		if len(res.Agreeing) < 2 {
			t.Errorf("Write accepted with fewer than f+1 agreeing replicas: %v", res.Agreeing)
		}
	}

	waitFor(t, 3*time.Second, "all replicas to execute 4 requests", func() bool {
		for i := range c.replicas {
			if c.lastExecuted(i) != 4 {
				return false
			}
		}
		return true
	})
	digest := c.replicas[0].Status("").StateDigest
	for i, r := range c.replicas {
		if st := r.Status(""); st.StateDigest != digest {
			t.Errorf("Replica %d diverged: %s vs %s", i+1, st.StateDigest, digest)
		}
	}

	read, err := c.client.ReadAverage(context.Background())
	if err != nil {
		t.Fatalf("ReadAverage failed: %v", err)
	}
	if read.Average == nil || *read.Average != 23.0 || read.Count != 4 || read.Upto != 4 {
		t.Errorf("Expected average 23.0 over 4 readings at seq 4, got %+v", read)
	}
	if len(read.Divergent) != 0 {
		t.Errorf("No replica should diverge in the normal case, got %v", read.Divergent)
	}

	// A retried request is answered from the reply cache, not executed twice
	req := &Request{ClientID: "ingestion", ClientSeq: 42, Timestamp: time.Now().UnixMilli(), Op: OpStore, DeviceID: "retry", Temperature: 19.0}
	req.Sign(c.dep.ClientKeys["ingestion"])
	first, err := c.client.Submit(context.Background(), req)
	if err != nil {
		t.Fatalf("First submission failed: %v", err)
	}
	second, err := c.client.Submit(context.Background(), req)
	if err != nil || second.Reply.Seq != first.Reply.Seq {
		t.Errorf("Retried request was not deduplicated: first seq %d, second %+v (%v)", first.Reply.Seq, second, err)
	}
}

// TestCheckpointAndStateTransfer verifies that a crashed replica rejoins: the others keep
// committing, checkpoints become stable, and the restarted replica catches up by state transfer.
func TestCheckpointAndStateTransfer(t *testing.T) {
	c := newTestCluster(t, 4, nil)
	c.mustStore(20.0)

	c.crash(3) // r4 is not the primary of view 0
	for i := 0; i < 11; i++ {
		c.mustStore(21.0 + float64(i))
	}
	waitFor(t, 3*time.Second, "a stable checkpoint at seq 10 on r1", func() bool {
		return c.replicas[0].StableCheckpoint().Seq >= 10
	})
	if c.lastExecuted(3) >= 10 {
		t.Fatalf("Crashed replica should not have executed past seq 10 yet")
	}

	c.start(3)
	waitFor(t, 5*time.Second, "restarted r4 to catch up to the stable checkpoint", func() bool {
		return c.lastExecuted(3) >= 10
	})
	stable := c.replicas[0].StableCheckpoint()
	own, err := c.replicas[3].store.StateAt(stable.Seq)
	if err != nil || own != stable.StateDigest {
		t.Errorf("State after transfer does not match the stable checkpoint: %s vs %s (%v)", own, stable.StateDigest, err)
	}
	c.replicas[3].mu.Lock()
	transfers := c.replicas[3].stateTransfersTotal
	c.replicas[3].mu.Unlock()
	if transfers == 0 {
		t.Errorf("Expected r4 to recover through state transfer")
	}
}

// ---------------------------------------------------------------------------
// Tolerating f = 1 Byzantine replica
// ---------------------------------------------------------------------------

// TestCommitWithOneFaultyReplica verifies that every Byzantine behavior of a single replica
// (backup or primary) is tolerated: writes commit and reads return the correct value.
func TestCommitWithOneFaultyReplica(t *testing.T) {
	cases := []struct {
		name    string
		replica string
		mode    string
	}{
		{"tampering backup", "r3", ByzantineTamper},
		{"silent backup", "r3", ByzantineSilent},
		{"forging backup", "r3", ByzantineForge},
		{"silent primary", "r1", ByzantineSilent},
		{"equivocating primary", "r1", ByzantineEquivocate},
		{"tampering primary", "r1", ByzantineTamper},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestCluster(t, 4, map[string]string{tc.replica: tc.mode})
			temps := []float64{20.0, 22.0, 24.0}
			for _, temp := range temps {
				res := c.mustStore(temp)
				if res.Reply.Temperature != temp {
					t.Errorf("Accepted a tampered value: stored %.2f, reply %.2f", temp, res.Reply.Temperature)
				}
				if contains(res.Agreeing, tc.replica) && tc.mode == ByzantineTamper {
					t.Errorf("Tampering replica %s counted among agreeing replicas", tc.replica)
				}
			}

			read, err := c.client.ReadAverage(context.Background())
			if err != nil {
				t.Fatalf("ReadAverage failed: %v", err)
			}
			if read.Average == nil || *read.Average != 22.0 || read.Count != 3 {
				t.Errorf("Expected correct average 22.0 over 3 readings, got %+v", read)
			}
			if tc.mode == ByzantineTamper {
				waitFor(t, 2*time.Second, "tampering replica to have executed", func() bool {
					idx := int(tc.replica[1] - '1')
					return c.lastExecuted(idx) >= 3
				})
				read, err = c.client.ReadAverage(context.Background())
				if err != nil || contains(read.Agreeing, tc.replica) {
					t.Errorf("Tampering replica %s must not be part of the accepted read: %+v (%v)", tc.replica, read, err)
				}
			}

			switch tc.mode {
			case ByzantineSilent, ByzantineEquivocate:
				if tc.replica == "r1" {
					for i := 1; i < 4; i++ {
						if st := c.replicas[i].Status(""); st.View == 0 {
							t.Errorf("Replica r%d is still in view 0 after the primary failed", i+1)
						}
					}
				}
			}
			if tc.mode == ByzantineEquivocate {
				var detected uint64
				for i := 1; i < 4; i++ {
					c.replicas[i].mu.Lock()
					detected += c.replicas[i].equivocationsTotal
					c.replicas[i].mu.Unlock()
				}
				if detected == 0 {
					t.Errorf("No backup detected the equivocating primary")
				}
			}
			if tc.mode == ByzantineForge {
				waitFor(t, 3*time.Second, "forged messages to be rejected by every correct replica", func() bool {
					for _, i := range []int{0, 1, 3} {
						r := c.replicas[i]
						r.mu.Lock()
						n := r.rejected["bad_signature"] + r.rejected["unknown_sender"]
						r.mu.Unlock()
						if n == 0 {
							return false
						}
					}
					return true
				})
			}
		})
	}
}

// TestNoCommitWithFPlusOneFaultyReplicas verifies the limit of the guarantee: with f + 1 = 2
// silent replicas, no quorum of 2f + 1 can form, so nothing commits and the client gets no result.
func TestNoCommitWithFPlusOneFaultyReplicas(t *testing.T) {
	c := newTestCluster(t, 4, map[string]string{"r3": ByzantineSilent, "r4": ByzantineSilent})
	c.client.Timeout = 2 * time.Second

	_, err := c.store(25.0)
	if !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("Expected ErrNoQuorum with 2 silent replicas, got %v", err)
	}
	for i := 0; i < 2; i++ {
		if got := c.lastExecuted(i); got != 0 {
			t.Errorf("Correct replica r%d executed seq %d without a 2f+1 quorum", i+1, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Authentication
// ---------------------------------------------------------------------------

func postJSON(t *testing.T, url string, v any) int {
	t.Helper()
	body, _ := json.Marshal(v)
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s failed: %v", url, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// TestForgedSignaturesRejected verifies that messages and requests with invalid signatures
// are refused with HTTP 403, counted in the metrics, and never affect the state.
func TestForgedSignaturesRejected(t *testing.T) {
	c := newTestCluster(t, 4, nil)
	target := c.servers[1].URL
	_, attackerKey, _ := ed25519.GenerateKey(rand.Reader)

	// Before any rejection every known reason is already exported at 0, so Prometheus sees the
	// first forged message as an increase (BFTForgedMessages)
	resp, err := http.Get(target + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	before, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, reason := range RejectReasons {
		if !regexp.MustCompile(`bft_rejected_messages_total\{[^}]*reason="` + reason + `"\} 0\n`).Match(before) {
			t.Errorf("Metrics before any rejection missing reason %q at 0", reason)
		}
	}

	// 1. COMMIT impersonating r3, signed with an attacker key
	forged := &Message{Type: MsgCommit, View: 0, Seq: 1, Digest: Digest([]byte("x")), ReplicaID: "r3"}
	forged.Sign(attackerKey)
	if code := postJSON(t, target+"/bft/message", forged); code != http.StatusForbidden {
		t.Errorf("Forged COMMIT returned HTTP %d, expected 403", code)
	}

	// 2. PRE-PREPARE impersonating the primary, with a garbage signature
	noop := NoopRequest(1)
	garbage := &Message{Type: MsgPrePrepare, View: 0, Seq: 1, Digest: noop.Digest(), ReplicaID: "r1", Request: noop, Sig: "Z2FyYmFnZQ=="}
	if code := postJSON(t, target+"/bft/message", garbage); code != http.StatusForbidden {
		t.Errorf("Garbage-signed PRE-PREPARE returned HTTP %d, expected 403", code)
	}

	// 3. Message from an identity outside the replica set
	outsider := &Message{Type: MsgPrepare, View: 0, Seq: 1, Digest: noop.Digest(), ReplicaID: "r99"}
	outsider.Sign(attackerKey)
	if code := postJSON(t, target+"/bft/message", outsider); code != http.StatusForbidden {
		t.Errorf("Message from unknown replica returned HTTP %d, expected 403", code)
	}

	// 4. A replica's valid signature on a message claiming to be from another replica
	impersonation := &Message{Type: MsgPrepare, View: 0, Seq: 1, Digest: noop.Digest(), ReplicaID: "r4"}
	impersonation.Sign(c.dep.ReplicaKeys["r3"])
	if code := postJSON(t, target+"/bft/message", impersonation); code != http.StatusForbidden {
		t.Errorf("Impersonated message returned HTTP %d, expected 403", code)
	}

	// 5. Client request with a forged signature
	req := &Request{ClientID: "ingestion", ClientSeq: 1, Timestamp: time.Now().UnixMilli(), Op: OpStore, DeviceID: "evil", Temperature: 99.0}
	req.Sign(attackerKey)
	if code := postJSON(t, target+"/bft/request", req); code != http.StatusForbidden {
		t.Errorf("Forged client request returned HTTP %d, expected 403", code)
	}

	// 6. Correctly signed but structurally invalid message is a bad request, not accepted
	if code := postJSON(t, target+"/bft/message", map[string]string{"type": "BOGUS", "replica_id": "r3"}); code != http.StatusBadRequest {
		t.Errorf("Unknown message type returned HTTP %d, expected 400", code)
	}

	resp, err = http.Get(target + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	metrics, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, reason := range []string{"bad_signature", "unknown_sender", "invalid_client_request"} {
		if !regexp.MustCompile(`reason="` + reason + `"\} [1-9]`).Match(metrics) {
			t.Errorf("Metrics do not count the rejections for reason %s", reason)
		}
	}
	for _, want := range []string{"bft_view{", "bft_last_executed_seq{"} {
		if !strings.Contains(string(metrics), want) {
			t.Errorf("Metrics missing %s", want)
		}
	}
	if got := c.lastExecuted(1); got != 0 {
		t.Errorf("Forged traffic changed the state: last executed %d", got)
	}

	// The cluster still works normally afterwards
	c.mustStore(21.0)
}

// TestInvalidViewChangeRejected verifies that a VIEW-CHANGE with a forged prepared
// certificate cannot be used to inject a request into the new view.
func TestInvalidViewChangeRejected(t *testing.T) {
	c := newTestCluster(t, 4, nil)
	r := c.replicas[1]

	evil := &Request{ClientID: "ingestion", ClientSeq: 1, Op: OpStore, DeviceID: "evil", Temperature: 99.0}
	evil.Sign(c.dep.ClientKeys["ingestion"])
	pp := &Message{Type: MsgPrePrepare, View: 0, Seq: 1, Digest: evil.Digest(), ReplicaID: "r1", Request: evil}
	pp.Sign(c.dep.ReplicaKeys["r4"]) // not the primary's key
	vc := &Message{
		Type: MsgViewChange, View: 1, Seq: 0, StateDigest: GenesisDigest, ReplicaID: "r4",
		Prepared: []*PreparedCert{{PrePrepare: pp}},
	}
	if err := r.validateViewChange(vc); err == nil {
		t.Errorf("View change with a forged prepared certificate was accepted")
	}

	// Stable checkpoint claims need 2f+1 signatures
	cp := &Message{Type: MsgCheckpoint, Seq: 5, StateDigest: "abc", ReplicaID: "r4"}
	cp.Sign(c.dep.ReplicaKeys["r4"])
	vc2 := &Message{Type: MsgViewChange, View: 1, Seq: 5, StateDigest: "abc", ReplicaID: "r4", Checkpoints: []*Message{cp}}
	if err := r.validateViewChange(vc2); err == nil {
		t.Errorf("View change with a single-signature checkpoint proof was accepted")
	}
}

// TestCorruptedReplicaRepairsItself verifies that the state digest covers the stored values:
// a replica that stored tampered values diverges from the stable checkpoint, and once it is
// restored to honest code it discards its corrupted state and rebuilds it by state transfer.
func TestCorruptedReplicaRepairsItself(t *testing.T) {
	c := newTestCluster(t, 4, map[string]string{"r3": ByzantineTamper})
	for i := 0; i < 6; i++ {
		c.mustStore(20.0 + float64(i))
	}
	waitFor(t, 3*time.Second, "a stable checkpoint at seq 5 on r1", func() bool {
		return c.replicas[0].StableCheckpoint().Seq >= 5
	})
	stable := c.replicas[0].StableCheckpoint()
	waitFor(t, 3*time.Second, "tampering r3 to execute seq 5", func() bool { return c.lastExecuted(2) >= 5 })
	if own, _ := c.replicas[2].store.StateAt(stable.Seq); own == stable.StateDigest {
		t.Fatalf("Tampering replica should not match the stable checkpoint digest")
	}

	// Restore r3 to honest code, keeping its corrupted database
	c.crash(2)
	delete(c.byz, "r3")
	c.start(2)
	waitFor(t, 5*time.Second, "r3 to repair its state to the stable checkpoint", func() bool {
		own, err := c.replicas[2].store.StateAt(stable.Seq)
		return err == nil && own == stable.StateDigest
	})
	c.replicas[2].mu.Lock()
	repairs := c.replicas[2].repairsTotal
	c.replicas[2].mu.Unlock()
	if repairs == 0 {
		t.Errorf("Expected r3 to report a state repair")
	}
	want, _ := c.replicas[0].Query(stable.Seq, "")
	got, err := c.replicas[2].Query(stable.Seq, "")
	if err != nil || got.Average != want.Average || got.StateDigest != want.StateDigest {
		t.Errorf("Repaired replica answers differently: %+v vs %+v (%v)", got, want, err)
	}
}

// TestLaggingCorruptedReplicaRepairsItself covers a corrupted replica that is also behind:
// every transfer fails to reproduce the checkpoint from its own state, and once f + 1 peers
// disagree with it the replica concludes its own state is corrupted and rebuilds it.
func TestLaggingCorruptedReplicaRepairsItself(t *testing.T) {
	c := newTestCluster(t, 4, map[string]string{"r3": ByzantineTamper})
	for i := 0; i < 3; i++ {
		c.mustStore(20.0 + float64(i))
	}
	waitFor(t, 3*time.Second, "tampering r3 to execute 3 requests", func() bool { return c.lastExecuted(2) >= 3 })

	c.crash(2)
	for i := 0; i < 8; i++ {
		c.mustStore(30.0 + float64(i))
	}
	waitFor(t, 3*time.Second, "a stable checkpoint at seq 10 on r1", func() bool {
		return c.replicas[0].StableCheckpoint().Seq >= 10
	})
	stable := c.replicas[0].StableCheckpoint()

	delete(c.byz, "r3")
	c.start(2)
	waitFor(t, 8*time.Second, "lagging corrupted r3 to repair and catch up", func() bool {
		own, err := c.replicas[2].store.StateAt(stable.Seq)
		return err == nil && own == stable.StateDigest
	})
}

// TestLaggingReplicaDoesNotSuspectPrimary verifies that a replica that restarts behind the
// others does not suspect a healthy primary while it waits for the next stable checkpoint.
// It cannot execute the requests that commit after its gap, so their timers would expire;
// a view change started alone would leave it out of the protocol (the others stay in the
// view), and the next real view change could skip a primary.
func TestLaggingReplicaDoesNotSuspectPrimary(t *testing.T) {
	c := newTestCluster(t, 4, nil)
	c.crash(3)
	for i := 0; i < 3; i++ {
		c.mustStore(20.0 + float64(i))
	}

	c.start(3)
	c.mustStore(23.0) // seq 4: committed by r1-r3, not executable on r4 (it misses 1-3)
	waitFor(t, 3*time.Second, "r1-r3 to execute seq 4", func() bool {
		return c.lastExecuted(0) >= 4 && c.lastExecuted(1) >= 4 && c.lastExecuted(2) >= 4
	})
	time.Sleep(1200 * time.Millisecond) // 3 request timeouts, no checkpoint before seq 5

	r4 := c.replicas[3]
	r4.mu.Lock()
	viewChanges, inViewChange, lastExecuted := r4.viewChangesTotal, r4.inViewChange, r4.lastExecuted
	r4.mu.Unlock()
	if lastExecuted >= 4 {
		t.Fatalf("Expected r4 to still miss seq 1-4 before the checkpoint, it executed up to %d", lastExecuted)
	}
	if viewChanges != 0 || inViewChange {
		t.Errorf("Lagging r4 suspected the healthy primary: %d view changes, in view change %v", viewChanges, inViewChange)
	}

	c.mustStore(24.0) // seq 5: stable checkpoint, r4 catches up by state transfer
	waitFor(t, 5*time.Second, "r4 to catch up at the checkpoint", func() bool { return c.lastExecuted(3) >= 5 })
	for i := 0; i < 4; i++ {
		if st := c.replicas[i].Status(""); st.View != 0 || st.InViewChange {
			t.Errorf("r%d left view 0 (view %d, in view change %v)", i+1, st.View, st.InViewChange)
		}
	}
	c.mustStore(25.0)
}

// TestRestartedReplicaWaitsForPeersBeforeSuspecting verifies that a replica that has just
// started does not suspect the primary before f + 1 peers have told it how far they are:
// until then it cannot tell whether a request waits for the primary or for its own catch-up.
func TestRestartedReplicaWaitsForPeersBeforeSuspecting(t *testing.T) {
	c := newTestCluster(t, 4, nil)
	c.mustStore(20.0)
	c.crash(3)

	id := c.id(3)
	r, err := NewReplica(Options{
		ID:         id,
		Config:     c.dep.Config,
		PrivateKey: c.dep.ReplicaKeys[id],
		DBPath:     filepath.Join(c.dir, id+".db"),
		Logger:     log.New(c.logs, id+" ", log.Lmicroseconds),
	})
	if err != nil {
		t.Fatalf("NewReplica failed: %v", err)
	}
	r.mu.Lock()
	behind := r.behindLocked()
	r.mu.Unlock()
	if !behind {
		t.Errorf("A replica that has not heard from its peers must not suspect the primary yet")
	}

	r.syncOnce() // r1-r3 answer
	r.mu.Lock()
	behind, synced := r.behindLocked(), r.peersSynced
	r.mu.Unlock()
	if !synced {
		t.Fatalf("Expected the sync with 3 live peers to count")
	}
	if behind {
		t.Errorf("A replica in the same state as its peers is not behind: its timers must run")
	}
	r.store.Close()
}

// TestNewViewLetsLaggingReplicasCatchUp covers a full watermark window with no stable
// checkpoint: only the lagging replica can complete the quorum for the checkpoint, so the
// replicas that already executed the window must still vote when the new view re-proposes it.
func TestNewViewLetsLaggingReplicasCatchUp(t *testing.T) {
	c := newTestCluster(t, 4, map[string]string{"r3": ByzantineTamper})
	c.crash(3)
	for i := 0; i < 10; i++ {
		c.mustStore(20.0 + float64(i))
	}
	if s := c.replicas[0].StableCheckpoint().Seq; s != 0 {
		t.Fatalf("Expected no stable checkpoint while r3 tampers and r4 is down, got %d", s)
	}

	c.crash(2)
	delete(c.byz, "r3")
	c.start(2)
	c.start(3)
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if _, err = c.store(30.0); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("Write did not commit after the view change: %v", err)
	}
	waitFor(t, 5*time.Second, "r4 to execute the re-proposed window and a stable checkpoint at 10", func() bool {
		return c.lastExecuted(3) >= 10 && c.replicas[0].StableCheckpoint().Seq >= 10
	})
	waitFor(t, 5*time.Second, "r3 to repair its tampered state", func() bool {
		stable := c.replicas[0].StableCheckpoint()
		own, err := c.replicas[2].store.StateAt(stable.Seq)
		return err == nil && own == stable.StateDigest
	})
}

// ---------------------------------------------------------------------------
// SIEM event file (BFT_EVENT_LOG)
// ---------------------------------------------------------------------------

// TestEventLogFile verifies the BFT_EVENT file sink: disabled when no path is set, shared by
// several writers in append mode, and one tagged, timestamped line per event.
func TestEventLogFile(t *testing.T) {
	if el, err := OpenEventLog(""); el != nil || err != nil {
		t.Fatalf("OpenEventLog(\"\") = %v, %v; expected a disabled (nil) sink", el, err)
	}
	// A nil sink only writes to the process log
	var procLog bytes.Buffer
	EmitEvent(log.New(&procLog, "", 0), nil, "view_change", "replica=%s", "r1")
	if got := procLog.String(); got != "[BFT_EVENT] type=view_change replica=r1\n" {
		t.Errorf("Unexpected process log line %q", got)
	}

	path := filepath.Join(t.TempDir(), "logs", "bft_events.log")
	a, err := OpenEventLog(path)
	if err != nil {
		t.Fatalf("OpenEventLog failed: %v", err)
	}
	b, err := OpenEventLog(path)
	if err != nil {
		t.Fatalf("Second OpenEventLog on the same file failed: %v", err)
	}
	EmitEvent(log.New(io.Discard, "", 0), a, "forged_message", "replica=r2 fqsn=%s claimed_sender=%s", "x.r2.storage-replica", "r3")
	EmitEvent(log.New(io.Discard, "", 0), b, "divergent_reply", "client=ingestion seq=%d divergent_replicas=%v", 7, []string{"r4"})
	a.Close()
	b.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("Reading the event file failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("Expected 2 event lines, got %d:\n%s", len(lines), raw)
	}
	want := []*regexp.Regexp{
		regexp.MustCompile(`^\[BFT_EVENT\] ts=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ type=forged_message replica=r2 fqsn=x\.r2\.storage-replica claimed_sender=r3$`),
		regexp.MustCompile(`^\[BFT_EVENT\] ts=\S+Z type=divergent_reply client=ingestion seq=7 divergent_replicas=\[r4\]$`),
	}
	for i, re := range want {
		if !re.MatchString(lines[i]) {
			t.Errorf("Event line %d %q does not match %s", i+1, lines[i], re)
		}
	}
}

// TestReplicaEventsReachEventLog verifies that a replica reports forged and rejected
// consensus messages to the event file with the fields the Wazuh decoder extracts.
func TestReplicaEventsReachEventLog(t *testing.T) {
	c := newTestCluster(t, 4, nil)
	_, attackerKey, _ := ed25519.GenerateKey(rand.Reader)
	forged := &Message{Type: MsgCommit, View: 0, Seq: 1, Digest: Digest([]byte("x")), ReplicaID: "r3"}
	forged.Sign(attackerKey)
	if code := postJSON(t, c.servers[1].URL+"/bft/message", forged); code != http.StatusForbidden {
		t.Fatalf("Forged COMMIT returned HTTP %d, expected 403", code)
	}

	events := c.events.String()
	forgedRe := regexp.MustCompile(`(?m)^\[BFT_EVENT\] ts=\S+ type=forged_message replica=r2 fqsn=\S+\.r2\.storage-replica msg_type=COMMIT claimed_sender=r3 view=0 seq=1$`)
	rejectedRe := regexp.MustCompile(`(?m)^\[BFT_EVENT\] ts=\S+ type=rejected_message replica=r2 fqsn=\S+ reason=bad_signature msg_type=COMMIT claimed_sender=r3 `)
	if !forgedRe.MatchString(events) {
		t.Errorf("No forged_message line for the impersonation of r3 in the event file:\n%s", events)
	}
	if !rejectedRe.MatchString(events) {
		t.Errorf("No rejected_message reason=bad_signature line in the event file:\n%s", events)
	}
	if strings.Contains(events, "replica=r1 ") || strings.Contains(events, "replica=r3 ") {
		t.Errorf("Replicas that never saw the forged message reported it:\n%s", events)
	}
}

// TestMessageCountersMeasureQuadraticCost checks the protocol message counters: in the normal
// case each committed request costs one PRE-PREPARE from the primary to the n - 1 backups, one
// PREPARE from each backup to the n - 1 others and one COMMIT from every replica to the n - 1
// others, i.e. 2n(n - 1) messages, and every message sent is counted as received by its peer.
// The copies of a request that every replica receives (client to all, backups forward to the
// primary) must not trigger extra retransmissions beyond that cost.
func TestMessageCountersMeasureQuadraticCost(t *testing.T) {
	for _, n := range []int{4, 7} {
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			c := newTestCluster(t, n, nil)
			const writes = 4 // below the checkpoint interval (5): no CHECKPOINT messages yet
			for i := 0; i < writes; i++ {
				c.mustStore(20.0 + float64(i))
			}
			waitFor(t, 5*time.Second, "all replicas to execute the writes", func() bool {
				for i := range c.replicas {
					if c.lastExecuted(i) != writes {
						return false
					}
				}
				return true
			})

			total := func() (sent, received map[string]uint64) {
				sent, received = map[string]uint64{}, map[string]uint64{}
				for _, r := range c.replicas {
					s, rc := r.MessageCounts()
					for _, typ := range MessageTypes {
						sent[typ] += s[typ]
						received[typ] += rc[typ]
					}
				}
				return sent, received
			}
			// Deliveries are asynchronous: wait until every message sent has been received.
			waitFor(t, 3*time.Second, "every sent message to be received", func() bool {
				s, rc := total()
				for _, typ := range MessageTypes {
					if s[typ] != rc[typ] {
						return false
					}
				}
				return true
			})
			sent, _ := total()

			nn := uint64(n)
			want := map[string]uint64{
				MsgPrePrepare: writes * (nn - 1),
				MsgPrepare:    writes * (nn - 1) * (nn - 1),
				MsgCommit:     writes * nn * (nn - 1),
			}
			for typ, min := range want {
				// Retransmissions can only add messages, never remove them.
				if sent[typ] < min {
					t.Errorf("%s messages sent = %d, want at least %d", typ, sent[typ], min)
				}
			}
			model := writes * 2 * nn * (nn - 1)
			if got := sent[MsgPrePrepare] + sent[MsgPrepare] + sent[MsgCommit]; got < model || got > model*5/4 {
				t.Errorf("Normal-case messages = %d, want %d (2n(n-1) per request, at most 25%% retransmissions)", got, model)
			}
			for _, typ := range []string{MsgViewChange, MsgNewView, MsgCheckpoint} {
				if sent[typ] != 0 {
					t.Errorf("Unexpected %s messages in the normal case: %d", typ, sent[typ])
				}
			}
			// Only the primary of view 0 (r1) sends PRE-PREPAREs.
			for i, r := range c.replicas[1:] {
				if s, _ := r.MessageCounts(); s[MsgPrePrepare] != 0 {
					t.Errorf("Backup r%d sent %d PRE-PREPAREs", i+2, s[MsgPrePrepare])
				}
			}

			// The counters are exported on /metrics, one line per type.
			resp, err := http.Get(c.servers[0].URL + "/metrics")
			if err != nil {
				t.Fatalf("GET /metrics failed: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			s0, _ := c.replicas[0].MessageCounts()
			for _, line := range []string{
				fmt.Sprintf(`bft_messages_sent_total{replica="r1",fqsn="%s",type="PRE-PREPARE"} %d`, c.replicas[0].opts.FQSN, s0[MsgPrePrepare]),
				fmt.Sprintf(`bft_messages_received_total{replica="r1",fqsn="%s",type="NEW-VIEW"} 0`, c.replicas[0].opts.FQSN),
			} {
				if !strings.Contains(string(body), line+"\n") {
					t.Errorf("/metrics is missing %q", line)
				}
			}
		})
	}
}

// TestRetransmissionsAreThrottled checks that a replica resends its votes for an entry only
// once RetransmitInterval has passed since it last sent them: near-simultaneous copies of a
// request are absorbed, a client retry after a real message loss is still answered.
func TestRetransmissionsAreThrottled(t *testing.T) {
	r := &Replica{opts: Options{RetransmitInterval: 50 * time.Millisecond}}
	e := &entry{}
	if !r.retransmitDueLocked(e) {
		t.Fatalf("An entry never sent must be transmittable")
	}
	if r.retransmitDueLocked(e) {
		t.Errorf("A copy arriving right after a transmission must not trigger a retransmission")
	}
	time.Sleep(60 * time.Millisecond)
	if !r.retransmitDueLocked(e) {
		t.Errorf("A retry after RetransmitInterval must trigger a retransmission")
	}
	e.reset(1)
	if !r.retransmitDueLocked(e) {
		t.Errorf("A new view must allow the entry's votes to be sent again")
	}
}
