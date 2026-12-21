package tests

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
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"simple_soa/internal/bft"
	"simple_soa/internal/function"
	"slices"
	"strings"
	"testing"
	"time"
)

// bftTestCluster is a 4-replica BFT storage cluster served over real HTTP, wired like the
// storage service in BFT mode: client endpoints behind the rate-limited DoS middleware,
// replica-to-replica endpoints behind the same middleware with rate limiting disabled.
type bftTestCluster struct {
	dep      *bft.Deployment
	urls     []string
	replicas []*bft.Replica
	servers  []*httptest.Server
	client   *bft.Client
}

func newBFTTestCluster(t *testing.T, byzantine map[string]string, clientRPS float64) *bftTestCluster {
	t.Helper()
	const n = 4

	listeners := make([]net.Listener, n)
	urls := make([]string, n)
	for i := range listeners {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Failed to reserve a replica port: %v", err)
		}
		listeners[i] = l
		urls[i] = "http://" + l.Addr().String()
	}

	dep, err := bft.GenerateDeployment(urls, []string{"ingestion"})
	if err != nil {
		t.Fatalf("Failed to generate BFT deployment: %v", err)
	}

	c := &bftTestCluster{dep: dep, urls: urls}
	dbDir := t.TempDir()
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("r%d", i+1)
		replica, err := bft.NewReplica(bft.Options{
			ID:                 id,
			Config:             dep.Config,
			PrivateKey:         dep.ReplicaKeys[id],
			DBPath:             filepath.Join(dbDir, "replica_"+id+".db"),
			FQSN:               "pt-aveiro.lab-ssle.test-host.test:storage-" + id + "." + id + ".storage-replica",
			ViewChangeTimeout:  400 * time.Millisecond,
			CheckpointInterval: 5,
			ClientWait:         3 * time.Second,
			SyncInterval:       200 * time.Millisecond,
			Byzantine:          byzantine[id],
			Logger:             log.New(io.Discard, "", 0),
		})
		if err != nil {
			t.Fatalf("Failed to create replica %s: %v", id, err)
		}

		mux := http.NewServeMux()
		replica.Register(mux)
		clientCfg := function.DoSProtectionConfig{
			EnableRateLimit:       true,
			RateLimitRPS:          clientRPS,
			EnablePayloadClamping: true,
			MaxBodyBytes:          1048576,
			RateLimiter:           function.NewRateLimiter(clientRPS, clientRPS),
		}
		peerCfg := clientCfg
		peerCfg.EnableRateLimit = false
		clientHandler := function.DoSProtectionMiddleware(mux, clientCfg)
		peerHandler := function.DoSProtectionMiddleware(mux, peerCfg)
		router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if bft.IsPeerPath(r.URL.Path) {
				peerHandler.ServeHTTP(w, r)
				return
			}
			clientHandler.ServeHTTP(w, r)
		})

		server := httptest.NewUnstartedServer(router)
		server.Listener.Close()
		server.Listener = listeners[i]
		server.Start()

		replica.Start()
		c.replicas = append(c.replicas, replica)
		c.servers = append(c.servers, server)
	}
	t.Cleanup(func() {
		for i := range c.replicas {
			c.servers[i].Close()
			c.replicas[i].Stop()
		}
	})

	client, err := bft.NewClient(dep.Config, "ingestion", dep.ClientKeys["ingestion"])
	if err != nil {
		t.Fatalf("Failed to create BFT client: %v", err)
	}
	client.Timeout = 4 * time.Second
	c.client = client
	return c
}

// status fetches GET /bft/status from replica i.
func (c *bftTestCluster) status(t *testing.T, i int) *bft.StatusReply {
	t.Helper()
	resp, err := http.Get(c.urls[i] + "/bft/status")
	if err != nil {
		t.Fatalf("Failed to query status of r%d: %v", i+1, err)
	}
	defer resp.Body.Close()
	var st bft.StatusReply
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("Failed to decode status of r%d: %v", i+1, err)
	}
	return &st
}

// postMessage sends a consensus message to replica i and returns the HTTP status code.
func (c *bftTestCluster) postMessage(t *testing.T, i int, path string, v any) int {
	t.Helper()
	body, _ := json.Marshal(v)
	req, _ := http.NewRequest("POST", c.urls[i]+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-For", "203.0.113.66")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Failed to POST %s to r%d: %v", path, i+1, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// TestBFTStorageCommitsWithOneByzantineReplica verifies that with n=4 and one tampering
// replica, every write commits with the true value, the tampering replica never belongs to
// the f+1 agreeing set, and snapshot reads return the true average.
func TestBFTStorageCommitsWithOneByzantineReplica(t *testing.T) {
	c := newBFTTestCluster(t, map[string]string{"r3": bft.ByzantineTamper}, 50)
	ctx := context.Background()

	readings := []float64{21.5, 22.0, 23.5, 24.0, 25.5, 26.0}
	sum := 0.0
	for _, temp := range readings {
		res, err := c.client.Store(ctx, "bft-integration-sensor", temp)
		if err != nil {
			t.Fatalf("Write of %.1f failed with one Byzantine replica: %v", temp, err)
		}
		if res.Reply.Result != bft.ResultStored || res.Reply.Temperature != temp {
			t.Errorf("Expected stored %.1f, got result %q with temperature %.2f", temp, res.Reply.Result, res.Reply.Temperature)
		}
		if slices.Contains(res.Agreeing, "r3") {
			t.Errorf("Tampering replica r3 should never be part of the agreeing set: %v", res.Agreeing)
		}
		sum += temp
	}

	read, err := c.client.ReadAverage(ctx)
	if err != nil {
		t.Fatalf("Snapshot read failed with one Byzantine replica: %v", err)
	}
	want := math.Round(sum/float64(len(readings))*100) / 100
	if read.Average == nil || *read.Average != want || read.Count != int64(len(readings)) {
		t.Errorf("Expected average %.2f over %d readings, got %+v", want, len(readings), read)
	}
	if slices.Contains(read.Agreeing, "r3") {
		t.Errorf("Tampering replica r3 should not be part of an agreeing read: %v", read.Agreeing)
	}

	// The honest replicas hold identical state; the tampering replica does not
	honest := c.status(t, 0)
	for _, i := range []int{1, 3} {
		st := c.status(t, i)
		if st.LastExecuted != honest.LastExecuted || st.StateDigest != honest.StateDigest {
			t.Errorf("Honest replica r%d diverged: %+v vs %+v", i+1, st, honest)
		}
	}
	if tampered := c.status(t, 2); tampered.LastExecuted == honest.LastExecuted && tampered.StateDigest == honest.StateDigest {
		t.Errorf("Tampering replica r3 unexpectedly reports the honest state digest")
	}
}

// TestBFTStorageNoCommitWithFPlusOneFaultyReplicas verifies that with f+1 = 2 silent
// replicas no write commits, no snapshot read is answered, and nothing is executed.
func TestBFTStorageNoCommitWithFPlusOneFaultyReplicas(t *testing.T) {
	c := newBFTTestCluster(t, map[string]string{"r3": bft.ByzantineSilent, "r4": bft.ByzantineSilent}, 50)
	c.client.Timeout = 2 * time.Second
	ctx := context.Background()

	if res, err := c.client.Store(ctx, "bft-integration-sensor", 30.0); err == nil {
		t.Fatalf("Write committed with f+1 faulty replicas: %+v", res)
	} else if !errors.Is(err, bft.ErrNoQuorum) {
		t.Errorf("Expected ErrNoQuorum, got: %v", err)
	}
	if res, err := c.client.ReadAverage(ctx); err == nil {
		t.Errorf("Snapshot read answered with f+1 faulty replicas: %+v", res)
	}
	for _, i := range []int{0, 1} {
		if st := c.status(t, i); st.LastExecuted != 0 {
			t.Errorf("Replica r%d executed %d requests without a 2f+1 quorum", i+1, st.LastExecuted)
		}
	}
}

// TestBFTStorageRejectsForgedSignatures verifies over HTTP that consensus messages and client
// requests that are not signed by a configured member are rejected with HTTP 403, that the
// peer endpoints are not rate limited while client endpoints are, and that forgeries change
// nothing in the replicated state.
func TestBFTStorageRejectsForgedSignatures(t *testing.T) {
	c := newBFTTestCluster(t, nil, 2)
	_, attackerKey, _ := ed25519.GenerateKey(rand.Reader)

	// 1. A COMMIT that claims to come from r2 but is signed with an attacker key
	forgedCommit := &bft.Message{Type: bft.MsgCommit, View: 0, Seq: 1, Digest: strings.Repeat("ab", 32), ReplicaID: "r2"}
	forgedCommit.Sign(attackerKey)
	if code := c.postMessage(t, 0, "/bft/message", forgedCommit); code != http.StatusForbidden {
		t.Errorf("Expected HTTP 403 for a COMMIT with a forged signature, got %d", code)
	}

	// 2. A message correctly signed by r2 and then altered in transit
	altered := &bft.Message{Type: bft.MsgPrepare, View: 0, Seq: 1, Digest: strings.Repeat("cd", 32), ReplicaID: "r2"}
	altered.Sign(c.dep.ReplicaKeys["r2"])
	altered.Seq = 2
	if code := c.postMessage(t, 0, "/bft/message", altered); code != http.StatusForbidden {
		t.Errorf("Expected HTTP 403 for a message altered after signing, got %d", code)
	}

	// 3. A message from a sender outside the static membership
	outsider := &bft.Message{Type: bft.MsgCommit, View: 0, Seq: 1, Digest: strings.Repeat("ef", 32), ReplicaID: "r9"}
	outsider.Sign(attackerKey)
	if code := c.postMessage(t, 0, "/bft/message", outsider); code != http.StatusForbidden {
		t.Errorf("Expected HTTP 403 for a message from an unknown replica, got %d", code)
	}

	// 4. A client write signed with an attacker key, sent to the client and forward endpoints
	forgedReq := &bft.Request{ClientID: "ingestion", ClientSeq: 1, Timestamp: time.Now().UnixMilli(), Op: bft.OpStore, DeviceID: "forged-sensor", Temperature: 999.9}
	forgedReq.Sign(attackerKey)
	if code := c.postMessage(t, 0, "/bft/request", forgedReq); code != http.StatusForbidden {
		t.Errorf("Expected HTTP 403 for a client request with a forged signature, got %d", code)
	}
	if code := c.postMessage(t, 1, "/bft/forward", forgedReq); code != http.StatusForbidden {
		t.Errorf("Expected HTTP 403 for a forwarded request with a forged signature, got %d", code)
	}

	// 5. Peer endpoints are exempt from per-IP rate limiting: a burst of forgeries is still
	// answered 403 (verified and rejected), never 429
	for i := 0; i < 20; i++ {
		if code := c.postMessage(t, 0, "/bft/message", forgedCommit); code != http.StatusForbidden {
			t.Fatalf("Peer endpoint answered %d to forged message %d, expected HTTP 403", code, i)
		}
	}
	// Client-facing endpoints keep the rate limiter (2 RPS for this test)
	throttled := false
	for i := 0; i < 10; i++ {
		if code := c.postMessage(t, 0, "/bft/request", forgedReq); code == http.StatusTooManyRequests {
			throttled = true
			break
		}
	}
	if !throttled {
		t.Errorf("Expected the client-facing /bft/request endpoint to be rate limited")
	}

	// 6. Forgeries are counted by reason and changed nothing
	resp, err := http.Get(c.urls[0] + "/metrics")
	if err != nil {
		t.Fatalf("Failed to scrape r1 metrics: %v", err)
	}
	metrics, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, reason := range []string{`reason="bad_signature"} `, `reason="unknown_sender"} `} {
		if !strings.Contains(string(metrics), reason) || strings.Contains(string(metrics), reason+"0\n") {
			t.Errorf("Expected bft_rejected_messages_total with %s in r1 metrics", reason)
		}
	}
	for i := range c.replicas {
		if st := c.status(t, i); st.LastExecuted != 0 || st.View != 0 {
			t.Errorf("Forged traffic changed r%d state: last_executed=%d view=%d", i+1, st.LastExecuted, st.View)
		}
	}

	// The cluster still commits genuine writes after the forgery campaign
	time.Sleep(1100 * time.Millisecond) // let the 2 RPS client bucket refill
	if _, err := c.client.Store(context.Background(), "bft-integration-sensor", 22.5); err != nil {
		t.Errorf("Genuine write failed after forged traffic: %v", err)
	}
}
