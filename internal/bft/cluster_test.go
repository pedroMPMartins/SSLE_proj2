package bft

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// swappableHandler lets a test server keep its URL while its replica is crashed and restarted.
type swappableHandler struct{ h atomic.Pointer[http.ServeMux] }

func (s *swappableHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := s.h.Load()
	if h == nil {
		panic(http.ErrAbortHandler) // crashed: drop the connection
	}
	h.ServeHTTP(w, r)
}

// syncBuffer is a goroutine-safe log sink, dumped only when a test fails.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type testCluster struct {
	t        *testing.T
	dep      *Deployment
	dir      string
	byz      map[string]string
	servers  []*httptest.Server
	handlers []*swappableHandler
	replicas []*Replica
	logs     *syncBuffer
	events   *syncBuffer // BFT_EVENT file sink shared by all replicas (as on one host)
	client   *Client
}

// newTestCluster starts n in-process replicas on httptest servers. byz maps replica IDs
// (r1..rn) to a Byzantine mode.
func newTestCluster(t *testing.T, n int, byz map[string]string) *testCluster {
	t.Helper()
	c := &testCluster{t: t, dir: t.TempDir(), byz: byz, logs: &syncBuffer{}, events: &syncBuffer{}}
	var urls []string
	for i := 0; i < n; i++ {
		h := &swappableHandler{}
		srv := httptest.NewServer(h)
		c.handlers = append(c.handlers, h)
		c.servers = append(c.servers, srv)
		urls = append(urls, srv.URL)
	}
	dep, err := GenerateDeployment(urls, []string{"ingestion"})
	if err != nil {
		t.Fatalf("GenerateDeployment failed: %v", err)
	}
	c.dep = dep
	c.replicas = make([]*Replica, n)
	for i := 0; i < n; i++ {
		c.start(i)
	}
	cl, err := NewClient(dep.Config, "ingestion", dep.ClientKeys["ingestion"])
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	cl.Timeout = 6 * time.Second
	c.client = cl

	t.Cleanup(func() {
		for i := range c.replicas {
			c.crash(i)
		}
		for _, s := range c.servers {
			s.Close()
		}
		if t.Failed() {
			t.Logf("replica logs:\n%s", c.logs.String())
		}
	})
	return c
}

func (c *testCluster) id(i int) string { return fmt.Sprintf("r%d", i+1) }

func (c *testCluster) start(i int) {
	c.t.Helper()
	id := c.id(i)
	r, err := NewReplica(Options{
		ID:                 id,
		Config:             c.dep.Config,
		PrivateKey:         c.dep.ReplicaKeys[id],
		DBPath:             filepath.Join(c.dir, id+".db"),
		FQSN:               "pt-aveiro.lab-ssle.test-host.test:" + id + "." + id + ".storage-replica",
		ViewChangeTimeout:  400 * time.Millisecond,
		CheckpointInterval: 5,
		ClientWait:         5 * time.Second,
		SyncInterval:       200 * time.Millisecond,
		Byzantine:          c.byz[id],
		Logger:             log.New(c.logs, id+" ", log.Lmicroseconds),
		EventLog:           NewEventLog(c.events),
	})
	if err != nil {
		c.t.Fatalf("NewReplica(%s) failed: %v", id, err)
	}
	mux := http.NewServeMux()
	r.Register(mux)
	c.replicas[i] = r
	c.handlers[i].h.Store(mux)
	r.Start()
}

// crash stops a replica and makes its endpoint drop every connection.
func (c *testCluster) crash(i int) {
	c.handlers[i].h.Store(nil)
	if c.replicas[i] != nil {
		c.replicas[i].Stop()
	}
}

func (c *testCluster) store(temp float64) (*WriteResult, error) {
	return c.client.Store(context.Background(), "sensor-test", temp)
}

func (c *testCluster) mustStore(temp float64) *WriteResult {
	c.t.Helper()
	res, err := c.store(temp)
	if err != nil {
		c.t.Fatalf("write of %.2f failed: %v", temp, err)
	}
	return res
}

func (c *testCluster) lastExecuted(i int) uint64 {
	r := c.replicas[i]
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastExecuted
}

// waitFor polls cond until it holds or the timeout expires.
func waitFor(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func contains(ids []string, id string) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}
