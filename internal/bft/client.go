package bft

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"sync/atomic"
	"time"
)

// ErrNoQuorum is returned when f + 1 matching replies could not be collected in time.
var ErrNoQuorum = errors.New("no f+1 matching replies")

// Client submits writes and snapshot reads to the replica set, accepting a result only once
// f + 1 replicas return the same signed answer (so at least one correct replica vouches for it).
type Client struct {
	cfg  *Config
	id   string
	priv ed25519.PrivateKey
	http *http.Client
	seq  atomic.Uint64

	// Timeout bounds one write or read operation (default 4.5s).
	Timeout time.Duration
}

// NewClient creates a client. priv may be nil for a read-only client (analytics).
func NewClient(cfg *Config, id string, priv ed25519.PrivateKey) (*Client, error) {
	if priv != nil {
		pub, ok := cfg.ClientKey(id)
		if !ok {
			return nil, fmt.Errorf("client %q is not in the BFT config", id)
		}
		if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
			return nil, fmt.Errorf("private key does not match the public key of client %q", id)
		}
	}
	c := &Client{
		cfg:     cfg,
		id:      id,
		priv:    priv,
		http:    &http.Client{Timeout: 10 * time.Second, Transport: NewPeerTransport()},
		Timeout: 4500 * time.Millisecond,
	}
	// Sequence numbers start from the clock so they keep increasing across restarts.
	c.seq.Store(uint64(time.Now().UnixNano()))
	return c, nil
}

// Config returns the replica set configuration.
func (c *Client) Config() *Config { return c.cfg }

// WriteResult is the outcome of an accepted write.
type WriteResult struct {
	Reply     *Reply   `json:"reply"`
	Agreeing  []string `json:"agreeing_replicas"`
	Divergent []string `json:"divergent_replicas"`
}

// Store submits a temperature reading and waits for f + 1 matching replies.
func (c *Client) Store(ctx context.Context, deviceID string, temperature float64) (*WriteResult, error) {
	if c.priv == nil {
		return nil, fmt.Errorf("read-only BFT client cannot write")
	}
	req := &Request{
		ClientID:    c.id,
		ClientSeq:   c.seq.Add(1),
		Timestamp:   time.Now().UnixMilli(),
		Op:          OpStore,
		DeviceID:    deviceID,
		Temperature: temperature,
	}
	req.Sign(c.priv)
	return c.Submit(ctx, req)
}

// Submit sends a signed request to every replica and waits for f + 1 matching replies.
func (c *Client) Submit(ctx context.Context, req *Request) (*WriteResult, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	body := mustMarshal(req)

	type answer struct {
		id    string
		reply *Reply
	}
	answers := make(chan answer, c.cfg.N)
	for _, rep := range c.cfg.Replicas {
		go func(id string) {
			var out *Reply
			hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.ReplicaURL(id)+"/bft/request", bytes.NewReader(body))
			if err == nil {
				hreq.Header.Set("Content-Type", "application/json")
				if resp, err := c.http.Do(hreq); err == nil {
					if resp.StatusCode == http.StatusOK {
						var r Reply
						if json.NewDecoder(resp.Body).Decode(&r) == nil {
							out = &r
						}
					}
					resp.Body.Close()
				}
			}
			answers <- answer{id: id, reply: out}
		}(rep.ID)
	}

	groups := make(map[string][]string)
	byKey := make(map[string]*Reply)
	received := 0
	for received < c.cfg.N {
		select {
		case a := <-answers:
			received++
			if a.reply == nil {
				continue
			}
			key, ok := c.cfg.ReplicaKey(a.id)
			rep := a.reply
			if !ok || rep.ReplicaID != a.id || rep.ClientID != req.ClientID || rep.ClientSeq != req.ClientSeq || !rep.VerifySig(key) {
				continue
			}
			k := rep.MatchKey()
			groups[k] = append(groups[k], a.id)
			byKey[k] = rep
			if len(groups[k]) >= c.cfg.ReplyQuorum() {
				return &WriteResult{Reply: rep, Agreeing: sortedCopy(groups[k]), Divergent: divergentFrom(groups, k)}, nil
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("%w for write (replies: %s): %v", ErrNoQuorum, describeGroups(groups), ctx.Err())
		}
	}
	return nil, fmt.Errorf("%w for write (replies: %s)", ErrNoQuorum, describeGroups(groups))
}

// ReadResult is the outcome of an accepted snapshot read.
type ReadResult struct {
	Average     *float64 `json:"average_temperature"`
	Count       int64    `json:"count"`
	Upto        uint64   `json:"snapshot_seq"`
	StateDigest string   `json:"state_digest"`
	Agreeing    []string `json:"agreeing_replicas"`
	Divergent   []string `json:"divergent_replicas"`
}

// ReadAverage performs a snapshot read: it picks the (2f+1)-th highest last executed
// sequence S reported by the replicas, then accepts the average over seq <= S once f + 1
// replicas return the same signed (S, state digest, count, average).
func (c *Client) ReadAverage(ctx context.Context) (*ReadResult, error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	// 1. Signed status from every replica.
	type status struct {
		id string
		st *StatusReply
	}
	statuses := make(chan status, c.cfg.N)
	for _, rep := range c.cfg.Replicas {
		go func(id string) {
			nonce := randomNonce()
			var st StatusReply
			if err := c.getJSON(ctx, c.cfg.ReplicaURL(id)+"/bft/status?nonce="+nonce, &st); err == nil {
				key, _ := c.cfg.ReplicaKey(id)
				if st.ReplicaID == id && st.Nonce == nonce && st.VerifySig(key) {
					statuses <- status{id, &st}
					return
				}
			}
			statuses <- status{id, nil}
		}(rep.ID)
	}
	var executed []uint64
	var grace <-chan time.Time
collect:
	for i := 0; i < c.cfg.N; i++ {
		select {
		case s := <-statuses:
			if s.st != nil {
				executed = append(executed, s.st.LastExecuted)
				if len(executed) == c.cfg.Quorum() && grace == nil {
					// Enough to choose S; give slower replicas a short grace period only.
					grace = time.After(200 * time.Millisecond)
				}
			}
		case <-grace:
			break collect
		case <-ctx.Done():
			break collect
		}
	}
	if len(executed) < c.cfg.Quorum() {
		return nil, fmt.Errorf("%w for read: only %d of %d replicas reported status", ErrNoQuorum, len(executed), c.cfg.Quorum())
	}
	sort.Slice(executed, func(i, j int) bool { return executed[i] > executed[j] })
	upto := executed[c.cfg.Quorum()-1]

	// 2. Snapshot query, retrying replicas that have not executed S yet.
	type answer struct {
		id    string
		reply *QueryReply
		final bool
	}
	answers := make(chan answer, c.cfg.N)
	for _, rep := range c.cfg.Replicas {
		go func(id string) {
			for {
				nonce := randomNonce()
				url := fmt.Sprintf("%s/bft/query?upto=%d&nonce=%s", c.cfg.ReplicaURL(id), upto, nonce)
				hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
				if err != nil {
					answers <- answer{id: id, final: true}
					return
				}
				resp, err := c.http.Do(hreq)
				if err != nil {
					answers <- answer{id: id, final: true}
					return
				}
				if resp.StatusCode == http.StatusConflict {
					resp.Body.Close()
					select {
					case <-ctx.Done():
						answers <- answer{id: id, final: true}
						return
					case <-time.After(100 * time.Millisecond):
						continue
					}
				}
				var q QueryReply
				ok := resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&q) == nil
				resp.Body.Close()
				key, _ := c.cfg.ReplicaKey(id)
				if ok && q.ReplicaID == id && q.Nonce == nonce && q.Upto == upto && q.VerifySig(key) {
					answers <- answer{id: id, reply: &q, final: true}
				} else {
					answers <- answer{id: id, final: true}
				}
				return
			}
		}(rep.ID)
	}

	groups := make(map[string][]string)
	for received := 0; received < c.cfg.N; {
		select {
		case a := <-answers:
			received++
			if a.reply == nil {
				continue
			}
			k := a.reply.MatchKey()
			groups[k] = append(groups[k], a.id)
			if len(groups[k]) >= c.cfg.ReplyQuorum() {
				res := &ReadResult{
					Count:       a.reply.Count,
					Upto:        a.reply.Upto,
					StateDigest: a.reply.StateDigest,
					Agreeing:    sortedCopy(groups[k]),
					Divergent:   divergentFrom(groups, k),
				}
				if a.reply.Count > 0 {
					avg := a.reply.Average
					res.Average = &avg
				}
				return res, nil
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("%w for read at seq %d (replies: %s): %v", ErrNoQuorum, upto, describeGroups(groups), ctx.Err())
		}
	}
	return nil, fmt.Errorf("%w for read at seq %d (replies: %s)", ErrNoQuorum, upto, describeGroups(groups))
}

func (c *Client) getJSON(ctx context.Context, url string, out any) error {
	hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(hreq)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func sortedCopy(ids []string) []string {
	out := append([]string(nil), ids...)
	sort.Strings(out)
	return out
}

func divergentFrom(groups map[string][]string, accepted string) []string {
	out := []string{}
	for k, ids := range groups {
		if k != accepted {
			out = append(out, ids...)
		}
	}
	sort.Strings(out)
	return out
}

func describeGroups(groups map[string][]string) string {
	if len(groups) == 0 {
		return "none"
	}
	var parts []string
	for _, ids := range groups {
		parts = append(parts, fmt.Sprintf("%v", sortedCopy(ids)))
	}
	sort.Strings(parts)
	return fmt.Sprintf("%d distinct answer(s) %v", len(groups), parts)
}
