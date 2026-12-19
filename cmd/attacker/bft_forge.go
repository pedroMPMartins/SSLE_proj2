package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log"
	mrand "math/rand"
	"net/http"
	"simple_soa/internal/bft"
	"strings"
	"sync"
	"time"
)

var (
	forgeKeyOnce sync.Once
	forgeKey     ed25519.PrivateKey
)

// attackerKey is a key the attacker controls; it is not part of the BFT membership.
func attackerKey() ed25519.PrivateKey {
	forgeKeyOnce.Do(func() {
		_, forgeKey, _ = ed25519.GenerateKey(rand.Reader)
	})
	return forgeKey
}

// attackBFTForge injects forged consensus traffic into the BFT storage replicas from outside
// the replica set: consensus messages impersonating replicas (signed with the attacker's key)
// and client writes impersonating ingestion. A correct replica answers HTTP 403 to all of them.
func attackBFTForge(cfg Config) {
	var targets []string
	for _, t := range strings.Split(cfg.TargetURL, ",") {
		if t = strings.TrimSpace(t); t != "" {
			targets = append(targets, strings.TrimSuffix(t, "/"))
		}
	}
	if len(targets) == 0 {
		totalErrors.Add(1)
		return
	}
	target := targets[mrand.Intn(len(targets))]
	key := attackerKey()
	victim := fmt.Sprintf("r%d", mrand.Intn(len(targets))+1)
	seq := uint64(mrand.Intn(50) + 1)

	var path string
	var payload any
	switch mrand.Intn(4) {
	case 0: // COMMIT impersonating a replica
		m := &bft.Message{Type: bft.MsgCommit, View: 0, Seq: seq, Digest: bft.Digest([]byte(fmt.Sprintf("forged-%d", mrand.Int()))), ReplicaID: victim}
		m.Sign(key)
		path, payload = "/bft/message", m
	case 1: // PRE-PREPARE impersonating the primary, injecting a poisoned reading
		req := &bft.Request{ClientID: "ingestion", ClientSeq: uint64(time.Now().UnixNano()), Timestamp: time.Now().UnixMilli(), Op: bft.OpStore, DeviceID: cfg.DeviceID, Temperature: 999.9}
		req.Sign(key)
		m := &bft.Message{Type: bft.MsgPrePrepare, View: 0, Seq: seq, Digest: req.Digest(), ReplicaID: "r1", Request: req}
		m.Sign(key)
		path, payload = "/bft/message", m
	case 2: // VIEW-CHANGE impersonating a replica, trying to force a view change
		m := &bft.Message{Type: bft.MsgViewChange, View: uint64(mrand.Intn(10) + 1), Seq: 0, StateDigest: bft.GenesisDigest, ReplicaID: victim}
		m.Sign(key)
		path, payload = "/bft/message", m
	default: // Client write impersonating ingestion
		req := &bft.Request{ClientID: "ingestion", ClientSeq: uint64(time.Now().UnixNano()), Timestamp: time.Now().UnixMilli(), Op: bft.OpStore, DeviceID: cfg.DeviceID, Temperature: 999.9}
		req.Sign(key)
		path, payload = "/bft/request", req
	}

	body, _ := json.Marshal(payload)
	start := time.Now()
	resp, err := client.Post(target+path, "application/json", bytes.NewReader(body))
	recordLatency(float64(time.Since(start).Microseconds()) / 1000.0)
	totalRequests.Add(1)
	if err != nil {
		totalErrors.Add(1)
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	switch {
	case resp.StatusCode == http.StatusForbidden:
		blocked403.Add(1) // forgery detected and rejected
	case resp.StatusCode == http.StatusTooManyRequests:
		throttled429.Add(1)
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		success2xx.Add(1) // forgery accepted: this must never happen
		log.Printf("[BFT-FORGE] WARNING: %s%s accepted a forged message (HTTP %d)", target, path, resp.StatusCode)
	default:
		totalErrors.Add(1)
	}
}
