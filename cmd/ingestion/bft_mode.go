package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"simple_soa/internal/bft"
	"simple_soa/internal/function"
	"strconv"
	"time"
)

// bftClient is set when ingestion writes to the BFT replicated storage (BFT_CONFIG is set).
var bftClient *bft.Client

// bftEvents is the optional BFT_EVENT file (BFT_EVENT_LOG) read by the Wazuh agent.
var bftEvents *bft.EventLog

// initBFTClient enables BFT mode.
//
// Environment:
//
//	BFT_CONFIG          static membership (bft_config.json)
//	BFT_CLIENT_ID       this client's ID in the membership (default "ingestion")
//	BFT_PRIVATE_KEY     path to this client's private key
//	BFT_CLIENT_TIMEOUT_MS  how long to wait for f + 1 matching replies (default 4500)
//	BFT_EVENT_LOG       optional file that also receives the BFT_EVENT lines (read by Wazuh)
func initBFTClient() {
	cfgPath := os.Getenv("BFT_CONFIG")
	if cfgPath == "" {
		return
	}
	cfg, err := bft.LoadConfig(cfgPath)
	if err != nil {
		log.Fatalf("[BFT] %v", err)
	}
	priv, err := bft.LoadPrivateKey(os.Getenv("BFT_PRIVATE_KEY"))
	if err != nil {
		log.Fatalf("[BFT] %v", err)
	}
	clientID := getEnv("BFT_CLIENT_ID", "ingestion")
	c, err := bft.NewClient(cfg, clientID, priv)
	if err != nil {
		log.Fatalf("[BFT] %v", err)
	}
	if v := os.Getenv("BFT_CLIENT_TIMEOUT_MS"); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms > 0 {
			c.Timeout = time.Duration(ms) * time.Millisecond
		}
	}
	bftClient = c
	if bftEvents, err = bft.OpenEventLog(os.Getenv("BFT_EVENT_LOG")); err != nil {
		log.Fatalf("[BFT] %v", err)
	}
	log.Printf("[BFT] Ingestion writes to BFT storage as client %q (n=%d, f=%d, accepts f+1=%d matching replies)",
		clientID, cfg.N, cfg.F, cfg.ReplyQuorum())
}

// storeViaBFT submits a validated reading to the replica set.
func storeViaBFT(w http.ResponseWriter, r *http.Request, deviceID string, reading IngestReading) {
	if reading.Temperature == nil {
		function.RespondJSON(w, http.StatusBadRequest, map[string]string{"error": "Missing device_id or temperature"})
		return
	}
	res, err := bftClient.Store(context.Background(), deviceID, *reading.Temperature)
	if err != nil {
		bft.EmitEvent(nil, bftEvents, "write_failed", "client=ingestion device=%s error=%q", deviceID, err.Error())
		function.RespondJSON(w, http.StatusGatewayTimeout, map[string]string{
			"error": "BFT storage did not return f+1 matching replies: " + err.Error(),
		})
		return
	}
	if len(res.Divergent) > 0 {
		bft.EmitEvent(nil, bftEvents, "divergent_reply", "client=ingestion seq=%d divergent_replicas=%v agreeing_replicas=%v",
			res.Reply.Seq, res.Divergent, res.Agreeing)
	}
	function.RespondJSON(w, http.StatusOK, map[string]any{
		"status":             "stored",
		"seq":                res.Reply.Seq,
		"result":             res.Reply.Result,
		"temperature":        res.Reply.Temperature,
		"agreeing_replicas":  res.Agreeing,
		"divergent_replicas": res.Divergent,
	})
}
