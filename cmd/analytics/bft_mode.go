package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"simple_soa/internal/bft"
	"simple_soa/internal/function"
)

// runBFTMode serves analytics from the BFT replicated storage instead of a database file.
// Each GET /average is a snapshot read: the average over every reading up to a sequence
// number S executed by at least 2f + 1 replicas, accepted once f + 1 replicas agree.
//
// Environment:
//
//	BFT_CONFIG     static membership (bft_config.json); analytics needs no private key
//	BFT_EVENT_LOG  optional file that also receives the BFT_EVENT lines (read by Wazuh)
func runBFTMode(regEndpoint string) {
	cfg, err := bft.LoadConfig(os.Getenv("BFT_CONFIG"))
	if err != nil {
		log.Fatalf("[BFT] %v", err)
	}
	client, err := bft.NewClient(cfg, "analytics", nil)
	if err != nil {
		log.Fatalf("[BFT] %v", err)
	}

	events, err := bft.OpenEventLog(os.Getenv("BFT_EVENT_LOG"))
	if err != nil {
		log.Fatalf("[BFT] %v", err)
	}
	defer events.Close()

	go function.RegisterWithRetry(serviceID, serviceKind, serviceURL, regEndpoint)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		function.RespondJSON(w, http.StatusOK, map[string]any{
			"status":  "UP",
			"service": serviceKind,
			"mode":    "bft",
			"n":       cfg.N,
			"f":       cfg.F,
		})
	})

	mux.HandleFunc("GET /average", func(w http.ResponseWriter, r *http.Request) {
		res, err := client.ReadAverage(context.Background())
		if err != nil {
			bft.EmitEvent(nil, events, "read_failed", "client=analytics error=%q", err.Error())
			function.RespondJSON(w, http.StatusServiceUnavailable, map[string]string{
				"error": "BFT storage did not return f+1 matching snapshot replies: " + err.Error(),
			})
			return
		}
		if len(res.Divergent) > 0 {
			bft.EmitEvent(nil, events, "divergent_reply", "client=analytics snapshot_seq=%d divergent_replicas=%v agreeing_replicas=%v",
				res.Upto, res.Divergent, res.Agreeing)
		}
		function.RespondJSON(w, http.StatusOK, res)
	})

	dosCfg := function.LoadDoSConfigFromEnv()
	protectedHandler := function.DoSProtectionMiddleware(mux, dosCfg)
	accessLogger := function.NewAccessLogger("analytics", "")
	defer accessLogger.Close()
	loggingHandler := function.AccessLoggingMiddleware(accessLogger, protectedHandler)

	log.Printf("Analytics service listening on :%s (ID: %s, BFT snapshot reads over n=%d replicas, f=%d)\n",
		port, serviceID, cfg.N, cfg.F)

	server := function.NewHardenedServer(":"+port, loggingHandler)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server failed: %v", err)
	}
}
