package main

import (
	"log"
	"net/http"
	"os"
	"simple_soa/internal/bft"
	"simple_soa/internal/function"
	"simple_soa/internal/models"
	"strconv"
	"time"
)

func envDuration(key string, fallback time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms > 0 {
			return time.Duration(ms) * time.Millisecond
		}
		log.Printf("[BFT] Ignoring invalid %s=%q", key, v)
	}
	return fallback
}

func envUint(key string, fallback uint64) uint64 {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil && n > 0 {
			return n
		}
		log.Printf("[BFT] Ignoring invalid %s=%q", key, v)
	}
	return fallback
}

// runBFTMode runs this storage instance as one replica of the BFT replicated storage.
//
// Environment:
//
//	BFT_CONFIG                  static membership (bft_config.json)
//	BFT_REPLICA_ID              this replica's ID (r1..rn)
//	BFT_PRIVATE_KEY             path to this replica's private key
//	DB_PATH                     this replica's own SQLite database (default replica_<id>.db)
//	BFT_BYZANTINE_MODE          tamper | equivocate | silent | forge (validation only)
//	BFT_VIEW_CHANGE_TIMEOUT_MS  base view-change timeout (default 2000)
//	BFT_CHECKPOINT_INTERVAL     checkpoint every K executed requests (default 50)
//	BFT_CLIENT_WAIT_MS          how long a client request waits for execution (default 4000)
//	BFT_SYNC_INTERVAL_MS        catch-up polling interval (default 2000)
//	BFT_RETRANSMIT_MS           minimum time between retransmissions of a replica's votes for one request (default 500)
//	BFT_EVENT_LOG               optional file that also receives the BFT_EVENT lines (read by Wazuh)
func runBFTMode(regEndpoint string) {
	cfg, err := bft.LoadConfig(os.Getenv("BFT_CONFIG"))
	if err != nil {
		log.Fatalf("[BFT] %v", err)
	}
	replicaID := os.Getenv("BFT_REPLICA_ID")
	priv, err := bft.LoadPrivateKey(os.Getenv("BFT_PRIVATE_KEY"))
	if err != nil {
		log.Fatalf("[BFT] %v", err)
	}

	// Hierarchical FQSN: kind storage-replica, instance ID = replica ID, so that a faulty
	// replica reported in a BFT_EVENT is located with GET /services/locate/<replica id>.
	location := function.BuildDefaultLocation("storage-" + replicaID)
	svc := models.Service{
		ID:        replicaID,
		Kind:      "storage-replica",
		URL:       serviceURL,
		Location:  location,
		Timestamp: time.Now().UTC(),
	}
	svc.Name = os.Getenv("SERVICE_NAME")
	if svc.Name == "" {
		svc.Name = svc.BuildFQSN()
	}

	events, err := bft.OpenEventLog(os.Getenv("BFT_EVENT_LOG"))
	if err != nil {
		log.Fatalf("[BFT] %v", err)
	}
	defer events.Close()

	replica, err := bft.NewReplica(bft.Options{
		ID:                 replicaID,
		Config:             cfg,
		PrivateKey:         priv,
		DBPath:             dbPath,
		FQSN:               svc.Name,
		ViewChangeTimeout:  envDuration("BFT_VIEW_CHANGE_TIMEOUT_MS", 2*time.Second),
		CheckpointInterval: envUint("BFT_CHECKPOINT_INTERVAL", 50),
		ClientWait:         envDuration("BFT_CLIENT_WAIT_MS", 4*time.Second),
		SyncInterval:       envDuration("BFT_SYNC_INTERVAL_MS", 2*time.Second),
		RetransmitInterval: envDuration("BFT_RETRANSMIT_MS", 500*time.Millisecond),
		Byzantine:          os.Getenv("BFT_BYZANTINE_MODE"),
		EventLog:           events,
	})
	if err != nil {
		log.Fatalf("[BFT] Failed to start replica: %v", err)
	}
	replica.Start()
	defer replica.Stop()

	// storage-replica is a protected kind in the registry: the replica signs its own
	// registration with its BFT key, and the registry only accepts it for this replica ID.
	go function.RegisterSignedWithRetry(svc, &function.RegistryWriter{
		RegistryURL: regEndpoint,
		KeyID:       replicaID,
		PrivateKey:  priv,
	})

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		h := replica.Health()
		status := http.StatusOK
		if h["status"] != "UP" {
			status = http.StatusServiceUnavailable
		}
		function.RespondJSON(w, status, h)
	})
	replica.Register(mux)

	// Client-facing endpoints keep the Project 1 DoS protection. Replica-to-replica endpoints
	// are authenticated by signatures and their volume grows with n, so they are exempt from
	// per-IP rate limiting (Shellshock filtering and payload clamping still apply).
	dosCfg := function.LoadDoSConfigFromEnv()
	clientHandler := function.DoSProtectionMiddleware(mux, dosCfg)
	peerCfg := dosCfg
	peerCfg.EnableRateLimit = false
	peerHandler := function.DoSProtectionMiddleware(mux, peerCfg)
	router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if bft.IsPeerPath(r.URL.Path) {
			peerHandler.ServeHTTP(w, r)
			return
		}
		clientHandler.ServeHTTP(w, r)
	})

	accessLogger := function.NewAccessLogger("storage", "")
	defer accessLogger.Close()
	loggingHandler := function.AccessLoggingMiddleware(accessLogger, router)

	byz := os.Getenv("BFT_BYZANTINE_MODE")
	if byz == "" {
		byz = "none"
	}
	log.Printf("Storage replica %s listening on :%s (BFT n=%d f=%d, FQSN: %s, Byzantine mode: %s, DoS Defense: RateLimit=%v [RPS=%.1f])\n",
		replicaID, port, cfg.N, cfg.F, svc.Name, byz, dosCfg.EnableRateLimit, dosCfg.RateLimitRPS)

	server := function.NewHardenedServer(":"+port, loggingHandler)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server failed: %v", err)
	}
}
