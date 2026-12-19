package main

import (
	"crypto/ed25519"
	"log"
	"net/http"
	"os"
	"simple_soa/internal/bft"
	"simple_soa/internal/function"
	"simple_soa/internal/registry"
	"strings"
)

// Environment:
//
//	PORT                listen port (default 5050)
//	ADMIN_TOKEN         optional token protecting DELETE /register/{id} of unprotected entries
//	BFT_CONFIG          bft_config.json: the replica public keys authorized for kind storage-replica
//	MTD_PUBLIC_KEY      path to the MTD controller's public key, authorized for kind ingestion
//	MTD_KEY_ID          key ID the controller signs with (default mtd-controller)
//	DISCOVERY_HMAC_KEY  HMAC key that signs lookups of the ingestion endpoint (the sensors' key)
//
// Setting BFT_CONFIG or MTD_PUBLIC_KEY enables the Project 2 hardening (docs/design_mtd.md
// section 6). A protected kind whose key source is not configured cannot be written at all.
func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "5050"
	}

	cfg := registry.Config{AdminToken: os.Getenv("ADMIN_TOKEN")}

	bftConfigPath := os.Getenv("BFT_CONFIG")
	mtdKeyPath := os.Getenv("MTD_PUBLIC_KEY")
	if bftConfigPath != "" || mtdKeyPath != "" {
		cfg.Hardened = true
		cfg.WriterKeys = map[string]map[string]ed25519.PublicKey{
			"ingestion":       {},
			"storage-replica": {},
		}
		if bftConfigPath != "" {
			bcfg, err := bft.LoadConfig(bftConfigPath)
			if err != nil {
				log.Fatalf("[Registry] %v", err)
			}
			for _, rep := range bcfg.Replicas {
				if k, ok := bcfg.ReplicaKey(rep.ID); ok {
					cfg.WriterKeys["storage-replica"][rep.ID] = k
				}
			}
		} else {
			log.Printf("[Registry] WARNING: BFT_CONFIG not set; storage-replica entries cannot be registered")
		}
		if mtdKeyPath != "" {
			data, err := os.ReadFile(mtdKeyPath)
			if err != nil {
				log.Fatalf("[Registry] Failed to read MTD_PUBLIC_KEY: %v", err)
			}
			k, err := bft.ParsePublicKey(string(data))
			if err != nil {
				log.Fatalf("[Registry] Invalid MTD_PUBLIC_KEY: %v", err)
			}
			keyID := os.Getenv("MTD_KEY_ID")
			if keyID == "" {
				keyID = "mtd-controller"
			}
			cfg.WriterKeys["ingestion"][keyID] = k
		} else {
			log.Printf("[Registry] WARNING: MTD_PUBLIC_KEY not set; ingestion entries cannot be registered")
		}
		cfg.DiscoveryKey = []byte(os.Getenv("DISCOVERY_HMAC_KEY"))
		if len(cfg.DiscoveryKey) == 0 {
			log.Printf("[Registry] WARNING: DISCOVERY_HMAC_KEY not set; the ingestion endpoint is never revealed")
		}
	}

	reg := registry.New(cfg)

	// Wrap mux with generic DoS protection (token-bucket rate limiting and payload clamping)
	dosCfg := function.LoadDoSConfigFromEnv()
	protectedHandler := function.DoSProtectionMiddleware(reg.Handler(), dosCfg)

	// Wrap with structured access logging for Wazuh SIEM
	accessLogger := function.NewAccessLogger("registry", "")
	defer accessLogger.Close()
	loggingHandler := function.AccessLoggingMiddleware(accessLogger, protectedHandler)

	log.Printf("Hierarchical Service Registry listening on :%s (DoS Defense: RateLimit=%v [RPS=%.1f], MaxBodyBytes=%d)\n",
		port, dosCfg.EnableRateLimit, dosCfg.RateLimitRPS, dosCfg.MaxBodyBytes)
	if cfg.Hardened {
		log.Printf("Registry hardening ON: signed writes for kinds [%s], signed discovery for kinds [%s]\n",
			strings.Join(registry.DefaultProtectedKinds, ", "), strings.Join(registry.DefaultConcealedKinds, ", "))
	} else {
		log.Printf("Registry hardening OFF (Project 1 behavior): set BFT_CONFIG and MTD_PUBLIC_KEY to enable it\n")
	}

	server := function.NewHardenedServer(":"+port, loggingHandler)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Registry server failed: %v", err)
	}
}
