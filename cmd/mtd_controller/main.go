// Command mtd_controller runs the Moving Target Defense controller of the ingestion gateway
// (docs/design_mtd.md). It starts ingestion instances on a moving endpoint, registers them in
// the registry with signed requests, and rotates them periodically and when Prometheus
// (Alertmanager) or Wazuh report an attack.
//
// With -keygen it only generates the controller's Ed25519 keypair:
//
//	mtd_controller -keygen -out DIR   writes DIR/mtd_controller.key (0600) and DIR/mtd_controller.pub
//
// Environment:
//
//	PORT                        API port (default 7070)
//	MTD_LISTEN_ADDR             API bind address (default: all interfaces)
//	MTD_BACKEND                 local | incus (default local)
//	MTD_POOL                    comma-separated pool members (local default p1,p2,p3; incus: container names)
//	MTD_INGESTION_BINARY        local: path to the ingestion binary (default ./bin/ingestion);
//	                            incus: path inside the containers (default /usr/local/bin/ingestion)
//	MTD_INGESTION_VARIANT_DIR   local: directory with one diversified binary per member
//	                            (ingestion-<member>, scripts/build_ingestion_variants.sh); replaces
//	                            MTD_INGESTION_BINARY. With incus each container holds its own variant.
//	MTD_POOL_IMAGES             optional comma-separated base image label of each MTD_POOL member, in
//	                            the same order (e.g. ubuntu-22.04,debian-12,ubuntu-22.04); rotations
//	                            then move to a member with another image whenever there is one
//	MTD_INGESTION_ENV_FILE      shared ingestion settings (local: host file; incus: file inside the
//	                            containers, default /etc/ssle/ingestion.env)
//	MTD_HOST                    local: address the instances are reached at (default 127.0.0.1)
//	MTD_LOG_DIR                 local: directory for per-instance logs
//	REGISTRY_URL                registry base URL (default http://127.0.0.1:5050)
//	MTD_PRIVATE_KEY             controller private key (required)
//	MTD_KEY_ID                  key ID registered in the registry (default mtd-controller)
//	MTD_TRIGGER_TOKEN           bearer token of the API (required)
//	MTD_PORT_MIN, MTD_PORT_MAX  port range of the moving endpoint (default 20000-60000)
//	MTD_INTERVAL_SECS           proactive period T (default 60; 0 disables proactive rotations)
//	MTD_JITTER_SECS             jitter J (default 20)
//	MTD_OVERLAP_SECS            old endpoint keeps serving after the switch (default 10)
//	MTD_DRAIN_SECS              drain time for in-flight requests (default 5)
//	MTD_REACTIVE_COOLDOWN_SECS  minimum time between a rotation and a reactive one (default 15)
//	MTD_HEALTH_TIMEOUT_SECS     time a new instance has to report UP (default 10)
//	MTD_WAZUH_RULES             Wazuh rule IDs that trigger a rotation (default 100100,100101,100102,100104,100106,100108)
//	MTD_DECOY_SECS              lifetime of the decoy kept on every retired endpoint (default 300;
//	                            0 disables decoys; docs/design_mtd.md section 14)
//	MTD_DECOY_BINARY            decoy binary (local default ./bin/mtd_decoy; incus: path inside the
//	                            containers, default /usr/local/bin/mtd_decoy)
//	MTD_DECOY_LOG               file the decoys append their MTD_DECOY_* lines to (local default:
//	                            discarded; incus: inside the containers, default /var/log/ssle/mtd_decoy.log)
//	MTD_DECOY_MAX_LINES_PER_SEC local backend: decoy hit lines logged per source and second
//	                            (default: the decoy's, 20)
//	MTD_EVENT_LOG               optional file that receives the MTD_ROTATION / MTD_TRIGGER lines
//	SERVICE_REGION, SERVICE_ZONE, PHYSICAL_HOST  location of the registered instances
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"simple_soa/internal/bft"
	"simple_soa/internal/function"
	"simple_soa/internal/mtd"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envSecs(key string, fallback float64) time.Duration {
	v := os.Getenv(key)
	if v == "" {
		return time.Duration(fallback * float64(time.Second))
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f < 0 {
		log.Fatalf("[MTD] Invalid %s=%q", key, v)
	}
	return time.Duration(f * float64(time.Second))
}

func envInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		log.Fatalf("[MTD] Invalid %s=%q", key, v)
	}
	return n
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// poolImages maps every pool member to its image label (MTD_POOL_IMAGES, same order as the
// pool). An empty list means no labels.
func poolImages(members []string, list string) (map[string]string, error) {
	labels := splitList(list)
	if len(labels) == 0 {
		return nil, nil
	}
	if len(labels) != len(members) {
		return nil, fmt.Errorf("MTD_POOL_IMAGES has %d labels for %d pool members", len(labels), len(members))
	}
	images := make(map[string]string, len(members))
	for i, m := range members {
		images[m] = labels[i]
	}
	return images, nil
}

func keygen(outDir string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("Failed to generate key: %v", err)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		log.Fatalf("Failed to create %s: %v", outDir, err)
	}
	keyPath := filepath.Join(outDir, "mtd_controller.key")
	pubPath := filepath.Join(outDir, "mtd_controller.pub")
	if err := os.WriteFile(keyPath, []byte(bft.EncodePrivateKey(priv)+"\n"), 0o600); err != nil {
		log.Fatalf("Failed to write %s: %v", keyPath, err)
	}
	if err := os.WriteFile(pubPath, []byte(bft.EncodePublicKey(pub)+"\n"), 0o644); err != nil {
		log.Fatalf("Failed to write %s: %v", pubPath, err)
	}
	fmt.Printf("Generated MTD controller keypair:\n  private: %s\n  public:  %s\n", keyPath, pubPath)
}

func main() {
	doKeygen := flag.Bool("keygen", false, "Generate the controller's Ed25519 keypair and exit")
	outDir := flag.String("out", ".", "Output directory for -keygen")
	flag.Parse()
	if *doKeygen {
		keygen(*outDir)
		return
	}

	token := os.Getenv("MTD_TRIGGER_TOKEN")
	if token == "" {
		log.Fatalf("[MTD] MTD_TRIGGER_TOKEN is required")
	}
	priv, err := bft.LoadPrivateKey(os.Getenv("MTD_PRIVATE_KEY"))
	if err != nil {
		log.Fatalf("[MTD] MTD_PRIVATE_KEY: %v", err)
	}

	var backend mtd.Backend
	switch getEnv("MTD_BACKEND", "local") {
	case "local":
		env, err := mtd.LoadEnvFile(os.Getenv("MTD_INGESTION_ENV_FILE"))
		if err != nil {
			log.Fatalf("[MTD] %v", err)
		}
		backend = &mtd.LocalBackend{
			Binary:     getEnv("MTD_INGESTION_BINARY", "./bin/ingestion"),
			Host:       getEnv("MTD_HOST", "127.0.0.1"),
			Pool:       splitList(getEnv("MTD_POOL", "p1,p2,p3")),
			Env:        env,
			LogDir:     os.Getenv("MTD_LOG_DIR"),
			VariantDir: os.Getenv("MTD_INGESTION_VARIANT_DIR"),

			DecoyBinary: getEnv("MTD_DECOY_BINARY", "./bin/mtd_decoy"),
			DecoyLog:    os.Getenv("MTD_DECOY_LOG"),

			DecoyMaxLinesPerSec: envInt("MTD_DECOY_MAX_LINES_PER_SEC", 0),
		}
	case "incus":
		pool := splitList(os.Getenv("MTD_POOL"))
		if len(pool) == 0 {
			log.Fatalf("[MTD] MTD_POOL must list the ingestion pool containers for the incus backend")
		}
		backend = &mtd.IncusBackend{
			Pool:    pool,
			Binary:  getEnv("MTD_INGESTION_BINARY", "/usr/local/bin/ingestion"),
			EnvFile: getEnv("MTD_INGESTION_ENV_FILE", "/etc/ssle/ingestion.env"),

			DecoyBinary: getEnv("MTD_DECOY_BINARY", "/usr/local/bin/mtd_decoy"),
			DecoyLog:    getEnv("MTD_DECOY_LOG", "/var/log/ssle/mtd_decoy.log"),
		}
	default:
		log.Fatalf("[MTD] Unknown MTD_BACKEND %q (local or incus)", os.Getenv("MTD_BACKEND"))
	}

	images, err := poolImages(backend.Members(), os.Getenv("MTD_POOL_IMAGES"))
	if err != nil {
		log.Fatalf("[MTD] %v", err)
	}

	var eventLog io.Writer
	if p := os.Getenv("MTD_EVENT_LOG"); p != "" {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			log.Fatalf("[MTD] MTD_EVENT_LOG: %v", err)
		}
		defer f.Close()
		eventLog = f
	}

	loc := function.BuildDefaultLocation("ingestion")
	keyID := getEnv("MTD_KEY_ID", "mtd-controller")
	ctrl := mtd.New(mtd.Config{
		Backend: backend,
		Registry: &function.RegistryWriter{
			RegistryURL: getEnv("REGISTRY_URL", "http://127.0.0.1:5050"),
			KeyID:       keyID,
			PrivateKey:  priv,
		},
		Location:      loc,
		PortMin:       envInt("MTD_PORT_MIN", 20000),
		PortMax:       envInt("MTD_PORT_MAX", 60000),
		Interval:      envSecs("MTD_INTERVAL_SECS", 60),
		Jitter:        envSecs("MTD_JITTER_SECS", 20),
		Overlap:       envSecs("MTD_OVERLAP_SECS", 10),
		Drain:         envSecs("MTD_DRAIN_SECS", 5),
		Cooldown:      envSecs("MTD_REACTIVE_COOLDOWN_SECS", 15),
		HealthTimeout: envSecs("MTD_HEALTH_TIMEOUT_SECS", 10),
		Images:        images,
		DecoyTTL:      envSecs("MTD_DECOY_SECS", 300),
		Token:         token,
		WazuhRules:    splitList(getEnv("MTD_WAZUH_RULES", strings.Join(mtd.DefaultWazuhRules, ","))),
		EventLog:      eventLog,
	})

	port := getEnv("PORT", "7070")
	addr := os.Getenv("MTD_LISTEN_ADDR") + ":" + port
	server := function.NewHardenedServer(addr, ctrl.Handler())
	go func() {
		log.Printf("[MTD] Controller API listening on %s (backend %s, pool %v, images %v, key %q)", addr, backend.Name(), backend.Members(), images, keyID)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[MTD] API server failed: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	started := make(chan error, 1)
	go func() { started <- ctrl.Start() }()

	select {
	case err := <-started:
		if err != nil {
			log.Fatalf("[MTD] %v", err)
		}
		log.Printf("[MTD] First ingestion instance is live at %s", ctrl.Active().URL)
		<-stop
	case <-stop:
	}

	log.Printf("[MTD] Shutting down: deregistering the active endpoint and stopping all instances")
	ctrl.Stop()
	server.Close()
}
