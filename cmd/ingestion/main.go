package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"simple_soa/internal/function"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	serviceKind = "ingestion"
	serviceID   = getEnv("SERVICE_ID", function.GenerateRandomID())
	registryURL = os.Getenv("REGISTRY_URL")
	storageURL  = os.Getenv("STORAGE_URL")
	port        = os.Getenv("PORT")
	serviceURL  = os.Getenv("SERVICE_URL")

	// --- Defensive Controls (Guide 3 Remediation) ---
	enableRateLimit         = parseBoolEnv("ENABLE_RATE_LIMIT", false)
	enableInputValidation   = parseBoolEnv("ENABLE_INPUT_VALIDATION", false)
	enableShellshockDefense = parseBoolEnv("ENABLE_SHELLSHOCK_DEFENSE", true) // Default defense-in-depth enabled
	enableHMACVerification  = parseBoolEnv("ENABLE_HMAC_VERIFICATION", false) // Guide 5 Threat 3: MitM & Tamper Defense
	hmacSecretKey           = getEnv("HMAC_SECRET_KEY", "ssle-tamper-defense-secret-key-2026")
	maxTimestampDriftSecs   = parseFloatEnv("MAX_TIMESTAMP_DRIFT_SECS", 60.0)
	blockedDevicesList      = os.Getenv("BLOCKED_DEVICES")
	minTempAllowed          = parseFloatEnv("MIN_TEMP", -50.0)
	maxTempAllowed          = parseFloatEnv("MAX_TEMP", 100.0)
	rateLimitRPS            = parseFloatEnv("RATE_LIMIT_RPS", 20.0)

	// DoS and Rate Limiter configuration (shared across all microservices)
	dosCfg = function.LoadDoSConfigFromEnv()

	// Access logging for Wazuh SIEM integration (Guide 4)
	accessLogPath = getEnv("ACCESS_LOG_PATH", "/var/log/ssle/ingestion_access.log")
	accessLogger  *function.AccessLogger

	// --- Moving Target Defense (Project 2, docs/design_mtd.md) ---
	// MTD_MANAGED: the instance is started by the MTD controller, which registers it (signed)
	// in the registry; the instance itself must not register.
	mtdManaged = os.Getenv("MTD_MANAGED") == "true"
	// MTD_DRAIN_SECS: on SIGTERM, stop accepting connections and let in-flight requests
	// finish for at most this long.
	drainTimeout = time.Duration(parseFloatEnv("MTD_DRAIN_SECS", 5.0) * float64(time.Second))

	// Request counters by status code, scraped by Prometheus (reactive MTD trigger).
	requestCounter = function.NewRequestCounter("ingestion_requests_total", "/ingest", "/health", "/metrics")
	startTime      = time.Now()
)

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func parseBoolEnv(key string, fallback bool) bool {
	val := os.Getenv(key)
	if val == "" {
		if os.Getenv("ENABLE_DEFENSES") == "true" {
			return true
		}
		return fallback
	}
	return val == "true" || val == "1"
}

func parseFloatEnv(key string, fallback float64) float64 {
	val := os.Getenv(key)
	if val == "" {
		return fallback
	}
	f, err := strconv.ParseFloat(val, 64)
	if err != nil {
		return fallback
	}
	return f
}

func extractClientIP(r *http.Request) string {
	return function.ExtractClientIP(r)
}

func isRateLimited(remoteAddr string) bool {
	if dosCfg.RateLimiter == nil {
		return false
	}
	return !dosCfg.RateLimiter.Allow(remoteAddr)
}

func isDeviceBlocked(deviceID string) bool {
	if blockedDevicesList == "" || deviceID == "" {
		return false
	}
	blocked := strings.Split(blockedDevicesList, ",")
	for _, b := range blocked {
		if strings.TrimSpace(b) == deviceID {
			return true
		}
	}
	return false
}

type IngestReading struct {
	DeviceID    string   `json:"device_id"`
	ID          string   `json:"id"`
	Temperature *float64 `json:"temperature"`
}

func main() {
	// The codes the alerts and the dashboards read exist from the start (see Preset)
	requestCounter.Preset("/ingest", 200, 400, 401, 403, 413, 422, 429, 504)

	if port == "" {
		port = "5001"
	}
	if serviceURL == "" {
		serviceURL = "http://localhost:" + port
	}
	if registryURL == "" {
		registryURL = "http://localhost:5050"
	}

	log.Printf("[Ingestion] Build variant %s (%d padding bytes)\n", buildVariant, len(buildPadding))
	initBFTClient()

	accessLogger = function.NewAccessLogger("ingestion", accessLogPath)
	if accessLogger != nil {
		defer accessLogger.Close()
	}

	regEndpoint := registryURL
	if !strings.HasSuffix(regEndpoint, "/register") {
		regEndpoint = strings.TrimSuffix(regEndpoint, "/") + "/register"
	}

	// Register with service registry in background retry loop, unless the MTD controller
	// manages this instance (it registers the endpoint with its own signed request).
	if mtdManaged {
		log.Printf("[MTD] Instance %s is managed by the MTD controller: skipping self-registration\n", serviceID)
	} else {
		go function.RegisterWithRetry(serviceID, serviceKind, serviceURL, regEndpoint)
	}

	mux := http.NewServeMux()

	// GET /health
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		function.RespondJSON(w, http.StatusOK, map[string]any{
			"status":                   "UP",
			"service":                  serviceKind,
			"rate_limit_enabled":       enableRateLimit,
			"input_validation_enabled": enableInputValidation,
			"shellshock_defense":       enableShellshockDefense,
			"hmac_verification":        enableHMACVerification,
			"access_log_path":          accessLogPath,
			"blocked_devices_count":    len(strings.Split(blockedDevicesList, ",")),
			"service_id":               serviceID,
			"mtd_managed":              mtdManaged,
			"build_variant":            buildVariant,
			"build_padding_bytes":      len(buildPadding),
		})
	})

	// GET /metrics (Prometheus text format)
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		var sb strings.Builder
		requestCounter.WritePrometheus(&sb, "")
		sb.WriteString("# HELP ingestion_start_time_seconds Unix time at which this ingestion instance started\n")
		sb.WriteString("# TYPE ingestion_start_time_seconds gauge\n")
		fmt.Fprintf(&sb, "ingestion_start_time_seconds %d\n", startTime.Unix())
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(sb.String()))
	})

	// POST /ingest
	mux.HandleFunc("POST /ingest", func(w http.ResponseWriter, r *http.Request) {
		clientIP := extractClientIP(r)
		userAgent := r.UserAgent()

		// SIEM Threat 1: Shellshock (CVE-2014-6271) Exploit Inspection
		// Attack pattern typically found in User-Agent, URI, or headers: () { :; };
		if strings.Contains(userAgent, "() {") || strings.Contains(r.URL.Path, "() {") {
			log.Printf("[SECURITY ALERT - Wazuh Threat 1] Shellshock (CVE-2014-6271) attack pattern detected from IP %s! User-Agent: %s\n",
				clientIP, userAgent)

			if enableShellshockDefense {
				function.RespondJSON(w, http.StatusForbidden, map[string]string{
					"error": "Malicious payload detected: Shellshock attack blocked by application security filter",
				})
				return
			}
		}

		// Cap max body size to 1MB to avoid memory exhaustion
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil || len(bodyBytes) == 0 {
			function.RespondJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid or empty request body"})
			return
		}

		// Defense 4: Cryptographic Message Integrity & Replay Protection (Threat 3 - MitM Prevention)
		if enableHMACVerification {
			tsHeader := r.Header.Get("X-Signature-Timestamp")
			sigHeader := r.Header.Get("X-Signature")

			valid, reason := function.VerifyPayload([]byte(hmacSecretKey), tsHeader, sigHeader, bodyBytes, time.Duration(maxTimestampDriftSecs)*time.Second)
			if !valid {
				log.Printf("[SECURITY ALERT - Threat 3] MitM tampering or invalid signature detected from IP %s! Reason: %s\n",
					clientIP, reason)
				function.RespondJSON(w, http.StatusUnauthorized, map[string]string{
					"error": fmt.Sprintf("Cryptographic integrity verification failed: %s", reason),
				})
				return
			}
		}

		// Parse reading for inspection
		var reading IngestReading
		if err := json.Unmarshal(bodyBytes, &reading); err != nil {
			function.RespondJSON(w, http.StatusBadRequest, map[string]string{"error": "Malformed JSON payload"})
			return
		}

		devID := reading.DeviceID
		if devID == "" {
			devID = reading.ID
		}

		// Defense 2: Blocklisting
		if isDeviceBlocked(devID) {
			log.Printf("[Defense] Blocked request from unauthorized device ID: %s\n", devID)
			function.RespondJSON(w, http.StatusForbidden, map[string]string{
				"error": fmt.Sprintf("Device '%s' is blocked by security policy", devID),
			})
			return
		}

		// Defense 3: Input Validation / Bounds Checking
		if enableInputValidation && reading.Temperature != nil {
			temp := *reading.Temperature
			if temp < minTempAllowed || temp > maxTempAllowed {
				log.Printf("[Defense] Rejected invalid temperature value %.2f°C from %s (allowed range: %.1f to %.1f)\n",
					temp, devID, minTempAllowed, maxTempAllowed)
				function.RespondJSON(w, http.StatusUnprocessableEntity, map[string]string{
					"error": fmt.Sprintf("Temperature value %.2f is out of physical plausible bounds [%.1f, %.1f]",
						temp, minTempAllowed, maxTempAllowed),
				})
				return
			}
		}

		// BFT mode (Project 2): order the reading through the replicated storage and accept
		// the result only once f + 1 replicas return the same signed reply.
		if bftClient != nil {
			storeViaBFT(w, r, devID, reading)
			return
		}

		// Resolve storage URL: either from STORAGE_URL env or via dynamic discovery
		targetStorageURL := storageURL
		if targetStorageURL == "" {
			storageService, err := function.DiscoverOneService(registryURL, "storage")
			if err != nil {
				log.Printf("Failed to discover storage service: %v\n", err)
				function.RespondJSON(w, http.StatusServiceUnavailable, map[string]string{
					"error": fmt.Sprintf("Storage service discovery failed: %v", err),
				})
				return
			}
			targetStorageURL = storageService.URL
		}

		storeEndpoint := strings.TrimSuffix(targetStorageURL, "/") + "/store"

		// Forward payload to storage service
		resp, err := http.Post(storeEndpoint, "application/json", bytes.NewBuffer(bodyBytes))
		if err != nil {
			log.Printf("Failed to forward data to storage (%s): %v\n", storeEndpoint, err)
			function.RespondJSON(w, http.StatusBadGateway, map[string]string{
				"error": fmt.Sprintf("Failed to contact storage service: %v", err),
			})
			return
		}
		defer resp.Body.Close()

		respBody, _ := io.ReadAll(resp.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		w.Write(respBody)
	})

	// Wrap mux with generic DoS protection (token-bucket rate limiting and payload clamping)
	protectedHandler := function.DoSProtectionMiddleware(mux, dosCfg)

	// Wrap with access logging middleware for Wazuh SIEM, then count requests by status code
	loggingHandler := requestCounter.Middleware(function.AccessLoggingMiddleware(accessLogger, protectedHandler))

	log.Printf("Ingestion service listening on :%s (ID: %s)\n", port, serviceID)
	log.Printf("  Defenses: RateLimit=%v (RPS=%.1f) | InputValidation=%v (range=[%.1f, %.1f]) | ShellshockDefense=%v | Blocklist=%s\n",
		enableRateLimit, rateLimitRPS, enableInputValidation, minTempAllowed, maxTempAllowed, enableShellshockDefense, blockedDevicesList)

	// Production HTTP Server hardening against Slowloris and connection-flooding DDoS attacks
	server := function.NewHardenedServer(":"+port, loggingHandler)

	// Graceful drain (MTD rotation): on SIGTERM the listener closes at once, so the retired
	// endpoint stops answering, and in-flight requests get up to MTD_DRAIN_SECS to finish.
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	done := make(chan struct{})
	go func() {
		sig := <-stop
		log.Printf("[MTD] Received %v: closing listener on :%s and draining in-flight requests (up to %v)\n", sig, port, drainTimeout)
		ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			log.Printf("[MTD] Drain deadline reached, closing remaining connections: %v\n", err)
			server.Close()
		}
		close(done)
	}()

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server failed: %v", err)
	}
	<-done
	log.Printf("[MTD] Ingestion instance %s stopped\n", serviceID)
}
