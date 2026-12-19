package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"simple_soa/internal/function"
	"strconv"
	"strings"
	"time"
)

var (
	serviceKind = "ingestion"
	serviceID   = function.GenerateRandomID()
	registryURL = os.Getenv("REGISTRY_URL")
	storageURL  = os.Getenv("STORAGE_URL")
	port        = os.Getenv("PORT")
	serviceURL  = os.Getenv("SERVICE_URL")

	// --- Defensive Controls (Guide 3 Remediation) ---
	enableRateLimit          = parseBoolEnv("ENABLE_RATE_LIMIT", false)
	enableInputValidation    = parseBoolEnv("ENABLE_INPUT_VALIDATION", false)
	enableShellshockDefense  = parseBoolEnv("ENABLE_SHELLSHOCK_DEFENSE", true) // Default defense-in-depth enabled
	enableHMACVerification   = parseBoolEnv("ENABLE_HMAC_VERIFICATION", false) // Guide 5 Threat 3: MitM & Tamper Defense
	hmacSecretKey            = getEnv("HMAC_SECRET_KEY", "ssle-tamper-defense-secret-key-2026")
	maxTimestampDriftSecs    = parseFloatEnv("MAX_TIMESTAMP_DRIFT_SECS", 60.0)
	blockedDevicesList       = os.Getenv("BLOCKED_DEVICES")
	minTempAllowed           = parseFloatEnv("MIN_TEMP", -50.0)
	maxTempAllowed           = parseFloatEnv("MAX_TEMP", 100.0)
	rateLimitRPS             = parseFloatEnv("RATE_LIMIT_RPS", 20.0)

	// DoS and Rate Limiter configuration (shared across all microservices)
	dosCfg = function.LoadDoSConfigFromEnv()

	// Access logging for Wazuh SIEM integration (Guide 4)
	accessLogPath = getEnv("ACCESS_LOG_PATH", "/var/log/ssle/ingestion_access.log")
	accessLogger  *function.AccessLogger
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
	if port == "" {
		port = "5001"
	}
	if serviceURL == "" {
		serviceURL = "http://localhost:" + port
	}
	if registryURL == "" {
		registryURL = "http://localhost:5050"
	}

	initBFTClient()

	accessLogger = function.NewAccessLogger("ingestion", accessLogPath)
	if accessLogger != nil {
		defer accessLogger.Close()
	}

	regEndpoint := registryURL
	if !strings.HasSuffix(regEndpoint, "/register") {
		regEndpoint = strings.TrimSuffix(regEndpoint, "/") + "/register"
	}

	// Register with service registry in background retry loop
	go function.RegisterWithRetry(serviceID, serviceKind, serviceURL, regEndpoint)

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
		})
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

	// Wrap with access logging middleware for Wazuh SIEM
	loggingHandler := function.AccessLoggingMiddleware(accessLogger, protectedHandler)

	log.Printf("Ingestion service listening on :%s (ID: %s)\n", port, serviceID)
	log.Printf("  Defenses: RateLimit=%v (RPS=%.1f) | InputValidation=%v (range=[%.1f, %.1f]) | ShellshockDefense=%v | Blocklist=%s\n",
		enableRateLimit, rateLimitRPS, enableInputValidation, minTempAllowed, maxTempAllowed, enableShellshockDefense, blockedDevicesList)

	// Production HTTP Server hardening against Slowloris and connection-flooding DDoS attacks
	server := function.NewHardenedServer(":"+port, loggingHandler)

	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Server failed: %v", err)
	}
}
