package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"math"
	"math/rand"
	"net/http"
	"os"
	"simple_soa/internal/function"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	deviceID      = function.GenerateRandomID()
	deviceKind    = "temperature"
	registryURL   = os.Getenv("REGISTRY_URL")
	ingestURL     = os.Getenv("INGEST_URL") // optional pinned endpoint (Project 1); unset under MTD
	port          = os.Getenv("PORT")
	serviceURL    = os.Getenv("SERVICE_URL")
	hmacSecretKey = os.Getenv("HMAC_SECRET_KEY")

	// MTD client behavior (docs/design_mtd.md section 7): the ingestion endpoint is cached for
	// INGEST_CACHE_TTL_SECS (default 8 s, below the controller's 10 s overlap) and resolved
	// again through a signed registry lookup; a failed send re-resolves and retries once.
	cacheTTL     = envDuration("INGEST_CACHE_TTL_SECS", 8*time.Second, time.Second)
	sendInterval = envDuration("SEND_INTERVAL_MS", 5*time.Second, time.Millisecond)

	resolver   *function.EndpointResolver
	httpClient = &http.Client{Timeout: 5 * time.Second}

	stateMu          sync.RWMutex
	lastTemp         float64
	readingsSent     uint64 // readings that got an HTTP response (Project 1 counter)
	readingsAccepted uint64 // readings acknowledged with 2xx
	readingsLost     uint64 // readings with no 2xx response, even after the retry
	retries          uint64 // immediate retries after re-resolving the endpoint
)

func envDuration(key string, fallback time.Duration, unit time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0 {
			return time.Duration(f * float64(unit))
		}
	}
	return fallback
}

// postReading sends one signed reading to endpoint and returns the HTTP status code.
func postReading(endpoint string, jsonBody []byte) (int, error) {
	req, err := http.NewRequest(http.MethodPost, strings.TrimSuffix(endpoint, "/")+"/ingest", bytes.NewBuffer(jsonBody))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")

	// Cryptographic HMAC message signing (MitM prevention), fresh timestamp per attempt
	if hmacSecretKey != "" {
		tsStr, sigHex := function.SignPayload([]byte(hmacSecretKey), time.Now(), jsonBody)
		req.Header.Set("X-Signature-Timestamp", tsStr)
		req.Header.Set("X-Signature", sigHex)
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

// endpointGone reports whether a send failed because the endpoint moved: a transport error
// (connection refused or reset, timeout) or a gateway-level 502/503. Other errors, such as a
// 504 from the BFT storage, are not retried elsewhere: the reading may still commit.
func endpointGone(code int, err error) bool {
	return err != nil || code == http.StatusBadGateway || code == http.StatusServiceUnavailable
}

func sendTemp() {
	for {
		targetIngestURL, err := resolver.URL()
		if err != nil {
			log.Printf("Discovery error: %v. Retrying in 2 seconds...", err)
			time.Sleep(2 * time.Second)
			continue
		}

		// Generate random float between 20.0 and 30.0, rounded to 2 decimal places
		rawTemp := 20.0 + rand.Float64()*10.0
		temp := math.Round(rawTemp*100) / 100

		payload := map[string]any{
			"device_id":   deviceID,
			"temperature": temp,
		}

		jsonBody, err := json.Marshal(payload)
		if err != nil {
			log.Println("Error marshalling JSON:", err)
			time.Sleep(sendInterval)
			continue
		}

		code, err := postReading(targetIngestURL, jsonBody)
		if endpointGone(code, err) && ingestURL == "" {
			// The endpoint may have rotated: resolve it again and retry once immediately.
			log.Printf("Send to %s failed (status %d, error %v): re-resolving ingestion endpoint and retrying once\n", targetIngestURL, code, err)
			resolver.Invalidate()
			if newURL, rerr := resolver.URL(); rerr == nil {
				stateMu.Lock()
				retries++
				stateMu.Unlock()
				targetIngestURL = newURL
				code, err = postReading(targetIngestURL, jsonBody)
			} else {
				err = rerr
			}
		}

		stateMu.Lock()
		if err == nil {
			lastTemp = temp
			readingsSent++
		}
		if err == nil && code >= 200 && code < 300 {
			readingsAccepted++
		} else {
			readingsLost++
		}
		stateMu.Unlock()

		if err != nil {
			log.Printf("Error sending data to %s: %v\n", targetIngestURL, err)
		} else {
			log.Printf("Successfully sent reading to %s: %+v (status %d)\n", targetIngestURL, payload, code)
		}

		time.Sleep(sendInterval)
	}
}

func main() {
	if port == "" {
		port = "5000"
	}
	if serviceURL == "" {
		serviceURL = "http://localhost:" + port
	}
	if registryURL == "" {
		registryURL = "http://localhost:5050"
	}

	regEndpoint := registryURL
	if !strings.HasSuffix(regEndpoint, "/register") {
		regEndpoint = strings.TrimSuffix(regEndpoint, "/") + "/register"
	}

	resolver = function.NewIngestResolver(registryURL, []byte(hmacSecretKey), cacheTTL, ingestURL)

	// Register sensor with the registry in background retry loop
	go function.RegisterWithRetry(deviceID, deviceKind, serviceURL, regEndpoint)

	mux := http.NewServeMux()

	// GET /health
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		function.RespondJSON(w, http.StatusOK, map[string]any{
			"status":    "UP",
			"service":   deviceKind,
			"device_id": deviceID,
		})
	})

	// GET /status
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		stateMu.RLock()
		defer stateMu.RUnlock()
		function.RespondJSON(w, http.StatusOK, map[string]any{
			"status":               "UP",
			"service":              deviceKind,
			"device_id":            deviceID,
			"last_temp":            lastTemp,
			"readings_sent":        readingsSent,
			"readings_accepted":    readingsAccepted,
			"readings_lost":        readingsLost,
			"retries":              retries,
			"endpoint_resolutions": resolver.Resolutions(),
			"ingest_url":           resolver.Current(),
		})
	})

	// Start background sensor loop
	go sendTemp()

	// Wrap mux with generic DoS protection (token-bucket rate limiting and payload clamping)
	dosCfg := function.LoadDoSConfigFromEnv()
	protectedHandler := function.DoSProtectionMiddleware(mux, dosCfg)

	log.Printf("Temperature sensor started (ID: %s) on :%s (DoS Defense: RateLimit=%v [RPS=%.1f]). Target registry: %s\n",
		deviceID, port, dosCfg.EnableRateLimit, dosCfg.RateLimitRPS, registryURL)

	server := function.NewHardenedServer(":"+port, protectedHandler)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("Temperature server error: %v", err)
	}
}
