// Command mtd_decoy stands in for a retired endpoint of the moving ingestion gateway
// (docs/design_mtd.md section 14). The MTD controller starts it on the pool member and port an
// ingestion instance just left, for a limited time. It runs none of the ingestion code: every
// request gets 410 Gone, and every request and every connection without a request (a port
// scan) is logged as an MTD_DECOY_HIT line for Wazuh, with the source IP and how long the
// endpoint has been retired. It exits by itself after DECOY_SECS.
//
// Environment:
//
//	PORT                 port to listen on (required)
//	DECOY_LISTEN_ADDR    bind address (default: all interfaces)
//	DECOY_SECS           lifetime in seconds (default 300)
//	DECOY_LOG            file the MTD_DECOY_* lines are appended to (default
//	                     /var/log/ssle/mtd_decoy.log; "-" for standard output)
//	DECOY_ENDPOINT       URL of the retired endpoint
//	DECOY_MEMBER         pool member
//	DECOY_SERVICE_ID     service ID of the retired instance
//	DECOY_RETIRED_AT     when the instance was stopped (Unix seconds or RFC 3339; default now)
//	DECOY_MAX_LINES_PER_SEC  hit lines logged per source and second (default 20)
package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"simple_soa/internal/function"
	"simple_soa/internal/mtd"
	"strconv"
	"sync"
	"syscall"
	"time"
)

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// lockedWriter serializes writes from the hit logger and the closing line.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatalf("[Decoy] PORT is required")
	}
	secs, err := strconv.ParseFloat(getEnv("DECOY_SECS", "300"), 64)
	if err != nil || secs <= 0 {
		log.Fatalf("[Decoy] Invalid DECOY_SECS=%q", os.Getenv("DECOY_SECS"))
	}
	retiredAt, err := mtd.ParseRetiredAt(os.Getenv("DECOY_RETIRED_AT"))
	if err != nil {
		log.Fatalf("[Decoy] Invalid DECOY_RETIRED_AT: %v", err)
	}
	maxLines, _ := strconv.Atoi(os.Getenv("DECOY_MAX_LINES_PER_SEC"))

	var out io.Writer = os.Stdout
	if p := getEnv("DECOY_LOG", "/var/log/ssle/mtd_decoy.log"); p != "-" {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			log.Fatalf("[Decoy] DECOY_LOG: %v", err)
		}
		defer f.Close()
		out = f
	}

	decoy := mtd.NewDecoyServer(mtd.DecoyConfig{
		Endpoint:       os.Getenv("DECOY_ENDPOINT"),
		Member:         os.Getenv("DECOY_MEMBER"),
		ServiceID:      os.Getenv("DECOY_SERVICE_ID"),
		RetiredAt:      retiredAt,
		MaxLinesPerSec: maxLines,
		Log:            &lockedWriter{w: out},
	})
	server := function.NewHardenedServer(os.Getenv("DECOY_LISTEN_ADDR")+":"+port, decoy)
	server.ConnState = decoy.ConnState
	server.SetKeepAlivesEnabled(false)
	l, err := net.Listen("tcp", server.Addr)
	if err != nil {
		log.Fatalf("[Decoy] %v", err)
	}
	log.Printf("[Decoy] Standing in for retired endpoint %s on %s for %.0fs", os.Getenv("DECOY_ENDPOINT"), server.Addr, secs)
	go func() {
		if err := server.Serve(l); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[Decoy] %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	select {
	case <-stop:
	case <-time.After(time.Duration(secs * float64(time.Second))):
	}
	server.Close()
	decoy.Close()
}
