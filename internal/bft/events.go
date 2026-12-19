package bft

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// EventLog appends BFT_EVENT lines to a dedicated file read by the Wazuh agent
// (BFT_EVENT_LOG, e.g. /var/log/ssle/bft_events.log). Each line starts with the tag, so the
// Wazuh pre-decoder leaves it intact for the ssle-bft-event decoder:
//
//	[BFT_EVENT] ts=2026-12-19T12:00:00Z type=forged_message replica=r2 fqsn=... msg_type=...
//
// Several processes (the replicas and the BFT clients of one host) may share the file: each
// line is a single append. A nil *EventLog discards everything.
type EventLog struct {
	mu     sync.Mutex
	w      io.Writer
	closer io.Closer
}

// OpenEventLog opens (or creates) the event file in append mode. An empty path returns nil,
// which disables the file sink.
func OpenEventLog(path string) (*EventLog, error) {
	if path == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("BFT_EVENT_LOG: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("BFT_EVENT_LOG: %w", err)
	}
	return &EventLog{w: f, closer: f}, nil
}

// NewEventLog wraps a writer (used by tests).
func NewEventLog(w io.Writer) *EventLog {
	return &EventLog{w: w}
}

// write appends one tagged line with a UTC timestamp.
func (e *EventLog) write(kind, fields string) {
	if e == nil || e.w == nil {
		return
	}
	line := fmt.Sprintf("[BFT_EVENT] ts=%s type=%s %s\n", time.Now().UTC().Format(time.RFC3339), kind, fields)
	e.mu.Lock()
	defer e.mu.Unlock()
	io.WriteString(e.w, line)
}

// Close closes the underlying file, if any.
func (e *EventLog) Close() error {
	if e == nil || e.closer == nil {
		return nil
	}
	return e.closer.Close()
}

// EmitEvent writes a BFT_EVENT to the process log and to the optional event file. It is used
// by the replicas and by the BFT clients (ingestion writes, analytics reads).
func EmitEvent(logger *log.Logger, events *EventLog, kind, format string, args ...any) {
	fields := fmt.Sprintf(format, args...)
	if logger == nil {
		logger = log.Default()
	}
	logger.Printf("[BFT_EVENT] type=%s %s", kind, fields)
	events.write(kind, fields)
}
