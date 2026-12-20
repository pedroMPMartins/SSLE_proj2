// Package mtd implements the Moving Target Defense controller for the ingestion gateway
// (docs/design_mtd.md): it periodically, or when an attack is detected, starts the gateway on
// a new pool member and port, moves the registry entry to it with a signed request, keeps the
// old endpoint serving for an overlap window and then drains and closes it.
package mtd

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Instance is one running ingestion gateway started by a backend.
type Instance struct {
	ServiceID  string
	Member     string // pool member (container name, or logical member for the local backend)
	Host       string
	Port       int
	URL        string
	LogicalEnv string
	Variant    string // build variant reported by /health (set by the controller)
	StartedAt  time.Time

	handle any // backend-specific state
}

// Backend starts and stops ingestion instances.
type Backend interface {
	// Name identifies the backend (local or incus).
	Name() string
	// Members lists the pool members an instance can be placed on.
	Members() []string
	// Start launches ingestion on member, listening on port, with the given service ID.
	Start(member string, port int, serviceID string) (*Instance, error)
	// Stop sends SIGTERM to the instance and waits at most drain for in-flight requests,
	// then kills it. After Stop returns the port is closed.
	Stop(inst *Instance, drain time.Duration) error
}

// Decoy is a decoy listener on a retired endpoint (docs/design_mtd.md section 14).
type Decoy struct {
	ServiceID string // service ID of the retired instance it stands in for
	Member    string
	Host      string
	Port      int
	URL       string
	StartedAt time.Time
	Expires   time.Time

	handle any // backend-specific state
}

// DecoyBackend is implemented by backends that can keep a decoy on a retired endpoint.
type DecoyBackend interface {
	// StartDecoy starts a decoy on the member and port of inst (just stopped), which exits by
	// itself after ttl.
	StartDecoy(inst *Instance, retiredAt time.Time, ttl time.Duration) (*Decoy, error)
	// StopDecoy stops a decoy early (controller shutdown); a decoy that already exited is fine.
	StopDecoy(d *Decoy)
}

// decoyEnv is the environment of a decoy process (cmd/mtd_decoy). maxLines > 0 overrides the
// decoy's cap on hit lines per source and second.
func decoyEnv(inst *Instance, retiredAt time.Time, ttl time.Duration, logPath string, maxLines int) []string {
	env := []string{
		"PORT=" + strconv.Itoa(inst.Port),
		"DECOY_SECS=" + strconv.FormatFloat(ttl.Seconds(), 'f', 1, 64),
		"DECOY_LOG=" + logPath,
		"DECOY_ENDPOINT=" + inst.URL,
		"DECOY_MEMBER=" + inst.Member,
		"DECOY_SERVICE_ID=" + inst.ServiceID,
		"DECOY_RETIRED_AT=" + strconv.FormatFloat(float64(retiredAt.UnixNano())/1e9, 'f', 3, 64),
	}
	if maxLines > 0 {
		env = append(env, "DECOY_MAX_LINES_PER_SEC="+strconv.Itoa(maxLines))
	}
	return env
}

// LoadEnvFile reads KEY=VALUE lines (blank lines and lines starting with # are skipped).
// Values may be wrapped in double quotes.
func LoadEnvFile(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open ingestion environment file: %w", err)
	}
	defer f.Close()
	var env []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) {
			v = v[1 : len(v)-1]
		}
		env = append(env, strings.TrimSpace(k)+"="+v)
	}
	return env, sc.Err()
}
