// Package mtd implements the Moving Target Defense controller for the ingestion gateway
// (docs/design_mtd.md): it periodically, or when an attack is detected, starts the gateway on
// a new pool member and port, moves the registry entry to it with a signed request, keeps the
// old endpoint serving for an overlap window and then drains and closes it.
package mtd

import (
	"bufio"
	"fmt"
	"os"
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
