package mtd

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// CommandRunner runs a host command and returns its combined output (replaced in tests).
type CommandRunner func(name string, args ...string) ([]byte, error)

func execRunner(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// IncusBackend starts ingestion inside pre-created pool containers (ssle-ingestion-p1..pN)
// as transient systemd units, through the Incus CLI on the host. Both the container IP and
// the port move.
type IncusBackend struct {
	Pool    []string // pool container names
	Binary  string   // ingestion binary inside the containers (default /usr/local/bin/ingestion)
	EnvFile string   // environment file inside the containers (default /etc/ssle/ingestion.env)
	Run     CommandRunner

	DecoyBinary string // decoy binary inside the containers (default /usr/local/bin/mtd_decoy)
	DecoyLog    string // decoy log inside the containers (default /var/log/ssle/mtd_decoy.log)
}

type incusHandle struct {
	unit string
}

// Name implements Backend.
func (b *IncusBackend) Name() string { return "incus" }

// Members implements Backend.
func (b *IncusBackend) Members() []string { return b.Pool }

func (b *IncusBackend) run(args ...string) ([]byte, error) {
	r := b.Run
	if r == nil {
		r = execRunner
	}
	out, err := r("incus", args...)
	if err != nil {
		return out, fmt.Errorf("incus %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// containerIPv4 returns the first IPv4 address of a container.
func (b *IncusBackend) containerIPv4(member string) (string, error) {
	out, err := b.run("list", member, "--format", "csv", "-c", "4")
	if err != nil {
		return "", err
	}
	// Output looks like: 10.180.39.12 (eth0)
	for _, line := range strings.Split(string(out), "\n") {
		for _, field := range strings.Fields(strings.Trim(line, `"`)) {
			if strings.Count(field, ".") == 3 && !strings.HasPrefix(field, "(") {
				return field, nil
			}
		}
	}
	return "", fmt.Errorf("container %s has no IPv4 address", member)
}

func unitName(port int) string { return "ssle-ingestion-mtd-" + strconv.Itoa(port) }

// Start implements Backend.
func (b *IncusBackend) Start(member string, port int, serviceID string) (*Instance, error) {
	ip, err := b.containerIPv4(member)
	if err != nil {
		return nil, err
	}
	binary := b.Binary
	if binary == "" {
		binary = "/usr/local/bin/ingestion"
	}
	envFile := b.EnvFile
	if envFile == "" {
		envFile = "/etc/ssle/ingestion.env"
	}
	url := fmt.Sprintf("http://%s:%d", ip, port)
	logicalEnv := "incus:" + member
	unit := unitName(port)

	// systemd-run creates a transient unit; --collect removes it once stopped, even if failed.
	// The shared settings come from the environment file; the endpoint-specific ones are set here.
	_, err = b.run("exec", member, "--",
		"systemd-run",
		"--unit="+unit,
		"--collect",
		"--property=EnvironmentFile="+envFile,
		"--property=KillSignal=SIGTERM",
		"--property=TimeoutStopSec=30",
		"--setenv=PORT="+strconv.Itoa(port),
		"--setenv=SERVICE_URL="+url,
		"--setenv=SERVICE_ID="+serviceID,
		"--setenv=MTD_MANAGED=true",
		"--setenv=LOGICAL_ENV="+logicalEnv,
		binary,
	)
	if err != nil {
		return nil, err
	}
	return &Instance{
		ServiceID:  serviceID,
		Member:     member,
		Host:       ip,
		Port:       port,
		URL:        url,
		LogicalEnv: logicalEnv,
		StartedAt:  time.Now(),
		handle:     &incusHandle{unit: unit},
	}, nil
}

func decoyUnitName(port int) string { return "ssle-mtd-decoy-" + strconv.Itoa(port) }

// StartDecoy implements DecoyBackend: a transient unit in the member container, on the port
// the instance just left. systemd also stops it after the lifetime (RuntimeMaxSec), in case
// the decoy itself does not exit.
func (b *IncusBackend) StartDecoy(inst *Instance, retiredAt time.Time, ttl time.Duration) (*Decoy, error) {
	binary := b.DecoyBinary
	if binary == "" {
		binary = "/usr/local/bin/mtd_decoy"
	}
	logPath := b.DecoyLog
	if logPath == "" {
		logPath = "/var/log/ssle/mtd_decoy.log"
	}
	args := []string{"exec", inst.Member, "--", "systemd-run",
		"--unit=" + decoyUnitName(inst.Port),
		"--collect",
		"--property=RuntimeMaxSec=" + strconv.Itoa(int(ttl.Seconds())+5),
	}
	for _, kv := range decoyEnv(inst, retiredAt, ttl, logPath, 0) {
		args = append(args, "--setenv="+kv)
	}
	args = append(args, binary)
	if _, err := b.run(args...); err != nil {
		return nil, err
	}
	now := time.Now()
	return &Decoy{ServiceID: inst.ServiceID, Member: inst.Member, Host: inst.Host, Port: inst.Port, URL: inst.URL,
		StartedAt: now, Expires: now.Add(ttl), handle: decoyUnitName(inst.Port)}, nil
}

// StopDecoy implements DecoyBackend.
func (b *IncusBackend) StopDecoy(d *Decoy) {
	unit, ok := d.handle.(string)
	if !ok {
		return
	}
	b.run("exec", d.Member, "--", "timeout", "5", "systemctl", "stop", unit)
}

// Stop implements Backend. systemctl stop sends SIGTERM and waits; the instance drains for
// MTD_DRAIN_SECS (from its environment file) and exits. A unit that does not stop within
// drain plus a margin is killed.
func (b *IncusBackend) Stop(inst *Instance, drain time.Duration) error {
	h, ok := inst.handle.(*incusHandle)
	if !ok {
		return fmt.Errorf("instance %s was not started by the incus backend", inst.ServiceID)
	}
	timeout := strconv.Itoa(int((drain + 2*time.Second).Seconds()))
	_, err := b.run("exec", inst.Member, "--", "timeout", timeout, "systemctl", "stop", h.unit)
	if err != nil {
		b.run("exec", inst.Member, "--", "systemctl", "kill", "--signal=SIGKILL", h.unit)
		b.run("exec", inst.Member, "--", "systemctl", "reset-failed", h.unit)
	}
	return nil
}
