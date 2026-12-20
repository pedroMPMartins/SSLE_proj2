package mtd

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// LocalBackend runs ingestion as child processes on one host (run.sh and test_runner.sh,
// where Incus is not available). Only the port moves; the pool members are logical names
// that end up in the FQSN of each instance.
type LocalBackend struct {
	Binary string   // path to the ingestion binary
	Host   string   // address the instances are reached at (default 127.0.0.1)
	Pool   []string // logical pool members (default p1, p2, p3)
	Env    []string // KEY=VALUE environment shared by every instance (from MTD_INGESTION_ENV_FILE)
	LogDir string   // directory for per-instance logs (default: discard)

	// VariantDir, when set, holds one diversified binary per member (ingestion-<member>, from
	// scripts/build_ingestion_variants.sh); it replaces Binary.
	VariantDir string

	DecoyBinary string // path to cmd/mtd_decoy (default ./bin/mtd_decoy)
	DecoyLog    string // file the decoys append their MTD_DECOY_* lines to ("" = discard)
	// DecoyMaxLinesPerSec overrides the decoys' cap on hit lines per source and second (0 =
	// the decoy default). The evaluation raises it: all its clients share 127.0.0.1.
	DecoyMaxLinesPerSec int
}

type localHandle struct {
	cmd  *exec.Cmd
	done chan struct{}
	once sync.Once
}

// Name implements Backend.
func (b *LocalBackend) Name() string { return "local" }

// Members implements Backend.
func (b *LocalBackend) Members() []string {
	if len(b.Pool) == 0 {
		return []string{"p1", "p2", "p3"}
	}
	return b.Pool
}

func (b *LocalBackend) host() string {
	if b.Host == "" {
		return "127.0.0.1"
	}
	return b.Host
}

// binaryFor returns the ingestion binary of a member: its own variant when VariantDir is set.
func (b *LocalBackend) binaryFor(member string) (string, error) {
	if b.VariantDir == "" {
		return b.Binary, nil
	}
	p := filepath.Join(b.VariantDir, "ingestion-"+member)
	if st, err := os.Stat(p); err != nil || st.IsDir() {
		return "", fmt.Errorf("no ingestion variant for member %s in %s", member, b.VariantDir)
	}
	return p, nil
}

// Start implements Backend.
func (b *LocalBackend) Start(member string, port int, serviceID string) (*Instance, error) {
	// Refuse a port that is already taken, so the controller tries another target.
	l, err := net.Listen("tcp", net.JoinHostPort(b.host(), strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("port %d is not free: %w", port, err)
	}
	l.Close()

	binary, err := b.binaryFor(member)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("http://%s:%d", b.host(), port)
	logicalEnv := "local:ingestion-" + member

	cmd := exec.Command(binary)
	// The instances get a minimal environment: the shared settings plus their own endpoint.
	// The controller's secrets (trigger token, signing key path) are never passed on.
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	env = append(env, b.Env...)
	env = append(env,
		"PORT="+strconv.Itoa(port),
		"SERVICE_URL="+url,
		"SERVICE_ID="+serviceID,
		"MTD_MANAGED=true",
		"LOGICAL_ENV="+logicalEnv,
	)
	cmd.Env = env
	setChildAttrs(cmd)

	if b.LogDir != "" {
		f, err := os.OpenFile(filepath.Join(b.LogDir, "ingestion_"+serviceID+".log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			cmd.Stdout = f
			cmd.Stderr = f
			defer f.Close() // the child keeps its own descriptor
		}
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start %s: %w", binary, err)
	}
	h := &localHandle{cmd: cmd, done: make(chan struct{})}
	go func() {
		cmd.Wait()
		close(h.done)
	}()
	return &Instance{
		ServiceID:  serviceID,
		Member:     member,
		Host:       b.host(),
		Port:       port,
		URL:        url,
		LogicalEnv: logicalEnv,
		StartedAt:  time.Now(),
		handle:     h,
	}, nil
}

// StartDecoy implements DecoyBackend: a child process on the port the instance just left.
func (b *LocalBackend) StartDecoy(inst *Instance, retiredAt time.Time, ttl time.Duration) (*Decoy, error) {
	binary := b.DecoyBinary
	if binary == "" {
		binary = "./bin/mtd_decoy"
	}
	logPath := b.DecoyLog
	if logPath == "" {
		logPath = os.DevNull
	}
	cmd := exec.Command(binary)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, decoyEnv(inst, retiredAt, ttl, logPath, b.DecoyMaxLinesPerSec)...)
	setChildAttrs(cmd)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start decoy %s: %w", binary, err)
	}
	h := &localHandle{cmd: cmd, done: make(chan struct{})}
	go func() {
		cmd.Wait()
		close(h.done)
	}()
	now := time.Now()
	return &Decoy{ServiceID: inst.ServiceID, Member: inst.Member, Host: inst.Host, Port: inst.Port, URL: inst.URL,
		StartedAt: now, Expires: now.Add(ttl), handle: h}, nil
}

// StopDecoy implements DecoyBackend.
func (b *LocalBackend) StopDecoy(d *Decoy) {
	h, ok := d.handle.(*localHandle)
	if !ok || h.cmd.Process == nil {
		return
	}
	select {
	case <-h.done:
		return
	default:
	}
	h.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-h.done:
	case <-time.After(2 * time.Second):
		h.cmd.Process.Kill()
		<-h.done
	}
}

// Stop implements Backend.
func (b *LocalBackend) Stop(inst *Instance, drain time.Duration) error {
	h, ok := inst.handle.(*localHandle)
	if !ok || h.cmd.Process == nil {
		return fmt.Errorf("instance %s was not started by the local backend", inst.ServiceID)
	}
	select {
	case <-h.done:
		return nil
	default:
	}
	h.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-h.done:
		return nil
	case <-time.After(drain + time.Second):
		h.cmd.Process.Kill()
		<-h.done
		return nil
	}
}
