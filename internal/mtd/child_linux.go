//go:build linux

package mtd

import (
	"os/exec"
	"syscall"
)

// setChildAttrs makes the kernel send SIGTERM to a local ingestion instance if the controller
// dies, so no instance keeps listening on a retired port.
func setChildAttrs(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
}
