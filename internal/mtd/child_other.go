//go:build !linux

package mtd

import "os/exec"

// setChildAttrs is a no-op outside Linux.
func setChildAttrs(cmd *exec.Cmd) {}
