//go:build !unix

package engine

import (
	"os"
	"os/exec"
)

//lint:ignore U1000 per-platform flag, twin of the linux variant in proc_linux.go; no caller reads it yet
const pdeathsigSupported = false

func configureSupervisedProc(*exec.Cmd) {}

func terminateGracefully(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

func killHard(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}
