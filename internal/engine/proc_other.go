//go:build !unix

package engine

import (
	"os"
	"os/exec"
)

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
