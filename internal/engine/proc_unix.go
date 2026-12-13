//go:build unix && !linux

package engine

import (
	"os/exec"
	"syscall"
)

//lint:ignore U1000 per-platform flag, twin of the linux variant in proc_linux.go; no caller reads it yet
const pdeathsigSupported = false

func configureSupervisedProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func signalProcessGroup(pid int, sig syscall.Signal) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, sig)
}

func terminateGracefully(pid int) {
	signalProcessGroup(pid, syscall.SIGTERM)
}

func killHard(pid int) {
	signalProcessGroup(pid, syscall.SIGKILL)
}
