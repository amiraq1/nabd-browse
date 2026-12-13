//go:build linux

package engine

import (
	"os/exec"
	"syscall"
)

//lint:ignore U1000 per-platform flag kept next to its twins in proc_unix.go and proc_other.go (false); no caller reads it yet
const pdeathsigSupported = true

func configureSupervisedProc(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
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
