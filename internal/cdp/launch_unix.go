//go:build unix

package cdp

import (
	"os/exec"
	"syscall"
)

const pipeLaunchSupported = true

// signalZero is used to probe whether a PID is still alive.
const signalZero = syscall.Signal(0)

// terminateProcessGroup asks the whole engine process group to exit.
func terminateProcessGroup(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGTERM)
}

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcessGroup(pid int) {
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}
