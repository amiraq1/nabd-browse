//go:build linux

package cdp

import "syscall"

// lightpandaSysProcAttr puts the engine in its own process group and asks the
// kernel to kill it if the supervisor dies (Pdeathsig), so a crashed daemon
// cannot leave an orphaned browser behind. Pdeathsig is delivered when the
// thread that forked the child exits; Go's exec serialises fork+exec, and this
// only needs to be a best-effort backstop next to the supervised SIGTERM/SIGKILL
// sequence and the daemon's own shutdown path.
func lightpandaSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
}
