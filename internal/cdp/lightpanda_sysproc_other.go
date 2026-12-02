//go:build unix && !linux

package cdp

import "syscall"

// lightpandaSysProcAttr is the portable unix variant: no parent-death signal
// (not available outside Linux), only a dedicated process group.
func lightpandaSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}
