//go:build !unix

package cdp

import (
	"os"
	"os/exec"
)

const pipeLaunchSupported = false

// signalZero is only meaningful where os.Process.Signal can probe a PID.
var signalZero os.Signal

func terminateProcessGroup(int) {}

func setProcessGroup(*exec.Cmd) {}

func killProcessGroup(int) {}
