//go:build !unix

package cdp

import "os/exec"

const pipeLaunchSupported = false

func setProcessGroup(*exec.Cmd) {}

func killProcessGroup(int) {}
