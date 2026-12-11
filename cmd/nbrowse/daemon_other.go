//go:build !unix

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"time"
)

//lint:ignore U1000 per-platform flag, twin of the unix variant in daemon_unix.go; no caller reads it yet
const daemonPlatformSupported = false

var errDaemonUnsupported = errors.New("nbrowse daemon/IPC and /dev/tty approval are unsupported on this platform; use Linux/Unix for daemon mode or run Go API / mcp stdio")

func defaultRunDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "nbrowse", "run"), nil
}

func dialSocket(_ string) (net.Conn, error) {
	return nil, errDaemonUnsupported
}

func serveDaemonUnix(_ context.Context, _ string, _ time.Duration, _ daemonOpenFunc) error {
	return errDaemonUnsupported
}

func serveDaemonUnixWithAudit(_ context.Context, _, _ string, _ time.Duration, _ daemonOpenFunc) error {
	return errDaemonUnsupported
}

func ensureDaemonRunning(_ string, _ time.Duration) error {
	return errDaemonUnsupported
}

func ensureDaemonRunningWithAudit(_, _ string, _ time.Duration) error {
	return errDaemonUnsupported
}

func confirmTTYChallenge(_ string) error {
	return errDaemonUnsupported
}
