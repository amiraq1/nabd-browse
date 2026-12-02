//go:build unix

package cdp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// spawnLightpandaProcess is the unix implementation: own process group, parent
// death signal on Linux, bounded stderr, and a single Wait goroutine.
func spawnLightpandaProcess(ctx context.Context, o LightpandaOptions, exe string, args []string) (*Browser, error) {
	tmpRoot, err := os.MkdirTemp("", "nabd-lightpanda-*")
	if err != nil {
		return nil, err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			os.RemoveAll(tmpRoot)
		}
	}()
	for _, d := range []string{"home", "xdg/config", "xdg/cache", "xdg/data", "tmp"} {
		if err := os.MkdirAll(filepath.Join(tmpRoot, d), 0o700); err != nil {
			return nil, err
		}
	}

	argv := append(append([]string(nil), o.Prefix...), exe)
	cmd := exec.Command(argv[0], append(argv[1:], args...)...)
	cmd.Env = lightpandaEnv(tmpRoot)
	cmd.Dir = tmpRoot
	cmd.SysProcAttr = lightpandaSysProcAttr()
	stderr := &tailBuf{}
	cmd.Stderr = stderr
	cmd.WaitDelay = 3 * time.Second

	if err := cmd.Start(); err != nil {
		return nil, engineErr(EngineCodeStartFailed, exe, err.Error(),
			"verify the binary runs on this host (glibc, architecture) and is not quarantined")
	}

	b := &Browser{
		cmd:        cmd,
		stderr:     stderr,
		tmpDir:     tmpRoot,
		exited:     make(chan struct{}),
		killPG:     killProcessGroup,
		termPG:     terminateProcessGroup,
		noCDPClose: true,
	}
	go func() {
		b.waitErr = cmd.Wait()
		close(b.exited)
		if b.Conn != nil {
			b.Conn.Close()
		}
	}()

	st := o.StartTimeout
	if st <= 0 {
		st = 60 * time.Second
	}
	sctx, cancel := context.WithTimeout(ctx, st)
	defer cancel()

	network, addr := "tcp", ""
	if o.CDPUnixSocket != "" {
		network, addr = "unix", o.CDPUnixSocket
		if err := waitLightpandaSocket(sctx, addr); err != nil {
			b.Close()
			return nil, engineErr(EngineCodeEndpointTimeout, exe,
				fmt.Sprintf("%v; stderr: %s", err, b.StderrTail()),
				"the engine never created its CDP socket; check the pinned version's --help")
		}
	} else {
		addr, err = waitLightpandaAddress(sctx, stderr)
		if err != nil {
			b.Close()
			return nil, engineErr(EngineCodeEndpointTimeout, exe,
				fmt.Sprintf("%v; stderr: %s", err, b.StderrTail()),
				"the engine never reported a CDP address; check the pinned version's --help")
		}
	}

	// The listener is up; the CDP handshake must still complete for readiness.
	var lastErr error
	for attempt := 0; attempt < 20; attempt++ {
		if sctx.Err() != nil {
			break
		}
		conn, _, derr := dialLightpandaCDP(sctx, network, addr, o.MaxMessageBytes)
		if derr == nil {
			b.Conn = conn
			var ver struct {
				Product  string `json:"product"`
				Protocol string `json:"protocolVersion"`
			}
			cctx, ccancel := context.WithTimeout(sctx, 15*time.Second)
			err := conn.Call(cctx, "", "Browser.getVersion", nil, &ver)
			ccancel()
			if err == nil {
				b.endpoint = addr
				b.product = ver.Product
				cleanupTmp = o.KeepTempDir
				return b, nil
			}
			lastErr = err
			conn.Close()
		} else {
			lastErr = derr
		}
		select {
		case <-sctx.Done():
		case <-time.After(25 * time.Millisecond):
		}
	}
	tail := b.StderrTail()
	b.Close()
	if lastErr == nil {
		lastErr = sctx.Err()
	}
	return nil, engineErr(EngineCodeStartTimeout, exe,
		fmt.Sprintf("no CDP round-trip within %s: %v; stderr: %s", st, lastErr, tail),
		"increase StartTimeout or check engine logs at --log-level debug")
}
