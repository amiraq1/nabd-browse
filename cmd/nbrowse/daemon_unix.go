//go:build unix

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//lint:ignore U1000 per-platform flag kept next to its twin in daemon_other.go (false); no caller reads it yet
const daemonPlatformSupported = true

var openTTYFile = func() (io.ReadWriteCloser, error) {
	return os.OpenFile("/dev/tty", os.O_RDWR, 0)
}

func defaultRunDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("NBROWSE_RUN_DIR")); env != "" {
		return env, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); xdg != "" {
		return filepath.Join(xdg, "nbrowse"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine home directory: %w", err)
	}
	return filepath.Join(home, ".local", "state", "nbrowse", "run"), nil
}

func ensureSafeRunDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create run dir: %w", err)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("stat run dir: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("run dir %q must be a real directory, not a symlink", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("run dir %q permissions %o must not grant group/other access", dir, info.Mode().Perm())
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("run dir %q is owned by uid %d, expected %d", dir, st.Uid, os.Getuid())
	}
	return nil
}

func acquireDaemonLock(dir string) (func(), error) {
	lockPath := filepath.Join(dir, "daemon.lock")
	if info, err := os.Lstat(lockPath); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink lock file %q", lockPath)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open daemon lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("daemon lock held: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func safeRemoveSocketIfOwned(sockPath string) error {
	info, err := os.Lstat(sockPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to remove symlink socket %q", sockPath)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to remove non-socket file %q", sockPath)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("refusing to remove socket %q owned by uid %d", sockPath, st.Uid)
	}
	return os.Remove(sockPath)
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func reapStaleStates(runDir string) {
	if err := ensureSafeRunDir(runDir); err != nil {
		return
	}
	entries, err := os.ReadDir(runDir)
	if err != nil {
		return
	}
	anyLiveDaemon := false
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".state.json") {
			continue
		}
		p := filepath.Join(runDir, name)
		info, err := os.Lstat(p)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var state daemonStateFile
		if err := json.Unmarshal(b, &state); err != nil || !pidAlive(state.PID) {
			if state.EnginePID > 1 && looksLikeManagedEngine(state.EnginePID, state.ProfileDir) {
				_ = syscall.Kill(state.EnginePID, syscall.SIGKILL)
			}
			_ = os.Remove(p)
			continue
		}
		anyLiveDaemon = true
	}
	if !anyLiveDaemon {
		// Only reap sockets if daemon lock can be acquired cleanly.
		if unlock, err := acquireDaemonLock(runDir); err == nil {
			_ = safeRemoveSocketIfOwned(filepath.Join(runDir, agentSocketName))
			_ = safeRemoveSocketIfOwned(filepath.Join(runDir, adminSocketName))
			unlock()
		}
	}
}

func looksLikeManagedEngine(pid int, profileDir string) bool {
	cleanProfile := filepath.Clean(strings.TrimSpace(profileDir))
	if pid <= 1 || cleanProfile == "" || cleanProfile == "." || cleanProfile == string(filepath.Separator) {
		return false
	}
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return false
	}
	return matchesManagedEngineCmdline(b, cleanProfile)
}

func matchesManagedEngineCmdline(cmdline []byte, profileDir string) bool {
	cleanProfile := filepath.Clean(strings.TrimSpace(profileDir))
	if cleanProfile == "" || cleanProfile == "." || cleanProfile == string(filepath.Separator) {
		return false
	}
	args := strings.Split(string(cmdline), "\x00")
	hasRemotePipe := false
	hasProfile := false
	hasServe := false
	hasDisableMetrics := false
	hasLPSockInProfile := false
	for i, a := range args {
		if a == "--remote-debugging-pipe" {
			hasRemotePipe = true
		}
		if a == "serve" {
			hasServe = true
		}
		if a == "--disable-metrics" {
			hasDisableMetrics = true
		}
		if a == "--unix-socket" && i+1 < len(args) {
			sock := filepath.Clean(args[i+1])
			if filepath.Dir(sock) == cleanProfile {
				hasLPSockInProfile = true
			}
		}
		if strings.HasPrefix(a, "--user-data-dir=") {
			if filepath.Clean(strings.TrimPrefix(a, "--user-data-dir=")) == cleanProfile {
				hasProfile = true
			}
		} else if a == "--user-data-dir" && i+1 < len(args) {
			if filepath.Clean(args[i+1]) == cleanProfile {
				hasProfile = true
			}
		}
	}
	return (hasRemotePipe && hasProfile) || (hasServe && hasDisableMetrics && hasLPSockInProfile)
}

func listenVerifiedSocket(sockPath string) (net.Listener, error) {
	if err := safeRemoveSocketIfOwned(sockPath); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}
	return ln, nil
}

func dialSocket(sockPath string) (net.Conn, error) {
	runDir := filepath.Dir(sockPath)
	if err := ensureSafeRunDir(runDir); err != nil {
		return nil, err
	}
	info, err := os.Lstat(sockPath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
		return nil, fmt.Errorf("unsafe socket path %q", sockPath)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Getuid() {
		return nil, fmt.Errorf("socket %q not owned by current user", sockPath)
	}
	return net.DialTimeout("unix", sockPath, 3*time.Second)
}

func serveDaemonUnix(ctx context.Context, runDir string, exitAfterIdle time.Duration, openFn daemonOpenFunc) error {
	return serveDaemonUnixWithAudit(ctx, runDir, "", exitAfterIdle, openFn)
}

func serveDaemonUnixWithAudit(ctx context.Context, runDir, auditDir string, exitAfterIdle time.Duration, openFn daemonOpenFunc) (retErr error) {
	if err := ensureSafeRunDir(runDir); err != nil {
		return err
	}
	reapStaleStates(runDir)

	unlock, err := acquireDaemonLock(runDir)
	if err != nil {
		return err
	}
	defer unlock()

	aud, err := openDaemonAuditLogger(auditDir)
	if err != nil {
		return fmt.Errorf("open daemon audit logger: %w", err)
	}

	agentPath := filepath.Join(runDir, agentSocketName)
	adminPath := filepath.Join(runDir, adminSocketName)
	agentLn, err := listenVerifiedSocket(agentPath)
	if err != nil {
		_ = aud.Close()
		return err
	}
	defer func() {
		_ = agentLn.Close()
		_ = safeRemoveSocketIfOwned(agentPath)
	}()

	adminLn, err := listenVerifiedSocket(adminPath)
	if err != nil {
		_ = aud.Close()
		return err
	}
	defer func() {
		_ = adminLn.Close()
		_ = safeRemoveSocketIfOwned(adminPath)
	}()

	core := newDaemonCore(runDir, exitAfterIdle, openFn)
	core.audit = aud
	defer func() {
		if err := core.closeAll(); err != nil {
			retErr = errors.Join(retErr, fmt.Errorf("shutdown: %w", err))
		}
	}()

	srvCtx, cancel := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	var wg sync.WaitGroup
	acceptLoop := func(ln net.Listener, handler func(context.Context, ipcRequest) ipcResponse) {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				if err := verifyPeerCred(c); err != nil {
					_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
					writeIPCResponse(c, ipcResponse{OK: false, Error: toSafetyError(err)})
					return
				}
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				dec := json.NewDecoder(io.LimitReader(c, 8<<20))
				var req ipcRequest
				if err := dec.Decode(&req); err != nil {
					_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
					writeIPCResponse(c, ipcResponse{OK: false, Error: toSafetyError(err)})
					return
				}
				_ = c.SetReadDeadline(time.Time{})
				resp := handler(srvCtx, req)
				_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
				writeIPCResponse(c, resp)
			}(conn)
		}
	}

	wg.Add(2)
	go acceptLoop(agentLn, core.handleAgent)
	go acceptLoop(adminLn, core.handleAdmin)

	idleTicker := time.NewTicker(100 * time.Millisecond)
	defer idleTicker.Stop()

	for {
		select {
		case <-srvCtx.Done():
			_ = agentLn.Close()
			_ = adminLn.Close()
			wg.Wait()
			return nil
		case <-idleTicker.C:
			if core.shouldExitIdle() {
				cancel()
				_ = agentLn.Close()
				_ = adminLn.Close()
				wg.Wait()
				return nil
			}
		}
	}
}

func ensureDaemonRunning(runDir string, exitAfterIdle time.Duration) error {
	return ensureDaemonRunningWithAudit(runDir, "", exitAfterIdle)
}

func ensureDaemonRunningWithAudit(runDir, auditDir string, exitAfterIdle time.Duration) error {
	if err := ensureSafeRunDir(runDir); err != nil {
		return err
	}
	reapStaleStates(runDir)

	agentSock := filepath.Join(runDir, agentSocketName)
	if _, err := sendIPC(agentSock, "ping", nil); err == nil {
		return nil
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate executable: %w", err)
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer devNull.Close()

	daemonArgs := []string{"_daemon", "--run-dir", runDir, "--exit-after-idle", exitAfterIdle.String()}
	if strings.TrimSpace(auditDir) != "" {
		daemonArgs = append(daemonArgs, "--audit-dir", auditDir)
	}
	cmd := exec.Command(exe, daemonArgs...)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("spawn daemon: %w", err)
	}
	_ = cmd.Process.Release()

	deadline := time.Now().Add(5 * time.Second)
	adminSock := filepath.Join(runDir, adminSocketName)
	for time.Now().Before(deadline) {
		if _, err1 := sendIPC(agentSock, "ping", nil); err1 == nil {
			if _, err2 := sendIPC(adminSock, "ping", nil); err2 == nil {
				return nil
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("timed out waiting for nbrowse daemon sockets")
}

func extractPromptChallenge(promptLine string) (string, error) {
	const prefix = `challenge="`
	idx := strings.LastIndex(promptLine, prefix)
	if idx < 0 {
		return "", errors.New("TTY confirmation requires a daemon-issued challenge")
	}
	rest := promptLine[idx+len(prefix):]
	end := strings.IndexByte(rest, '"')
	if end <= 0 {
		return "", errors.New("malformed daemon-issued TTY challenge")
	}
	ch := strings.TrimSpace(rest[:end])
	if ch == "" {
		return "", errors.New("empty daemon-issued TTY challenge")
	}
	return ch, nil
}

func confirmTTYChallenge(promptLine string) error {
	challenge, err := extractPromptChallenge(promptLine)
	if err != nil {
		return err
	}
	tty, err := openTTYFile()
	if err != nil {
		return fmt.Errorf("human approval requires a real /dev/tty (piped stdin is rejected): %w", err)
	}
	defer tty.Close()

	if _, err := fmt.Fprintf(tty, "%s\nType challenge %s to confirm: ", promptLine, challenge); err != nil {
		return err
	}
	reader := bufio.NewReader(tty)
	answer, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("read /dev/tty confirmation: %w", err)
	}
	if strings.TrimSpace(answer) != challenge {
		return errors.New("TTY challenge mismatch: confirmation aborted")
	}
	return nil
}
