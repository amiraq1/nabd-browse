package cdp

// Lightpanda adapter: a supervised, unmodified Lightpanda process exposing CDP
// over WebSocket (`lightpanda serve`).
//
// Deliberate differences from the Chromium adapter:
//   - Transport is a loopback WebSocket, not --remote-debugging-pipe.
//   - The engine reports its own listening address on stderr (we ask for
//     --port 0), so there is no check-then-use port race.
//   - Browser.close is not implemented by Lightpanda 1.0.6, so shutdown is
//     SIGTERM to the process group, then SIGKILL.
//   - Lightpanda has no sandbox of its own and no pixel-rendering guarantee;
//     see docs/migration/capability-matrix.md.
//
// Nothing here trusts the engine: the proxy/egress layer remains the only
// enforcement point, and these flags are defense-in-depth.

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// LightpandaMinVersion is the oldest release this adapter was verified against.
// Flag spelling was derived from that binary's own --help output; never reuse
// Chromium flags here.
const LightpandaMinVersion = "1.0.6"

// Engine error codes surfaced to callers and documented in
// docs/migration/troubleshooting.md.
const (
	EngineCodeNotFound         = "ENGINE_NOT_FOUND"
	EngineCodeNotExecutable    = "ENGINE_NOT_EXECUTABLE"
	EngineCodeWrongArch        = "ENGINE_WRONG_ARCH"
	EngineCodeWrongBinary      = "ENGINE_WRONG_BINARY"
	EngineCodeInterpreterGone  = "ENGINE_INTERPRETER_MISSING"
	EngineCodeStartFailed      = "ENGINE_START_FAILED"
	EngineCodeUnsupported      = "ENGINE_UNSUPPORTED_PLATFORM"
	EngineCodeStartTimeout     = "ENGINE_START_TIMEOUT"
	EngineCodeEndpointTimeout  = "ENGINE_ENDPOINT_TIMEOUT"
	EngineCodeForbiddenFlag    = "ENGINE_FORBIDDEN_FLAG"
	EngineCodeInvalidProxyAddr = "ENGINE_INVALID_PROXY_ADDR"
)

// ErrEngineCrashed is returned by calls issued after the engine process exited.
var ErrEngineCrashed = errors.New("cdp: engine crashed")

// EngineError is a typed, actionable engine-launch failure. Path and Detail
// never contain credentials: only binary paths, arch names and engine stderr.
type EngineError struct {
	Code        string `json:"code"`
	Path        string `json:"path,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

func (e *EngineError) Error() string {
	msg := "cdp: " + e.Code
	if e.Path != "" {
		msg += ": " + e.Path
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}
	return msg
}

func engineErr(code, path, detail, remediation string) *EngineError {
	return &EngineError{Code: code, Path: path, Detail: detail, Remediation: remediation}
}

// LightpandaOptions configures LaunchLightpanda.
type LightpandaOptions struct {
	// ExecPath is the Lightpanda binary. Empty resolves $NABD_LIGHTPANDA, then PATH.
	ExecPath string
	// ProxyAddr is host:port of the local internal/proxy. Required unless
	// ProbeNoProxy is set; it must be a loopback address.
	ProxyAddr string
	// ProbeNoProxy launches with no --http-proxy at all. It exists only for the
	// egress canary prober, which must prove what an unconfined engine reaches.
	ProbeNoProxy bool
	// ExtraArgs are appended after validation against the forbidden list.
	ExtraArgs []string
	// Prefix is a command prefix that confines the engine (a namespace wrapper).
	// It is prepended to the executable and every argument.
	Prefix []string
	// CDPUnixSocket, when set, is the filesystem path the engine exposes CDP on
	// (--unix-socket). It is required inside a network namespace, where the
	// engine's loopback listener is unreachable from the parent; a filesystem
	// socket is shared through the mount namespace instead.
	CDPUnixSocket string
	// StartTimeout bounds spawn -> first successful CDP round-trip. Default 60s.
	StartTimeout time.Duration
	// MaxMessageBytes caps WebSocket messages. Default 64 MiB.
	MaxMessageBytes int
	// KeepTempDir keeps the per-instance HOME/XDG/TMP tree (tests only).
	KeepTempDir bool
	// getenv/lookPath are test seams.
	getenv   func(string) string
	lookPath func(string) (string, error)
}

func (o LightpandaOptions) env(k string) string {
	if o.getenv != nil {
		return o.getenv(k)
	}
	return os.Getenv(k)
}

func (o LightpandaOptions) lookup(k string) (string, error) {
	if o.lookPath != nil {
		return o.lookPath(k)
	}
	return exec.LookPath(k)
}

var lightpandaForbidden = []string{
	"--host", "--port", "--unix-socket", "--advertise-host",
	"--http-proxy", "--proxy-", "--http-header", "--user-agent",
	"--insecure-disable-tls-host-verification", "--cdp-max-connections",
	"--cdp-max-pending-connections", "--v8-flags-unsafe", "--disable-features",
	"--log-level", "--log-format", "--cookie", "--cookie-jar",
}

func checkLightpandaExtra(extra []string) error {
	for _, a := range extra {
		lower := strings.ToLower(a)
		for _, p := range lightpandaForbidden {
			if strings.HasPrefix(lower, p) {
				return fmt.Errorf("%w: %s", ErrForbiddenFlag, a)
			}
		}
		if !strings.HasPrefix(a, "--") {
			return fmt.Errorf("%w: %q must be a --flag", ErrForbiddenFlag, a)
		}
	}
	return nil
}

// LightpandaArgs builds the `serve` command line (without the executable).
// Flag spelling and value syntax were derived from the pinned binary's own
// --help: Lightpanda accepts `--flag value`, and rejects `--flag=value`.
func LightpandaArgs(o LightpandaOptions) ([]string, error) {
	if err := checkLightpandaExtra(o.ExtraArgs); err != nil {
		return nil, err
	}
	// --port 0 asks the kernel for a free port; the engine logs the real
	// address, which removes the check-then-use race entirely. --unix-socket
	// cannot be combined with --host/--port (measured on 1.0.6).
	args := []string{"serve"}
	if o.CDPUnixSocket != "" {
		args = append(args, "--unix-socket", o.CDPUnixSocket)
	} else {
		args = append(args, "--host", "127.0.0.1", "--port", "0")
	}
	args = append(args,
		"--cdp-max-connections", "1",
		"--cdp-max-message-size", "67108864",
		"--disable-metrics",
		"--log-format", "logfmt",
		"--log-level", "warn",
	)
	if !o.ProbeNoProxy {
		if err := loopbackHostPort(o.ProxyAddr); err != nil {
			return nil, engineErr(EngineCodeInvalidProxyAddr, "", err.Error(),
				"pass the loopback address of the session proxy as host:port")
		}
		args = append(args, "--http-proxy", "http://"+o.ProxyAddr)
	}
	args = append(args, o.ExtraArgs...)
	return args, nil
}

// ResolveLightpanda locates and validates the binary without starting it.
func ResolveLightpanda(o LightpandaOptions) (string, error) {
	path := o.ExecPath
	if path == "" {
		if env := o.env("NABD_LIGHTPANDA"); env != "" {
			path = env
		} else if p, err := o.lookup("lightpanda"); err == nil {
			path = p
		} else {
			return "", engineErr(EngineCodeNotFound, "lightpanda", "not in PATH",
				"install the pinned release and set NABD_LIGHTPANDA=/path/to/lightpanda")
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", engineErr(EngineCodeNotFound, path, err.Error(), "use an absolute path")
	}
	if err := validateLightpandaBinary(abs); err != nil {
		return "", err
	}
	return abs, nil
}

// validateLightpandaBinary checks existence, exec bit, ELF machine and the
// dynamic interpreter, so a wrong-arch or broken download fails with a
// precise, actionable code instead of a bare exec error.
func validateLightpandaBinary(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return engineErr(EngineCodeNotFound, path, err.Error(), "verify the download path")
	}
	if fi.IsDir() {
		return engineErr(EngineCodeNotFound, path, "is a directory", "point at the executable file")
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return engineErr(EngineCodeNotExecutable, path, "no execute permission", "chmod 0755 the binary")
	}
	f, err := os.Open(path)
	if err != nil {
		return engineErr(EngineCodeNotExecutable, path, err.Error(), "check file permissions")
	}
	defer f.Close()

	var hdr [64]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return engineErr(EngineCodeWrongBinary, path, "cannot read ELF header", "re-download the release asset")
	}
	if hdr[0] != 0x7F || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' {
		return engineErr(EngineCodeWrongBinary, path, "not an ELF executable", "re-download the linux release asset")
	}
	class := hdr[4]
	machine := elf.Machine(binary.LittleEndian.Uint16(hdr[18:20]))
	if class != 2 || hdr[5] != 1 {
		return engineErr(EngineCodeWrongArch, path, "expected a 64-bit little-endian ELF",
			"use the x86_64-linux or aarch64-linux asset")
	}
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}
	if m, ok := want[runtime.GOARCH]; ok && machine != m {
		return engineErr(EngineCodeWrongArch, path,
			fmt.Sprintf("ELF machine %s does not match host %s", machine, runtime.GOARCH),
			"download the release asset matching this CPU architecture")
	}
	if interp, ok := elfInterpreter(path); ok {
		if _, err := os.Stat(interp); err != nil {
			return engineErr(EngineCodeInterpreterGone, path,
				"missing ELF interpreter "+interp,
				"install the glibc runtime (Debian/Ubuntu) or use a matching static build")
		}
	}
	return nil
}

// elfInterpreter returns the PT_INTERP path of a dynamically linked ELF.
func elfInterpreter(path string) (string, bool) {
	f, err := elf.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type != elf.PT_INTERP {
			continue
		}
		buf := make([]byte, p.Filesz)
		if _, err := p.ReadAt(buf, 0); err != nil {
			return "", false
		}
		s := strings.TrimRight(string(buf), "\x00")
		if !strings.HasPrefix(s, "/") {
			return "", false
		}
		return s, true
	}
	return "", false
}

// lightpandaEnv builds the child environment from an explicit allowlist. Only
// PATH and TMPDIR are inherited: every proxy variable (HTTP(S)_PROXY,
// ALL_PROXY, NO_PROXY in either case) is dropped so a poisoned parent
// environment cannot alter routing, and LIGHTPANDA_DISABLE_TELEMETRY is forced
// on for every invocation.
func lightpandaEnv(tmpRoot string) []string {
	env := []string{
		"LIGHTPANDA_DISABLE_TELEMETRY=true",
		"HOME=" + filepath.Join(tmpRoot, "home"),
		"XDG_CONFIG_HOME=" + filepath.Join(tmpRoot, "xdg", "config"),
		"XDG_CACHE_HOME=" + filepath.Join(tmpRoot, "xdg", "cache"),
		"XDG_DATA_HOME=" + filepath.Join(tmpRoot, "xdg", "data"),
		"TMPDIR=" + filepath.Join(tmpRoot, "tmp"),
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"LC_ALL=C.UTF-8",
	}
	return env
}

var lightpandaAddrRe = regexp.MustCompile(`address=(127\.0\.0\.1:\d+)`)

// LaunchLightpanda starts the engine, waits for a real CDP round-trip, and
// returns a supervised Browser. On any failure the process group and temp
// directories are removed before returning.
func LaunchLightpanda(ctx context.Context, o LightpandaOptions) (*Browser, error) {
	exe, err := ResolveLightpanda(o)
	if err != nil {
		return nil, err
	}
	args, err := LightpandaArgs(o)
	if err != nil {
		return nil, err
	}
	return spawnLightpanda(ctx, o, exe, args)
}

// waitLightpandaAddress waits for the engine to log its listening address.
// Polling stderr is event-driven in practice: the line is written before the
// listener accepts connections.
func waitLightpandaAddress(ctx context.Context, stderr *tailBuf) (string, error) {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if m := lightpandaAddrRe.FindStringSubmatch(stderr.String()); len(m) == 2 {
			return m[1], nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-tick.C:
		}
	}
}

// waitLightpandaSocket waits for --unix-socket mode to create its listening
// socket. The engine creates it before accepting connections.
func waitLightpandaSocket(ctx context.Context, path string) error {
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSocket != 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// dialLightpandaCDP connects a Conn over the engine's WebSocket endpoint.
// network is "tcp" (address = host:port) or "unix" (address = socket path).
func dialLightpandaCDP(ctx context.Context, network, addr string, maxMsg int) (*Conn, string, error) {
	hostHeader := addr
	if network == "unix" {
		hostHeader = "localhost"
	}
	reqURI, browser, err := discoverWSURL(ctx, network, addr, hostHeader)
	if err != nil {
		return nil, "", err
	}
	if network == "unix" {
		// ws+unix:///path:/ is not a valid request target; the Unix socket path
		// already selects the endpoint.
		reqURI = "/"
	}
	ws, err := dialWS(ctx, network, addr, reqURI, hostHeader, maxMsg, 10*time.Second)
	if err != nil {
		return nil, "", err
	}
	stream := newWSStream(ws)
	conn := NewConn(stream, stream, ConnOptions{MaxMessageBytes: maxMsg})
	return conn, browser, nil
}

// VersionString parses "Chrome/124.0.0.0" style products for diagnostics.
func VersionString(product string) string {
	if i := strings.LastIndex(product, "/"); i >= 0 && i+1 < len(product) {
		return strings.TrimSpace(product[i+1:])
	}
	return product
}

// pidAlive reports whether pid is still running (signal 0 probe).
func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(signalZero) == nil
}

// atoiOrZero is a small helper for parsing stderr counters in tests.
func atoiOrZero(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return n
}

// spawnLightpanda is separated so tests can exercise the argv/env contract
// without a working binary.
func spawnLightpanda(ctx context.Context, o LightpandaOptions, exe string, args []string) (*Browser, error) {
	return spawnLightpandaProcess(ctx, o, exe, args)
}
