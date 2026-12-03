package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

// LightpandaAdapter implements Engine over the external lightpanda binary (`serve` mode).
type LightpandaAdapter struct {
	// PreferTCP forces loopback TCP transport instead of Unix domain sockets on POSIX.
	PreferTCP bool
	cache     *CapabilityCache
}

// NewLightpandaAdapter constructs the Lightpanda engine adapter.
func NewLightpandaAdapter() *LightpandaAdapter {
	return &LightpandaAdapter{cache: NewCapabilityCache()}
}

// Name returns KindLightpanda.
func (a *LightpandaAdapter) Name() Kind { return KindLightpanda }

// ProbeBinary locates and validates the Lightpanda binary without network checks.
func (a *LightpandaAdapter) ProbeBinary(_ context.Context, resolved ResolvedConfig) (string, error) {
	path, err := FindLightpanda(resolved)
	if err != nil {
		return "", err
	}
	if err := ValidateLightpandaBinary(path); err != nil {
		return path, err
	}
	return path, nil
}

// LightpandaArgsConfig configures BuildLightpandaArgs cleanly for unit testing and launches.
type LightpandaArgsConfig struct {
	UnixSocketPath string
	Host           string
	Port           int
	ProxyAddr      string
	ProbeNoProxy   bool
	MaxCDPConns    int
	LoadResources  string
	ExtraArgs      []string
}

// Strictly allowlisted extra flags verified from `lightpanda serve --help`.
// Anything not explicitly listed (including Chromium flags, TLS bypasses, proxy
// overrides, CDP limits, or cache/cookie flags) fails closed.
var allowedLPExtraFlags = map[string]bool{
	"--timezone":                true,
	"--locale":                  true,
	"--render-font":             true,
	"--log-filter":              true,
	"--http-timeout":            true,
	"--http-connect-timeout":    true,
	"--http-max-concurrent":     true,
	"--http-max-response-size":  true,
	"--watchdog-ms":             true,
	"--obey-robots":             true,
	"--block-private-networks":  true,
	"--block-cidrs":             true,
	"--block-urls":              true,
	"--adblock-lists":           true,
}

func validateLightpandaExtraArgs(extra []string) error {
	for i := 0; i < len(extra); i++ {
		arg := strings.TrimSpace(extra[i])
		if arg == "" {
			return &ConfigError{Field: "extra_args", Value: extra[i], Detail: "empty argument forbidden"}
		}
		lower := strings.ToLower(arg)
		if !strings.HasPrefix(lower, "--") {
			// Valid only as the value token immediately following an allowlisted --flag.
			if i == 0 {
				return &ConfigError{Field: "extra_args", Value: arg, Detail: "must begin with --flag"}
			}
			prev := strings.ToLower(strings.TrimSpace(extra[i-1]))
			if !allowedLPExtraFlags[prev] {
				return &ConfigError{Field: "extra_args", Value: arg, Detail: "unexpected positional argument"}
			}
			if containsCredentialSyntax(arg) {
				return &ConfigError{Field: "extra_args", Value: "[REDACTED]", Detail: "credentials forbidden in argv"}
			}
			continue
		}
		if strings.Contains(lower, "=") {
			// Lightpanda 1.0.6 rejects `--flag=value` syntax (`unknown argument`).
			return &ConfigError{Field: "extra_args", Value: strings.SplitN(lower, "=", 2)[0], Detail: "Lightpanda flags must be space-separated, and disallowed flags are rejected"}
		}
		if !allowedLPExtraFlags[lower] {
			return &ConfigError{Field: "extra_args", Value: lower, Detail: "flag not in Lightpanda safe allowlist"}
		}
	}
	return nil
}

func containsCredentialSyntax(s string) bool {
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.User != nil {
			return true
		}
		if idx := strings.Index(s, "://"); idx >= 0 {
			rest := s[idx+3:]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				rest = rest[:slash]
			}
			if strings.Contains(rest, "@") {
				return true
			}
		}
	}
	return false
}

// BuildLightpandaArgs constructs strictly validated argv for `lightpanda serve`.
// It never passes Chromium flags, dev TLS bypasses, or proxy credentials.
func BuildLightpandaArgs(cfg LightpandaArgsConfig) ([]string, error) {
	if err := validateLightpandaExtraArgs(cfg.ExtraArgs); err != nil {
		return nil, err
	}
	maxConns := cfg.MaxCDPConns
	if maxConns <= 0 {
		maxConns = 1
	}

	args := []string{"serve", "--disable-metrics", "--cdp-max-connections", strconv.Itoa(maxConns), "--log-format", "logfmt", "--log-level", "warn"}

	if cfg.UnixSocketPath != "" {
		if !filepath.IsAbs(cfg.UnixSocketPath) {
			return nil, &ConfigError{Field: "unix_socket", Value: cfg.UnixSocketPath, Detail: "must be absolute"}
		}
		args = append(args, "--unix-socket", cfg.UnixSocketPath)
	} else {
		host := strings.TrimSpace(cfg.Host)
		if host == "" {
			host = "127.0.0.1"
		}
		if !isLoopbackHostArg(host) {
			return nil, &ConfigError{Field: "host", Value: host, Detail: "CDP host must be loopback"}
		}
		if cfg.Port <= 0 || cfg.Port > 65535 {
			return nil, &ConfigError{Field: "port", Value: strconv.Itoa(cfg.Port), Detail: "invalid CDP port"}
		}
		args = append(args, "--host", host, "--port", strconv.Itoa(cfg.Port))
	}

	if !cfg.ProbeNoProxy {
		proxyAddr, err := validateLoopbackProxyAddr(cfg.ProxyAddr)
		if err != nil {
			return nil, err
		}
		args = append(args, "--http-proxy", "http://"+proxyAddr)
	}

	if cfg.LoadResources != "" {
		args = append(args, "--load-resources", cfg.LoadResources)
	}
	args = append(args, cfg.ExtraArgs...)
	return args, nil
}

func isLoopbackHostArg(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}

func validateLoopbackProxyAddr(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", &ConfigError{Field: "proxy_addr", Value: "", Detail: "proxy address is required unless ProbeNoProxy is set"}
	}
	if strings.Contains(p, "://") {
		u, err := url.Parse(p)
		if err != nil || u.Host == "" {
			return "", &ConfigError{Field: "proxy_addr", Value: "[INVALID]", Detail: "malformed proxy URL"}
		}
		if u.User != nil {
			return "", &ConfigError{Field: "proxy_addr", Value: "[REDACTED]", Detail: "proxy credentials must not appear in argv"}
		}
		p = u.Host
	}
	if strings.Contains(p, "@") {
		return "", &ConfigError{Field: "proxy_addr", Value: "[REDACTED]", Detail: "proxy credentials must not appear in argv"}
	}
	h, port, err := net.SplitHostPort(p)
	if err != nil || port == "" {
		return "", &ConfigError{Field: "proxy_addr", Value: p, Detail: "expected host:port"}
	}
	pn, perr := strconv.Atoi(port)
	if perr != nil || pn < 1 || pn > 65535 {
		return "", &ConfigError{Field: "proxy_addr", Value: p, Detail: "invalid port"}
	}
	if !isLoopbackHostArg(h) {
		return "", &ConfigError{Field: "proxy_addr", Value: p, Detail: "proxy must be a loopback address"}
	}
	return net.JoinHostPort(h, port), nil
}

// BuildLightpandaEnv builds a strict allowlisted child environment for Lightpanda.
// All proxy environment overrides (HTTP(S)_PROXY, ALL_PROXY, NO_PROXY in any case)
// are stripped, per-instance HOME/XDG directories are assigned, and
// LIGHTPANDA_DISABLE_TELEMETRY=true is unconditionally forced.
func BuildLightpandaEnv(instanceDir string, getenv func(string) string) ([]string, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	subDirs := []string{"home", "xdg-config", "xdg-cache", "xdg-data", "xdg-state", "tmp"}
	for _, sd := range subDirs {
		p := filepath.Join(instanceDir, sd)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return nil, fmt.Errorf("engine: prepare lightpanda dir %s: %w", sd, err)
		}
	}

	env := make([]string, 0, 12)
	pathVal := getenv("PATH")
	if pathVal == "" && runtime.GOOS != "windows" {
		pathVal = "/usr/local/bin:/usr/bin:/bin"
	}
	if pathVal != "" {
		env = append(env, "PATH="+pathVal)
	}
	for _, k := range []string{"LANG", "LC_ALL", "TZ"} {
		if v := getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}

	env = append(env,
		"HOME="+filepath.Join(instanceDir, "home"),
		"XDG_CONFIG_HOME="+filepath.Join(instanceDir, "xdg-config"),
		"XDG_CACHE_HOME="+filepath.Join(instanceDir, "xdg-cache"),
		"XDG_DATA_HOME="+filepath.Join(instanceDir, "xdg-data"),
		"XDG_STATE_HOME="+filepath.Join(instanceDir, "xdg-state"),
		"TMPDIR="+filepath.Join(instanceDir, "tmp"),
		"TEMP="+filepath.Join(instanceDir, "tmp"),
		"TMP="+filepath.Join(instanceDir, "tmp"),
		"LIGHTPANDA_DISABLE_TELEMETRY=true",
	)
	return env, nil
}

var (
	reCredURL    = regexp.MustCompile(`(https?://)[^/@\s]+@`)
	reAuthHeader = regexp.MustCompile(`(?i)((?:Proxy-)?Authorization:\s*)(?:Basic|Bearer)\s+\S+`)
	reAuthScheme = regexp.MustCompile(`(?i)\b(Basic|Bearer)\s+[A-Za-z0-9+/=._-]{6,}`)
)

// RedactSecrets strips credentials, tokens, and auth headers from stderr tails and diagnostics.
func RedactSecrets(s string) string {
	s = reCredURL.ReplaceAllString(s, `${1}[REDACTED]@`)
	s = reAuthHeader.ReplaceAllString(s, `${1}[REDACTED]`)
	s = reAuthScheme.ReplaceAllString(s, `${1} [REDACTED]`)
	return s
}

type lockedTailBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedTailBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const maxCap = 32 << 10
	if b.buf.Len() < maxCap {
		rem := maxCap - b.buf.Len()
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *lockedTailBuf) TailRedacted() string {
	b.mu.Lock()
	s := b.buf.String()
	b.mu.Unlock()
	s = RedactSecrets(strings.TrimSpace(s))
	if len(s) > 2000 {
		s = s[len(s)-2000:]
	}
	return s
}

// Launch starts Lightpanda in `serve` mode under process-group supervision, awaits
// a real CDP round-trip (Browser.getVersion), and handles early exit / bind races safely.
func (a *LightpandaAdapter) Launch(ctx context.Context, o LaunchOptions) (Process, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	exe := strings.TrimSpace(o.ExecPath)
	if exe == "" {
		found, err := FindLightpanda(ResolvedConfig{})
		if err != nil {
			return nil, err
		}
		exe = found
	}
	if err := ValidateLightpandaBinary(exe); err != nil {
		return nil, err
	}

	timeout := o.StartTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	// Unix socket is supported on POSIX (required to cross Linux netns); TCP is used on Windows or when PreferTCP is set.
	useUnix := runtime.GOOS != "windows" && (!a.PreferTCP || len(o.Prefix) > 0)
	maxAttempts := 3
	if useUnix {
		maxAttempts = 1
	}

	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		proc, retryable, err := a.launchOnce(ctx, exe, o, useUnix, timeout)
		if err == nil {
			return proc, nil
		}
		lastErr = err
		if !retryable || attempt == maxAttempts-1 {
			return nil, err
		}
	}
	return nil, lastErr
}

func reserveEphemeralLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

func (a *LightpandaAdapter) launchOnce(ctx context.Context, exe string, o LaunchOptions, useUnix bool, timeout time.Duration) (Process, bool, error) {
	// Short prefix keeps Unix socket paths safely under Linux's 107-byte sun_path limit.
	instanceDir, err := os.MkdirTemp("", "nb-lp-*")
	if err != nil {
		return nil, false, fmt.Errorf("engine: create lightpanda instance dir: %w", err)
	}
	_ = os.Chmod(instanceDir, 0o700)

	cleanupDir := true
	defer func() {
		if cleanupDir {
			_ = os.RemoveAll(instanceDir)
		}
	}()

	argsCfg := LightpandaArgsConfig{
		ProxyAddr:     o.ProxyAddr,
		ProbeNoProxy:  o.ProbeNoProxy,
		MaxCDPConns:   1,
		LoadResources: "stylesheet",
		ExtraArgs:     o.ExtraArgs,
	}
	if o.ProbeNoProxy {
		argsCfg.LoadResources = "none"
	}

	var target string
	var sockInProfile string
	if useUnix {
		sockPath := filepath.Join(instanceDir, "cdp.sock")
		if o.UserDataDir != "" {
			cand := filepath.Join(o.UserDataDir, "lp-cdp.sock")
			if len(cand) <= 95 {
				if fi, serr := os.Stat(o.UserDataDir); serr == nil && fi.IsDir() {
					sockPath = cand
					sockInProfile = cand
				}
			}
		}
		argsCfg.UnixSocketPath = sockPath
		target = "unix://" + sockPath
	} else {
		port, perr := reserveEphemeralLoopbackPort()
		if perr != nil {
			return nil, true, fmt.Errorf("engine: allocate loopback port: %w", perr)
		}
		argsCfg.Host = "127.0.0.1"
		argsCfg.Port = port
		target = fmt.Sprintf("ws://127.0.0.1:%d/", port)
	}

	lpArgs, err := BuildLightpandaArgs(argsCfg)
	if err != nil {
		return nil, false, err
	}
	env, err := BuildLightpandaEnv(instanceDir, nil)
	if err != nil {
		return nil, false, err
	}

	argv := append(append([]string(nil), o.Prefix...), exe)
	argv = append(argv, lpArgs...)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	configureSupervisedProc(cmd)
	stdoutBuf := &lockedTailBuf{}
	stderrBuf := &lockedTailBuf{}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf
	cmd.WaitDelay = 3 * time.Second

	lp := &lightpandaProcess{
		cmd:         cmd,
		instanceDir: instanceDir,
		sockPath:    sockInProfile,
		endpoint:    target,
		stderr:      stderrBuf,
		stdout:      stdoutBuf,
		done:        make(chan struct{}),
		targets:     map[string]struct{}{},
	}

	// Pin both Start() and Wait() onto the same dedicated OS thread so Linux
	// PR_SET_PDEATHSIG never fires prematurely when scheduler goroutines migrate.
	type startRes struct {
		pid int
		err error
	}
	started := make(chan startRes, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		if serr := cmd.Start(); serr != nil {
			started <- startRes{err: serr}
			return
		}
		pid := 0
		if cmd.Process != nil {
			pid = cmd.Process.Pid
		}
		started <- startRes{pid: pid}
		lp.waitErr = cmd.Wait()
		close(lp.done)
	}()

	sr := <-started
	if sr.err != nil {
		return nil, false, &UnavailableError{
			Engine: KindLightpanda,
			Path:   exe,
			Reason: fmt.Sprintf("failed to start process: %v", sr.err),
			Cause:  sr.err,
		}
	}
	lp.pid = sr.pid

	// Readiness polling: connect WebSocket and execute Browser.getVersion round-trip.
	startCtx, cancelStart := context.WithTimeout(ctx, timeout)
	defer cancelStart()

	backoff := 10 * time.Millisecond
	var conn *cdp.Conn
	for {
		select {
		case <-lp.done:
			tail := lp.stderr.TailRedacted()
			cErr := &CrashedError{
				Engine:     KindLightpanda,
				StderrTail: tail,
				Cause:      nonNilExitErr(lp.waitErr),
			}
			// Retry only on transient TCP port bind collision before CDP became ready.
			retryable := !useUnix && strings.Contains(strings.ToLower(tail), "addressinuse") || (!useUnix && strings.Contains(strings.ToLower(tail), "address already in use"))
			return nil, retryable, cErr
		case <-startCtx.Done():
			_ = lp.Stop(context.Background())
			return nil, false, &CrashedError{
				Engine:     KindLightpanda,
				StderrTail: lp.stderr.TailRedacted(),
				Cause:      fmt.Errorf("startup readiness timeout: %w", startCtx.Err()),
			}
		default:
		}

		dialCtx, cancelDial := context.WithTimeout(startCtx, 2*time.Second)
		c, normEndpoint, derr := cdp.DialWS(dialCtx, target, o.CDPConnOpts)
		cancelDial()
		if derr == nil {
			var ver struct {
				Product string `json:"product"`
			}
			verCtx, cancelVer := context.WithTimeout(startCtx, 2*time.Second)
			verr := c.Call(verCtx, "", "Browser.getVersion", nil, &ver)
			cancelVer()
			if verr == nil {
				conn = c
				lp.endpoint = normEndpoint
				break
			}
			_ = c.Close()
		}

		select {
		case <-lp.done:
			continue
		case <-startCtx.Done():
			continue
		case <-time.After(backoff):
			if backoff < 50*time.Millisecond {
				backoff *= 2
				if backoff > 50*time.Millisecond {
					backoff = 50 * time.Millisecond
				}
			}
		}
	}

	lp.conn = conn
	transport := "ws-tcp"
	if useUnix {
		transport = "ws-unix"
	}
	caps, _ := a.probeWithTransport(startCtx, conn, transport)
	lp.caps = caps

	cleanupDir = false
	return lp, false, nil
}

func nonNilExitErr(err error) error {
	if err != nil {
		return err
	}
	return errors.New("process exited with status 0")
}

// Probe queries Browser.getVersion and returns baseline Lightpanda capabilities.
func (a *LightpandaAdapter) Probe(ctx context.Context, c safety.CDPConn) (Capabilities, error) {
	return a.probeWithTransport(ctx, c, "ws-tcp")
}

func (a *LightpandaAdapter) probeWithTransport(ctx context.Context, c safety.CDPConn, transport string) (Capabilities, error) {
	if transport == "" {
		transport = "ws-tcp"
	}
	caps := Capabilities{
		Engine:               KindLightpanda,
		Transport:            transport,
		HasNavigationTitle:   false, // Lightpanda 1.0.6 Page.getNavigationHistory returns empty title; document.title fallback used.
		HasBrowserClose:      false, // Lightpanda 1.0.6 returns -32601 on Browser.close.
		HasDOMGetAttributes:  false, // Lightpanda 1.0.6 returns -32601 on DOM.getAttributes; DOM.describeNode works.
		HasFetchAuth:         true,  // Verified on 1.0.6 via phase-c/03-lp-407-and-ws-facts.txt.
		HasNetworkWSCreated:  false, // Lightpanda 1.0.6 emits 0 Network.webSocketCreated events.
		HasScreenshot:        true,  // Genuine PNG renderer verified on 1.0.6; minimal software widget chrome.
		HasPersistentProfile: false, // Lightpanda 1.0.6 lacks --user-data-dir.
		HasLPSemanticDomain:  probeOptionalLPSemanticDomain(ctx, KindLightpanda),
		SupportsNetnsSandbox: runtime.GOOS == "linux",
		EngineEmulated:       true,
		DegradedNotes: []string{
			"engine_emulated=true for Page.getNavigationHistory title via Runtime.evaluate document.title",
			"Network.webSocketCreated unemitted; proxy + netns enforce egress",
			"Browser.close unsupported (-32601); shutdown uses Target.closeTarget + SIGTERM/SIGKILL",
			"persistent profile unsupported in Lightpanda 1.0.6",
			"screenshots use minimal software rasterizer without native form chrome",
		},
	}
	if c == nil {
		return caps, nil
	}
	var ver struct {
		Product         string `json:"product"`
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := c.Call(ctx, "", "Browser.getVersion", nil, &ver); err != nil {
		return caps, err
	}
	if a.cache != nil {
		if cached, ok := a.cache.Get(KindLightpanda, ver.Product, transport); ok {
			return cached, nil
		}
	}
	caps.Version = ver.Product
	caps.ProtocolVersion = ver.ProtocolVersion
	if a.cache != nil {
		a.cache.Set(caps)
	}
	return caps, nil
}

type lightpandaProcess struct {
	cmd         *exec.Cmd
	conn        *cdp.Conn
	instanceDir string
	sockPath    string
	endpoint    string
	pid         int
	caps        Capabilities
	stderr      *lockedTailBuf
	stdout      *lockedTailBuf
	done        chan struct{}
	waitErr     error
	stopCalled  atomic.Bool
	stopOnce    sync.Once

	targetMu sync.Mutex
	targets  map[string]struct{}
}

func (p *lightpandaProcess) Engine() Kind               { return KindLightpanda }
func (p *lightpandaProcess) Capabilities() Capabilities { return p.caps }
func (p *lightpandaProcess) Endpoint() string           { return p.endpoint }
func (p *lightpandaProcess) Pid() int                   { return p.pid }
func (p *lightpandaProcess) Done() <-chan struct{}      { return p.done }

func (p *lightpandaProcess) Err() error {
	select {
	case <-p.done:
		if p.stopCalled.Load() {
			return nil
		}
		return &CrashedError{
			Engine:     KindLightpanda,
			StderrTail: p.stderr.TailRedacted(),
			Cause:      nonNilExitErr(p.waitErr),
		}
	default:
		return nil
	}
}

func (p *lightpandaProcess) Call(ctx context.Context, sessionID, method string, params, result any) error {
	if err := p.checkAlive(); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- p.conn.Call(cctx, sessionID, method, params, result)
	}()
	select {
	case err := <-errCh:
		if err != nil {
			if aErr := p.checkAlive(); aErr != nil {
				return aErr
			}
		}
		return err
	case <-p.done:
		cancel()
		return p.Err()
	}
}

func (p *lightpandaProcess) checkAlive() error {
	select {
	case <-p.done:
		if err := p.Err(); err != nil {
			return err
		}
		return cdp.ErrClosed
	default:
		return nil
	}
}

func (p *lightpandaProcess) Subscribe(method string) (<-chan cdp.Event, func()) {
	if p.conn == nil {
		ch := make(chan cdp.Event)
		close(ch)
		return ch, func() {}
	}
	return p.conn.Subscribe(method)
}

func (p *lightpandaProcess) NewPage(ctx context.Context) (Page, error) {
	if err := p.checkAlive(); err != nil {
		return nil, err
	}
	var t struct {
		TargetID string `json:"targetId"`
	}
	if err := p.Call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &t); err != nil {
		return nil, err
	}
	var a struct {
		SessionID string `json:"sessionId"`
	}
	if err := p.Call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": t.TargetID, "flatten": true}, &a); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = p.Call(closeCtx, "", "Target.closeTarget", map[string]any{"targetId": t.TargetID}, nil)
		cancel()
		return nil, err
	}
	if err := p.Call(ctx, a.SessionID, "Page.enable", nil, nil); err != nil {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = p.Call(closeCtx, "", "Target.closeTarget", map[string]any{"targetId": t.TargetID}, nil)
		cancel()
		return nil, err
	}
	_ = p.Call(ctx, a.SessionID, "Network.enable", nil, nil)

	p.targetMu.Lock()
	p.targets[t.TargetID] = struct{}{}
	p.targetMu.Unlock()

	return &lightpandaPage{
		proc:      p,
		targetID:  t.TargetID,
		sessionID: a.SessionID,
	}, nil
}

func (p *lightpandaProcess) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	p.stopOnce.Do(func() {
		p.stopCalled.Store(true)
		alreadyExited := func() bool {
			select {
			case <-p.done:
				return true
			default:
				return false
			}
		}
		if !alreadyExited() {
			// Best-effort close of open targets (Lightpanda 1.0.6 returns -32601 on Browser.close).
			if p.conn != nil {
				p.targetMu.Lock()
				tids := make([]string, 0, len(p.targets))
				for tid := range p.targets {
					tids = append(tids, tid)
				}
				p.targetMu.Unlock()
				for _, tid := range tids {
					cCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
					_ = p.conn.Call(cCtx, "", "Target.closeTarget", map[string]any{"targetId": tid}, nil)
					cancel()
				}
			}

			if !alreadyExited() {
				terminateGracefully(p.pid)
				grace := time.NewTimer(2 * time.Second)
				select {
				case <-p.done:
					grace.Stop()
				case <-ctx.Done():
					grace.Stop()
					if !alreadyExited() {
						killHard(p.pid)
					}
				case <-grace.C:
					if !alreadyExited() {
						killHard(p.pid)
					}
				}
			}
		}
		<-p.done
		if p.conn != nil {
			_ = p.conn.Close()
		}
		if p.sockPath != "" {
			_ = os.Remove(filepath.Clean(p.sockPath))
		}
		if p.instanceDir != "" {
			_ = os.RemoveAll(filepath.Clean(p.instanceDir))
		}
	})
	return nil
}

func (p *lightpandaProcess) Stats() (ResourceStats, error) {
	return readProcTreeStats(p.pid)
}

type lightpandaPage struct {
	proc      *lightpandaProcess
	targetID  string
	sessionID string
}

func (p *lightpandaPage) TargetID() string  { return p.targetID }
func (p *lightpandaPage) SessionID() string { return p.sessionID }

func (p *lightpandaPage) Navigate(ctx context.Context, rawURL string) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
	}
	safeTarget := sanitizeSafeURL(rawURL)
	waiter := cdp.BeginNavigationWait(p.proc, p.sessionID)
	waiter.SetExpectedURL(rawURL)
	defer waiter.Close()
	respCh, unsubResp := p.proc.Subscribe("Network.responseReceived")
	defer unsubResp()
	failCh, unsubFail := p.proc.Subscribe("Network.loadingFailed")
	defer unsubFail()

	var r struct {
		FrameID   string `json:"frameId"`
		LoaderID  string `json:"loaderId"`
		ErrorText string `json:"errorText"`
	}
	if err := p.proc.Call(ctx, p.sessionID, "Page.navigate", map[string]any{"url": rawURL}, &r); err != nil {
		return err
	}
	if r.ErrorText != "" {
		return &cdp.NavError{URL: safeTarget, Text: r.ErrorText}
	}
	if r.FrameID != "" && r.LoaderID == "" {
		return nil
	}
	if err := waiter.Wait(ctx, r.FrameID, r.LoaderID, safeTarget, p.proc.Done(), p.proc.Err); err != nil {
		return err
	}
	return checkLightpandaDocumentNetworkFailure(p.sessionID, r.LoaderID, safeTarget, respCh, failCh)
}

// checkLightpandaDocumentNetworkFailure fails closed when Lightpanda 1.0.6 emits
// Page.loadEventFired for an HTTP(S) document whose proxy/network load failed
// cleanly with status 0 or Network.loadingFailed instead of Page.navigate errorText.
func checkLightpandaDocumentNetworkFailure(sessionID, loaderID, safeTarget string, respCh, failCh <-chan cdp.Event) error {
	for {
		select {
		case ev, ok := <-failCh:
			if !ok {
				failCh = nil
				continue
			}
			if ev.SessionID != sessionID {
				continue
			}
			var lf struct {
				LoaderID  string `json:"loaderId"`
				Type      string `json:"type"`
				ErrorText string `json:"errorText"`
			}
			if json.Unmarshal(ev.Params, &lf) == nil && lf.Type == "Document" && (loaderID == "" || lf.LoaderID == loaderID) {
				txt := strings.TrimSpace(lf.ErrorText)
				if txt == "" {
					txt = "net::ERR_FAILED"
				}
				return &cdp.NavError{URL: safeTarget, Text: txt}
			}
		case ev, ok := <-respCh:
			if !ok {
				respCh = nil
				continue
			}
			if ev.SessionID != sessionID {
				continue
			}
			var rr struct {
				LoaderID string `json:"loaderId"`
				Type     string `json:"type"`
				Response struct {
					URL    string `json:"url"`
					Status int    `json:"status"`
				} `json:"response"`
			}
			if json.Unmarshal(ev.Params, &rr) == nil && rr.Type == "Document" && (loaderID == "" || rr.LoaderID == loaderID) && rr.Response.Status == 0 {
				low := strings.ToLower(strings.TrimSpace(rr.Response.URL))
				if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
					return &cdp.NavError{URL: safeTarget, Text: "net::ERR_PROXY_CONNECTION_FAILED (status=0)"}
				}
			}
		default:
			return nil
		}
	}
}

func sanitizeSafeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return "<invalid-url>"
	}
	scheme := strings.ToLower(u.Scheme)
	if u.Host == "" {
		return scheme + ":..."
	}
	return scheme + "://" + strings.ToLower(u.Host)
}
