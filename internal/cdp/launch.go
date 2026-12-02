package cdp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var (
	// ErrForbiddenFlag is returned when ExtraArgs tries to override a security flag.
	ErrForbiddenFlag = errors.New("cdp: forbidden launch flag")
	// ErrUnsupportedPlatform is returned when Launch is called on an OS without pipe support.
	ErrUnsupportedPlatform = errors.New("cdp: pipe transport is only supported on unix")
)

var pipeFn = os.Pipe

// Options configures Launch.
type Options struct {
	// Engine is the resolved engine name ("chromium" or "lightpanda"). Empty
	// means chromium. Selection happens in internal/engine; this field only
	// carries the decision, so the Chromium adapter keeps its default behavior.
	Engine string
	// ExecPath is the engine binary. Empty selects FindEngine().
	ExecPath string
	// UserDataDir is the profile directory. Empty creates a temporary directory
	// that Close removes (the Ephemeral profile of docs/design.md §8.6).
	UserDataDir string
	// ProxyAddr is host:port of the local internal/proxy. Required unless
	// ProbeNoProxy is set. It must be a loopback address.
	ProxyAddr string
	// ProbeNoProxy launches WITHOUT proxy, QUIC/WebRTC and background-traffic
	// flags. It exists only for internal/egress's canary probe, which must
	// prove what an unconfined engine could reach (design §8.5 البند 0).
	ProbeNoProxy bool
	// NoSandbox adds --no-sandbox. Never the default; needed on Termux/PRoot.
	NoSandbox bool
	// Headless selects the --headless mode. Default "new".
	Headless string
	// Prefix is a command prefix that confines the engine (for example a
	// namespace wrapper). The same prefix must be used by the egress probe.
	Prefix []string
	// CDPUnixSocket, for engines that support it, exposes CDP on a filesystem
	// Unix socket (required inside a network namespace). Chromium uses a pipe
	// and ignores this field.
	CDPUnixSocket string
	// ExtraArgs are appended after validation against the forbidden list.
	ExtraArgs []string
	// Conn tunes the CDP connection.
	Conn ConnOptions
	// StartTimeout bounds the first successful command. Default 60s.
	StartTimeout time.Duration
}

// BackgroundTrafficFlags are the flags that reduce the engine's own network
// activity (design §8.5 البند 3). None of them is proven sufficient alone.
var BackgroundTrafficFlags = []string{
	"--disable-background-networking",
	"--disable-component-update",
	"--disable-domain-reliability",
	"--disable-sync",
	"--metrics-recording-only",
	"--no-first-run",
	"--no-default-browser-check",
	"--disable-features=OptimizationHints,MediaRouter,DialMediaRouteProvider",
}

// NetworkHardeningFlags returns the flags that force traffic through the proxy
// and disable QUIC and non-proxied WebRTC UDP.
func NetworkHardeningFlags(proxyAddr string) []string {
	return []string{
		"--proxy-server=http://" + proxyAddr,
		"--proxy-bypass-list=<-loopback>",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--enforce-webrtc-ip-permission-check",
	}
}

var forbiddenPrefixes = []string{
	"--remote-debugging", "--remote-allow-origins", "--proxy-", "--no-proxy-server", "--enable-quic",
	"--host-resolver", "--host-rules", "--disable-features", "--enable-features", "--user-data-dir", "--headless",
	"--disable-web-security", "--ignore-certificate-errors", "--ignore-ssl-errors", "--allow-insecure-localhost",
	"--unsafely-treat-insecure-origin-as-secure", "--allow-running-insecure-content",
	"--webrtc-", "--force-webrtc", "--enforce-webrtc", "--disable-quic", "--no-sandbox", "--single-process",
	"--disable-site-isolation", "--disable-setuid-sandbox", "--disable-background-networking",
	"--load-extension", "--disable-extensions-except",
}

func checkExtra(extra []string) error {
	for _, a := range extra {
		lower := strings.ToLower(a)
		for _, p := range forbiddenPrefixes {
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

func loopbackHostPort(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return fmt.Errorf("cdp: ProxyAddr %q is not host:port", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("cdp: ProxyAddr %q must be a loopback IP address", addr)
	}
	return nil
}

// Args builds the engine command line (without the executable and without
// the Prefix) for the given options and profile directory.
func Args(o Options, userDataDir string) ([]string, error) {
	if err := checkExtra(o.ExtraArgs); err != nil {
		return nil, err
	}
	headless := o.Headless
	if headless == "" {
		headless = "new"
	}
	args := []string{
		"--headless=" + headless,
		"--user-data-dir=" + userDataDir,
		"--remote-debugging-pipe",
	}
	if o.ProbeNoProxy {
		args = append(args, "--no-first-run", "--no-default-browser-check")
	} else {
		if err := loopbackHostPort(o.ProxyAddr); err != nil {
			return nil, err
		}
		args = append(args, NetworkHardeningFlags(o.ProxyAddr)...)
		args = append(args, BackgroundTrafficFlags...)
	}
	if o.NoSandbox {
		args = append(args, "--no-sandbox")
	}
	args = append(args, o.ExtraArgs...)
	return append(args, "about:blank"), nil
}

// FindEngine locates a Chromium-family engine: $NABD_CHROME, then well-known
// names on PATH, then the Termux package path.
func FindEngine() (string, error) {
	if p := os.Getenv("NABD_CHROME"); p != "" {
		return p, nil
	}
	for _, n := range []string{"chrome-headless-shell", "chromium", "chromium-browser", "google-chrome"} {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	const termux = "/data/data/com.termux/files/usr/bin/chromium-browser"
	if _, err := os.Stat(termux); err == nil {
		return termux, nil
	}
	return "", errors.New("cdp: no Chromium engine found (set NABD_CHROME)")
}

type tailBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (t *tailBuf) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.b.Len() < 32<<10 {
		t.b.Write(p)
	}
	return len(p), nil
}

func (t *tailBuf) String() string { t.mu.Lock(); defer t.mu.Unlock(); return t.b.String() }

// Browser is a running engine with an open CDP connection.
type Browser struct {
	*Conn
	cmd      *exec.Cmd
	stderr   *tailBuf
	tmpDir   string
	exited   chan struct{}
	waitErr  error
	closeOne sync.Once
	killPG   func(int)
	// termPG sends SIGTERM to the process group. Set by engines that have no
	// CDP shutdown command (Lightpanda), so Close is graceful before SIGKILL.
	termPG func(int)
	// noCDPClose skips the Browser.close CDP call. Unsupported by Lightpanda
	// 1.0.6; leaving it false preserves the Chromium shutdown sequence.
	noCDPClose bool
	// endpoint and product are diagnostic only (never credentials).
	endpoint string
	product  string
}

// Launch starts the engine and returns once it answers Browser.getVersion.
func Launch(ctx context.Context, o Options) (*Browser, error) {
	if !pipeLaunchSupported {
		return nil, ErrUnsupportedPlatform
	}
	args, userDir, tmp, err := prepare(&o)
	if err != nil {
		return nil, err
	}
	return start(ctx, o, args, userDir, tmp)
}

func prepare(o *Options) (args []string, userDir, tmp string, err error) {
	userDir = o.UserDataDir
	if userDir == "" {
		tmp, err = os.MkdirTemp("", "nabd-profile-*")
		if err != nil {
			return nil, "", "", err
		}
		userDir = tmp
	} else if err := os.MkdirAll(userDir, 0o700); err != nil {
		return nil, "", "", err
	}
	args, err = Args(*o, userDir)
	if err != nil {
		if tmp != "" {
			os.RemoveAll(tmp)
		}
		return nil, "", "", err
	}
	return args, userDir, tmp, nil
}

// start is shared by Launch and tests that need a custom argument list.
func start(ctx context.Context, o Options, args []string, userDir, tmp string) (*Browser, error) {
	cleanTmp := tmp != ""
	defer func() {
		if cleanTmp {
			os.RemoveAll(tmp)
		}
	}()

	exe := o.ExecPath
	if exe == "" {
		var err error
		if exe, err = FindEngine(); err != nil {
			return nil, err
		}
	}
	argv := append(append([]string(nil), o.Prefix...), exe)
	argv = append(argv, args...)
	cmd := exec.Command(argv[0], argv[1:]...)
	if len(o.Prefix) > 0 {
		// Tell the namespace wrapper that fd 3/4 are the CDP pipe transport.
		cmd.Env = append(os.Environ(), "NABD_NETNS_CDP_PIPE_FDS=1")
	}
	setProcessGroup(cmd)
	stderr := &tailBuf{}
	cmd.Stderr = stderr
	cmd.WaitDelay = 3 * time.Second // لا يعلق Wait إن بقيت عمليات أبناء تحمل stderr

	toChromeR, toChromeW, err := pipeFn()
	if err != nil {
		return nil, err
	}
	fromChromeR, fromChromeW, err := pipeFn()
	if err != nil {
		toChromeR.Close()
		toChromeW.Close()
		return nil, err
	}
	// fd 3 = Chrome reads commands; fd 4 = Chrome writes responses.
	cmd.ExtraFiles = []*os.File{toChromeR, fromChromeW}
	if err := cmd.Start(); err != nil {
		for _, f := range []*os.File{toChromeR, toChromeW, fromChromeR, fromChromeW} {
			f.Close()
		}
		return nil, fmt.Errorf("cdp: start engine: %w", err)
	}
	toChromeR.Close()
	fromChromeW.Close()

	b := &Browser{
		cmd:    cmd,
		stderr: stderr,
		tmpDir: tmp,
		exited: make(chan struct{}),
		killPG: killProcessGroup,
	}
	b.Conn = NewConn(toChromeW, fromChromeR, o.Conn)
	go func() {
		b.waitErr = cmd.Wait()
		close(b.exited)
		b.Conn.Close() // انتهاء العملية يُنهي القناة فيفشل أي استدعاء معلّق بـ ErrClosed
	}()

	st := o.StartTimeout
	if st <= 0 {
		st = 60 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, st)
	defer cancel()
	var ver struct {
		Product string `json:"product"`
	}
	if err := b.Call(cctx, "", "Browser.getVersion", nil, &ver); err != nil {
		tail := b.StderrTail()
		b.Close()
		return nil, fmt.Errorf("cdp: engine did not answer Browser.getVersion: %w; stderr: %s", err, tail)
	}
	cleanTmp = false
	return b, nil
}

// Pid is the engine's process id (the process-group leader).
func (b *Browser) Pid() int { return b.cmd.Process.Pid }

// Endpoint is the engine's CDP endpoint (loopback address, never credentials).
func (b *Browser) Endpoint() string {
	if b.endpoint != "" {
		return b.endpoint
	}
	return "pipe"
}

// Product is the engine's self-reported product string, when known.
func (b *Browser) Product() string { return b.product }

// Call forwards to the CDP connection and turns a closed transport into a
// typed ErrEngineCrashed once the process has actually exited, so callers can
// distinguish a crash from an ordinary timeout.
func (b *Browser) Call(ctx context.Context, sessionID, method string, params, result any) error {
	err := b.Conn.Call(ctx, sessionID, method, params, result)
	if err == nil || !errors.Is(err, ErrClosed) {
		return err
	}
	select {
	case <-b.exited:
		return fmt.Errorf("%w: %w", ErrEngineCrashed, err)
	default:
		return err
	}
}

func (b *Browser) hasExited() bool {
	select {
	case <-b.exited:
		return true
	default:
		return false
	}
}

// Exited is closed when the engine process has exited (crash or close).
func (b *Browser) Exited() <-chan struct{} { return b.exited }

// ExitError returns the process wait result once Exited is closed.
func (b *Browser) ExitError() error {
	select {
	case <-b.exited:
		return b.waitErr
	default:
		return nil
	}
}

// StderrTail returns captured engine stderr (bounded).
func (b *Browser) StderrTail() string {
	s := b.stderr.String()
	if len(s) > 2000 {
		s = s[:2000] + "…"
	}
	return s
}

// Close asks the engine to quit, then kills its whole process group if still
// running, waits, and removes the temporary profile. It is idempotent.
func (b *Browser) Close() error {
	b.closeOne.Do(func() {
		alreadyExited := func() bool {
			select {
			case <-b.exited:
				return true
			default:
				return false
			}
		}
		if !alreadyExited() && !b.noCDPClose {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			b.Conn.Call(ctx, "", "Browser.close", nil, nil)
			cancel()
			select {
			case <-b.exited:
			case <-time.After(2 * time.Second):
			}
		}
		if !alreadyExited() && b.cmd != nil && b.cmd.Process != nil {
			// Engines without a CDP shutdown command get SIGTERM first.
			if b.noCDPClose && b.termPG != nil {
				b.termPG(b.cmd.Process.Pid)
				select {
				case <-b.exited:
				case <-time.After(2 * time.Second):
				}
			}
			// Never signal a PID that cmd.Wait() has already reaped.
			if !alreadyExited() {
				kill := b.killPG
				if kill == nil {
					kill = killProcessGroup
				}
				kill(b.cmd.Process.Pid)
			}
		}
		<-b.exited
		b.Conn.Close()
		if b.tmpDir != "" {
			os.RemoveAll(filepath.Clean(b.tmpDir))
		}
	})
	return nil
}
