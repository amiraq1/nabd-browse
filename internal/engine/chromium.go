package engine

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

// ChromiumAdapter implements Engine over the existing internal/cdp pipe launcher.
type ChromiumAdapter struct {
	cache *CapabilityCache
}

// NewChromiumAdapter constructs the Chromium engine adapter.
func NewChromiumAdapter() *ChromiumAdapter {
	return &ChromiumAdapter{cache: NewCapabilityCache()}
}

// Name returns KindChromium.
func (a *ChromiumAdapter) Name() Kind { return KindChromium }

// ProbeBinary validates and returns the Chromium executable path.
func (a *ChromiumAdapter) ProbeBinary(_ context.Context, resolved ResolvedConfig) (string, error) {
	path := resolved.ChromePath
	if path == "" {
		found, err := cdp.FindEngine()
		if err != nil {
			return "", &UnavailableError{
				Engine: KindChromium,
				Reason: err.Error(),
				Cause:  err,
			}
		}
		path = found
	}
	if err := validateExecutableFile(KindChromium, path); err != nil {
		return path, err
	}
	return path, nil
}

// Launch starts a supervised Chromium process using the existing pipe-only CDP launcher.
func (a *ChromiumAdapter) Launch(ctx context.Context, o LaunchOptions) (Process, error) {
	cdpOpts := cdp.Options{
		ExecPath:     o.ExecPath,
		UserDataDir:  o.UserDataDir,
		ProxyAddr:    o.ProxyAddr,
		ProbeNoProxy: o.ProbeNoProxy,
		NoSandbox:    o.NoSandbox,
		Headless:     o.Headless,
		Prefix:       o.Prefix,
		ExtraArgs:    o.ExtraArgs,
		Conn:         o.CDPConnOpts,
		StartTimeout: o.StartTimeout,
	}
	b, err := cdp.Launch(ctx, cdpOpts)
	if err != nil {
		return nil, err
	}
	caps, _ := a.Probe(ctx, b)
	return &chromiumProcess{
		b:    b,
		caps: caps,
	}, nil
}

// Probe queries Browser.getVersion and returns Chromium's verified capabilities.
func (a *ChromiumAdapter) Probe(ctx context.Context, c safety.CDPConn) (Capabilities, error) {
	caps := Capabilities{
		Engine:               KindChromium,
		Transport:            "pipe",
		HasNavigationTitle:   true,
		HasBrowserClose:      true,
		HasDOMGetAttributes:  true,
		HasFetchAuth:         true,
		HasNetworkWSCreated:  true,
		HasScreenshot:        true,
		HasPersistentProfile: true,
		HasLPSemanticDomain:  false,
		SupportsNetnsSandbox: runtime.GOOS == "linux",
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
		if cached, ok := a.cache.Get(KindChromium, ver.Product, "pipe"); ok {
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

type chromiumProcess struct {
	b    *cdp.Browser
	caps Capabilities
}

func (p *chromiumProcess) Engine() Kind               { return KindChromium }
func (p *chromiumProcess) Capabilities() Capabilities { return p.caps }
func (p *chromiumProcess) Endpoint() string           { return "pipe://" }
func (p *chromiumProcess) Pid() int                   { return p.b.Pid() }
func (p *chromiumProcess) Done() <-chan struct{}      { return p.b.Exited() }
func (p *chromiumProcess) ExitError() error           { return p.b.ExitError() }

func (p *chromiumProcess) Err() error {
	err := p.b.ExitError()
	if err == nil {
		return nil
	}
	return &CrashedError{
		Engine:     KindChromium,
		StderrTail: p.b.StderrTail(),
		Cause:      err,
	}
}

func (p *chromiumProcess) Call(ctx context.Context, sessionID, method string, params, result any) error {
	return p.b.Call(ctx, sessionID, method, params, result)
}

func (p *chromiumProcess) Subscribe(method string) (<-chan cdp.Event, func()) {
	return p.b.Subscribe(method)
}

type chromiumPage struct {
	p *cdp.Page
}

func (a chromiumPage) TargetID() string                             { return a.p.TargetID }
func (a chromiumPage) SessionID() string                            { return a.p.SessionID }
func (a chromiumPage) Navigate(ctx context.Context, u string) error { return a.p.Navigate(ctx, u) }

func (p *chromiumProcess) NewPage(ctx context.Context) (Page, error) {
	pg, err := p.b.NewPage(ctx)
	if err != nil {
		return nil, err
	}
	return chromiumPage{p: pg}, nil
}

func (p *chromiumProcess) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	done := make(chan error, 1)
	go func() { done <- p.b.Close() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return p.b.Close()
	case <-time.After(10 * time.Second):
		return p.b.Close()
	}
}

func (p *chromiumProcess) Stats() (ResourceStats, error) {
	return ResourceStats{Pid: p.b.Pid()}, nil
}

func validateExecutableFile(eng Kind, path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return &UnavailableError{
			Engine: eng,
			Path:   path,
			Reason: fmt.Sprintf("cannot access binary: %v", err),
			Cause:  err,
		}
	}
	if info.IsDir() {
		return &UnavailableError{
			Engine: eng,
			Path:   path,
			Reason: "path is a directory, expected executable file",
		}
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		return &UnavailableError{
			Engine: eng,
			Path:   path,
			Reason: "binary is missing executable permission (+x)",
		}
	}
	return nil
}
