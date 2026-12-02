// Package session manages the browser session lifecycle defined in
// docs/design.md §6.1, §6.8, §8.5 and §8.6: fail-closed egress enforcement,
// per-session authenticated proxy, engine launch, FetchGuard activation,
// crash/idle/memory monitoring, and deterministic resource cleanup.
package session

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

// Default constants from docs/design.md §6.1.
const (
	DefaultIdleTimeout        = 10 * time.Minute
	DefaultMemoryLimitBytes   = int64(1024) * 1024 * 1024 // 1024 MiB
	DefaultMemoryPollInterval = 1 * time.Second
)

// ProfileMode selects whether the browser profile directory is deleted on close.
type ProfileMode string

// Profile modes from docs/design.md §6.1 and §8.6.
const (
	ProfileEphemeral  ProfileMode = "ephemeral"
	ProfilePersistent ProfileMode = "persistent"
)

// State represents the session lifecycle state.
type State string

// Lifecycle states.
const (
	StateRunning State = "running"
	StateDead    State = "dead"
	StateClosed  State = "closed"
)

// DeadReason identifies why a session transitioned to StateDead (docs/design.md §6.7–§6.8).
type DeadReason string

// SESSION_DEAD reasons.
const (
	DeadReasonEngineCrash DeadReason = "ENGINE_CRASH"
	DeadReasonIdleTimeout DeadReason = "IDLE_TIMEOUT"
	DeadReasonMemoryLimit DeadReason = "MEMORY_LIMIT"
)

// Page is the subset of *cdp.Page needed by session management.
type Page interface {
	TargetID() string
	SessionID() string
	Navigate(ctx context.Context, url string) error
}

// EngineInfo records which engine was selected and why. It is session
// metadata: engine name, endpoint and product only, never credentials.
type EngineInfo struct {
	Requested string `json:"requested"`
	Selected  string `json:"selected"`
	Reason    string `json:"reason"`
	Endpoint  string `json:"endpoint,omitempty"`
	Product   string `json:"product,omitempty"`
}

// Engine is the subset of *cdp.Browser needed by session management and FetchGuard.
type Engine interface {
	safety.CDPConn
	NewPage(ctx context.Context) (Page, error)
	Pid() int
	Exited() <-chan struct{}
	ExitError() error
	Close() error
}

// EgressChecker verifies OS-level egress isolation before a session starts.
type EgressChecker func(ctx context.Context, cfg egress.Config) (egress.Report, error)

// Launcher launches the browser engine with the given CDP options.
type Launcher func(ctx context.Context, opts cdp.Options) (Engine, error)

// ProxyStarter starts the local authenticated SSRF proxy.
type ProxyStarter func(cfg proxy.Config) (ProxyInstance, error)

// ProxyInstance is the subset of *proxy.Proxy managed by Session.
type ProxyInstance interface {
	Addr() string
	Close() error
}

// AuditLogger records session lifecycle events (satisfied by *audit.Logger).
type AuditLogger interface {
	Append(e audit.Entry) (audit.Record, error)
}

// Options configures Open.
type Options struct {
	Mode               safety.Mode
	ProfileMode        ProfileMode
	UserDataDir        string
	IdleTimeout        time.Duration
	MemoryLimitBytes   int64
	MemoryPollInterval time.Duration
	// CgroupMemoryPath optionally points to a dedicated per-session cgroup v2
	// memory.current file; when empty or unreadable, Linux falls back to /proc PSS.
	CgroupMemoryPath string
	// FailClosedOnMemoryError marks the session dead if memory measurement
	// fails or returns an incomplete tree while MemoryLimitBytes > 0.
	// Defaults to true when MemoryLimitBytes > 0 (zero-value struct keeps default true via New/Open).
	AllowUnmeasurableMemory bool

	CDP       cdp.Options
	DevBypass bool
	// EgressProber overrides the prober passed to egress.Check; defaults to egress.ChromeProber.
	EgressProber egress.Prober
	// EgressTimeout overrides egress.Config.Timeout.
	EgressTimeout time.Duration

	// TestOriginHost and TestOriginHandler optionally configure a scoped handler in the
	// session proxy for serving E2E fixture pages without weakening SSRF policy.
	TestOriginHost    string
	TestOriginHandler http.Handler

	// Injectable dependencies for deterministic testing.
	EgressCheck  EgressChecker
	Launcher     Launcher
	StartProxy   ProxyStarter
	MemoryReader MemoryReader
	AuditLogger  AuditLogger
	Now          func() time.Time
	Rand         io.Reader
}

type testOriginCtxKey struct{}

type testOriginConfig struct {
	host    string
	handler http.Handler
}

// WithTestOrigin attaches an isolated E2E test-origin handler to ctx for the
// session's internal proxy without exposing test hooks in the public Go API.
func WithTestOrigin(ctx context.Context, host string, h http.Handler) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, testOriginCtxKey{}, testOriginConfig{host: host, handler: h})
}

func testOriginFromContext(ctx context.Context) (string, http.Handler) {
	if ctx == nil {
		return "", nil
	}
	if cfg, ok := ctx.Value(testOriginCtxKey{}).(testOriginConfig); ok {
		return cfg.host, cfg.handler
	}
	return "", nil
}
