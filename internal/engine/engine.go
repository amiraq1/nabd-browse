// Package engine defines the browser engine abstraction, capability model,
// validated configuration/precedence resolution, and supervised process factory.
package engine

import (
	"context"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

// Kind identifies a selectable browser engine or "auto".
type Kind string

const (
	KindChromium   Kind = "chromium"
	KindLightpanda Kind = "lightpanda"
	KindAuto       Kind = "auto"
)

// DefaultKind stays Chromium until every Phase H gate (G1–G6) is PASS.
const DefaultKind Kind = KindChromium

// Environment variable names controlling engine selection and binary paths.
const (
	EnvBrowserEngine = "NABD_BROWSER_ENGINE"
	EnvLightpanda    = "NABD_LIGHTPANDA"
	EnvChrome        = "NABD_CHROME"
	EnvConfigPath    = "NABD_CONFIG"
)

// Capabilities describes verified engine + version CDP capabilities.
type Capabilities struct {
	Engine               Kind     `json:"engine"`
	Version              string   `json:"version,omitempty"`
	ProtocolVersion      string   `json:"protocol_version,omitempty"`
	Transport            string   `json:"transport"` // "pipe", "ws-tcp", "ws-unix"
	HasNavigationTitle   bool     `json:"has_navigation_title"`
	HasBrowserClose      bool     `json:"has_browser_close"`
	HasDOMGetAttributes  bool     `json:"has_dom_get_attributes"`
	HasFetchAuth         bool     `json:"has_fetch_auth"`
	HasNetworkWSCreated  bool     `json:"has_network_ws_created"`
	HasScreenshot        bool     `json:"has_screenshot"`
	HasPersistentProfile bool     `json:"has_persistent_profile"`
	HasLPSemanticDomain  bool     `json:"has_lp_semantic_domain"`
	SupportsNetnsSandbox bool     `json:"supports_netns_sandbox"`
	EngineEmulated       bool     `json:"engine_emulated,omitempty"`
	DegradedNotes        []string `json:"degraded_notes,omitempty"`
}

// ResourceStats captures RSS and PSS memory statistics for a running engine process tree.
type ResourceStats struct {
	Pid      int   `json:"pid"`
	RSSBytes int64 `json:"rss_bytes"`
	PSSBytes int64 `json:"pss_bytes"`
}

// LaunchOptions configures launching an engine process.
type LaunchOptions struct {
	ExecPath     string
	UserDataDir  string
	ProxyAddr    string
	ProbeNoProxy bool
	NoSandbox    bool
	Headless     string
	Prefix       []string
	ExtraArgs    []string
	CDPConnOpts  cdp.ConnOptions
	StartTimeout time.Duration
}

// Page represents an attached top-level page/target on a running engine process.
type Page interface {
	TargetID() string
	SessionID() string
	Navigate(ctx context.Context, url string) error
}

// Process represents a supervised running browser process and its CDP transport.
type Process interface {
	safety.CDPConn
	Engine() Kind
	Capabilities() Capabilities
	NewPage(ctx context.Context) (Page, error)
	Endpoint() string
	Pid() int
	Done() <-chan struct{}
	Err() error
	Stop(ctx context.Context) error
	Stats() (ResourceStats, error)
}

// Engine adapts a specific browser runtime (Chromium, Lightpanda) behind one contract.
type Engine interface {
	Name() Kind
	ProbeBinary(ctx context.Context, resolved ResolvedConfig) (string, error)
	Launch(ctx context.Context, o LaunchOptions) (Process, error)
	Probe(ctx context.Context, c safety.CDPConn) (Capabilities, error)
}
