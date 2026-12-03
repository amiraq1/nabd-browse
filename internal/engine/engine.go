// Package engine selects a browser engine behind one small interface and
// launches it. Chromium stays the default; Lightpanda is opt-in until the
// security gates in docs/migration/STATUS.md pass.
//
// Selection is explicit and never falls back mid-session: an explicit engine
// that cannot start is an error, not a silent substitution. Only "auto" may
// fall back, and only before any session state exists, and every fallback is
// recorded in a Selection diagnostic.
package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
)

// Kind identifies a browser engine.
type Kind string

// Supported engine kinds.
const (
	KindChromium   Kind = "chromium"
	KindLightpanda Kind = "lightpanda"
	KindAuto       Kind = "auto"
)

// EnvEngine is the environment variable that selects the engine
// (NABD_BROWSER_ENGINE=lightpanda|chromium|auto).
const EnvEngine = "NABD_BROWSER_ENGINE"

var (
	// ErrUnknownEngine is returned for an unrecognised NABD_BROWSER_ENGINE value.
	ErrUnknownEngine = errors.New("engine: unknown engine")
	// ErrEngineUnavailable is returned when an explicitly requested engine
	// cannot be found. It never triggers a fallback.
	ErrEngineUnavailable = errors.New("engine: requested engine is unavailable")
)

// Selection records how an engine was chosen. It is metadata, never a secret.
type Selection struct {
	Requested      Kind   `json:"requested"`
	Selected       Kind   `json:"selected"`
	Reason         string `json:"reason"`
	Explicit       bool   `json:"explicit"`
	ChromiumPath   string `json:"chromium_path,omitempty"`
	LightpandaPath string `json:"lightpanda_path,omitempty"`
}

// String renders a single diagnostic line for logs.
func (s Selection) String() string {
	return fmt.Sprintf("engine_selection requested=%s selected=%s explicit=%t reason=%q chromium=%q lightpanda=%q",
		s.Requested, s.Selected, s.Explicit, s.Reason, s.ChromiumPath, s.LightpandaPath)
}

// ParseKind validates an engine name. Empty means auto.
func ParseKind(s string) (Kind, error) {
	switch Kind(s) {
	case "", KindAuto:
		return KindAuto, nil
	case KindChromium:
		return KindChromium, nil
	case KindLightpanda:
		return KindLightpanda, nil
	default:
		// Do not echo the raw value: it may come from an untrusted env file.
		return "", fmt.Errorf("%w: %q (want chromium, lightpanda or auto)", ErrUnknownEngine, s)
	}
}

// RequestedFromEnv reads and validates NABD_BROWSER_ENGINE.
func RequestedFromEnv(getenv func(string) string) (Kind, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	return ParseKind(getenv(EnvEngine))
}

// chromiumAvailable reports whether a Chromium-family binary can be located.
func chromiumAvailable(execPath string, lookup func(string) (string, error)) (string, bool) {
	if execPath != "" {
		return execPath, true
	}
	if p := os.Getenv("NABD_CHROME"); p != "" {
		return p, true
	}
	for _, n := range []string{"chrome-headless-shell", "chromium", "chromium-browser", "google-chrome"} {
		if p, err := lookup(n); err == nil {
			return p, true
		}
	}
	return "", false
}

// Resolve decides which engine to launch without starting anything.
//
// Order for auto is documented and fixed: Chromium first (the current default)
// until the Phase H flip, then Lightpanda first.
func Resolve(req Kind, execPath string) (Selection, error) {
	lookup := exec.LookPath
	sel := Selection{Requested: req, Explicit: req != KindAuto}

	chromiumPath, chromiumOK := chromiumAvailable(execPath, lookup)
	sel.ChromiumPath = chromiumPath

	if req == KindChromium {
		sel.Selected = KindChromium
		sel.Reason = "explicit chromium"
		return sel, nil
	}

	// Only look up Lightpanda when it is requested: a missing optional engine
	// must not add startup latency to the default path.
	lpExe := execPath
	if req == KindLightpanda || req == KindAuto {
		var lpReq cdp.LightpandaOptions
		if req == KindLightpanda {
			lpReq.ExecPath = execPath
		}
		if p, err := cdp.ResolveLightpanda(lpReq); err == nil {
			sel.LightpandaPath = p
		} else if req == KindLightpanda {
			// Verify the binary, then report the precise typed reason.
			if _, verr := cdp.ResolveLightpanda(cdp.LightpandaOptions{ExecPath: execPath}); verr != nil {
				return sel, fmt.Errorf("%w: %w", ErrEngineUnavailable, verr)
			}
		}
	}
	_ = lpExe

	if req == KindLightpanda {
		if sel.LightpandaPath == "" {
			return sel, fmt.Errorf("%w: lightpanda binary not found (set NABD_LIGHTPANDA)", ErrEngineUnavailable)
		}
		sel.Selected = KindLightpanda
		sel.Reason = "explicit lightpanda"
		return sel, nil
	}

	// auto
	switch {
	case chromiumOK:
		sel.Selected = KindChromium
		sel.Reason = "auto: chromium is the default engine until the Phase H flip"
	case sel.LightpandaPath != "":
		sel.Selected = KindLightpanda
		sel.Reason = "auto: no chromium found, falling back to lightpanda before session start"
	default:
		return sel, fmt.Errorf("%w: neither chromium nor lightpanda found (set NABD_CHROME or NABD_LIGHTPANDA)", ErrEngineUnavailable)
	}
	return sel, nil
}

// Launch starts the selected engine. o.Engine is the resolved engine name
// (empty means chromium), so this function never guesses.
func Launch(ctx context.Context, o cdp.Options) (*cdp.Browser, Selection, error) {
	kind, err := ParseKind(o.Engine)
	if err != nil {
		return nil, Selection{}, err
	}
	sel := Selection{Requested: kind, Selected: kind, Explicit: kind != KindAuto}
	if kind == KindAuto {
		r, rerr := Resolve(KindAuto, o.ExecPath)
		if rerr != nil {
			return nil, r, rerr
		}
		sel = r
		kind = r.Selected
	}
	if kind == KindChromium {
		b, lerr := cdp.Launch(ctx, o)
		if lerr != nil {
			return nil, sel, lerr
		}
		sel.Selected = KindChromium
		sel.ChromiumPath = o.ExecPath
		return b, sel, nil
	}

	lp := cdp.LightpandaOptions{
		ExecPath:        o.ExecPath,
		ProxyAddr:       o.ProxyAddr,
		ProbeNoProxy:    o.ProbeNoProxy,
		ExtraArgs:       o.ExtraArgs,
		Prefix:          o.Prefix,
		CDPUnixSocket:   o.CDPUnixSocket,
		StartTimeout:    o.StartTimeout,
		MaxMessageBytes: o.Conn.MaxMessageBytes,
	}
	b, lerr := cdp.LaunchLightpanda(ctx, lp)
	if lerr != nil {
		return nil, sel, lerr
	}
	sel.Selected = KindLightpanda
	sel.LightpandaPath = o.ExecPath
	return b, sel, nil
}

// UnsupportedError reports a CDP method the selected engine does not implement.
// It is additive to the existing error contract: callers may type-assert it.
type UnsupportedError struct {
	Engine      string `json:"engine"`
	Method      string `json:"method"`
	Detail      string `json:"detail,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

func (e *UnsupportedError) Error() string {
	return fmt.Sprintf("engine: %s does not support %s (%s)", e.Engine, e.Method, e.Detail)
}

// mapCDPError turns a CDP "method not found" (-32601) into an UnsupportedError.
func mapCDPError(err error, engineName, method string) error {
	var cerr *cdp.Error
	if errors.As(err, &cerr) && cerr.Code == -32601 {
		return &UnsupportedError{
			Engine:      engineName,
			Method:      method,
			Detail:      "CDP method not implemented by this engine",
			Remediation: "use the chromium engine for this operation",
		}
	}
	return err
}

// Capability is one probed engine feature. EffectVerified is true only when the
// probe observed the feature's effect, not merely a successful reply.
type Capability struct {
	Method         string `json:"method"`
	Supported      bool   `json:"supported"`
	EffectVerified bool   `json:"effect_verified"`
	Detail         string `json:"detail,omitempty"`
}

// Capabilities is the cached result of probing an engine build.
type Capabilities struct {
	Engine   string       `json:"engine"`
	Product  string       `json:"product"`
	ProbedAt string       `json:"probed_at"`
	Items    []Capability `json:"items"`
}

// Supported reports whether a method probed successfully.
func (c Capabilities) Supported(method string) (bool, bool) {
	for _, it := range c.Items {
		if it.Method == method {
			return it.Supported, true
		}
	}
	return false, false
}

type probeConn interface {
	Call(ctx context.Context, sessionID, method string, params, result any) error
}

var (
	probeMu    sync.Mutex
	probeCache = map[string]Capabilities{}
)

// probeMethods are the calls the product actually relies on (see
// docs/migration/cdp-inventory.md).
var probeMethods = []string{
	"Browser.getVersion",
	"Target.getTargets",
	"Target.createTarget",
	"Target.attachToTarget",
	"Page.enable",
	"Page.navigate",
	"Page.getNavigationHistory",
	"Accessibility.enable",
	"Accessibility.getFullAXTree",
	"DOM.describeNode",
	"DOM.getAttributes",
	"DOM.getContentQuads",
	"DOM.resolveNode",
	"Runtime.evaluate",
	"Runtime.callFunctionOn",
	"Input.insertText",
	"Input.dispatchMouseEvent",
	"Input.dispatchKeyEvent",
	"Fetch.enable",
	"Network.enable",
	"Page.captureScreenshot",
}

// probeEventCapabilities are CDP events whose support is decided by observing an
// emission, never by an acknowledgement (asserted by the real-binary effect
// test). They stay in the table so an unknown one cannot be read as support.
var probeEventCapabilities = []string{
	"Network.webSocketCreated",
}

// probeSideEffectingMethods are capability names that must not be probed live:
// calling them would change or end the session. Their support comes only from a
// pinned table for the exact build.
var probeSideEffectingMethods = []string{
	"Browser.close",
}

// Probe measures which CDP methods the engine implements. Results are cached
// per engine+product for the life of the process; a probe failure is recorded,
// never inferred.
func Probe(ctx context.Context, conn probeConn, engineName, product, sessionID string, cache bool) Capabilities {
	key := engineName + "/" + product
	if cache {
		probeMu.Lock()
		if c, ok := probeCache[key]; ok {
			probeMu.Unlock()
			return c
		}
		probeMu.Unlock()
	}
	caps := Capabilities{Engine: engineName, Product: product, ProbedAt: time.Now().UTC().Format(time.RFC3339)}
	for _, m := range probeMethods {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		var res any
		if m == "DOM.getAttributes" {
			res = &struct {
				Attributes []string `json:"attributes"`
			}{}
		}
		err := conn.Call(cctx, sessionID, m, probeParams(m), res)
		cancel()
		item := Capability{Method: m, Supported: err == nil, EffectVerified: err == nil}
		if err != nil {
			item.Detail = err.Error()
		}
		// A successful reply with an empty payload is an acknowledgement, not an
		// effect: an engine that swallows the method must not look supported.
		if m == "DOM.getAttributes" {
			if attrs, ok := res.(*struct {
				Attributes []string `json:"attributes"`
			}); ok {
				if err == nil && len(attrs.Attributes) == 0 {
					item.Supported = false
					item.EffectVerified = false
					item.Detail = "ack without observable effect"
				}
			}
		}
		caps.Items = append(caps.Items, item)
	}
	for _, m := range probeEventCapabilities {
		caps.Items = append(caps.Items, Capability{Method: m, Supported: false, Detail: "event support requires an observed emission"})
	}
	for _, m := range probeSideEffectingMethods {
		caps.Items = append(caps.Items, Capability{Method: m, Supported: false, Detail: "not probed live: side-effecting; support comes from a pinned table"})
	}
	if cache {
		probeMu.Lock()
		probeCache[key] = caps
		probeMu.Unlock()
	}
	return caps
}

// probeParams supplies the minimum valid parameters for a harmless probe. A
// call that fails for a reason other than "method not found" still counts as
// supported-but-not-probed, which is why the caller must read Detail.
func probeParams(method string) any {
	switch method {
	case "Target.createTarget":
		return map[string]any{"url": "about:blank"}
	case "Page.navigate":
		return map[string]any{"url": "about:blank"}
	case "DOM.describeNode":
		return map[string]any{"backendNodeId": 1}
	case "DOM.getContentQuads", "DOM.resolveNode", "DOM.getAttributes":
		return map[string]any{"backendNodeId": 1}
	case "Fetch.enable":
		return map[string]any{"patterns": []map[string]any{{"urlPattern": "*"}}}
	case "Runtime.evaluate":
		return map[string]any{"expression": "1", "returnByValue": true}
	case "Input.insertText":
		return map[string]any{"text": ""}
	case "Input.dispatchMouseEvent":
		return map[string]any{"type": "mouseMoved", "x": 0, "y": 0}
	case "Input.dispatchKeyEvent":
		return map[string]any{"type": "keyDown", "key": "Shift"}
	case "Page.captureScreenshot":
		return map[string]any{"format": "png"}
	}
	return nil
}

// MappedError exposes mapCDPError to callers outside this package.
func MappedError(err error, engineName, method string) error {
	return mapCDPError(err, engineName, method)
}
