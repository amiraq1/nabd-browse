package engine

// WP-D: an acknowledgement is not support. A capability that was neither probed
// with an observable effect nor pinned for this exact (version, SHA-256) is
// treated as UNSUPPORTED for anything safety-relevant.

import (
	"errors"
	"fmt"
)

// ErrUnsupported is returned when a required CDP capability is not supported
// (or not proven) on the running engine.
var ErrUnsupported = errors.New("engine: capability unsupported")

// PinProvenance records where a pinned capability table came from.
type PinProvenance struct {
	Version  string `json:"version"`
	SHA256   string `json:"sha256"`
	Captured string `json:"captured"`
	Command  string `json:"command"`
}

// PinnedSet is a capability table valid only for one exact binary build.
type PinnedSet struct {
	Provenance PinProvenance `json:"provenance"`
	Items      []Capability  `json:"items"`
}

// lightpandaPins holds tables keyed by "<version>/<sha256>". Every entry is
// backed by a real-binary effect test (internal/cdp/lightpanda_capability_golden_test.go
// and evidence/CDP/01). A different build is not silently trusted: the caller
// must run live effect probes instead.
var lightpandaPins = map[string]PinnedSet{
	"1.0.6/a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467": {
		Provenance: PinProvenance{
			Version:  "1.0.6",
			SHA256:   "a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467",
			Captured: "2026-12-03",
			Command:  "NABD_LIGHTPANDA=<1.0.6 binary> go test ./internal/cdp -run TestLightpandaCapabilityGolden -count=1",
		},
		Items: []Capability{
			{Method: "DOM.getAttributes", Supported: false, Detail: "JSON-RPC -32601 method not found (measured); attributes come from Runtime.evaluate"},
			{Method: "Browser.close", Supported: false, Detail: "JSON-RPC -32601 method not found (measured); shutdown is a supervised SIGTERM"},
			{Method: "Network.webSocketCreated", Supported: false, Detail: "event never emitted (measured); page WebSocket egress cannot be observed this way"},
		},
	},
}

// PinnedFor returns the pinned table only for an exact version/SHA-256 match.
func PinnedFor(version, sha256 string) (PinnedSet, bool) {
	set, ok := lightpandaPins[version+"/"+sha256]
	return set, ok
}

// SupportedStrict reports whether a capability is proven supported. Unknown
// methods, unknown capabilities and ack-only results all report false.
func (c Capabilities) SupportedStrict(method string) bool {
	ok, known := c.Supported(method)
	return known && ok && c.effectVerified(method)
}

func (c Capabilities) effectVerified(method string) bool {
	for _, it := range c.Items {
		if it.Method == method {
			return it.EffectVerified
		}
	}
	return false
}

// RequireSupported returns a typed ErrUnsupported when a capability the caller
// depends on for safety is not proven on this engine.
func (c Capabilities) RequireSupported(method string) error {
	if c.SupportedStrict(method) {
		return nil
	}
	detail := "not probed"
	for _, it := range c.Items {
		if it.Method == method {
			detail = it.Detail
			if detail == "" {
				detail = "probed without an observable effect"
			}
		}
	}
	return fmt.Errorf("%w: %s (%s)", ErrUnsupported, method, detail)
}
