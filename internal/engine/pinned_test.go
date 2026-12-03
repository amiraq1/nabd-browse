package engine

// WP-D unit evidence: an unknown or unverified capability is never treated as
// supported, and a pin is only valid for the exact build it was captured from.

import (
	"errors"
	"testing"
)

func TestSupportedStrictFailsClosed(t *testing.T) {
	caps := Capabilities{Engine: "lightpanda", Items: []Capability{
		{Method: "DOM.getAttributes", Supported: false, Detail: "-32601"},
		{Method: "Runtime.evaluate", Supported: true, EffectVerified: true},
		{Method: "Page.navigate", Supported: true, EffectVerified: false, Detail: "ack only"},
	}}

	if caps.SupportedStrict("DOM.getAttributes") {
		t.Fatal("an unsupported method must not be strict-supported")
	}
	if !caps.SupportedStrict("Runtime.evaluate") {
		t.Fatal("an effect-verified method should be strict-supported")
	}
	if caps.SupportedStrict("Page.navigate") {
		t.Fatal("an ack-only method must not be strict-supported")
	}
	if caps.SupportedStrict("Network.webSocketCreated") {
		t.Fatal("a method that was never probed must not be strict-supported")
	}
	if err := caps.RequireSupported("Network.webSocketCreated"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unknown capability error = %v, want ErrUnsupported", err)
	}
	if err := caps.RequireSupported("DOM.getAttributes"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unsupported capability error = %v, want ErrUnsupported", err)
	}
	if err := caps.RequireSupported("Runtime.evaluate"); err != nil {
		t.Fatalf("effect-verified capability should be usable: %v", err)
	}
}

func TestPinnedForRequiresExactBuild(t *testing.T) {
	const sha = "a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467"
	set, ok := PinnedFor("1.0.6", sha)
	if !ok {
		t.Fatal("pinned table missing for the measured build")
	}
	if set.Provenance.Version != "1.0.6" || set.Provenance.SHA256 != sha {
		t.Fatalf("provenance = %+v", set.Provenance)
	}

	if _, ok := PinnedFor("1.0.6", "0000000000000000000000000000000000000000000000000000000000000000"); ok {
		t.Fatal("a pin must not apply to a different artifact")
	}
	if _, ok := PinnedFor("1.0.7", sha); ok {
		t.Fatal("a pin must not apply to a different version")
	}
	// Every pinned entry must carry provenance and a measured detail.
	for _, it := range set.Items {
		if it.Detail == "" {
			t.Fatalf("pinned entry %s has no measured detail", it.Method)
		}
		if it.Supported {
			t.Fatalf("pinned entry %s claims support without an effect test", it.Method)
		}
	}
}
