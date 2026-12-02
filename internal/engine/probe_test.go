package engine

import (
	"context"
	"errors"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

func TestCapabilityCachePerAdapterNoGlobalState(t *testing.T) {
	calls := 0
	conn := &fakeCDPConn{
		fn: func(_ context.Context, _, method string, _, result any) error {
			calls++
			if method == "Browser.getVersion" {
				ptr := result.(*struct {
					Product         string `json:"product"`
					ProtocolVersion string `json:"protocolVersion"`
				})
				ptr.Product = "Lightpanda/1.0.6"
				ptr.ProtocolVersion = "1.3"
			}
			return nil
		},
	}

	lp := NewLightpandaAdapter()
	c1, err := lp.probeWithTransport(context.Background(), conn, "ws-unix")
	if err != nil {
		t.Fatal(err)
	}
	if c1.Engine != KindLightpanda || c1.HasNavigationTitle || !c1.EngineEmulated || c1.HasPersistentProfile {
		t.Fatalf("unexpected Lightpanda capabilities: %+v", c1)
	}
	if lp.cache.Len() != 1 {
		t.Fatalf("cache len = %d, want 1", lp.cache.Len())
	}

	// Second probe with same version+transport should hit cache cleanly.
	c2, err := lp.probeWithTransport(context.Background(), conn, "ws-unix")
	if err != nil {
		t.Fatal(err)
	}
	if c2.Version != "Lightpanda/1.0.6" {
		t.Fatalf("cached version mismatch: %+v", c2)
	}
	// Each probe calls getVersion to identify the binary version, then reads capabilities from cache.
	if calls != 2 {
		t.Fatalf("expected 2 Browser.getVersion identity calls, got %d", calls)
	}

	// Separate adapter instance has independent cache (zero global state).
	lp2 := NewLightpandaAdapter()
	if lp2.cache.Len() != 0 {
		t.Fatalf("independent adapter must have empty cache, got %d", lp2.cache.Len())
	}
}

func TestNormalizeCDPErrorMethodNotFound(t *testing.T) {
	cdpErr := &cdp.Error{Method: "DOM.getAttributes", Code: -32601, Message: "'DOM.getAttributes' wasn't found"}
	norm := NormalizeCDPError(KindLightpanda, "DOM.getAttributes", cdpErr)
	if !errors.Is(norm, ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported, got %v", norm)
	}
	mapped := ToSafetyError(norm)
	var se *safety.SafetyError
	if !errors.As(mapped, &se) {
		t.Fatalf("expected *safety.SafetyError, got %T", mapped)
	}
	if se.Code != safety.ErrCodePolicyDenied || se.Reason != "UNSUPPORTED_ENGINE_CAPABILITY" {
		t.Fatalf("unexpected SafetyError: %+v", se)
	}
	if se.Details["engine"] != "lightpanda" || se.Details["method"] != "DOM.getAttributes" || se.Details["remediation"] == "" {
		t.Fatalf("missing additive capability details: %+v", se.Details)
	}

	// Non-capability error passes through untouched.
	other := &cdp.Error{Method: "Runtime.evaluate", Code: -32000, Message: "boom"}
	if got := NormalizeCDPError(KindLightpanda, "Runtime.evaluate", other); got != other {
		t.Fatalf("expected non -32601 error unchanged, got %v", got)
	}
}
