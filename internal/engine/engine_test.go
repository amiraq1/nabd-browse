package engine

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/cdp"
)

func TestParseKind(t *testing.T) {
	cases := []struct {
		in      string
		want    Kind
		wantErr bool
	}{
		{"", KindAuto, false},
		{"auto", KindAuto, false},
		{"chromium", KindChromium, false},
		{"lightpanda", KindLightpanda, false},
		{"LIGHTPANDA", "", true}, // values are exact, never case-folded
		{"firefox", "", true},
		{"lightpanda;rm -rf /", "", true},
	}
	for _, c := range cases {
		got, err := ParseKind(c.in)
		if c.wantErr {
			if !errors.Is(err, ErrUnknownEngine) {
				t.Fatalf("ParseKind(%q) err = %v, want ErrUnknownEngine", c.in, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Fatalf("ParseKind(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

func TestRequestedFromEnv(t *testing.T) {
	get := func(v string) func(string) string {
		return func(k string) string {
			if k == EnvEngine {
				return v
			}
			return ""
		}
	}
	if k, err := RequestedFromEnv(get("lightpanda")); err != nil || k != KindLightpanda {
		t.Fatalf("env lightpanda => %q, %v", k, err)
	}
	if _, err := RequestedFromEnv(get("webkit")); !errors.Is(err, ErrUnknownEngine) {
		t.Fatalf("unknown value must be rejected, got %v", err)
	}
}

// fakeLightpanda writes an executable ELF-shaped stub so Resolve can validate
// a binary without downloading one.
func fakeLightpanda(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "lightpanda")
	hdr := make([]byte, 64)
	copy(hdr, []byte{0x7F, 'E', 'L', 'F', 2, 1, 1})
	// e_machine at offset 18, little endian: x86-64.
	hdr[18], hdr[19] = 0x3E, 0x00
	hdr[16], hdr[17] = 3, 0 // e_type = ET_DYN
	if err := os.WriteFile(p, hdr, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestResolveExplicitNeverFallsBack(t *testing.T) {
	sel, err := Resolve(KindLightpanda, filepath.Join(t.TempDir(), "missing"))
	if err == nil {
		t.Fatalf("explicit missing lightpanda must fail, got %+v", sel)
	}
	if !errors.Is(err, ErrEngineUnavailable) {
		t.Fatalf("err = %v, want ErrEngineUnavailable (no fallback)", err)
	}
	if sel.Selected == KindChromium {
		t.Fatal("explicit lightpanda must never resolve to chromium")
	}
}

func TestResolveLightpandaValidatesBinary(t *testing.T) {
	lp := fakeLightpanda(t)
	sel, err := Resolve(KindLightpanda, lp)
	if err != nil {
		t.Fatalf("Resolve(lightpanda) = %v", err)
	}
	if sel.Selected != KindLightpanda || !sel.Explicit {
		t.Fatalf("sel = %+v", sel)
	}
	if sel.Reason == "" {
		t.Fatal("selection must carry a human-readable reason")
	}
}

func TestResolveAutoPrefersChromiumUntilFlip(t *testing.T) {
	lp := fakeLightpanda(t)
	// execPath is treated as the chromium path when present, which mirrors the
	// current default policy.
	sel, err := Resolve(KindAuto, lp)
	if err != nil {
		t.Fatal(err)
	}
	if sel.Selected != KindChromium {
		t.Fatalf("auto must keep chromium as default until the Phase H flip, got %q", sel.Selected)
	}
	if sel.Explicit {
		t.Fatal("auto is not explicit")
	}
}

func TestSelectionDiagnosticHasNoSecrets(t *testing.T) {
	sel := Selection{Requested: KindAuto, Selected: KindLightpanda, Reason: "auto: fallback"}
	var buf bytes.Buffer
	buf.WriteString(sel.String())
	if got := buf.String(); got == "" || bytes.Contains([]byte(got), []byte("password")) {
		t.Fatalf("bad diagnostic %q", got)
	}
}

func TestMappedErrorMethodNotFound(t *testing.T) {
	src := &cdp.Error{Method: "DOM.getAttributes", Code: -32601, Message: "not found"}
	err := MappedError(src, "lightpanda", "DOM.getAttributes")
	var ue *UnsupportedError
	if !errors.As(err, &ue) {
		t.Fatalf("want UnsupportedError, got %v", err)
	}
	if ue.Engine != "lightpanda" || ue.Method != "DOM.getAttributes" {
		t.Fatalf("ue = %+v", ue)
	}
	plain := errors.New("boom")
	if got := MappedError(plain, "lightpanda", "x"); got != plain {
		t.Fatalf("non-CDP errors must pass through unchanged, got %v", got)
	}
}

func TestLaunchRejectsUnknownEngine(t *testing.T) {
	_, _, err := Launch(t.Context(), cdp.Options{Engine: "webkit"})
	if !errors.Is(err, ErrUnknownEngine) {
		t.Fatalf("err = %v, want ErrUnknownEngine", err)
	}
}
