package cdp

// Real-process integration tests for the Lightpanda adapter. They are gated on
// NABD_LIGHTPANDA so `go test ./...` passes on a host with no browser installed.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func httpFileServer(dir string) http.Handler {
	return http.FileServer(http.Dir(dir))
}

func decodeBase64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	return b
}

func lightpandaBin(t *testing.T) string {
	t.Helper()
	exe := os.Getenv("NABD_LIGHTPANDA")
	if exe == "" {
		t.Skip("NABD_LIGHTPANDA not set: skipping real-process Lightpanda test")
	}
	if _, err := os.Stat(exe); err != nil {
		t.Skipf("NABD_LIGHTPANDA=%s unavailable: %v", exe, err)
	}
	return exe
}

func newLightpanda(t *testing.T) *Browser {
	t.Helper()
	exe := lightpandaBin(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	b, err := LaunchLightpanda(ctx, LightpandaOptions{
		ExecPath:     exe,
		ProbeNoProxy: true, // direct loopback fixture only; never a real session
		StartTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("LaunchLightpanda: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func TestLightpandaStartRoundTripStop(t *testing.T) {
	b := newLightpanda(t)
	if b.Pid() <= 0 {
		t.Fatal("engine pid must be recorded")
	}
	if !strings.HasPrefix(b.Endpoint(), "127.0.0.1:") {
		t.Fatalf("CDP endpoint must be loopback, got %q", b.Endpoint())
	}
	var ver struct {
		Product         string `json:"product"`
		ProtocolVersion string `json:"protocolVersion"`
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := b.Call(ctx, "", "Browser.getVersion", nil, &ver); err != nil {
		t.Fatalf("Browser.getVersion: %v", err)
	}
	if ver.Product == "" || ver.ProtocolVersion == "" {
		t.Fatalf("unexpected version payload: %+v", ver)
	}

	tmp := b.tmpDir
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-b.Exited():
	case <-time.After(5 * time.Second):
		t.Fatal("engine did not exit after Close")
	}
	if tmp != "" {
		if _, err := os.Stat(tmp); !os.IsNotExist(err) {
			t.Fatalf("per-instance temp dir survived Close: %s", tmp)
		}
	}
}

func TestLightpandaNavigateSnapshotScreenshot(t *testing.T) {
	b := newLightpanda(t)
	fixture := filepath.Join("..", "..", "testdata", "pages")
	srv := httptest.NewServer(httpFileServer(fixture))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}
	if err := page.Navigate(ctx, srv.URL+"/rtl-arabic.html"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}

	var hist struct {
		Entries []struct {
			URL   string `json:"url"`
			Title string `json:"title"`
		} `json:"entries"`
		CurrentIndex int `json:"currentIndex"`
	}
	if err := b.Call(ctx, page.SessionID, "Page.getNavigationHistory", nil, &hist); err != nil {
		t.Fatalf("Page.getNavigationHistory: %v", err)
	}
	if hist.CurrentIndex < 0 || hist.CurrentIndex >= len(hist.Entries) {
		t.Fatalf("history = %+v", hist)
	}
	if !strings.HasPrefix(hist.Entries[hist.CurrentIndex].URL, srv.URL) {
		t.Fatalf("navigated URL = %q, want %q", hist.Entries[hist.CurrentIndex].URL, srv.URL)
	}
	// Title fidelity is a known Lightpanda difference; record it, do not hide it.
	t.Logf("navigation title = %q", hist.Entries[hist.CurrentIndex].Title)

	_ = b.Call(ctx, page.SessionID, "Accessibility.enable", nil, nil)
	var ax struct {
		Nodes []struct {
			Role *struct {
				Value json.RawMessage `json:"value"`
			} `json:"role"`
			Name *struct {
				Value json.RawMessage `json:"value"`
			} `json:"name"`
			BackendDOMNodeID int64 `json:"backendDOMNodeId"`
		} `json:"nodes"`
	}
	if err := b.Call(ctx, page.SessionID, "Accessibility.getFullAXTree", nil, &ax); err != nil {
		t.Fatalf("Accessibility.getFullAXTree: %v", err)
	}
	if len(ax.Nodes) == 0 {
		t.Fatal("empty accessibility tree")
	}
	var arabic bool
	var withBackendID int
	for _, n := range ax.Nodes {
		if n.BackendDOMNodeID > 0 {
			withBackendID++
		}
		if n.Name != nil && bytes.Contains(n.Name.Value, []byte("الاسم")) {
			arabic = true
		}
	}
	if withBackendID == 0 {
		t.Fatal("no AX node carried backendDOMNodeId: refs could not be resolved")
	}
	if !arabic {
		t.Fatal("Arabic text missing from the accessibility tree")
	}

	var shot struct {
		Data string `json:"data"`
	}
	if err := b.Call(ctx, page.SessionID, "Page.captureScreenshot", map[string]any{"format": "png"}, &shot); err != nil {
		t.Fatalf("Page.captureScreenshot: %v", err)
	}
	img := decodeBase64(t, shot.Data)
	if !bytes.HasPrefix(img, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatalf("screenshot is not a PNG (first bytes %q)", img[:min(8, len(img))])
	}
}

// TestLightpandaRestartCycles proves repeated start/stop leaves nothing behind.
// N is 10 here; the 100-cycle run is scripts/lightpanda-cycles.sh (evidence).
func TestLightpandaRestartCycles(t *testing.T) {
	exe := lightpandaBin(t)
	const n = 10
	for i := 0; i < n; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		b, err := LaunchLightpanda(ctx, LightpandaOptions{ExecPath: exe, ProbeNoProxy: true, StartTimeout: 25 * time.Second})
		if err != nil {
			cancel()
			t.Fatalf("cycle %d: launch: %v", i, err)
		}
		var ver struct {
			Product string `json:"product"`
		}
		err = b.Call(ctx, "", "Browser.getVersion", nil, &ver)
		tmp := b.tmpDir
		pid := b.Pid()
		_ = b.Close()
		cancel()
		if err != nil {
			t.Fatalf("cycle %d: getVersion: %v", i, err)
		}
		if pidAlive(pid) {
			t.Fatalf("cycle %d: engine pid %d still alive after Close", i, pid)
		}
		if _, err := os.Stat(tmp); !os.IsNotExist(err) {
			t.Fatalf("cycle %d: temp dir survived: %s", i, tmp)
		}
	}
}
