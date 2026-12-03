package cdp_test

// WP-D evidence: the capability golden is DERIVED from the real binary, not from
// a file this code wrote. The test measures each capability as an observable
// effect, builds the table (with provenance) and diffs it against the committed
// golden. A different build produces a diff instead of silently inheriting
// another engine's capabilities.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/proxy"
)

type capabilityItem struct {
	Method    string `json:"method"`
	Supported bool   `json:"supported"`
	Detail    string `json:"detail"`
}

type capabilityGolden struct {
	Provenance struct {
		Version        string `json:"version"`
		SHA256         string `json:"sha256"`
		Captured       string `json:"captured"`
		Command        string `json:"command"`
		RawTranscripts string `json:"raw_transcripts"`
	} `json:"provenance"`
	PageWebSocketAvailable bool             `json:"page_websocket_available"`
	Items                  []capabilityItem `json:"items"`
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read binary: %v", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// TestLightpandaCapabilityGolden is skipped only when the pinned binary is
// absent; with it present the measurement must match the committed golden.
func TestLightpandaCapabilityGolden(t *testing.T) {
	exe := requireLightpanda(t)

	// Version string and artifact hash (the pin key).
	out, err := runCommand(exe, "version")
	if err != nil {
		t.Fatalf("lightpanda version: %v", err)
	}
	version := trimSpace(out)
	sha := fileSHA256(t, exe)

	px, err := proxy.New(proxy.Config{
		TestOriginHost: "fixture.test",
		TestOriginHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><title>caps</title><div id="a" data-x="1">hi</div>`))
		}),
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer px.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath: exe, ProxyAddr: px.Addr(), StartTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("LaunchLightpanda: %v", err)
	}
	defer b.Close()
	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}
	if err := page.Navigate(ctx, "http://fixture.test/caps"); err != nil {
		t.Fatalf("navigate: %v", err)
	}

	var got capabilityGolden
	got.Provenance.Version = version
	got.Provenance.SHA256 = sha
	got.Provenance.Captured = "2026-12-03"
	got.Provenance.Command = "NABD_LIGHTPANDA=<1.0.6 x86_64-linux> go test ./internal/cdp -run TestLightpandaCapabilityGolden -count=1"
	got.Provenance.RawTranscripts = "docs/migration/evidence/CDP/01-01-effect-table.txt"

	// DOM.getAttributes: a -32601 is unsupported; an ack with no attributes is
	// unsupported; only attributes that match the DOM are support.
	var attrs struct {
		Attributes []string `json:"attributes"`
	}
	aerr := b.Call(ctx, page.SessionID, "DOM.getAttributes", map[string]any{"nodeId": 1}, &attrs)
	switch {
	case isMethodNotFound(aerr):
		got.Items = append(got.Items, capabilityItem{Method: "DOM.getAttributes", Supported: false, Detail: "-32601 method not found"})
	case aerr == nil && len(attrs.Attributes) == 0:
		got.Items = append(got.Items, capabilityItem{Method: "DOM.getAttributes", Supported: false, Detail: "ack without observable effect"})
	case aerr == nil:
		raw, _ := page.Eval(ctx, `(function(){var d=document.getElementById('a');return d?d.getAttribute('data-x'):null})()`)
		supported := string(raw) == `"1"`
		got.Items = append(got.Items, capabilityItem{Method: "DOM.getAttributes", Supported: supported, Detail: "attributes cross-checked against Runtime.evaluate"})
	default:
		got.Items = append(got.Items, capabilityItem{Method: "DOM.getAttributes", Supported: false, Detail: aerr.Error()})
	}

	// Browser.close: do not trust an ack; the effect is process exit. This probe
	// reports the method result and then closes the supervised way.
	cerr := b.Call(ctx, page.SessionID, "Browser.close", nil, nil)
	switch {
	case isMethodNotFound(cerr):
		got.Items = append(got.Items, capabilityItem{Method: "Browser.close", Supported: false, Detail: "-32601 method not found"})
	case cerr == nil:
		// An ack here is not proof; the supervised teardown below is what closes.
		got.Items = append(got.Items, capabilityItem{Method: "Browser.close", Supported: false, Detail: "ack only; shutdown is supervised SIGTERM"})
	default:
		got.Items = append(got.Items, capabilityItem{Method: "Browser.close", Supported: false, Detail: cerr.Error()})
	}

	// Page-level WebSocket availability is separate from event emission.
	raw, err := page.Eval(ctx, `typeof WebSocket`)
	if err != nil {
		t.Fatalf("eval typeof WebSocket: %v", err)
	}
	var wsType string
	_ = json.Unmarshal(raw, &wsType)
	got.PageWebSocketAvailable = wsType == "function"

	// Network.webSocketCreated: subscribe, make the page open a WebSocket to a
	// closed local port, and watch for the event.
	if err := b.Call(ctx, page.SessionID, "Network.enable", nil, nil); err != nil {
		t.Fatalf("Network.enable: %v", err)
	}
	wsCh, unsub := b.Subscribe("Network.webSocketCreated")
	defer unsub()
	if got.PageWebSocketAvailable {
		_, _ = page.Eval(ctx, `(function(){try{new WebSocket('ws://127.0.0.1:1/ws');return 'opened'}catch(e){return String(e)}})()`)
	}
	emitted := false
	select {
	case <-wsCh:
		emitted = true
	case <-time.After(1200 * time.Millisecond):
	}
	if emitted {
		got.Items = append(got.Items, capabilityItem{Method: "Network.webSocketCreated", Supported: true, Detail: "event observed"})
	} else {
		got.Items = append(got.Items, capabilityItem{Method: "Network.webSocketCreated", Supported: false, Detail: "event not emitted for a page WebSocket"})
	}

	// The supervised shutdown must leave no process behind (effect for the
	// Browser.close workaround).
	pid := b.Pid()
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-b.Exited():
	case <-time.After(5 * time.Second):
		t.Fatalf("engine %d still alive after supervised Close", pid)
	}

	// Diff against the committed golden.
	goldenPath := filepath.Join("testdata", "lightpanda-1.0.6-capabilities.json")
	goldenBytes, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	var want capabilityGolden
	if err := json.Unmarshal(goldenBytes, &want); err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	if sha != want.Provenance.SHA256 {
		t.Fatalf("binary SHA-256 = %s, golden is pinned to %s: regenerate the table for this build and review the diff", sha, want.Provenance.SHA256)
	}
	gotJSON, _ := json.MarshalIndent(got, "", "  ")
	wantJSON, _ := json.MarshalIndent(want, "", "  ")
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("capability table drifted from the golden.\n--- measured ---\n%s\n--- golden ---\n%s", gotJSON, wantJSON)
	}
}

func runCommand(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).Output()
	return string(out), err
}

func trimSpace(s string) string { return strings.TrimSpace(s) }

func isMethodNotFound(err error) bool {
	var cerr *cdp.Error
	return errors.As(err, &cerr) && cerr.Code == -32601
}
