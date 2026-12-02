package cdp_test

// Evidence for migration gate S4: how the unmodified Lightpanda process
// behaves against Nabd's real authenticated SSRF proxy.
//
// The oracle is daemon-side, not engine-reported: internal/proxy only invokes
// TestOriginHandler AFTER a successful Proxy-Authorization check, so a handler
// hit proves the credential was accepted, and zero hits prove it was not.

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/proxy"
)

func TestLightpandaAgainstAuthenticatedProxy(t *testing.T) {
	exe := os.Getenv("NABD_LIGHTPANDA")
	if exe == "" {
		t.Skip("NABD_LIGHTPANDA not set")
	}
	var hits atomic.Int64
	var authRejections atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><title>fixture</title><h1>ok</h1>`))
	})
	px, err := proxy.New(proxy.Config{
		AuthToken:         "test-token-0123456789abcdef",
		TestOriginHost:    "fixture.test",
		TestOriginHandler: handler,
		OnDecision: func(d proxy.Decision) {
			if !d.Allowed && d.Reason == "proxy_auth_required" {
				authRejections.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer px.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath:     exe,
		ProxyAddr:    px.Addr(),
		StartTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("LaunchLightpanda: %v", err)
	}
	defer b.Close()

	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}
	navErr := page.Navigate(ctx, "http://fixture.test/page")
	t.Logf("Page.navigate through authenticated proxy, no credential: err=%v", navErr)

	// Let any in-flight request settle before reading the oracle.
	time.Sleep(300 * time.Millisecond)
	got := hits.Load()
	rejections := authRejections.Load()
	t.Logf("origin handler hits = %d (runs only after successful proxy auth); proxy auth rejections = %d", got, rejections)
	if got != 0 {
		t.Fatalf("origin was reached %d times without proxy credentials: auth is not enforced", got)
	}
	if rejections == 0 {
		t.Fatal("proxy recorded no auth rejection: the agent could not detect this blocked navigation")
	}

	// Second finding, recorded rather than asserted as desired behavior: does
	// the engine report the proxy failure at all? Read the document instead of
	// trusting Page.navigate's return value.
	raw, evalErr := page.Eval(ctx, `({title: document.title, text: (document.body ? document.body.innerText : "").slice(0,120)})`)
	if evalErr != nil {
		t.Logf("Runtime.evaluate after blocked navigation: %v", evalErr)
		return
	}
	var doc struct {
		Title string `json:"title"`
		Text  string `json:"text"`
	}
	_ = json.Unmarshal(raw, &doc)
	t.Logf("document after blocked navigation: title=%q text=%q", doc.Title, doc.Text)
	if navErr == nil && doc.Title == "fixture" {
		t.Fatal("page content came from the guarded origin despite no credential")
	}
}
