package cdp_test

// WP4 evidence: acknowledgement is not support. Each assertion below checks an
// OBSERVABLE effect, not just a successful CDP reply.

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/proxy"
)

func TestLightpandaCDPEffects(t *testing.T) {
	exe := requireLightpanda(t)

	var hits atomic.Int64
	px, err := proxy.New(proxy.Config{
		TestOriginHost: "fixture.test",
		TestOriginHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><title>fx</title><div id="a" class="k" data-x="1">hi</div>`))
		}),
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer px.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath: exe, ProxyAddr: px.Addr(), StartTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("LaunchLightpanda: %v", err)
	}
	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}
	if err := page.Navigate(ctx, "http://fixture.test/effects"); err != nil {
		t.Fatalf("navigate: %v", err)
	}

	// DOM.getAttributes: does the engine implement it, or acknowledge it?
	var attrs struct {
		Attributes []string `json:"attributes"`
	}
	err = b.Call(ctx, page.SessionID, "DOM.getAttributes", map[string]any{"nodeId": 1}, &attrs)
	var cerr *cdp.Error
	switch {
	case errors.As(err, &cerr) && cerr.Code == -32601:
		t.Logf("DOM.getAttributes: unsupported (-32601), ack=false")
	case err == nil && len(attrs.Attributes) == 0:
		t.Logf("DOM.getAttributes: EMPTY SUCCESS without effect (ack-only) — must not be treated as support")
	case err == nil:
		t.Logf("DOM.getAttributes: returned %d attributes", len(attrs.Attributes))
	default:
		t.Logf("DOM.getAttributes: error %v", err)
	}
	// The validated alternative must expose the same data.
	raw, evalErr := page.Eval(ctx, `(function(){var d=document.getElementById('a');return d?d.getAttribute('data-x'):null})()`)
	if evalErr != nil {
		t.Fatalf("attribute alternative failed: %v", evalErr)
	}
	t.Logf("attribute alternative (Runtime.evaluate) => %s", raw)
	if string(raw) != `"1"` {
		t.Fatalf("attribute value via evaluation = %s, want \"1\"", raw)
	}

	// Browser.close: unsupported, so shutdown must be process supervision.
	err = b.Call(ctx, page.SessionID, "Browser.close", nil, nil)
	switch {
	case errors.As(err, &cerr) && cerr.Code == -32601:
		t.Logf("Browser.close: unsupported (-32601); shutdown is supervised SIGTERM")
	case err == nil:
		t.Logf("Browser.close: acknowledged; effect verified by process exit below")
	default:
		t.Logf("Browser.close: error %v", err)
	}
	pid := b.Pid()
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-b.Exited():
		t.Logf("process %d exited after Close (effect observed)", pid)
	case <-time.After(5 * time.Second):
		t.Fatalf("engine process still alive after Close")
	}

	// Network.webSocketCreated: observation-only. Verify whether the event is
	// emitted at all; egress control must not depend on it.
	b2, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath: exe, ProxyAddr: px.Addr(), StartTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("relaunch: %v", err)
	}
	defer b2.Close()
	p2, err := b2.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}
	if err := b2.Call(ctx, p2.SessionID, "Network.enable", nil, nil); err != nil {
		t.Fatalf("Network.enable: %v", err)
	}
	wsCh, unsub := b2.Subscribe("Network.webSocketCreated")
	defer unsub()
	_ = p2.Navigate(ctx, "http://fixture.test/ws")
	select {
	case <-wsCh:
		t.Logf("Network.webSocketCreated emitted")
	case <-time.After(700 * time.Millisecond):
		t.Logf("Network.webSocketCreated NOT emitted (observation-only cannot be relied on)")
	}
}
