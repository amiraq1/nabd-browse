package cdp_test

// WP-A evidence: a credential may only be bound to a request the guard itself
// tracked (Fetch.requestPaused). This test measures whether the pinned engine
// makes that possible: it enables Fetch itself (no FetchGuard), continues every
// paused request, answers the proxy challenge with the session token, and
// records the event order and request ids.
//
// Measured on Lightpanda 1.0.6: the challenge carries a DIFFERENT requestId
// than the paused request, so no id-based binding exists. The assertion below
// fails if that ever changes, which is the signal to re-open C1 under a
// requestId-tracking predicate. Until then the guard fails closed.

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/proxy"
)

type eventTrace struct {
	mu     sync.Mutex
	events []string // "paused:<id>", "auth:<id>", "nav:<id>"
}

func (t *eventTrace) add(s string) {
	t.mu.Lock()
	t.events = append(t.events, s)
	t.mu.Unlock()
}

func (t *eventTrace) all() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.events...)
}

func TestLightpandaChallengeIsNotBindableToAPausedRequest(t *testing.T) {
	exe := requireLightpanda(t)
	token := sessionToken(t)

	px, err := proxy.New(proxy.Config{
		AuthToken:      token,
		TestOriginHost: "fixture.test",
		TestOriginHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><title>fixture</title><h1>ok</h1>`))
		}),
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer px.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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

	trace := &eventTrace{}
	pausedCh, unsubPaused := b.Subscribe("Fetch.requestPaused")
	defer unsubPaused()
	authCh, unsubAuth := b.Subscribe("Fetch.authRequired")
	defer unsubAuth()

	done := make(chan struct{})
	defer close(done)

	go func() {
		for {
			select {
			case <-done:
				return
			case ev, ok := <-pausedCh:
				if !ok {
					return
				}
				var pw struct {
					RequestID string `json:"requestId"`
					Request   struct {
						URL string `json:"url"`
					} `json:"request"`
				}
				_ = json.Unmarshal(ev.Params, &pw)
				trace.add("paused:" + pw.RequestID)
				cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = b.Call(cctx, page.SessionID, "Fetch.continueRequest", map[string]any{
					"requestId": pw.RequestID,
				}, nil)
				ccancel()
			case ev, ok := <-authCh:
				if !ok {
					return
				}
				var ar struct {
					RequestID     string `json:"requestId"`
					AuthChallenge struct {
						Source string `json:"source"`
						Origin string `json:"origin"`
						Scheme string `json:"scheme"`
					} `json:"authChallenge"`
				}
				_ = json.Unmarshal(ev.Params, &ar)
				trace.add("auth:" + ar.RequestID)
				cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = b.Call(cctx, page.SessionID, "Fetch.continueWithAuth", map[string]any{
					"requestId": ar.RequestID,
					"authChallengeResponse": map[string]any{
						"response": "ProvideCredentials",
						"username": "nabd",
						"password": token,
					},
				}, nil)
				ccancel()
			}
		}
	}()

	if err := b.Call(ctx, page.SessionID, "Fetch.enable", map[string]any{
		"patterns":           []map[string]any{{"urlPattern": "*", "requestStage": "Request"}},
		"handleAuthRequests": true,
	}, nil); err != nil {
		t.Fatalf("Fetch.enable: %v", err)
	}
	if err := page.Navigate(ctx, "http://fixture.test/paused-order"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	if !waitFor(t, 8*time.Second, func() bool {
		for _, e := range trace.all() {
			if e == "auth:" || len(e) > 5 && e[:5] == "auth:" {
				return true
			}
		}
		return false
	}) {
		t.Fatalf("no Fetch.authRequired observed; events=%v", trace.all())
	}

	events := trace.all()
	t.Logf("event trace: %v", events)

	authIdx := -1
	authID := ""
	for i, e := range events {
		if len(e) > 5 && e[:5] == "auth:" {
			authIdx, authID = i, e[5:]
			break
		}
	}
	if authID == "" {
		t.Fatalf("no challenge requestId in %v", events)
	}
	tracked := false
	for i := 0; i < authIdx; i++ {
		if events[i] == "paused:"+authID {
			tracked = true
		}
	}
	if tracked {
		t.Fatalf("engine now binds the challenge to a paused requestId (%q): re-open C1 under the tracking predicate instead of failing closed", authID)
	}
	t.Logf("measured: challenge id %q has no matching paused request (paused ids differ) -> %d events", authID, len(events))
	t.Logf("event trace: %v", events)
}
