package safety

// WP-A audit: the acceptance predicate for supplying the proxy credential.
//
// Shipping predicate (all must hold):
//  1. a proxy token and a trusted loopback proxy address are configured;
//  2. authChallenge.source is exactly "Proxy" (case-sensitive);
//  3. authChallenge.scheme is "Basic" (case-insensitive);
//  4. authChallenge.origin is present and equals the configured proxy authority
//     (IP literal + port; loopback only). An empty origin is refused unless the
//     test-only DangerousAllowOriginlessAuth flag is set;
//  5. the challenged requestId, when the guard tracked it from
//     Fetch.requestPaused, did not fail the guard's own destination policy;
//  6. per-request answers <= maxProxyAuthTries and per-session answers
//     <= maxSessionAuthAnswers.
//
// Every rejection answers CancelAuth and records a violation that contains no
// credential.

import (
	"context"
	"strings"
	"testing"
	"time"
)

type authAuditCase struct {
	name       string
	challenge  map[string]any
	wantCancel bool
}

func newAuditGuard(t *testing.T, m *mockCDPConn, token string, allowOriginless bool) *FetchGuard {
	t.Helper()
	g, err := NewFetchGuard(m, FetchGuardConfig{
		SessionID:                    "S1",
		Mode:                         ModeReadOnly,
		TrustedProxyAddr:             "127.0.0.1:43210",
		ProxyAuthUser:                "nabd",
		ProxyAuthToken:               token,
		DangerousAllowOriginlessAuth: allowOriginless,
	})
	if err != nil {
		t.Fatalf("NewFetchGuard: %v", err)
	}
	if err := g.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(g.Close)
	waitCall(t, m, "Network.enable")
	return g
}

func TestFetchGuardChallengePredicateMatrix(t *testing.T) {
	cases := []authAuditCase{
		{"trusted proxy origin", map[string]any{"source": "Proxy", "origin": "127.0.0.1:43210", "scheme": "Basic"}, false},
		{"trusted proxy origin with scheme url", map[string]any{"source": "Proxy", "origin": "http://127.0.0.1:43210", "scheme": "basic"}, false},
		{"empty origin", map[string]any{"source": "Proxy", "origin": "", "scheme": "Basic"}, true},
		{"missing origin", map[string]any{"source": "Proxy", "scheme": "Basic"}, true},
		{"server source with empty origin", map[string]any{"source": "Server", "origin": "", "scheme": "Basic"}, true},
		{"server source with trusted origin", map[string]any{"source": "Server", "origin": "127.0.0.1:43210", "scheme": "Basic"}, true},
		{"lowercase source", map[string]any{"source": "proxy", "origin": "127.0.0.1:43210", "scheme": "Basic"}, true},
		{"unknown source", map[string]any{"source": "Gateway", "origin": "127.0.0.1:43210", "scheme": "Basic"}, true},
		{"missing source", map[string]any{"origin": "127.0.0.1:43210", "scheme": "Basic"}, true},
		{"other loopback port", map[string]any{"source": "Proxy", "origin": "127.0.0.1:43211", "scheme": "Basic"}, true},
		{"other loopback address", map[string]any{"source": "Proxy", "origin": "127.0.0.2:43210", "scheme": "Basic"}, true},
		{"hostname not ip literal", map[string]any{"source": "Proxy", "origin": "localhost:43210", "scheme": "Basic"}, true},
		{"non-loopback address", map[string]any{"source": "Proxy", "origin": "203.0.113.9:43210", "scheme": "Basic"}, true},
		{"digest scheme", map[string]any{"source": "Proxy", "origin": "127.0.0.1:43210", "scheme": "Digest"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := newMockCDPConn()
			newAuditGuard(t, m, "audit-secret-token", false)
			m.emit("S1", "Fetch.authRequired", map[string]any{
				"requestId":     "r-" + strings.ReplaceAll(c.name, " ", "-"),
				"authChallenge": c.challenge,
			})
			rc := waitCall(t, m, "Fetch.continueWithAuth")
			resp := rc.Params["authChallengeResponse"].(map[string]any)
			want := "ProvideCredentials"
			if c.wantCancel {
				want = "CancelAuth"
			}
			if resp["response"] != want {
				t.Fatalf("challenge %+v -> %+v, want %s", c.challenge, resp, want)
			}
			if c.wantCancel {
				if _, leaked := resp["password"]; leaked {
					t.Fatalf("credential leaked on rejected challenge %+v", c.challenge)
				}
			} else {
				if resp["password"] != "audit-secret-token" || resp["username"] != "nabd" {
					t.Fatalf("credential not supplied correctly: %+v", resp)
				}
			}
		})
	}
}

// The withdrawn behaviour is reachable only through the test-only flag, which
// proves the flag is the difference and that shipping code cannot leak.
func TestFetchGuardOriginlessAllowedOnlyWhenExplicitlyOptedIn(t *testing.T) {
	challenge := map[string]any{"source": "Proxy", "origin": "", "scheme": "Basic"}

	m := newMockCDPConn()
	newAuditGuard(t, m, "audit-secret-token", false)
	m.emit("S1", "Fetch.authRequired", map[string]any{"requestId": "shipping", "authChallenge": challenge})
	rc := waitCall(t, m, "Fetch.continueWithAuth")
	if resp := rc.Params["authChallengeResponse"].(map[string]any); resp["response"] != "CancelAuth" {
		t.Fatalf("shipping config answered an origin-less challenge: %+v", resp)
	}

	m2 := newMockCDPConn()
	newAuditGuard(t, m2, "audit-secret-token", true)
	m2.emit("S1", "Fetch.authRequired", map[string]any{"requestId": "optedin", "authChallenge": challenge})
	rc2 := waitCall(t, m2, "Fetch.continueWithAuth")
	if resp := rc2.Params["authChallengeResponse"].(map[string]any); resp["response"] != "ProvideCredentials" {
		t.Fatalf("test-only flag did not re-open the behaviour: %+v", resp)
	}
}

// A challenge for a request the guard itself blocked gets no credential.
func TestFetchGuardDeniedDestinationGetsNoCredential(t *testing.T) {
	m := newMockCDPConn()
	newAuditGuard(t, m, "audit-secret-token", false)

	m.emit("S1", "Fetch.requestPaused", map[string]any{
		"requestId":    "paused-denied",
		"resourceType": "Document",
		"request":      map[string]any{"url": "http://fixture.test/write", "method": "POST"},
	})
	// Read-only mode blocks the POST; the guard must fail that request.
	rc := waitCall(t, m, "Fetch.failRequest")
	if rc.Params["requestId"] != "paused-denied" {
		t.Fatalf("unexpected failRequest: %+v", rc.Params)
	}

	m.emit("S1", "Fetch.authRequired", map[string]any{
		"requestId": "paused-denied",
		"authChallenge": map[string]any{
			"source": "Proxy", "origin": "127.0.0.1:43210", "scheme": "Basic",
		},
	})
	arc := waitCall(t, m, "Fetch.continueWithAuth")
	resp := arc.Params["authChallengeResponse"].(map[string]any)
	if resp["response"] != "CancelAuth" {
		t.Fatalf("denied destination got credentials: %+v", resp)
	}
	if _, leaked := resp["password"]; leaked {
		t.Fatal("credential leaked for a denied destination")
	}
}

// An engine that invents a fresh requestId per challenge is bounded per session.
func TestFetchGuardSessionAuthCap(t *testing.T) {
	m := newMockCDPConn()
	newAuditGuard(t, m, "audit-secret-token", false)
	provided := 0
	for i := 0; i < maxSessionAuthAnswers+4; i++ {
		m.emit("S1", "Fetch.authRequired", map[string]any{
			"requestId": "fresh-" + string(rune('a'+i)),
			"authChallenge": map[string]any{
				"source": "Proxy", "origin": "127.0.0.1:43210", "scheme": "Basic",
			},
		})
		rc := waitCall(t, m, "Fetch.continueWithAuth")
		resp := rc.Params["authChallengeResponse"].(map[string]any)
		switch resp["response"] {
		case "ProvideCredentials":
			provided++
			if _, leaked := resp["password"]; !leaked {
				t.Fatal("ProvideCredentials without a password")
			}
		case "CancelAuth":
			if _, leaked := resp["password"]; leaked {
				t.Fatal("CancelAuth carried a password")
			}
		default:
			t.Fatalf("unexpected response %+v", resp)
		}
	}
	if provided != maxSessionAuthAnswers {
		t.Fatalf("credential answers = %d, want %d", provided, maxSessionAuthAnswers)
	}
}

// No diagnostic ever carries the credential.
func TestFetchGuardViolationsCarryNoCredential(t *testing.T) {
	const token = "audit-high-entropy-6f1c9b2e"
	var seen []Violation
	m := newMockCDPConn()
	g, err := NewFetchGuard(m, FetchGuardConfig{
		SessionID:        "S1",
		Mode:             ModeReadOnly,
		TrustedProxyAddr: "127.0.0.1:43210",
		ProxyAuthToken:   token,
		OnViolation:      func(v Violation) { seen = append(seen, v) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	waitCall(t, m, "Network.enable")

	challenges := []map[string]any{
		{"source": "Proxy", "origin": "", "scheme": "Basic"},
		{"source": "Server", "origin": "https://evil.example", "scheme": "Basic"},
		{"source": "Proxy", "origin": "203.0.113.9:43210", "scheme": "Basic"},
		{"source": "Proxy", "origin": "127.0.0.1:43210", "scheme": "Digest"},
	}
	for i, ch := range challenges {
		m.emit("S1", "Fetch.authRequired", map[string]any{
			"requestId":     "diag-" + string(rune('a'+i)),
			"authChallenge": ch,
		})
		waitCall(t, m, "Fetch.continueWithAuth")
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(seen) < len(challenges) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(seen) == 0 {
		t.Fatal("no violations recorded for rejected challenges")
	}
	for _, v := range seen {
		blob := v.Kind + v.Method + v.Origin + v.Reason
		if strings.Contains(blob, token) || strings.Contains(blob, "nabd:") {
			t.Fatalf("violation carries credential material: %+v", v)
		}
	}
}
