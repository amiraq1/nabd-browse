package safety

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
)

type recordedCall struct {
	SessionID string
	Method    string
	Params    map[string]any
}

type mockCDPConn struct {
	mu      sync.Mutex
	calls   []recordedCall
	subs    map[string]chan cdp.Event
	failOn  map[string]error
	notifyC chan recordedCall
}

func newMockCDPConn() *mockCDPConn {
	return &mockCDPConn{
		subs:    map[string]chan cdp.Event{},
		failOn:  map[string]error{},
		notifyC: make(chan recordedCall, 32),
	}
}

func (m *mockCDPConn) Call(_ context.Context, sessionID, method string, params, _ any) error {
	m.mu.Lock()
	if err, ok := m.failOn[method]; ok {
		m.mu.Unlock()
		return err
	}
	var pmap map[string]any
	if params != nil {
		b, _ := json.Marshal(params)
		_ = json.Unmarshal(b, &pmap)
	}
	rc := recordedCall{SessionID: sessionID, Method: method, Params: pmap}
	m.calls = append(m.calls, rc)
	m.mu.Unlock()
	select {
	case m.notifyC <- rc:
	default:
	}
	return nil
}

func (m *mockCDPConn) Subscribe(method string) (<-chan cdp.Event, func()) {
	m.mu.Lock()
	ch := make(chan cdp.Event, 32)
	m.subs[method] = ch
	m.mu.Unlock()
	return ch, func() {
		m.mu.Lock()
		if cur, ok := m.subs[method]; ok && cur == ch {
			delete(m.subs, method)
			close(ch)
		}
		m.mu.Unlock()
	}
}

func (m *mockCDPConn) emit(sessionID, method string, payload any) {
	b, _ := json.Marshal(payload)
	m.mu.Lock()
	ch := m.subs[method]
	m.mu.Unlock()
	if ch != nil {
		ch <- cdp.Event{Method: method, Params: b, SessionID: sessionID}
	}
}

func waitCall(t *testing.T, m *mockCDPConn, method string) recordedCall {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case rc := <-m.notifyC:
			if rc.Method == method {
				return rc
			}
		case <-deadline:
			t.Fatalf("timed out waiting for CDP call %s", method)
			return recordedCall{}
		}
	}
}

func TestFetchGuardEnforcesSchemesMethodsAndCrossOrigin(t *testing.T) {
	m := newMockCDPConn()
	var vMu sync.Mutex
	var violations []Violation

	g, err := NewFetchGuard(m, FetchGuardConfig{
		SessionID:                    "S1",
		Mode:                         ModeInteractiveApproval,
		PageOrigin:                   "https://app.example",
		BlockUnauthorizedCrossOrigin: true,
		OnViolation: func(v Violation) {
			vMu.Lock()
			violations = append(violations, v)
			vMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	// Verify Fetch.enable was called with handleAuthRequests=true.
	en := waitCall(t, m, "Fetch.enable")
	if en.Params["handleAuthRequests"] != true {
		t.Fatalf("Fetch.enable params = %+v, want handleAuthRequests=true", en.Params)
	}
	waitCall(t, m, "Network.enable")

	// 1. Blocked cases -> Fetch.failRequest(BlockedByClient).
	blocked := []struct {
		id     string
		redir  string
		method string
		url    string
	}{
		{"r_post", "", "POST", "https://app.example/submit"},
		{"r_put", "", "PUT", "https://app.example/item"},
		{"r_file", "", "GET", "file:///etc/passwd"},
		{"r_data", "", "GET", "data:text/html,<script>1</script>"},
		{"r_blob", "", "GET", "blob:https://app.example/123"},
		{"r_chrome", "", "GET", "chrome://settings"},
		{"r_xorigin", "", "GET", "https://evil.example/leak"},
	}
	for _, tc := range blocked {
		m.emit("S1", "Fetch.requestPaused", map[string]any{
			"requestId":           tc.id,
			"redirectedRequestId": tc.redir,
			"resourceType":        "XHR",
			"request":             map[string]any{"url": tc.url, "method": tc.method},
		})
		rc := waitCall(t, m, "Fetch.failRequest")
		if rc.Params["requestId"] != tc.id || rc.Params["errorReason"] != "BlockedByClient" {
			t.Fatalf("%s: unexpected failRequest %+v", tc.id, rc.Params)
		}
	}

	// 2. Allowed same-origin GET -> Fetch.continueRequest.
	m.emit("S1", "Fetch.requestPaused", map[string]any{
		"requestId":    "r_ok_get",
		"resourceType": "Document",
		"request":      map[string]any{"url": "https://app.example/home", "method": "GET"},
	})
	rc := waitCall(t, m, "Fetch.continueRequest")
	if rc.Params["requestId"] != "r_ok_get" {
		t.Fatalf("unexpected continueRequest %+v", rc.Params)
	}

	// 3. Cross-origin redirect from allowed request -> Fetch.failRequest.
	m.emit("S1", "Fetch.requestPaused", map[string]any{
		"requestId":           "r_redir_x",
		"redirectedRequestId": "r_ok_get",
		"resourceType":        "Document",
		"request":             map[string]any{"url": "https://other.example/landing", "method": "GET"},
	})
	rc = waitCall(t, m, "Fetch.failRequest")
	if rc.Params["requestId"] != "r_redir_x" {
		t.Fatalf("cross-origin redirect not blocked: %+v", rc.Params)
	}

	// 4. WebSocket creation observation records violation on cross-origin/bad scheme.
	m.emit("S1", "Network.webSocketCreated", map[string]any{"url": "wss://evil.example/ws"})
	var wsViol *Violation
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && wsViol == nil {
		vMu.Lock()
		for i := range violations {
			if violations[i].Kind == "websocket_observed" {
				v := violations[i]
				wsViol = &v
				break
			}
		}
		vMu.Unlock()
		if wsViol == nil {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if wsViol == nil || wsViol.Reason != "cross_origin_websocket" {
		t.Fatalf("expected websocket violation, got %+v", wsViol)
	}
}

func TestFetchGuardAuthRequiredTrustedProxyOnly(t *testing.T) {
	m := newMockCDPConn()
	g, err := NewFetchGuard(m, FetchGuardConfig{
		SessionID:        "S1",
		Mode:             ModeInteractiveApproval,
		TrustedProxyAddr: "127.0.0.1:43210",
		ProxyAuthUser:    "nabd",
		ProxyAuthToken:   "secret-proxy-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	waitCall(t, m, "Network.enable")

	// Trusted local proxy challenge -> ProvideCredentials.
	m.emit("S1", "Fetch.authRequired", map[string]any{
		"requestId": "auth_ok",
		"authChallenge": map[string]any{
			"source": "Proxy",
			"origin": "127.0.0.1:43210",
			"scheme": "Basic",
			"realm":  "nabd-browse",
		},
	})
	rc := waitCall(t, m, "Fetch.continueWithAuth")
	resp := rc.Params["authChallengeResponse"].(map[string]any)
	if resp["response"] != "ProvideCredentials" || resp["password"] != "secret-proxy-token" {
		t.Fatalf("trusted proxy auth response = %+v", resp)
	}

	// Engines that omit authChallenge.origin (measured on Lightpanda 1.0.6: it
	// sends source=Proxy, scheme=basic, origin="") still receive the credential:
	// the engine has exactly one proxy, it is loopback-validated, and the proxy
	// strips Proxy-Authorization before forwarding. The binding that remains is
	// source=Proxy + scheme=Basic + a configured trusted proxy.
	m.emit("S1", "Fetch.authRequired", map[string]any{
		"requestId": "auth_no_origin",
		"authChallenge": map[string]any{
			"source": "Proxy",
			"origin": "",
			"scheme": "basic",
		},
	})
	rc2 := waitCall(t, m, "Fetch.continueWithAuth")
	resp2 := rc2.Params["authChallengeResponse"].(map[string]any)
	if resp2["response"] != "ProvideCredentials" || resp2["password"] != "secret-proxy-token" {
		t.Fatalf("origin-less proxy challenge response = %+v, want ProvideCredentials", resp2)
	}

	// Untrusted challenges MUST be cancelled and never receive ProxyAuthToken.
	untrusted := []map[string]any{
		{"source": "Server", "origin": "https://example.com", "scheme": "Basic"},
		{"source": "Server", "origin": "127.0.0.1:43210", "scheme": "Basic"},
		{"source": "Server", "origin": "", "scheme": "Basic"},
		{"source": "Proxy", "origin": "127.0.0.1:9999", "scheme": "Basic"},
		{"source": "Proxy", "origin": "evil.example:43210", "scheme": "Basic"},
		{"source": "Proxy", "origin": "localhost:43210", "scheme": "Basic"},
		{"source": "Proxy", "origin": "127.0.0.1:43210", "scheme": "Digest"},
	}
	for i, ch := range untrusted {
		m.emit("S1", "Fetch.authRequired", map[string]any{
			"requestId":     "bad_" + string(rune('a'+i)),
			"authChallenge": ch,
		})
		rc := waitCall(t, m, "Fetch.continueWithAuth")
		resp := rc.Params["authChallengeResponse"].(map[string]any)
		if resp["response"] != "CancelAuth" {
			t.Fatalf("untrusted challenge %+v got %+v, want CancelAuth", ch, resp)
		}
		if _, leaked := resp["password"]; leaked {
			t.Fatalf("token leaked on untrusted challenge %+v", ch)
		}
	}
}

func TestFetchGuardErrorPathsAndReadOnlyMutationWindow(t *testing.T) {
	m := newMockCDPConn()
	m.failOn["Fetch.enable"] = errors.New("cdp fetch failed")
	g, err := NewFetchGuard(m, FetchGuardConfig{Mode: ModeReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Start(context.Background()); err == nil {
		t.Fatal("expected Start to fail when Fetch.enable fails")
	}

	// Even if AllowNonGetWithinWindow is supplied, read-only mode still blocks POST.
	m2 := newMockCDPConn()
	g2, err := NewFetchGuard(m2, FetchGuardConfig{
		Mode:                    ModeReadOnly,
		AllowNonGetWithinWindow: func(PausedRequest) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer g2.Close()
	waitCall(t, m2, "Network.enable")

	m2.emit("", "Fetch.requestPaused", map[string]any{
		"requestId": "ro_post",
		"request":   map[string]any{"url": "https://example.com/submit", "method": "POST"},
	})
	rc := waitCall(t, m2, "Fetch.failRequest")
	if rc.Params["requestId"] != "ro_post" {
		t.Fatalf("read-only mode must ignore AllowNonGetWithinWindow, got %+v", rc.Params)
	}
}

func TestFetchGuardWithRealCDPConn(t *testing.T) {
	cSide, peerSide := net.Pipe()
	defer peerSide.Close()
	conn := cdp.NewConn(cSide, cSide, cdp.ConnOptions{DefaultTimeout: 2 * time.Second})
	defer conn.Close()

	// Simulated Chrome pipe endpoint speaking NUL-delimited JSON.
	go func() {
		br := bufio.NewReader(peerSide)
		readMsg := func() map[string]any {
			frame, err := br.ReadBytes(0)
			if err != nil {
				return nil
			}
			var m map[string]any
			_ = json.Unmarshal(frame[:len(frame)-1], &m)
			return m
		}
		sendMsg := func(v any) {
			b, _ := json.Marshal(v)
			_, _ = peerSide.Write(append(b, 0))
		}
		for i := 0; i < 2; i++ {
			req := readMsg()
			if req == nil {
				return
			}
			sendMsg(map[string]any{"id": req["id"], "result": map[string]any{}})
		}
		// Emit a paused POST event over the real cdp.Conn.
		sendMsg(map[string]any{
			"method":    "Fetch.requestPaused",
			"sessionId": "S_WIRE",
			"params": map[string]any{
				"requestId": "req_wire_1",
				"request":   map[string]any{"url": "https://example.com/submit", "method": "POST"},
			},
		})
		failCmd := readMsg()
		if failCmd == nil || failCmd["method"] != "Fetch.failRequest" {
			t.Errorf("expected Fetch.failRequest, got %+v", failCmd)
			return
		}
		sendMsg(map[string]any{"id": failCmd["id"], "result": map[string]any{}})
	}()

	var mu sync.Mutex
	var got []Violation
	g, err := NewFetchGuard(conn, FetchGuardConfig{
		SessionID: "S_WIRE",
		Mode:      ModeInteractiveApproval,
		OnViolation: func(v Violation) {
			mu.Lock()
			got = append(got, v)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer g.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].Reason != "unauthorized_method_POST" {
		t.Fatalf("violations = %+v", got)
	}
}

func TestF05AndF12FetchGuardOpenCtxDecoupleAndRingEviction(t *testing.T) {
	m := newMockCDPConn()
	var vMu sync.Mutex
	var violations []Violation
	g, err := NewFetchGuard(m, FetchGuardConfig{
		SessionID:  "S_F05",
		Mode:       ModeInteractiveApproval,
		PageOrigin: "https://app.example",
		OnViolation: func(v Violation) {
			vMu.Lock()
			violations = append(violations, v)
			vMu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	openCtx, cancelOpen := context.WithCancel(context.Background())
	if err := g.Start(openCtx); err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	waitCall(t, m, "Fetch.enable")
	waitCall(t, m, "Network.enable")

	// Cancel Open(ctx) immediately after initialization: FetchGuard loop MUST keep running (F-05).
	cancelOpen()

	m.emit("S_F05", "Fetch.requestPaused", map[string]any{
		"requestId":    "req_post_after_open_cancel",
		"resourceType": "XHR",
		"request":      map[string]any{"url": "https://app.example/api", "method": "POST"},
	})
	rc := waitCall(t, m, "Fetch.failRequest")
	if rc.Params["requestId"] != "req_post_after_open_cancel" {
		t.Fatalf("expected Fetch.failRequest after openCtx cancel, got %+v", rc.Params)
	}

	// Fill prevURL beyond maxPrevURLs (4096) and verify recent entries stay tracked
	// for cross-origin redirect detection rather than wiping the whole map (F-12).
	for i := 0; i < maxPrevURLs+5; i++ {
		id := fmt.Sprintf("r_%d", i)
		m.emit("S_F05", "Fetch.requestPaused", map[string]any{
			"requestId":    id,
			"resourceType": "Document",
			"request":      map[string]any{"url": "https://app.example/page", "method": "GET"},
		})
		_ = waitCall(t, m, "Fetch.continueRequest")
	}
	recentID := fmt.Sprintf("r_%d", maxPrevURLs+4)
	m.emit("S_F05", "Fetch.requestPaused", map[string]any{
		"requestId":           "r_redir_recent",
		"redirectedRequestId": recentID,
		"resourceType":        "Document",
		"request":             map[string]any{"url": "https://other.example/trap", "method": "GET"},
	})
	rc = waitCall(t, m, "Fetch.failRequest")
	if rc.Params["requestId"] != "r_redir_recent" {
		t.Fatalf("recent entry was prematurely evicted before redirect check: %+v", rc.Params)
	}

	// Verify Close cancels the internal loop cleanly.
	g.Close()
}

// An origin-less proxy challenge is accepted only when a trusted loopback proxy
// and a token are configured; without either it must be cancelled.
func TestFetchGuardOriginlessChallengeRequiresTrustedProxy(t *testing.T) {
	m := newMockCDPConn()
	g, err := NewFetchGuard(m, FetchGuardConfig{SessionID: "S1", Mode: ModeReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	waitCall(t, m, "Network.enable")

	m.emit("S1", "Fetch.authRequired", map[string]any{
		"requestId":     "no_proxy",
		"authChallenge": map[string]any{"source": "Proxy", "origin": "", "scheme": "Basic"},
	})
	rc := waitCall(t, m, "Fetch.continueWithAuth")
	resp := rc.Params["authChallengeResponse"].(map[string]any)
	if resp["response"] != "CancelAuth" {
		t.Fatalf("origin-less challenge without trusted proxy = %+v, want CancelAuth", resp)
	}
	if _, leaked := resp["password"]; leaked {
		t.Fatal("token leaked without a trusted proxy")
	}
}

// Repeated challenges for one request are bounded, then cancelled (fail closed).
func TestFetchGuardAuthRetryBounded(t *testing.T) {
	m := newMockCDPConn()
	g, err := NewFetchGuard(m, FetchGuardConfig{
		SessionID:        "S1",
		Mode:             ModeReadOnly,
		TrustedProxyAddr: "127.0.0.1:43210",
		ProxyAuthToken:   "tok",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := g.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	waitCall(t, m, "Network.enable")

	for i := 0; i < maxProxyAuthTries; i++ {
		m.emit("S1", "Fetch.authRequired", map[string]any{
			"requestId":     "loop",
			"authChallenge": map[string]any{"source": "Proxy", "origin": "", "scheme": "Basic"},
		})
		rc := waitCall(t, m, "Fetch.continueWithAuth")
		resp := rc.Params["authChallengeResponse"].(map[string]any)
		if resp["response"] != "ProvideCredentials" {
			t.Fatalf("attempt %d response = %+v, want ProvideCredentials", i, resp)
		}
	}
	m.emit("S1", "Fetch.authRequired", map[string]any{
		"requestId":     "loop",
		"authChallenge": map[string]any{"source": "Proxy", "origin": "", "scheme": "Basic"},
	})
	rc := waitCall(t, m, "Fetch.continueWithAuth")
	resp := rc.Params["authChallengeResponse"].(map[string]any)
	if resp["response"] != "CancelAuth" {
		t.Fatalf("retry beyond cap response = %+v, want CancelAuth", resp)
	}
}
