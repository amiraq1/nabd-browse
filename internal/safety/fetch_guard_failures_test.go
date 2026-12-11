package safety

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// faultConn fails selected CDP calls. A failed call is not recorded by the
// embedded mock, so recorded calls are exactly the ones that succeeded.
type faultConn struct {
	*mockCDPConn
	fail func(method string, params any) error
}

func (f *faultConn) Call(ctx context.Context, sessionID, method string, params, result any) error {
	if err := f.fail(method, params); err != nil {
		return err
	}
	return f.mockCDPConn.Call(ctx, sessionID, method, params, result)
}

type violationSink struct {
	mu sync.Mutex
	vs []Violation
}

func (s *violationSink) add(v Violation) {
	s.mu.Lock()
	s.vs = append(s.vs, v)
	s.mu.Unlock()
}

func (s *violationSink) snapshot() []Violation {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Violation(nil), s.vs...)
}

// waitViolations waits until at least n violations arrived and returns them.
func (s *violationSink) waitViolations(t *testing.T, n int) []Violation {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if got := s.snapshot(); len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d violations, have %+v", n, s.snapshot())
	return nil
}

func startFaultGuard(t *testing.T, fc *faultConn, cfg FetchGuardConfig) *violationSink {
	t.Helper()
	sink := &violationSink{}
	cfg.SessionID = "S_FAULT"
	if cfg.Mode == "" {
		cfg.Mode = ModeInteractiveApproval
	}
	cfg.OnViolation = sink.add
	g, err := NewFetchGuard(fc, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	return sink
}

func pausedEvent(id, url, method string) map[string]any {
	return map[string]any{
		"requestId": id,
		"request":   map[string]any{"url": url, "method": method},
	}
}

func authEvent(id string) map[string]any {
	return map[string]any{
		"requestId": id,
		"authChallenge": map[string]any{
			"source": "Proxy", "origin": "http://127.0.0.1:8080", "scheme": "Basic", "realm": "nabd",
		},
	}
}

func authResponse(params any) string {
	m, _ := params.(map[string]any)
	r, _ := m["authChallengeResponse"].(map[string]any)
	s, _ := r["response"].(string)
	return s
}

var errCDP = errors.New("cdp: connection closed")

func TestFetchGuardCallFailures(t *testing.T) {
	failMethods := func(methods ...string) func(string, any) error {
		return func(method string, _ any) error {
			for _, m := range methods {
				if m == method {
					return errCDP
				}
			}
			return nil
		}
	}
	tests := []struct {
		name       string
		fail       func(string, any) error
		url        string
		method     string
		wantReason []string // violation reasons in order (all Kind fetch_call_failed except noted)
		wantKinds  []string
		wantFailed bool // expect a successful Fetch.failRequest afterwards
	}{
		{
			name:       "continueRequest fails, request is cancelled",
			fail:       failMethods("Fetch.continueRequest"),
			url:        "https://example.com/a",
			method:     "GET",
			wantKinds:  []string{ViolationFetchCallFailed},
			wantReason: []string{ReasonContinueRequestFailed},
			wantFailed: true,
		},
		{
			name:       "continueRequest and failRequest both fail",
			fail:       failMethods("Fetch.continueRequest", "Fetch.failRequest"),
			url:        "https://example.com/a",
			method:     "GET",
			wantKinds:  []string{ViolationFetchCallFailed, ViolationFetchCallFailed},
			wantReason: []string{ReasonContinueRequestFailed, ReasonFailRequestFailed},
		},
		{
			name:       "failRequest fails for a blocked request",
			fail:       failMethods("Fetch.failRequest"),
			url:        "https://example.com/submit",
			method:     "POST",
			wantKinds:  []string{"fetch_blocked", ViolationFetchCallFailed},
			wantReason: []string{"unauthorized_method_POST", ReasonFailRequestFailed},
		},
		{
			name:       "blocked request is cancelled normally",
			fail:       func(string, any) error { return nil },
			url:        "https://example.com/submit",
			method:     "POST",
			wantKinds:  []string{"fetch_blocked"},
			wantReason: []string{"unauthorized_method_POST"},
			wantFailed: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockCDPConn()
			fc := &faultConn{mockCDPConn: m, fail: tc.fail}
			sink := startFaultGuard(t, fc, FetchGuardConfig{})
			waitCall(t, m, "Network.enable")
			m.emit("S_FAULT", "Fetch.requestPaused", pausedEvent("R1", tc.url, tc.method))

			got := sink.waitViolations(t, len(tc.wantKinds))
			if len(got) != len(tc.wantKinds) {
				t.Fatalf("violations = %+v, want kinds %v", got, tc.wantKinds)
			}
			for i, v := range got {
				if v.Kind != tc.wantKinds[i] || v.Reason != tc.wantReason[i] {
					t.Fatalf("violation[%d] = %s/%s, want %s/%s", i, v.Kind, v.Reason, tc.wantKinds[i], tc.wantReason[i])
				}
			}
			if tc.wantFailed {
				rc := waitCall(t, m, "Fetch.failRequest")
				if rc.Params["requestId"] != "R1" || rc.Params["errorReason"] != "BlockedByClient" {
					t.Fatalf("failRequest params = %+v", rc.Params)
				}
			}
		})
	}
}

func TestFetchGuardNoViolationWhenCallsSucceed(t *testing.T) {
	m := newMockCDPConn()
	fc := &faultConn{mockCDPConn: m, fail: func(string, any) error { return nil }}
	sink := startFaultGuard(t, fc, FetchGuardConfig{})
	waitCall(t, m, "Network.enable")
	m.emit("S_FAULT", "Fetch.requestPaused", pausedEvent("R2", "https://example.com/ok", "GET"))
	waitCall(t, m, "Fetch.continueRequest")
	if got := sink.snapshot(); len(got) != 0 {
		t.Fatalf("unexpected violations: %+v", got)
	}
}

func TestFetchGuardAuthCallFailures(t *testing.T) {
	cfg := FetchGuardConfig{TrustedProxyAddr: "127.0.0.1:8080", ProxyAuthToken: "tok"}
	tests := []struct {
		name        string
		failRespond map[string]bool // auth responses whose call fails
		wantReasons []string
		wantCancel  bool // a CancelAuth call must have succeeded
	}{
		{
			name:        "ProvideCredentials fails, auth is cancelled",
			failRespond: map[string]bool{"ProvideCredentials": true},
			wantReasons: []string{ReasonContinueAuthFailed},
			wantCancel:  true,
		},
		{
			name:        "ProvideCredentials and CancelAuth both fail",
			failRespond: map[string]bool{"ProvideCredentials": true, "CancelAuth": true},
			wantReasons: []string{ReasonContinueAuthFailed, ReasonCancelAuthFailed},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockCDPConn()
			fc := &faultConn{mockCDPConn: m, fail: func(method string, params any) error {
				if method == "Fetch.continueWithAuth" && tc.failRespond[authResponse(params)] {
					return errCDP
				}
				return nil
			}}
			sink := startFaultGuard(t, fc, cfg)
			waitCall(t, m, "Network.enable")
			m.emit("S_FAULT", "Fetch.authRequired", authEvent("A1"))

			got := sink.waitViolations(t, len(tc.wantReasons))
			for i, v := range got {
				if v.Kind != ViolationFetchCallFailed || v.Reason != tc.wantReasons[i] {
					t.Fatalf("violation[%d] = %s/%s, want %s/%s", i, v.Kind, v.Reason, ViolationFetchCallFailed, tc.wantReasons[i])
				}
			}
			if tc.wantCancel {
				rc := waitCall(t, m, "Fetch.continueWithAuth")
				if authResponse(rc.Params) != "CancelAuth" {
					t.Fatalf("expected CancelAuth fallback, got %+v", rc.Params)
				}
			}
		})
	}
}

func TestFetchGuardDoesNotReportFailuresDuringShutdown(t *testing.T) {
	m := newMockCDPConn()
	sink := &violationSink{}
	g, err := NewFetchGuard(m, FetchGuardConfig{SessionID: "S", Mode: ModeReadOnly, OnViolation: sink.add})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g.reportCallFailure(ctx, ReasonContinueRequestFailed, "GET", "https://example.com/")
	if got := sink.snapshot(); len(got) != 0 {
		t.Fatalf("violation reported for a canceled context: %+v", got)
	}
	g.reportCallFailure(context.Background(), ReasonContinueRequestFailed, "GET", "https://example.com/x?q=secret")
	got := sink.snapshot()
	if len(got) != 1 || got[0].Origin != "https://example.com" {
		t.Fatalf("violations = %+v, want one with origin only (no path/query)", got)
	}
}
