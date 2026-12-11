package session

import (
	"context"
	"errors"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/engine"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type mockProc struct {
	*fakeEngine
	kind engine.Kind
	caps engine.Capabilities
}

func (m *mockProc) Engine() engine.Kind               { return m.kind }
func (m *mockProc) Capabilities() engine.Capabilities { return m.caps }
func (m *mockProc) Endpoint() string                  { return "ws://127.0.0.1:9222" }
func (m *mockProc) Done() <-chan struct{}             { return m.Exited() }
func (m *mockProc) Err() error                        { return m.ExitError() }
func (m *mockProc) Stop(context.Context) error        { return m.Close() }
func (m *mockProc) Stats() (engine.ResourceStats, error) {
	return engine.ResourceStats{Pid: m.Pid()}, nil
}
func (m *mockProc) NewPage(ctx context.Context) (engine.Page, error) {
	return m.fakeEngine.NewPage(ctx)
}

type mockSessionEngine struct {
	kind     engine.Kind
	probeErr error
	proc     *mockProc
}

func (e *mockSessionEngine) Name() engine.Kind { return e.kind }
func (e *mockSessionEngine) ProbeBinary(context.Context, engine.ResolvedConfig) (string, error) {
	if e.probeErr != nil {
		return "", e.probeErr
	}
	return "/fake/" + string(e.kind), nil
}
func (e *mockSessionEngine) Launch(context.Context, engine.LaunchOptions) (engine.Process, error) {
	return e.proc, nil
}
func (e *mockSessionEngine) Probe(context.Context, safety.CDPConn) (engine.Capabilities, error) {
	return e.proc.caps, nil
}

func TestSessionOpenEngineSelectionFallbackAndFailurePolicy(t *testing.T) {
	okEgress := func(context.Context, egress.Config) (egress.Report, error) {
		return egress.Report{Enforced: true}, nil
	}
	okProxy := func(proxy.Config) (ProxyInstance, error) {
		return &fakeProxy{addr: "127.0.0.1:41234"}, nil
	}

	// 1. Unknown engine name fails closed with POLICY_DENIED / INVALID_ENGINE_CONFIG before proxy/egress.
	egressCalled := false
	proxyCalled := false
	_, err := Open(context.Background(), Options{
		Engine: "unknown_engine",
		EgressCheck: func(context.Context, egress.Config) (egress.Report, error) {
			egressCalled = true
			return egress.Report{Enforced: true}, nil
		},
		StartProxy: func(proxy.Config) (ProxyInstance, error) {
			proxyCalled = true
			return &fakeProxy{addr: "127.0.0.1:1"}, nil
		},
	})
	var se *safety.SafetyError
	if !errors.As(err, &se) || se.Code != safety.ErrCodePolicyDenied || se.Reason != "INVALID_ENGINE_CONFIG" {
		t.Fatalf("expected POLICY_DENIED/INVALID_ENGINE_CONFIG, got %v", err)
	}
	if egressCalled || proxyCalled {
		t.Fatalf("egressCalled=%v proxyCalled=%v must both be false on invalid engine config", egressCalled, proxyCalled)
	}

	// 2. Auto fallback at startup: chromium fails -> falls back to lightpanda mock, emitting diagnostic.
	lpProc := &mockProc{
		fakeEngine: newFakeEngine(),
		kind:       engine.KindLightpanda,
		caps:       engine.Capabilities{Engine: engine.KindLightpanda, Transport: "ws-tcp"},
	}
	reg := engine.NewRegistry(
		&mockSessionEngine{
			kind:     engine.KindChromium,
			probeErr: &engine.UnavailableError{Engine: engine.KindChromium, Reason: "no chrome installed"},
		},
		&mockSessionEngine{
			kind: engine.KindLightpanda,
			proc: lpProc,
		},
	)
	var seenDiag engine.SelectionDiagnostic
	sess, err := Open(context.Background(), Options{
		Engine:         "auto",
		EngineRegistry: reg,
		EgressCheck:    okEgress,
		EgressProber:   probeFunc(func(context.Context, egress.Target) error { return nil }),
		StartProxy:     okProxy,
		OnEngineSelect: func(d engine.SelectionDiagnostic) { seenDiag = d },
		MemoryReader:   okMemReader(10 << 20),
	})
	if err != nil {
		t.Fatalf("auto fallback session open failed: %v", err)
	}
	defer sess.Close()
	if !seenDiag.FallbackUsed || seenDiag.SelectedEngine != engine.KindLightpanda || seenDiag.RequestedEngine != engine.KindAuto {
		t.Fatalf("unexpected fallback diagnostic: %+v", seenDiag)
	}
	if sess.EngineSelection().SelectedEngine != engine.KindLightpanda || sess.Capabilities().Transport != "ws-tcp" {
		t.Fatalf("session selection/caps mismatch: diag=%+v caps=%+v", sess.EngineSelection(), sess.Capabilities())
	}

	// 3. Explicit selection never falls back even when another engine works in registry.
	_, err = Open(context.Background(), Options{
		Engine:         "chromium",
		EngineRegistry: reg,
		EgressCheck:    okEgress,
		EgressProber:   probeFunc(func(context.Context, egress.Target) error { return nil }),
		StartProxy:     okProxy,
	})
	if !errors.As(err, &se) || se.Code != safety.ErrCodePolicyDenied || se.Reason != "ENGINE_UNAVAILABLE" {
		t.Fatalf("expected POLICY_DENIED/ENGINE_UNAVAILABLE on explicit missing chromium, got %v", err)
	}

	// Ensure unused import warning cannot trigger if test builds minimally.
	_ = cdp.Event{}
}
