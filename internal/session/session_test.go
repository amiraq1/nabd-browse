package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type fakePage struct {
	targetID  string
	sessionID string
}

func (p fakePage) TargetID() string                       { return p.targetID }
func (p fakePage) SessionID() string                      { return p.sessionID }
func (p fakePage) Navigate(context.Context, string) error { return nil }

type fakeEngine struct {
	mu         sync.Mutex
	pid        int
	exited     chan struct{}
	exitOnce   sync.Once
	exitErr    error
	closed     atomic.Bool
	closeErr   error
	newPageErr error
	failEnable bool
	subs       map[string]chan cdp.Event
}

func newFakeEngine() *fakeEngine {
	return &fakeEngine{
		pid:    4242,
		exited: make(chan struct{}),
		subs:   map[string]chan cdp.Event{},
	}
}

func (e *fakeEngine) Call(_ context.Context, _ string, method string, _ any, _ any) error {
	if e.failEnable && method == "Fetch.enable" {
		return errors.New("injected Fetch.enable error")
	}
	return nil
}

func (e *fakeEngine) Subscribe(method string) (<-chan cdp.Event, func()) {
	e.mu.Lock()
	ch := make(chan cdp.Event, 16)
	e.subs[method] = ch
	e.mu.Unlock()
	return ch, func() {
		e.mu.Lock()
		if cur, ok := e.subs[method]; ok && cur == ch {
			delete(e.subs, method)
			close(ch)
		}
		e.mu.Unlock()
	}
}

func (e *fakeEngine) NewPage(context.Context) (Page, error) {
	if e.newPageErr != nil {
		return nil, e.newPageErr
	}
	return fakePage{targetID: "t_1", sessionID: "cs_1"}, nil
}

func (e *fakeEngine) Pid() int                { return e.pid }
func (e *fakeEngine) Exited() <-chan struct{} { return e.exited }
func (e *fakeEngine) ExitError() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.exitErr
}
func (e *fakeEngine) Close() error {
	e.closed.Store(true)
	e.crash(nil)
	return e.closeErr
}
func (e *fakeEngine) crash(err error) {
	e.mu.Lock()
	if err != nil {
		e.exitErr = err
	}
	e.mu.Unlock()
	e.exitOnce.Do(func() { close(e.exited) })
}

type fakeProxy struct {
	addr     string
	closed   atomic.Bool
	closeErr error
}

func (p *fakeProxy) Addr() string { return p.addr }
func (p *fakeProxy) Close() error {
	p.closed.Store(true)
	return p.closeErr
}

type memAudit struct {
	mu      sync.Mutex
	entries []audit.Entry
	errOn   string
}

func (a *memAudit) Append(e audit.Entry) (audit.Record, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.errOn != "" && e.Action == a.errOn {
		return audit.Record{}, errors.New("injected audit write failure")
	}
	a.entries = append(a.entries, e)
	return audit.Record{Action: e.Action, Outcome: e.Outcome}, nil
}

func (a *memAudit) snapshot() []audit.Entry {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]audit.Entry(nil), a.entries...)
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func allowEgress(context.Context, egress.Config) (egress.Report, error) {
	return egress.Report{Enforced: true}, nil
}

func okMemReader(bytes int64) MemoryReader {
	return MemoryReaderFunc(func(context.Context, int) (MemorySample, error) {
		return MemorySample{Bytes: bytes, Source: "pss", Procs: 1}, nil
	})
}

func TestOpenRejectsUnenforcedEgressBeforeProxyOrLauncher(t *testing.T) {
	proxyCalled := false
	launcherCalled := false
	aud := &memAudit{}

	_, err := Open(context.Background(), Options{
		EgressCheck: func(ctx context.Context, cfg egress.Config) (egress.Report, error) {
			return egress.Report{Enforced: false, TCPHits: 1}, &egress.UnenforcedError{
				Report: egress.Report{Reason: "reachable canary"},
			}
		},
		StartProxy: func(proxy.Config) (ProxyInstance, error) {
			proxyCalled = true
			return &fakeProxy{addr: "127.0.0.1:12345"}, nil
		},
		Launcher: func(context.Context, cdp.Options) (Engine, error) {
			launcherCalled = true
			return newFakeEngine(), nil
		},
		AuditLogger: aud,
	})
	var se *safety.SafetyError
	if !errors.As(err, &se) || se.Code != safety.ErrCodePolicyDenied || se.Reason != egress.Code {
		t.Fatalf("err = %v, want POLICY_DENIED / EGRESS_UNENFORCED", err)
	}
	if se.Details["reason"] != egress.Code {
		t.Fatalf("details = %+v", se.Details)
	}
	if proxyCalled || launcherCalled {
		t.Fatalf("proxyCalled=%v launcherCalled=%v, both must be false on egress failure", proxyCalled, launcherCalled)
	}
	ents := aud.snapshot()
	if len(ents) != 1 || ents[0].Action != "start" || ents[0].Decision != audit.DecisionDeny || ents[0].Outcome != string(safety.ErrCodePolicyDenied) {
		t.Fatalf("audit entries = %+v", ents)
	}
}

func TestOpenDevBypassDisabledInDefaultBuild(t *testing.T) {
	// Uses real egress.Check with a prober that reaches the canary (unenforced).
	// Unless built with -tags nbrowse_dev_bypass, DevBypass=true MUST still fail.
	_, err := Open(context.Background(), Options{
		DevBypass: true,
		EgressProber: probeFunc(func(context.Context, egress.Target) error {
			return errors.New("probe cannot isolate")
		}),
		StartProxy: func(proxy.Config) (ProxyInstance, error) {
			t.Fatal("proxy must not start when egress bypass is unavailable")
			return nil, nil
		},
		Launcher: func(context.Context, cdp.Options) (Engine, error) {
			t.Fatal("launcher must not be called")
			return nil, nil
		},
	})
	var se *safety.SafetyError
	if !errors.As(err, &se) || se.Code != safety.ErrCodePolicyDenied || se.Reason != egress.Code {
		t.Fatalf("err = %v, want POLICY_DENIED / EGRESS_UNENFORCED", err)
	}
}

type probeFunc func(context.Context, egress.Target) error

func (f probeFunc) Probe(ctx context.Context, t egress.Target) error { return f(ctx, t) }

func TestOpenWiresProxyAuthAndFetchGuardAndHidesToken(t *testing.T) {
	var seenProxyToken string
	var seenCDPProxyAddr string
	var seenUserDir string
	eng := newFakeEngine()
	px := &fakeProxy{addr: "127.0.0.1:45555"}
	aud := &memAudit{}

	// Deterministic 32-byte entropy source so we can verify token is never leaked.
	seed := bytes.Repeat([]byte{0xAB}, 64)
	s, err := Open(context.Background(), Options{
		EgressCheck: allowEgress,
		StartProxy: func(cfg proxy.Config) (ProxyInstance, error) {
			seenProxyToken = cfg.AuthToken
			return px, nil
		},
		Launcher: func(_ context.Context, opts cdp.Options) (Engine, error) {
			seenCDPProxyAddr = opts.ProxyAddr
			seenUserDir = opts.UserDataDir
			return eng, nil
		},
		MemoryReader: okMemReader(100),
		AuditLogger:  aud,
		Rand:         bytes.NewReader(seed),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if len(seenProxyToken) != 64 {
		t.Fatalf("expected 32-byte hex AuthToken (64 chars), got len=%d", len(seenProxyToken))
	}
	if seenCDPProxyAddr != px.Addr() {
		t.Fatalf("CDP ProxyAddr = %q, want %q", seenCDPProxyAddr, px.Addr())
	}
	if seenUserDir == "" {
		t.Fatal("expected ephemeral profile dir")
	}

	// Verify FetchGuard was started on the engine and uses the SAME proxy addr + AuthToken.
	// Emit an authRequired for trusted proxy and check via mock? Here fakeEngine didn't capture
	// Fetch.continueWithAuth params, so let's also verify via proxy + FetchGuard wiring in dedicated test,
	// and verify here that audit log does NOT contain AuthToken.
	b, _ := json.Marshal(aud.snapshot())
	if bytes.Contains(b, []byte(seenProxyToken)) {
		t.Fatal("AuthToken leaked into audit entries")
	}
}

func TestOpenFetchGuardReceivesSameProxyAddrAndToken(t *testing.T) {
	eng := newFakeEngine()
	var callsMu sync.Mutex
	var authResp map[string]any
	authDone := make(chan struct{})

	// Wrap fakeEngine to inspect Fetch.continueWithAuth.
	type capEngine struct{ *fakeEngine }
	ce := &struct {
		*fakeEngine
	}{fakeEngine: eng}
	_ = ce

	px := &fakeProxy{addr: "127.0.0.1:41111"}
	var capturedToken string

	customEng := &capturingEngine{
		fakeEngine: eng,
		onCall: func(method string, params any) {
			if method == "Fetch.continueWithAuth" {
				b, _ := json.Marshal(params)
				var m map[string]any
				_ = json.Unmarshal(b, &m)
				callsMu.Lock()
				authResp = m
				callsMu.Unlock()
				close(authDone)
			}
		},
	}

	s, err := Open(context.Background(), Options{
		EgressCheck: allowEgress,
		StartProxy: func(cfg proxy.Config) (ProxyInstance, error) {
			capturedToken = cfg.AuthToken
			return px, nil
		},
		Launcher: func(context.Context, cdp.Options) (Engine, error) {
			return customEng, nil
		},
		MemoryReader: okMemReader(100),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	eng.mu.Lock()
	ch := eng.subs["Fetch.authRequired"]
	eng.mu.Unlock()
	evBytes, _ := json.Marshal(map[string]any{
		"requestId": "req_p",
		"authChallenge": map[string]any{
			"source": "Proxy",
			"origin": px.Addr(),
			"scheme": "Basic",
		},
	})
	ch <- cdp.Event{Method: "Fetch.authRequired", SessionID: "cs_1", Params: evBytes}

	select {
	case <-authDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Fetch.continueWithAuth")
	}
	callsMu.Lock()
	defer callsMu.Unlock()
	r := authResp["authChallengeResponse"].(map[string]any)
	if r["response"] != "ProvideCredentials" || r["password"] != capturedToken {
		t.Fatalf("FetchGuard auth mismatch: got=%+v want token=%q", r, capturedToken)
	}
}

type capturingEngine struct {
	*fakeEngine
	onCall func(method string, params any)
}

func (c *capturingEngine) Call(ctx context.Context, sid, method string, params, result any) error {
	if c.onCall != nil {
		c.onCall(method, params)
	}
	return c.fakeEngine.Call(ctx, sid, method, params, result)
}

func TestOpenCleansUpResourcesOnLaunchOrGuardFailure(t *testing.T) {
	t.Run("engine launch failure closes proxy and deletes ephemeral dir", func(t *testing.T) {
		px := &fakeProxy{addr: "127.0.0.1:41001"}
		var profDir string
		_, err := Open(context.Background(), Options{
			EgressCheck: allowEgress,
			StartProxy:  func(proxy.Config) (ProxyInstance, error) { return px, nil },
			Launcher: func(_ context.Context, o cdp.Options) (Engine, error) {
				profDir = o.UserDataDir
				return nil, errors.New("launch boom")
			},
		})
		if err == nil {
			t.Fatal("expected error")
		}
		if !px.closed.Load() {
			t.Error("proxy was not closed on launch failure")
		}
		if _, statErr := os.Stat(profDir); !os.IsNotExist(statErr) {
			t.Errorf("ephemeral profile %q leaked: %v", profDir, statErr)
		}
	})

	t.Run("FetchGuard start failure closes engine, proxy, and ephemeral dir", func(t *testing.T) {
		px := &fakeProxy{addr: "127.0.0.1:41002"}
		eng := newFakeEngine()
		eng.failEnable = true
		var profDir string
		_, err := Open(context.Background(), Options{
			EgressCheck: allowEgress,
			StartProxy:  func(proxy.Config) (ProxyInstance, error) { return px, nil },
			Launcher: func(_ context.Context, o cdp.Options) (Engine, error) {
				profDir = o.UserDataDir
				return eng, nil
			},
		})
		if err == nil {
			t.Fatal("expected FetchGuard error")
		}
		if !eng.closed.Load() || !px.closed.Load() {
			t.Errorf("eng.closed=%v px.closed=%v, want both true", eng.closed.Load(), px.closed.Load())
		}
		if _, statErr := os.Stat(profDir); !os.IsNotExist(statErr) {
			t.Errorf("ephemeral profile %q leaked: %v", profDir, statErr)
		}
	})

	t.Run("audit start failure rolls back and preserves persistent profile", func(t *testing.T) {
		px := &fakeProxy{addr: "127.0.0.1:41003"}
		eng := newFakeEngine()
		persistDir := filepath.Join(t.TempDir(), "persist")
		_, err := Open(context.Background(), Options{
			ProfileMode: ProfilePersistent,
			UserDataDir: persistDir,
			EgressCheck: allowEgress,
			StartProxy:  func(proxy.Config) (ProxyInstance, error) { return px, nil },
			Launcher:    func(context.Context, cdp.Options) (Engine, error) { return eng, nil },
			AuditLogger: &memAudit{errOn: "start"},
		})
		if err == nil {
			t.Fatal("expected audit error")
		}
		if !eng.closed.Load() || !px.closed.Load() {
			t.Error("expected cleanup of engine and proxy")
		}
		if _, statErr := os.Stat(persistDir); statErr != nil {
			t.Errorf("persistent profile must not be deleted on failure: %v", statErr)
		}
	})
}

func waitDead(t *testing.T, s *Session, want DeadReason) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.State() == StateDead {
			if s.DeadReason() != want {
				t.Fatalf("DeadReason = %q, want %q", s.DeadReason(), want)
			}
			err := s.CheckAlive()
			var se *safety.SafetyError
			if !errors.As(err, &se) || se.Code != safety.ErrCodeSessionDead || se.Reason != string(want) {
				t.Fatalf("CheckAlive = %v, want SESSION_DEAD / %s", err, want)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for StateDead(%s), state=%s", want, s.State())
}

func TestMonitorEngineCrashIdleTimeoutAndMemoryLimit(t *testing.T) {
	t.Run("engine crash marks ENGINE_CRASH without relaunch", func(t *testing.T) {
		launches := 0
		eng := newFakeEngine()
		px := &fakeProxy{addr: "127.0.0.1:42001"}
		aud := &memAudit{}
		s, err := Open(context.Background(), Options{
			EgressCheck:  allowEgress,
			StartProxy:   func(proxy.Config) (ProxyInstance, error) { return px, nil },
			Launcher:     func(context.Context, cdp.Options) (Engine, error) { launches++; return eng, nil },
			MemoryReader: okMemReader(100),
			AuditLogger:  aud,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		profDir := s.ProfileDir()

		eng.crash(errors.New("signal: killed"))
		waitDead(t, s, DeadReasonEngineCrash)
		if launches != 1 {
			t.Fatalf("launches = %d, want 1 (no silent relaunch)", launches)
		}
		if _, statErr := os.Stat(profDir); !os.IsNotExist(statErr) {
			t.Errorf("ephemeral profile not removed on crash: %v", statErr)
		}
	})

	t.Run("idle timeout marks IDLE_TIMEOUT and deletes ephemeral profile", func(t *testing.T) {
		clk := newFakeClock()
		eng := newFakeEngine()
		px := &fakeProxy{addr: "127.0.0.1:42002"}
		s, err := Open(context.Background(), Options{
			EgressCheck:        allowEgress,
			StartProxy:         func(proxy.Config) (ProxyInstance, error) { return px, nil },
			Launcher:           func(context.Context, cdp.Options) (Engine, error) { return eng, nil },
			IdleTimeout:        10 * time.Minute,
			MemoryPollInterval: 10 * time.Millisecond,
			MemoryReader:       okMemReader(100),
			Now:                clk.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		profDir := s.ProfileDir()

		clk.Advance(5 * time.Minute)
		s.Touch()
		clk.Advance(6 * time.Minute) // Only 6m since Touch -> still alive.
		time.Sleep(30 * time.Millisecond)
		if err := s.CheckAlive(); err != nil {
			t.Fatalf("session should still be alive after Touch: %v", err)
		}

		clk.Advance(5 * time.Minute) // Now 11m since Touch -> IDLE_TIMEOUT.
		waitDead(t, s, DeadReasonIdleTimeout)
		if !eng.closed.Load() || !px.closed.Load() {
			t.Error("expected engine and proxy to be closed on idle timeout")
		}
		if _, statErr := os.Stat(profDir); !os.IsNotExist(statErr) {
			t.Errorf("ephemeral profile not removed on idle timeout: %v", statErr)
		}
	})

	t.Run("memory limit exceeded marks MEMORY_LIMIT", func(t *testing.T) {
		clk := newFakeClock()
		var curBytes atomic.Int64
		curBytes.Store(200)
		eng := newFakeEngine()
		px := &fakeProxy{addr: "127.0.0.1:42003"}
		s, err := Open(context.Background(), Options{
			EgressCheck:        allowEgress,
			StartProxy:         func(proxy.Config) (ProxyInstance, error) { return px, nil },
			Launcher:           func(context.Context, cdp.Options) (Engine, error) { return eng, nil },
			MemoryLimitBytes:   1024,
			MemoryPollInterval: 10 * time.Millisecond,
			MemoryReader: MemoryReaderFunc(func(context.Context, int) (MemorySample, error) {
				return MemorySample{Bytes: curBytes.Load(), Source: "pss", Procs: 2}, nil
			}),
			Now: clk.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		clk.Advance(20 * time.Millisecond)
		time.Sleep(25 * time.Millisecond)
		if err := s.CheckAlive(); err != nil {
			t.Fatalf("should be alive under limit: %v", err)
		}

		curBytes.Store(2048)
		clk.Advance(20 * time.Millisecond)
		waitDead(t, s, DeadReasonMemoryLimit)
	})

	t.Run("unmeasurable memory fails closed as MEMORY_LIMIT", func(t *testing.T) {
		clk := newFakeClock()
		eng := newFakeEngine()
		px := &fakeProxy{addr: "127.0.0.1:42004"}
		s, err := Open(context.Background(), Options{
			EgressCheck:        allowEgress,
			StartProxy:         func(proxy.Config) (ProxyInstance, error) { return px, nil },
			Launcher:           func(context.Context, cdp.Options) (Engine, error) { return eng, nil },
			MemoryLimitBytes:   1024,
			MemoryPollInterval: 10 * time.Millisecond,
			MemoryReader: MemoryReaderFunc(func(context.Context, int) (MemorySample, error) {
				return MemorySample{Bytes: 100, Partial: true, UnreadableProcs: 1}, ErrMemoryIncomplete
			}),
			Now: clk.Now,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		clk.Advance(20 * time.Millisecond)
		waitDead(t, s, DeadReasonMemoryLimit)
	})
}

func TestConcurrentTouchCheckAliveAndCloseAndCleanupErrors(t *testing.T) {
	eng := newFakeEngine()
	eng.closeErr = errors.New("engine close failed")
	px := &fakeProxy{addr: "127.0.0.1:42005", closeErr: errors.New("proxy close failed")}
	aud := &memAudit{errOn: "close"}

	s, err := Open(context.Background(), Options{
		EgressCheck:        allowEgress,
		StartProxy:         func(proxy.Config) (ProxyInstance, error) { return px, nil },
		Launcher:           func(context.Context, cdp.Options) (Engine, error) { return eng, nil },
		MemoryPollInterval: 10 * time.Millisecond,
		MemoryReader:       okMemReader(100),
		AuditLogger:        aud,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				s.Touch()
				_ = s.CheckAlive()
			}
			if i%4 == 0 {
				_ = s.Close()
			}
		}(i)
	}
	wg.Wait()

	// Idempotent Close returns joined cleanup + audit errors.
	cerr1 := s.Close()
	cerr2 := s.Close()
	if cerr1 == nil || cerr2 == nil {
		t.Fatalf("expected joined cleanup errors, got %v / %v", cerr1, cerr2)
	}
	for _, want := range []string{"engine close failed", "proxy close failed", "audit close"} {
		if !strings.Contains(cerr1.Error(), want) {
			t.Errorf("Close error %q missing %q", cerr1.Error(), want)
		}
	}
	if s.State() != StateClosed {
		t.Errorf("State = %s, want closed", s.State())
	}
	if err := s.CheckAlive(); err == nil {
		t.Error("CheckAlive after Close must fail with SESSION_DEAD")
	}
}

func TestF05OpenCtxCancelKeepsFetchGuardAliveAndScopedWindowBlocksCrossOrigin(t *testing.T) {
	eng := newFakeEngine()
	failCh := make(chan string, 8)
	contCh := make(chan string, 8)
	capEng := &capturingEngine{
		fakeEngine: eng,
		onCall: func(method string, params any) {
			b, _ := json.Marshal(params)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			rid, _ := m["requestId"].(string)
			switch method {
			case "Fetch.failRequest":
				failCh <- rid
			case "Fetch.continueRequest":
				contCh <- rid
			}
		},
	}
	px := &fakeProxy{addr: "127.0.0.1:42099"}
	openCtx, cancelOpen := context.WithCancel(context.Background())
	s, err := Open(openCtx, Options{
		Mode:         safety.ModeInteractiveApproval,
		EgressCheck:  allowEgress,
		StartProxy:   func(proxy.Config) (ProxyInstance, error) { return px, nil },
		Launcher:     func(context.Context, cdp.Options) (Engine, error) { return capEng, nil },
		MemoryReader: okMemReader(100),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// Cancel Open's ctx after session startup completes; FetchGuard loop must stay live.
	cancelOpen()
	s.SetPageOrigin("https://app.example/checkout")

	emitPause := func(id, method, rawURL string) {
		eng.mu.Lock()
		ch := eng.subs["Fetch.requestPaused"]
		eng.mu.Unlock()
		payload, _ := json.Marshal(map[string]any{
			"requestId": id,
			"request":   map[string]any{"url": rawURL, "method": method},
		})
		ch <- cdp.Event{Method: "Fetch.requestPaused", SessionID: "cs_1", Params: payload}
	}

	// Open approved window strictly for https://app.example.
	endWindow := s.BeginApprovedWindow("https://app.example")
	emitPause("r_same_ok", "POST", "https://app.example/submit")
	select {
	case got := <-contCh:
		if got != "r_same_ok" {
			t.Fatalf("continued = %q, want r_same_ok", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for scoped window Fetch.continueRequest")
	}

	// While window for app.example is open, third-origin POST must STILL be blocked.
	emitPause("r_other_blocked", "POST", "https://evil.example/exfil")
	select {
	case got := <-failCh:
		if got != "r_other_blocked" {
			t.Fatalf("failed = %q, want r_other_blocked", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for third-origin Fetch.failRequest")
	}

	// Immediately after closing the approved window (before waitDOMQuiet), same-origin POST is blocked again.
	endWindow()
	emitPause("r_after_end_blocked", "POST", "https://app.example/submit")
	select {
	case got := <-failCh:
		if got != "r_after_end_blocked" {
			t.Fatalf("failed = %q, want r_after_end_blocked", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for post-window Fetch.failRequest")
	}
}
