package agent

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
	"github.com/amiraq1/nabd-browse/internal/session"
)

// stubGate is a safety.AgentGate whose behaviour each test controls.
type stubGate struct {
	request func(safety.Tuple, safety.Summary) (safety.PendingApproval, *safety.SafetyError)
	consume func(string, safety.Tuple) error
}

func (g *stubGate) Request(t safety.Tuple, s safety.Summary) (safety.PendingApproval, *safety.SafetyError) {
	return g.request(t, s)
}

func (g *stubGate) Consume(id string, t safety.Tuple) error { return g.consume(id, t) }

// countingClient counts screenshots on top of the shared fake client.
type countingClient struct {
	*fakeBrowserClient
	shots atomic.Int32
}

func (c *countingClient) Screenshot(ctx context.Context, sid string) ([]byte, error) {
	c.shots.Add(1)
	return c.fakeBrowserClient.Screenshot(ctx, sid)
}

func newGateTestAgent(t *testing.T, gate safety.AgentGate, client browserClient) *Agent {
	t.Helper()
	sess, err := session.Open(context.Background(), session.Options{
		Mode: safety.ModeCustom,
		EgressCheck: func(context.Context, egress.Config) (egress.Report, error) {
			return egress.Report{Enforced: true}, nil
		},
		StartProxy: func(proxy.Config) (session.ProxyInstance, error) {
			return stubProxy{addr: "127.0.0.1:45001"}, nil
		},
		Launcher: func(context.Context, cdp.Options) (session.Engine, error) {
			return newStubEngine(), nil
		},
		MemoryReader: session.MemoryReaderFunc(func(context.Context, int) (session.MemorySample, error) {
			return session.MemorySample{Bytes: 100, Source: "pss", Procs: 1}, nil
		}),
		AuditLogger: &memAuditLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })

	ag, err := New(sess, Config{
		Gate:            gate,
		DOMQuiet:        10 * time.Millisecond,
		DOMQuietCeiling: 50 * time.Millisecond,
		// Every tested action is forced to Approve so each call reaches enforceApproval.
		CustomPolicy: &safety.CustomPolicy{ActionOverrides: map[string]safety.DecisionLevel{
			safety.ActionGoto:       safety.DecisionApprove,
			safety.ActionScreenshot: safety.DecisionApprove,
			safety.ActionClick:      safety.DecisionApprove,
			safety.ActionFillForm:   safety.DecisionApprove,
		}},
		testClient: client,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ag
}

// TestApprovalPathsFailClosedWhenGateErrors pins that Goto, Screenshot,
// runRefMutation (Click) and FillForm never execute their browser side effect
// unless the gate explicitly approves, whatever way the gate misbehaves.
// The "gate approves" row is a positive control proving the side-effect
// counters really observe execution.
func TestApprovalPathsFailClosedWhenGateErrors(t *testing.T) {
	type gateCase struct {
		name       string
		approvalID string
		gate       *stubGate
		wantExec   bool
	}
	approvalRequired := func(safety.Tuple, safety.Summary) (safety.PendingApproval, *safety.SafetyError) {
		return safety.PendingApproval{}, safety.NewApprovalRequired("apr_1", "r", "needs approval", nil)
	}
	consumeUnused := func(string, safety.Tuple) error { return errors.New("Consume must not be called") }
	requestUnused := func(safety.Tuple, safety.Summary) (safety.PendingApproval, *safety.SafetyError) {
		panic("Request must not be called")
	}

	cases := []gateCase{
		{name: "request returns APPROVAL_REQUIRED", gate: &stubGate{request: approvalRequired, consume: consumeUnused}},
		{name: "request returns a different safety error", gate: &stubGate{
			request: func(safety.Tuple, safety.Summary) (safety.PendingApproval, *safety.SafetyError) {
				return safety.PendingApproval{}, safety.NewPolicyDenied("STORE_FULL", "too many pending approvals")
			}, consume: consumeUnused}},
		{name: "consume returns a plain error", approvalID: "apr_1", gate: &stubGate{
			request: requestUnused,
			consume: func(string, safety.Tuple) error { return errors.New("approval store unavailable") }}},
		{name: "consume returns APPROVAL_STALE", approvalID: "apr_1", gate: &stubGate{
			request: requestUnused,
			consume: func(string, safety.Tuple) error {
				return safety.NewError(safety.ErrCodeApprovalStale, "STALE", "tuple changed", "re-request", false, nil)
			}}},
		{name: "gate approves (positive control)", approvalID: "apr_1", wantExec: true, gate: &stubGate{
			request: requestUnused,
			consume: func(string, safety.Tuple) error { return nil }}},
	}

	type site struct {
		name string
		// run performs the action and returns the error plus how many times the
		// browser side effect ran.
		run func(t *testing.T, ag *Agent, fc *fakeBrowserClient, cc *countingClient, approvalID string) (int, error)
	}
	navCount := func(fc *fakeBrowserClient) *atomic.Int32 {
		var n atomic.Int32
		fc.mu.Lock()
		fc.navHook = func(string) { n.Add(1) }
		fc.mu.Unlock()
		return &n
	}
	sites := []site{
		{"Goto", func(t *testing.T, ag *Agent, fc *fakeBrowserClient, _ *countingClient, id string) (int, error) {
			n := navCount(fc)
			_, err := ag.Goto(context.Background(), GotoInput{URL: "https://example.com/next", ApprovalID: id})
			return int(n.Load()), err
		}},
		{"Screenshot", func(t *testing.T, ag *Agent, _ *fakeBrowserClient, cc *countingClient, id string) (int, error) {
			_, err := ag.Screenshot(context.Background(), ScreenshotInput{ApprovalID: id})
			return int(cc.shots.Load()), err
		}},
		{"Click via runRefMutation", func(t *testing.T, ag *Agent, fc *fakeBrowserClient, _ *countingClient, id string) (int, error) {
			snap, err := ag.Snapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var n atomic.Int32
			fc.mu.Lock()
			fc.clickHook = func() { n.Add(1) }
			fc.mu.Unlock()
			_, err = ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: 3, ApprovalID: id})
			return int(n.Load()), err
		}},
		{"FillForm", func(t *testing.T, ag *Agent, fc *fakeBrowserClient, _ *countingClient, id string) (int, error) {
			snap, err := ag.Snapshot(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			_, err = ag.FillForm(context.Background(), FillFormInput{
				SnapshotID: snap.SnapshotID, ApprovalID: id,
				Fields: []FillFormField{{Ref: 1, Value: "Ahmad"}},
			})
			fc.mu.Lock()
			defer fc.mu.Unlock()
			return len(fc.inserts), err
		}},
	}

	for _, s := range sites {
		for _, c := range cases {
			t.Run(fmt.Sprintf("%s/%s", s.name, c.name), func(t *testing.T) {
				fc := newFakeClient()
				cc := &countingClient{fakeBrowserClient: fc}
				ag := newGateTestAgent(t, c.gate, cc)
				executed, err := s.run(t, ag, fc, cc, c.approvalID)
				if c.wantExec {
					if err != nil || executed == 0 {
						t.Fatalf("positive control: err=%v executed=%d, want nil and >0", err, executed)
					}
					return
				}
				if err == nil {
					t.Fatalf("err = nil, want a refusal (executed=%d)", executed)
				}
				if executed != 0 {
					t.Fatalf("browser side effect ran %d time(s) despite gate refusal: %v", executed, err)
				}
			})
		}
	}
}

// TestApprovalRequestReturningNilErrorStillBlocks covers a gate bug where
// Request returns no error. enforceApproval returns that nil *SafetyError as a
// non-nil error interface, so the action is blocked (by accident of typing).
// This test pins the blocking outcome and reports, without failing, whether
// using the returned error panics.
func TestApprovalRequestReturningNilErrorStillBlocks(t *testing.T) {
	gate := &stubGate{
		request: func(safety.Tuple, safety.Summary) (safety.PendingApproval, *safety.SafetyError) {
			return safety.PendingApproval{ID: "apr_x"}, nil
		},
		consume: func(string, safety.Tuple) error { return errors.New("unused") },
	}
	fc := newFakeClient()
	ag := newGateTestAgent(t, gate, fc)
	var navs atomic.Int32
	fc.mu.Lock()
	fc.navHook = func(string) { navs.Add(1) }
	fc.mu.Unlock()

	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Logf("FINDING: Goto panicked when gate.Request returned a nil error: %v", r)
			}
		}()
		_, err = ag.Goto(context.Background(), GotoInput{URL: "https://example.com/next"})
	}()
	if navs.Load() != 0 {
		t.Fatalf("navigation ran %d time(s) although no approval was granted (err=%v)", navs.Load(), err)
	}
}
