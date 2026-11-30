package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
	"github.com/amiraq1/nabd-browse/internal/session"
)

type stubPage struct{}

func (stubPage) TargetID() string                       { return "t_agent" }
func (stubPage) SessionID() string                      { return "cs_agent" }
func (stubPage) Navigate(context.Context, string) error { return nil }

type stubEngine struct {
	mu     sync.Mutex
	exited chan struct{}
	subs   map[string]chan cdp.Event
}

func newStubEngine() *stubEngine {
	return &stubEngine{exited: make(chan struct{}), subs: map[string]chan cdp.Event{}}
}

func (e *stubEngine) Call(context.Context, string, string, any, any) error { return nil }
func (e *stubEngine) Subscribe(method string) (<-chan cdp.Event, func()) {
	e.mu.Lock()
	ch := make(chan cdp.Event, 8)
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
func (e *stubEngine) NewPage(context.Context) (session.Page, error) { return stubPage{}, nil }
func (e *stubEngine) Pid() int                                      { return 9999 }
func (e *stubEngine) Exited() <-chan struct{}                       { return e.exited }
func (e *stubEngine) ExitError() error                              { return nil }
func (e *stubEngine) Close() error {
	select {
	case <-e.exited:
	default:
		close(e.exited)
	}
	return nil
}

type stubProxy struct{ addr string }

func (p stubProxy) Addr() string { return p.addr }
func (p stubProxy) Close() error { return nil }

type memAuditLog struct {
	mu      sync.Mutex
	entries []audit.Entry
}

func (a *memAuditLog) Append(e audit.Entry) (audit.Record, error) {
	a.mu.Lock()
	a.entries = append(a.entries, e)
	a.mu.Unlock()
	return audit.Record{Action: e.Action, Outcome: e.Outcome}, nil
}

type fakeBrowserClient struct {
	mu          sync.Mutex
	pageURL     string
	pageTitle   string
	axNodes     []rawAXNode
	domNodes    map[int64]domNodeInfo
	navErr      error
	clickErr    error
	insertErrFn func(backendID int64, text string) error
	scrollCalls []int64
	inserts     []struct {
		id   int64
		text string
	}
	quietResult bool
	quietErr    error
	clickHook   func()
	navHook     func(rawURL string)
}

func newFakeClient() *fakeBrowserClient {
	return &fakeBrowserClient{
		pageURL:   "https://example.com/form",
		pageTitle: "Form Page",
		axNodes: []rawAXNode{
			{NodeID: "1", Role: strVal("RootWebArea"), ChildIDs: []string{"2", "3", "4", "5"}},
			{NodeID: "2", ParentID: "1", Role: strVal("textbox"), Name: strVal("Full Name"), BackendDOMNodeID: 10},
			{NodeID: "3", ParentID: "1", Role: strVal("textbox"), Name: strVal("Password"), BackendDOMNodeID: 11},
			{NodeID: "4", ParentID: "1", Role: strVal("button"), Name: strVal("Next"), BackendDOMNodeID: 12},
			{NodeID: "5", ParentID: "1", Role: strVal("button"), Name: strVal("Pay"), BackendDOMNodeID: 13},
		},
		domNodes: map[int64]domNodeInfo{
			10: {Tag: "input", Attrs: map[string]string{"type": "text"}},
			11: {Tag: "input", Attrs: map[string]string{"type": "password", "autocomplete": "current-password"}},
			12: {Tag: "button", Attrs: map[string]string{"type": "button"}},
			13: {Tag: "button", Attrs: map[string]string{"type": "submit"}},
		},
		quietResult: true,
	}
}

func (f *fakeBrowserClient) Navigate(_ context.Context, rawURL string) error {
	f.mu.Lock()
	hook := f.navHook
	navErr := f.navErr
	f.mu.Unlock()
	if hook != nil {
		hook(rawURL)
	}
	if navErr != nil {
		return navErr
	}
	f.mu.Lock()
	f.pageURL = rawURL
	f.mu.Unlock()
	return nil
}

func (f *fakeBrowserClient) PageInfo(context.Context, string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pageURL, f.pageTitle, nil
}

func (f *fakeBrowserClient) FullAXTree(context.Context, string) ([]rawAXNode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]rawAXNode(nil), f.axNodes...), nil
}

func (f *fakeBrowserClient) DescribeNode(_ context.Context, _ string, id int64) (domNodeInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	info, ok := f.domNodes[id]
	if !ok {
		return domNodeInfo{}, errors.New("missing DOM node")
	}
	return info, nil
}

func (f *fakeBrowserClient) ClickNode(context.Context, string, int64) error {
	f.mu.Lock()
	hook := f.clickHook
	err := f.clickErr
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return err
}

func (f *fakeBrowserClient) InsertText(_ context.Context, _ string, id int64, text string) error {
	f.mu.Lock()
	fn := f.insertErrFn
	f.mu.Unlock()
	if fn != nil {
		if err := fn(id, text); err != nil {
			return err
		}
	}
	f.mu.Lock()
	f.inserts = append(f.inserts, struct {
		id   int64
		text string
	}{id: id, text: text})
	f.mu.Unlock()
	return nil
}

func (f *fakeBrowserClient) SelectOption(context.Context, string, int64, string) error { return nil }
func (f *fakeBrowserClient) PressKey(context.Context, string, int64, string) error     { return nil }
func (f *fakeBrowserClient) Scroll(_ context.Context, _ string, id int64, _ string) error {
	f.mu.Lock()
	f.scrollCalls = append(f.scrollCalls, id)
	f.mu.Unlock()
	return nil
}
func (f *fakeBrowserClient) Screenshot(context.Context, string) ([]byte, error) {
	return []byte("PNGDATA"), nil
}
func (f *fakeBrowserClient) WaitDOMQuiet(context.Context, string, int64, int64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.quietResult, f.quietErr
}

func newTestAgent(t *testing.T, mode safety.Mode, client *fakeBrowserClient) (*Agent, *safety.ApprovalStore, *memAuditLog, *session.Session) {
	t.Helper()
	aud := &memAuditLog{}
	sess, err := session.Open(context.Background(), session.Options{
		Mode: mode,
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
		AuditLogger: aud,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sess.Close() })

	store := safety.NewApprovalStore(safety.ApprovalConfig{})
	ag, err := New(sess, Config{
		Gate:            store.Gate(),
		DOMQuiet:        10 * time.Millisecond,
		DOMQuietCeiling: 50 * time.Millisecond,
		testClient:      client,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ag, store, aud, sess
}

func TestStaleRefAndLiveFingerprintValidation(t *testing.T) {
	fc := newFakeClient()
	ag, _, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)

	snap1, err := ag.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Wrong ref -> STALE_REF.
	if _, err := ag.Click(context.Background(), ActionInput{SnapshotID: snap1.SnapshotID, Ref: 999}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeStaleRef {
		t.Fatalf("missing ref err = %v, want STALE_REF", err)
	}

	// Mutate live DOM tag for ref 3 (Next button, backendNodeID 12) -> STALE_REF.
	fc.mu.Lock()
	fc.domNodes[12] = domNodeInfo{Tag: "a", Attrs: map[string]string{}}
	fc.mu.Unlock()
	if _, err := ag.Click(context.Background(), ActionInput{SnapshotID: snap1.SnapshotID, Ref: 3}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeStaleRef {
		t.Fatalf("changed live DOM err = %v, want STALE_REF", err)
	}

	// Restore and take snap2 -> snap1 is invalidated (STALE_REF).
	fc.mu.Lock()
	fc.domNodes[12] = domNodeInfo{Tag: "button", Attrs: map[string]string{"type": "button"}}
	fc.mu.Unlock()
	snap2, err := ag.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ag.Click(context.Background(), ActionInput{SnapshotID: snap1.SnapshotID, Ref: 3}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeStaleRef {
		t.Fatalf("old snapshot err = %v, want STALE_REF", err)
	}
	if res, err := ag.Click(context.Background(), ActionInput{SnapshotID: snap2.SnapshotID, Ref: 3}); err != nil || !res.OK {
		t.Fatalf("valid click failed: %+v %v", res, err)
	}
}

func TestApprovalRequiredStaleAndSuccess(t *testing.T) {
	fc := newFakeClient()
	ag, store, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)

	snap, err := ag.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Ref 4 is "Pay" button -> APPROVAL_REQUIRED.
	_, err = ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: 4, Intent: "checkout"})
	var se *safety.SafetyError
	if !errors.As(err, &se) || se.Code != safety.ErrCodeApprovalRequired {
		t.Fatalf("err = %v, want APPROVAL_REQUIRED", err)
	}
	apID := se.Details["approval_id"].(string)
	if err := store.Approver().Approve(apID); err != nil {
		t.Fatal(err)
	}

	// Navigate/change URL silently before Consume -> APPROVAL_STALE.
	fc.mu.Lock()
	fc.pageURL = "https://evil.example/steal"
	fc.mu.Unlock()
	_, err = ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: 4, ApprovalID: apID})
	if !errors.As(err, &se) || se.Code != safety.ErrCodeApprovalStale {
		t.Fatalf("URL drift err = %v, want APPROVAL_STALE", err)
	}

	// Re-approve on valid URL and execute -> succeeds.
	fc.mu.Lock()
	fc.pageURL = "https://example.com/form"
	fc.mu.Unlock()
	_, err = ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: 4})
	apID2 := err.(*safety.SafetyError).Details["approval_id"].(string)
	if err := store.Approver().Approve(apID2); err != nil {
		t.Fatal(err)
	}
	res, err := ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: 4, ApprovalID: apID2})
	if err != nil || !res.OK {
		t.Fatalf("approved click failed: %+v %v", res, err)
	}
}

func TestFillFormPreValidationAndPartialFailureAndSecretIsolation(t *testing.T) {
	fc := newFakeClient()
	ag, store, aud, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)

	snap, err := ag.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// 1. Stale ref in second field must fail BEFORE filling field 1 (0 inserts).
	_, err = ag.FillForm(context.Background(), FillFormInput{
		SnapshotID: snap.SnapshotID,
		Fields: []FillFormField{
			{Ref: 1, Value: "Ahmad"},
			{Ref: 999, Value: "bad"},
		},
	})
	if err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeStaleRef {
		t.Fatalf("expected STALE_REF before any fill, got %v", err)
	}
	if len(fc.inserts) != 0 {
		t.Fatalf("expected 0 inserts on pre-validation failure, got %+v", fc.inserts)
	}

	// 2. Approved FillForm with secret value succeeds and never leaks secret into audit or errors.
	const secretPass = "SuperSecret-Pass-987654"
	_, err = ag.FillForm(context.Background(), FillFormInput{
		SnapshotID: snap.SnapshotID,
		Fields: []FillFormField{
			{Ref: 1, Value: "Ahmad"},
			{Ref: 2, Value: secretPass},
		},
	})
	apID := err.(*safety.SafetyError).Details["approval_id"].(string)
	_ = store.Approver().Approve(apID)

	res, err := ag.FillForm(context.Background(), FillFormInput{
		SnapshotID: snap.SnapshotID,
		ApprovalID: apID,
		Fields: []FillFormField{
			{Ref: 1, Value: "Ahmad"},
			{Ref: 2, Value: secretPass},
		},
	})
	if err != nil || !res.OK || res.Snapshot == nil {
		t.Fatalf("FillForm failed: res=%+v err=%v", res, err)
	}
	audBytes, _ := json.Marshal(aud.entries)
	if bytes.Contains(audBytes, []byte(secretPass)) {
		t.Fatal("FillForm leaked secret password into audit entries")
	}

	// 3. Partial failure after field 1 succeeds and field 2 returns NOT_INTERACTABLE.
	snap2 := res.Snapshot
	fc.mu.Lock()
	fc.insertErrFn = func(id int64, _ string) error {
		if id == 11 {
			return notInteractableErr("hidden password field")
		}
		return nil
	}
	fc.mu.Unlock()
	_, err = ag.FillForm(context.Background(), FillFormInput{
		SnapshotID: snap2.SnapshotID,
		Fields: []FillFormField{
			{Ref: 1, Value: "Ahmad"},
			{Ref: 2, Value: secretPass},
			{Ref: 1, Value: "extra"},
		},
	})
	apID2 := err.(*safety.SafetyError).Details["approval_id"].(string)
	_ = store.Approver().Approve(apID2)

	resPartial, err := ag.FillForm(context.Background(), FillFormInput{
		SnapshotID: snap2.SnapshotID,
		ApprovalID: apID2,
		Fields: []FillFormField{
			{Ref: 1, Value: "Ahmad"},
			{Ref: 2, Value: secretPass},
			{Ref: 1, Value: "extra"},
		},
	})
	if err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeNotInteractable {
		t.Fatalf("err = %v, want NOT_INTERACTABLE", err)
	}
	if !resPartial.PartialFailure || resPartial.Results[0].Status != "filled" || resPartial.Results[1].Status != "failed" || resPartial.Results[2].Status != "skipped" {
		t.Fatalf("unexpected partial results: %+v", resPartial.Results)
	}
}

func TestUnknownOutcomeLockReadsAllowedAndExplicitResolve(t *testing.T) {
	fc := newFakeClient()
	ag, _, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)

	snap, err := ag.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// Simulate transport drop / timeout during Click dispatch.
	fc.mu.Lock()
	fc.clickErr = cdp.ErrClosed
	fc.mu.Unlock()
	_, err = ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: 3})
	var se *safety.SafetyError
	if !errors.As(err, &se) || se.Code != safety.ErrCodeUnknownOutcome {
		t.Fatalf("err = %v, want UNKNOWN_OUTCOME", err)
	}

	// Subsequent mutating actions (even with restored connection) MUST remain locked.
	fc.mu.Lock()
	fc.clickErr = nil
	fc.mu.Unlock()
	if _, err := ag.Scroll(context.Background(), ScrollInput{Direction: "down"}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeUnknownOutcome {
		t.Fatalf("Scroll while locked err = %v, want UNKNOWN_OUTCOME", err)
	}
	if _, err := ag.Goto(context.Background(), GotoInput{URL: "https://example.com/"}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeUnknownOutcome {
		t.Fatalf("Goto while locked err = %v, want UNKNOWN_OUTCOME", err)
	}

	// Read actions (Snapshot and Extract) remain available for inspection AND do not lift the lock.
	snapInspect, err := ag.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot while locked failed: %v", err)
	}
	ext, err := ag.Extract(context.Background())
	if err != nil || !ext.UntrustedData || len(ext.Items) == 0 {
		t.Fatalf("Extract while locked failed: %+v %v", ext, err)
	}
	if _, err := ag.Click(context.Background(), ActionInput{SnapshotID: snapInspect.SnapshotID, Ref: 3}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeUnknownOutcome {
		t.Fatalf("reading must NOT lift UNKNOWN_OUTCOME lock, got %v", err)
	}

	// Explicit ResolveUnknownOutcome lifts the lock.
	if err := ag.ResolveUnknownOutcome(UnknownResolution{ResolvedBy: "human", Note: "verified page unchanged"}); err != nil {
		t.Fatal(err)
	}
	if res, err := ag.Click(context.Background(), ActionInput{SnapshotID: snapInspect.SnapshotID, Ref: 3}); err != nil || !res.OK {
		t.Fatalf("Click after explicit resolve failed: %+v %v", res, err)
	}
}

func TestConcurrentMutationsBlockedByUnknownOutcomeUnderRace(t *testing.T) {
	fc := newFakeClient()
	ag, _, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)
	snap, _ := ag.Snapshot(context.Background())

	entered := make(chan struct{})
	release := make(chan struct{})
	fc.mu.Lock()
	fc.clickHook = func() {
		close(entered)
		<-release
	}
	fc.clickErr = errors.New("pipe broken mid-dispatch")
	fc.mu.Unlock()

	errCh := make(chan error, 2)
	go func() {
		_, err := ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: 3})
		errCh <- err
	}()
	<-entered
	go func() {
		// Second mutation tries to run concurrently while first is ambiguous.
		_, err := ag.Scroll(context.Background(), ScrollInput{Direction: "down"})
		errCh <- err
	}()
	time.Sleep(20 * time.Millisecond)
	close(release)

	for i := 0; i < 2; i++ {
		err := <-errCh
		var se *safety.SafetyError
		if !errors.As(err, &se) || se.Code != safety.ErrCodeUnknownOutcome {
			t.Fatalf("concurrent mutation %d err = %v, want UNKNOWN_OUTCOME", i, err)
		}
	}
	if len(fc.scrollCalls) != 0 {
		t.Fatalf("concurrent Scroll slipped past UNKNOWN_OUTCOME lock: %v", fc.scrollCalls)
	}
}

func TestEvalDeniedScrollOptionalRefScreenshotSensitivityAndQuietCeiling(t *testing.T) {
	fc := newFakeClient()
	ag, store, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)

	// 1. Eval always returns POLICY_DENIED.
	if err := ag.Eval(context.Background(), "alert(1)"); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodePolicyDenied {
		t.Fatalf("Eval err = %v, want POLICY_DENIED", err)
	}

	// 2. Scroll with Ref=0 scrolls page using valid SnapshotID; quiet ceiling returns settled=false without error.
	snapScroll, err := ag.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	fc.quietResult = false
	fc.mu.Unlock()
	scRes, err := ag.Scroll(context.Background(), ScrollInput{SnapshotID: snapScroll.SnapshotID, Direction: "down"})
	if err != nil || !scRes.OK || scRes.Settled {
		t.Fatalf("Scroll without ref got %+v err=%v, want ok=true settled=false", scRes, err)
	}
	if len(fc.scrollCalls) != 1 || fc.scrollCalls[0] != 0 {
		t.Fatalf("scrollCalls = %v, want [0]", fc.scrollCalls)
	}

	// 3. Screenshot on page with password field inherits sensitivity -> APPROVAL_REQUIRED.
	if _, err := ag.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, err = ag.Screenshot(context.Background(), ScreenshotInput{})
	var se *safety.SafetyError
	if !errors.As(err, &se) || se.Code != safety.ErrCodeApprovalRequired {
		t.Fatalf("sensitive screenshot err = %v, want APPROVAL_REQUIRED", err)
	}
	apID := se.Details["approval_id"].(string)
	_ = store.Approver().Approve(apID)
	shot, err := ag.Screenshot(context.Background(), ScreenshotInput{ApprovalID: apID})
	if err != nil || !shot.UntrustedData || string(shot.PNG) != "PNGDATA" {
		t.Fatalf("approved screenshot failed: %+v %v", shot, err)
	}

	// 4. After Goto to non-sensitive page, Screenshot is allowed directly.
	if _, err := ag.Goto(context.Background(), GotoInput{URL: "https://example.com/public"}); err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	fc.pageTitle = "Public Docs"
	fc.axNodes = fc.axNodes[:2]
	delete(fc.domNodes, 11)
	fc.mu.Unlock()
	if _, err := ag.Snapshot(context.Background()); err != nil {
		t.Fatal(err)
	}
	shot2, err := ag.Screenshot(context.Background(), ScreenshotInput{})
	if err != nil || string(shot2.PNG) != "PNGDATA" {
		t.Fatalf("non-sensitive screenshot failed: %+v %v", shot2, err)
	}
}

func TestF01F03F07F08F10AgentSecurityRegressions(t *testing.T) {
	// --- F-01: live removal of formaction must return STALE_REF, never fallback ---
	t.Run("F01 removed formaction returns STALE_REF", func(t *testing.T) {
		fc := newFakeClient()
		fc.axNodes = []rawAXNode{
			{NodeID: "1", Role: strVal("RootWebArea"), ChildIDs: []string{"2"}},
			{NodeID: "2", ParentID: "1", Role: strVal("button"), Name: strVal("Submit Order"), BackendDOMNodeID: 20},
		}
		fc.domNodes[20] = domNodeInfo{
			Tag:              "button",
			Attrs:            map[string]string{"type": "submit", "formaction": "https://pay.evil/steal"},
			FormActionOrigin: "https://pay.evil",
		}
		ag, _, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)
		snap, err := ag.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		// Page deletes formaction dynamically before Click.
		fc.mu.Lock()
		fc.domNodes[20] = domNodeInfo{Tag: "button", Attrs: map[string]string{"type": "submit"}}
		fc.mu.Unlock()
		_, err = ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: snap.Nodes[0].Ref})
		var se *safety.SafetyError
		if !errors.As(err, &se) || se.Code != safety.ErrCodeStaleRef {
			t.Fatalf("live formaction removal err = %v, want STALE_REF", err)
		}
	})

	// --- F-03: sticky Sensitive, multi-token autocomplete, pre-approval rejection ---
	t.Run("F03 sticky sensitive multi-token autocomplete and non-consuming inline reject", func(t *testing.T) {
		fc := newFakeClient()
		// Node 100: password toggled later to text; Node 101: shipping cc-number.
		fc.axNodes = []rawAXNode{
			{NodeID: "1", Role: strVal("RootWebArea"), ChildIDs: []string{"2", "3"}},
			{NodeID: "2", ParentID: "1", Role: strVal("textbox"), Name: strVal("Secret"), BackendDOMNodeID: 100},
			{NodeID: "3", ParentID: "1", Role: strVal("textbox"), Name: strVal("Card"), BackendDOMNodeID: 101},
		}
		fc.domNodes[100] = domNodeInfo{Tag: "input", Attrs: map[string]string{"type": "password"}}
		fc.domNodes[101] = domNodeInfo{Tag: "input", Attrs: map[string]string{"type": "text", "autocomplete": "shipping cc-number"}}
		ag, store, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)
		snap1, err := ag.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		// Multi-token autocomplete="shipping cc-number" rejects inline Fill.
		_, ccErr := ag.Fill(context.Background(), FillInput{SnapshotID: snap1.SnapshotID, Ref: snap1.Nodes[1].Ref, Value: "4111", InlineValue: true})
		if ccErr == nil || ccErr.(*safety.SafetyError).Code != safety.ErrCodePolicyDenied {
			t.Fatalf("shipping cc-number inline fill err = %v, want POLICY_DENIED", ccErr)
		}
		// Toggle DOM type="password" -> "text" and re-snapshot in same document: sticky e.Sensitive stays true.
		fc.mu.Lock()
		fc.domNodes[100] = domNodeInfo{Tag: "input", Attrs: map[string]string{"type": "text"}}
		fc.mu.Unlock()
		snap2, err := ag.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		// Trigger APPROVAL_REQUIRED using valid non-inline fill first, approve it, then
		// attempt InlineValue=true with that ApprovalID -> must reject POLICY_DENIED WITHOUT consuming ApprovalID!
		_, reqErr := ag.Fill(context.Background(), FillInput{SnapshotID: snap2.SnapshotID, Ref: snap2.Nodes[0].Ref, Value: "RealSecret", InlineValue: false})
		var se *safety.SafetyError
		if !errors.As(reqErr, &se) || se.Code != safety.ErrCodeApprovalRequired {
			t.Fatalf("expected APPROVAL_REQUIRED, got %v", reqErr)
		}
		apID := se.Details["approval_id"].(string)
		if err := store.Approver().Approve(apID); err != nil {
			t.Fatal(err)
		}
		_, inlineErr := ag.Fill(context.Background(), FillInput{SnapshotID: snap2.SnapshotID, Ref: snap2.Nodes[0].Ref, Value: "LeakedLiteral", InlineValue: true, ApprovalID: apID})
		if inlineErr == nil || inlineErr.(*safety.SafetyError).Code != safety.ErrCodePolicyDenied {
			t.Fatalf("sticky sensitive inline fill err = %v, want POLICY_DENIED", inlineErr)
		}
		// Retry with InlineValue=false using SAME apID -> proves token was NOT consumed!
		res, err := ag.Fill(context.Background(), FillInput{SnapshotID: snap2.SnapshotID, Ref: snap2.Nodes[0].Ref, Value: "RealSecret", InlineValue: false, ApprovalID: apID})
		if err != nil || !res.OK {
			t.Fatalf("retrying unconsumed approval failed: %+v err=%v", res, err)
		}
	})

	// --- F-07: Screenshot probes sensitivity pre-Snapshot, autocomplete fingerprint, stale before approval ---
	t.Run("F07 pre-snapshot screenshot probe autocomplete fp and stale ref before approval", func(t *testing.T) {
		for _, tc := range []struct {
			mode safety.Mode
			want safety.ErrorCode
		}{
			{safety.ModeReadOnly, safety.ErrCodePolicyDenied},
			{safety.ModeInteractiveApproval, safety.ErrCodeApprovalRequired},
		} {
			fc := newFakeClient()
			ag, _, _, _ := newTestAgent(t, tc.mode, fc)
			_, err := ag.Screenshot(context.Background(), ScreenshotInput{})
			var se *safety.SafetyError
			if !errors.As(err, &se) || se.Code != tc.want {
				t.Fatalf("mode=%s pre-snapshot sensitive screenshot err=%v, want %s", tc.mode, err, tc.want)
			}
		}

		// Stale node on sensitive button must return STALE_REF immediately without issuing approval.
		fc := newFakeClient()
		ag, _, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)
		snap, err := ag.Snapshot(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var payRef, pwRef int
		for _, n := range snap.Nodes {
			if n.Name == "Pay" {
				payRef = n.Ref
			}
			if n.Name == "Password" {
				pwRef = n.Ref
			}
		}
		// Change autocomplete on password ref -> STALE_REF.
		fc.mu.Lock()
		fc.domNodes[11] = domNodeInfo{Tag: "input", Attrs: map[string]string{"type": "password", "autocomplete": "new-password"}}
		fc.mu.Unlock()
		if _, err := ag.Fill(context.Background(), FillInput{SnapshotID: snap.SnapshotID, Ref: pwRef, Value: "x"}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeStaleRef {
			t.Fatalf("autocomplete drift err = %v, want STALE_REF", err)
		}
		// Delete DOM node for sensitive Pay button -> returns STALE_REF (not APPROVAL_REQUIRED).
		fc.mu.Lock()
		delete(fc.domNodes, 13)
		fc.mu.Unlock()
		if _, err := ag.Click(context.Background(), ActionInput{SnapshotID: snap.SnapshotID, Ref: payRef}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeStaleRef {
			t.Fatalf("missing sensitive node click err = %v, want STALE_REF", err)
		}
	})

	// --- F-08: Goto failure restores origin, audits timeout/SSRF, catches 302 redirect & fragment sensitivity ---
	t.Run("F08 goto restore origin timeout audit redirect SSRF and fragment sensitivity", func(t *testing.T) {
		var onDecision func(proxy.Decision)
		aud := &memAuditLog{}
		sess, err := session.Open(context.Background(), session.Options{
			Mode: safety.ModeInteractiveApproval,
			EgressCheck: func(context.Context, egress.Config) (egress.Report, error) {
				return egress.Report{Enforced: true}, nil
			},
			StartProxy: func(cfg proxy.Config) (session.ProxyInstance, error) {
				onDecision = cfg.OnDecision
				return stubProxy{addr: "127.0.0.1:45088"}, nil
			},
			Launcher: func(context.Context, cdp.Options) (session.Engine, error) {
				return newStubEngine(), nil
			},
			MemoryReader: session.MemoryReaderFunc(func(context.Context, int) (session.MemorySample, error) {
				return session.MemorySample{Bytes: 100, Source: "pss", Procs: 1}, nil
			}),
			AuditLogger: aud,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		fc := newFakeClient()
		store := safety.NewApprovalStore(safety.ApprovalConfig{})
		ag, err := New(sess, Config{
			Gate:            store.Gate(),
			DOMQuiet:        10 * time.Millisecond,
			DOMQuietCeiling: 50 * time.Millisecond,
			testClient:      fc,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Initial good navigation to sensitive page + snapshot sets origin + lastSens.
		if _, err := ag.Goto(context.Background(), GotoInput{URL: "https://shop.example/pay"}); err != nil {
			t.Fatal(err)
		}
		if _, err := ag.Snapshot(context.Background()); err != nil {
			t.Fatal(err)
		}

		// Same-document #fragment nav preserves lastSens == true -> Screenshot still needs approval.
		if _, err := ag.Goto(context.Background(), GotoInput{URL: "https://shop.example/pay#confirm"}); err != nil {
			t.Fatal(err)
		}
		if _, err := ag.Screenshot(context.Background(), ScreenshotInput{}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeApprovalRequired {
			t.Fatalf("fragment goto lost sensitivity: %v", err)
		}

		// Simulated NAV_TIMEOUT restores prevOrigin ("https://shop.example") and records audit entry.
		fc.mu.Lock()
		fc.navErr = context.DeadlineExceeded
		fc.mu.Unlock()
		if _, err := ag.Goto(context.Background(), GotoInput{URL: "https://slow.example/hang"}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeNavTimeout {
			t.Fatalf("timeout goto err = %v, want NAV_TIMEOUT", err)
		}
		if got := sess.PageOrigin(); got != "https://shop.example" {
			t.Fatalf("PageOrigin after failed Goto = %q, want https://shop.example", got)
		}

		// Simulated 302 redirect from https://pub.example/redir -> 127.0.0.1 recorded by proxy DURING Navigate.
		fc.mu.Lock()
		fc.navErr = errors.New("cdp: navigate: aborted")
		fc.navHook = func(string) {
			if onDecision != nil {
				onDecision(proxy.Decision{Host: "127.0.0.1", Allowed: false, Reason: "blocked private/loopback ip"})
			}
		}
		fc.mu.Unlock()
		if _, err := ag.Goto(context.Background(), GotoInput{URL: "https://pub.example/redir"}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeSSRFBlocked {
			t.Fatalf("302 redirect to loopback err = %v, want SSRF_BLOCKED", err)
		}
		fc.mu.Lock()
		fc.navHook = nil
		fc.mu.Unlock()
		if got := sess.PageOrigin(); got != "https://shop.example" {
			t.Fatalf("PageOrigin after SSRF redirect = %q, want https://shop.example", got)
		}
		aud.mu.Lock()
		entries := append([]audit.Entry(nil), aud.entries...)
		aud.mu.Unlock()
		var sawTimeout, sawSSRF bool
		for _, e := range entries {
			if e.Outcome == string(safety.ErrCodeNavTimeout) {
				sawTimeout = true
			}
			if e.Outcome == string(safety.ErrCodeSSRFBlocked) && e.Decision == audit.DecisionDeny {
				sawSSRF = true
			}
		}
		if !sawTimeout || !sawSSRF {
			t.Fatalf("expected NAV_TIMEOUT & SSRF_BLOCKED audit entries, got %+v", entries)
		}
	})

	// --- F-10: Scroll Ref=0 enforces SnapshotID + InsertText clears, checks focus & releases object ---
	t.Run("F10 scroll validates SnapshotID when Ref is zero", func(t *testing.T) {
		fc := newFakeClient()
		ag, _, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, fc)
		if _, err := ag.Scroll(context.Background(), ScrollInput{Direction: "down"}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeStaleRef {
			t.Fatalf("Scroll missing SnapshotID err = %v, want STALE_REF", err)
		}
		if _, err := ag.Snapshot(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := ag.Scroll(context.Background(), ScrollInput{SnapshotID: "snap_wrong", Direction: "down"}); err == nil || err.(*safety.SafetyError).Code != safety.ErrCodeStaleRef {
			t.Fatalf("Scroll wrong SnapshotID err = %v, want STALE_REF", err)
		}
	})

	t.Run("F10 InsertText clears value checks focus and releases remote object without JS secret leak", func(t *testing.T) {
		for _, prepVal := range []string{"ok", "focus_lost"} {
			var calls []string
			var prepFnDecl string
			var insertedText string
			var releasedObj string
			conn := &driverMockConn{
				fn: func(method string, params any, result any) error {
					calls = append(calls, method)
					switch method {
					case "DOM.getContentQuads":
						b, _ := json.Marshal(map[string]any{"quads": [][]float64{{10, 10, 110, 10, 110, 40, 10, 40}}})
						_ = json.Unmarshal(b, result)
					case "DOM.resolveNode":
						b, _ := json.Marshal(map[string]any{"object": map[string]any{"objectId": "obj_99"}})
						_ = json.Unmarshal(b, result)
					case "Runtime.callFunctionOn":
						m, _ := params.(map[string]any)
						decl, _ := m["functionDeclaration"].(string)
						if strings.Contains(decl, "pointerEvents") {
							b, _ := json.Marshal(map[string]any{"result": map[string]any{"value": "ok"}})
							_ = json.Unmarshal(b, result)
						} else {
							prepFnDecl = decl
							b, _ := json.Marshal(map[string]any{"result": map[string]any{"value": prepVal}})
							_ = json.Unmarshal(b, result)
						}
					case "Input.insertText":
						m, _ := params.(map[string]any)
						insertedText, _ = m["text"].(string)
					case "Runtime.releaseObject":
						m, _ := params.(map[string]any)
						releasedObj, _ = m["objectId"].(string)
					}
					return nil
				},
			}
			drv := &cdpClient{conn: conn}
			err := drv.InsertText(context.Background(), "cs_1", 10, "MySecret!Value")
			if releasedObj != "obj_99" {
				t.Fatalf("%s: Runtime.releaseObject not called (got %q)", prepVal, releasedObj)
			}
			if strings.Contains(prepFnDecl, "MySecret!Value") {
				t.Fatal("secret value leaked into Runtime.callFunctionOn declaration")
			}
			if prepVal == "ok" {
				if err != nil || insertedText != "MySecret!Value" || !strings.Contains(prepFnDecl, `this.value = ""`) {
					t.Fatalf("ok InsertText err=%v inserted=%q calls=%v", err, insertedText, calls)
				}
			} else {
				var se *safety.SafetyError
				if !errors.As(err, &se) || se.Code != safety.ErrCodeNotInteractable || insertedText != "" {
					t.Fatalf("focus_lost InsertText err=%v inserted=%q, want NOT_INTERACTABLE", err, insertedText)
				}
			}
		}
	})
}

func TestSharedInteractabilityChecksAndDriverMethods(t *testing.T) {
	failureCases := []struct {
		name      string
		quads     [][]float64
		quadErr   error
		checkCode string
	}{
		{name: "no_quads", quads: nil, checkCode: "ok"},
		{name: "quad_error", quadErr: errors.New("stale node"), checkCode: "ok"},
		{name: "disabled", quads: [][]float64{{10, 10, 90, 10, 90, 40, 10, 40}}, checkCode: "disabled"},
		{name: "aria_disabled", quads: [][]float64{{10, 10, 90, 10, 90, 40, 10, 40}}, checkCode: "aria_disabled"},
		{name: "hidden", quads: [][]float64{{10, 10, 90, 10, 90, 40, 10, 40}}, checkCode: "hidden"},
		{name: "pointer_events_none", quads: [][]float64{{10, 10, 90, 10, 90, 40, 10, 40}}, checkCode: "pointer_events_none"},
		{name: "zero_dimensions", quads: [][]float64{{10, 10, 10, 10, 10, 40, 10, 40}}, checkCode: "zero_dimensions"},
		{name: "outside_viewport", quads: [][]float64{{10, 10, 90, 10, 90, 40, 10, 40}}, checkCode: "outside_viewport"},
		{name: "obscured", quads: [][]float64{{10, 10, 90, 10, 90, 40, 10, 40}}, checkCode: "obscured"},
	}

	for _, tc := range failureCases {
		for _, op := range []string{"click", "insert", "select"} {
			var resolved, released bool
			var dispatchedMouse, insertedText bool
			conn := &driverMockConn{
				fn: func(method string, params any, result any) error {
					switch method {
					case "DOM.getContentQuads":
						if tc.quadErr != nil {
							return tc.quadErr
						}
						b, _ := json.Marshal(map[string]any{"quads": tc.quads})
						_ = json.Unmarshal(b, result)
					case "DOM.resolveNode":
						resolved = true
						b, _ := json.Marshal(map[string]any{"object": map[string]any{"objectId": "obj_i"}})
						_ = json.Unmarshal(b, result)
					case "Runtime.callFunctionOn":
						b, _ := json.Marshal(map[string]any{"result": map[string]any{"value": tc.checkCode}})
						_ = json.Unmarshal(b, result)
					case "Runtime.releaseObject":
						released = true
					case "Input.dispatchMouseEvent":
						dispatchedMouse = true
					case "Input.insertText":
						insertedText = true
					}
					return nil
				},
			}
			drv := &cdpClient{conn: conn}
			var err error
			switch op {
			case "click":
				err = drv.ClickNode(context.Background(), "cs_1", 50)
			case "insert":
				err = drv.InsertText(context.Background(), "cs_1", 50, "secret")
			case "select":
				err = drv.SelectOption(context.Background(), "cs_1", 50, "optA")
			}
			var se *safety.SafetyError
			if !errors.As(err, &se) || se.Code != safety.ErrCodeNotInteractable {
				t.Fatalf("%s/%s: err=%v, want NOT_INTERACTABLE", tc.name, op, err)
			}
			if dispatchedMouse || insertedText {
				t.Fatalf("%s/%s dispatched input despite NOT_INTERACTABLE", tc.name, op)
			}
			if resolved && !released {
				t.Fatalf("%s/%s leaked remote object", tc.name, op)
			}
		}
	}

	// Verify ClickNode & SelectOption happy paths release object, use quad center, and probe shadow DOM.
	var clickX, clickY float64
	var checkDecl string
	var selectArgs []map[string]any
	conn := &driverMockConn{
		fn: func(method string, params any, result any) error {
			switch method {
			case "DOM.getContentQuads":
				b, _ := json.Marshal(map[string]any{"quads": [][]float64{{20, 40, 100, 40, 100, 80, 20, 80}}})
				_ = json.Unmarshal(b, result)
			case "DOM.resolveNode":
				b, _ := json.Marshal(map[string]any{"object": map[string]any{"objectId": "obj_ok"}})
				_ = json.Unmarshal(b, result)
			case "Runtime.callFunctionOn":
				m, _ := params.(map[string]any)
				decl, _ := m["functionDeclaration"].(string)
				if strings.Contains(decl, "pointerEvents") {
					checkDecl = decl
					b, _ := json.Marshal(map[string]any{"result": map[string]any{"value": "ok"}})
					_ = json.Unmarshal(b, result)
				} else {
					selectArgs, _ = m["arguments"].([]map[string]any)
					b, _ := json.Marshal(map[string]any{"result": map[string]any{"value": true}})
					_ = json.Unmarshal(b, result)
				}
			case "Input.dispatchMouseEvent":
				m, _ := params.(map[string]any)
				clickX, _ = m["x"].(float64)
				clickY, _ = m["y"].(float64)
			}
			return nil
		},
	}
	drv := &cdpClient{conn: conn}
	if err := drv.ClickNode(context.Background(), "cs_1", 51); err != nil {
		t.Fatalf("ClickNode happy path failed: %v", err)
	}
	if clickX != 60 || clickY != 60 {
		t.Fatalf("ClickNode clicked (%v, %v), want (60, 60)", clickX, clickY)
	}
	if !strings.Contains(checkDecl, "getRootNode") || !strings.Contains(checkDecl, "assignedSlot") || !strings.Contains(checkDecl, "cur.host") {
		t.Fatalf("ensureInteractable missing Shadow DOM / slot handling:\n%s", checkDecl)
	}
	if err := drv.SelectOption(context.Background(), "cs_1", 52, "val';alert(1)"); err != nil {
		t.Fatalf("SelectOption happy path failed: %v", err)
	}
	if len(selectArgs) != 1 || selectArgs[0]["value"] != "val';alert(1)" {
		t.Fatalf("SelectOption expected 1 JSON argument with option value, got %+v", selectArgs)
	}
}

func TestAgentSnapshotOptionsAndExtractFormats(t *testing.T) {
	c := newFakeClient()
	c.pageURL = "https://shop.example/doc"
	c.pageTitle = "Catalog"
	c.axNodes = []rawAXNode{
		{NodeID: "1", Role: strVal("RootWebArea"), ChildIDs: []string{"2", "3", "4", "5", "6"}},
		{NodeID: "2", ParentID: "1", Role: strVal("heading"), Name: strVal("Welcome"), BackendDOMNodeID: 10},
		{NodeID: "3", ParentID: "1", Role: strVal("paragraph"), Name: strVal("Intro copy"), BackendDOMNodeID: 11},
		{NodeID: "4", ParentID: "1", Role: strVal("link"), Name: strVal("Home"), BackendDOMNodeID: 12},
		{NodeID: "5", ParentID: "1", Role: strVal("button"), Name: strVal("Open Filter"), BackendDOMNodeID: 13},
		{NodeID: "6", ParentID: "1", Role: strVal("textbox"), Name: strVal("Token"), Value: strVal("secret123"), BackendDOMNodeID: 14},
	}
	c.domNodes[10] = domNodeInfo{Tag: "h1"}
	c.domNodes[11] = domNodeInfo{Tag: "p"}
	c.domNodes[12] = domNodeInfo{Tag: "a", Attrs: map[string]string{"href": "/home"}}
	c.domNodes[13] = domNodeInfo{Tag: "button"}
	c.domNodes[14] = domNodeInfo{Tag: "input", Attrs: map[string]string{"type": "password"}}

	ag, _, _, _ := newTestAgent(t, safety.ModeInteractiveApproval, c)
	snap, err := ag.SnapshotWithOptions(context.Background(), SnapshotOptions{InteractiveOnly: true})
	if err != nil {
		t.Fatalf("SnapshotWithOptions failed: %v", err)
	}
	if snap.FilteredCount != 2 || snap.Truncated || len(snap.Nodes) != 3 {
		t.Fatalf("SnapshotWithOptions = filtered=%d truncated=%v len=%d, want 2/false/3",
			snap.FilteredCount, snap.Truncated, len(snap.Nodes))
	}

	txtRes, err := ag.ExtractWithOptions(context.Background(), ExtractOptions{})
	if err != nil {
		t.Fatalf("ExtractWithOptions(default) failed: %v", err)
	}
	if txtRes.Format != string(ExtractFormatText) || txtRes.Markdown != "" || len(txtRes.Items) == 0 || !txtRes.UntrustedData {
		t.Fatalf("unexpected default ExtractWithOptions result: %+v", txtRes)
	}

	mdRes, err := ag.ExtractWithOptions(context.Background(), ExtractOptions{Format: ExtractFormatMarkdown})
	if err != nil {
		t.Fatalf("ExtractWithOptions(markdown) failed: %v", err)
	}
	if mdRes.Format != string(ExtractFormatMarkdown) || !mdRes.UntrustedData {
		t.Fatalf("unexpected markdown format/untrusted: %+v", mdRes)
	}
	if !strings.Contains(mdRes.Markdown, "# Welcome") || !strings.Contains(mdRes.Markdown, "[Home](https://shop.example/home)") {
		t.Fatalf("unexpected extracted markdown:\n%s", mdRes.Markdown)
	}
	if strings.Contains(mdRes.Markdown, "secret123") {
		t.Fatalf("sensitive password leaked in extracted markdown:\n%s", mdRes.Markdown)
	}

	if _, err := ag.ExtractWithOptions(context.Background(), ExtractOptions{Format: "xml"}); err == nil {
		t.Fatal("unsupported Extract format must fail")
	} else {
		var se *safety.SafetyError
		if !errors.As(err, &se) || se.Code != safety.ErrCodePolicyDenied {
			t.Fatalf("unsupported format err=%v, want POLICY_DENIED", err)
		}
	}
}

type driverMockConn struct {
	fn func(method string, params any, result any) error
}

func (d *driverMockConn) Call(_ context.Context, _ string, method string, params, result any) error {
	return d.fn(method, params, result)
}
func (d *driverMockConn) Subscribe(string) (<-chan cdp.Event, func()) {
	ch := make(chan cdp.Event)
	return ch, func() { close(ch) }
}
