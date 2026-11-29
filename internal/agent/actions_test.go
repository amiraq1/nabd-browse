package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

func (stubPage) TargetID() string               { return "t_agent" }
func (stubPage) SessionID() string              { return "cs_agent" }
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
	defer f.mu.Unlock()
	if f.navErr != nil {
		return f.navErr
	}
	f.pageURL = rawURL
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

	// 2. Scroll with Ref=0 scrolls page; quiet ceiling returns settled=false without error.
	fc.mu.Lock()
	fc.quietResult = false
	fc.mu.Unlock()
	scRes, err := ag.Scroll(context.Background(), ScrollInput{Direction: "down"})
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
