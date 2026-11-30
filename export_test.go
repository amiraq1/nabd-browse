package nabdbrowse

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

// FakeBackendController drives test scenarios in browse_external_test.go
// without requiring a live Chromium binary.
type FakeBackendController struct {
	SimulateUnknownOnNextClick atomic.Bool
	SimulatePageNavOnSnap      atomic.Bool
}

// WithFakeBackend injects a deterministic in-memory backend backed by
// safety.ApprovalStore, safety.Classify, and agent.OutcomeLedger.
func WithFakeBackend(ctrl *FakeBackendController) func(*Options) {
	return func(o *Options) {
		o.testSessionFactory = func(_ context.Context, opts Options) (sessionBackend, error) {
			mode := safety.Mode(opts.Mode)
			if mode == "" {
				mode = safety.ModeInteractiveApproval
			}
			parsed, err := safety.ParseMode(string(mode))
			if err != nil {
				return nil, err
			}
			store := safety.NewApprovalStore(safety.ApprovalConfig{TTL: opts.ApprovalTTL, Now: opts.Now})
			return &fakeSessionBackend{
				id:     "s_pubtest",
				tid:    "t_pubtest",
				mode:   parsed,
				store:  store,
				ledger: agent.NewOutcomeLedger(opts.Now),
				ctrl:   ctrl,
				url:    "https://example.com/",
			}, nil
		}
	}
}

type fakeSessionBackend struct {
	id     string
	tid    string
	mode   safety.Mode
	store  *safety.ApprovalStore
	ledger *agent.OutcomeLedger
	ctrl   *FakeBackendController

	mu         sync.Mutex
	closed     bool
	gen        uint64
	snapSeq    int
	latestSnap string
	url        string
}

func (f *fakeSessionBackend) ID() string                { return f.id }
func (f *fakeSessionBackend) TargetID() string          { return f.tid }
func (f *fakeSessionBackend) Mode() safety.Mode         { return f.mode }
func (f *fakeSessionBackend) Approver() safety.Approver { return f.store.Approver() }

func (f *fakeSessionBackend) Generation() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gen
}

func (f *fakeSessionBackend) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeSessionBackend) Goto(_ context.Context, in agent.GotoInput) (*agent.GotoResult, error) {
	finish, err := f.ledger.AcquireMutation(safety.ActionGoto)
	if err != nil {
		return nil, err
	}
	defer finish(false, "")
	class, sErr := safety.Classify(safety.ActionInput{Mode: f.mode, Action: safety.ActionGoto, URL: in.URL})
	if sErr != nil && class.Level == safety.DecisionDeny {
		return nil, sErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.url = in.URL
	f.gen++
	return &agent.GotoResult{URL: f.url, Title: "Test Page", Generation: f.gen, UntrustedData: true}, nil
}

func (f *fakeSessionBackend) Snapshot(ctx context.Context) (*agent.Snapshot, error) {
	return f.SnapshotWithOptions(ctx, agent.SnapshotOptions{})
}

func (f *fakeSessionBackend) SnapshotWithOptions(_ context.Context, opts agent.SnapshotOptions) (*agent.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snapSeq++
	if f.gen == 0 {
		f.gen = 1
	}
	f.latestSnap = fmt.Sprintf("snap_%04d", f.snapSeq)
	nodes := []agent.SnapshotNode{
		{Ref: 1, Role: "textbox", Name: "Email", Value: "", FrameID: "main"},
		{Ref: 2, Role: "textbox", Name: "Password", Redacted: true, FrameID: "main"},
		{Ref: 3, Role: "button", Name: "Pay now", FrameID: "main"},
		{Ref: 4, Role: "button", Name: "Details", FrameID: "main"},
	}
	filtered := 0
	if !opts.InteractiveOnly {
		nodes = append(nodes, agent.SnapshotNode{Ref: 5, Role: "heading", Name: "Test Page", FrameID: "main"})
	} else {
		filtered = 1
	}
	return &agent.Snapshot{
		SchemaVersion: agent.SnapshotSchemaVersion,
		SessionID:     f.id,
		TargetID:      f.tid,
		SnapshotID:    f.latestSnap,
		Generation:    f.gen,
		FrameID:       "main",
		URL:           f.url,
		Title:         "Test Page",
		UntrustedData: true,
		FilteredCount: filtered,
		Nodes:         nodes,
	}, nil
}

func (f *fakeSessionBackend) Extract(ctx context.Context) (*agent.ExtractResult, error) {
	return f.ExtractWithOptions(ctx, agent.ExtractOptions{Format: agent.ExtractFormatText})
}

func (f *fakeSessionBackend) ExtractWithOptions(_ context.Context, opts agent.ExtractOptions) (*agent.ExtractResult, error) {
	fmtStr := string(opts.Format)
	if fmtStr == "" {
		fmtStr = string(agent.ExtractFormatText)
	}
	if fmtStr != string(agent.ExtractFormatText) && fmtStr != string(agent.ExtractFormatMarkdown) {
		return nil, safety.NewPolicyDenied("INVALID_EXTRACT_FORMAT", "unsupported extract format")
	}
	md := ""
	if fmtStr == string(agent.ExtractFormatMarkdown) {
		md = "# Test Page"
	}
	return &agent.ExtractResult{
		URL:           f.url,
		Title:         "Test Page",
		Generation:    f.Generation(),
		UntrustedData: true,
		Format:        fmtStr,
		Markdown:      md,
		Items:         []agent.ExtractItem{{Ref: 1, Role: "heading", Name: "Test Page"}},
	}, nil
}

func (f *fakeSessionBackend) Click(_ context.Context, in agent.ActionInput) (*agent.ActionResult, error) {
	finish, err := f.ledger.AcquireMutation(safety.ActionClick)
	if err != nil {
		return nil, err
	}
	unknown := false
	defer func() { finish(unknown, "") }()

	f.mu.Lock()
	latest := f.latestSnap
	pageURL := f.url
	f.mu.Unlock()
	if in.SnapshotID == "" || in.SnapshotID != latest || in.Ref <= 0 {
		return nil, safety.NewError(safety.ErrCodeStaleRef, "STALE_REF", "stale or missing ref", "snapshot", true, nil)
	}

	name := "Details"
	if in.Ref == 3 {
		name = "Pay now"
	}
	fp := agent.ComputeFingerprint("button", name, "main", "button", "", "", pageURL, "", false)
	class, sErr := safety.Classify(safety.ActionInput{
		Mode: f.mode, Action: safety.ActionClick, Role: "button", Name: name, PageURL: pageURL,
	})
	if sErr != nil && class.Level == safety.DecisionDeny {
		return nil, sErr
	}
	if class.Level == safety.DecisionApprove {
		tuple := safety.Tuple{SessionID: f.id, TargetID: f.tid, SnapshotID: in.SnapshotID, Action: safety.ActionClick, Ref: in.Ref, Fingerprint: fp, URL: pageURL}
		if in.ApprovalID == "" {
			_, reqErr := f.store.Gate().Request(tuple, safety.Summary{Action: safety.ActionClick, Origin: pageURL, Role: "button", Name: name, AgentIntent: in.Intent})
			return nil, reqErr
		}
		if err := f.store.Gate().Consume(in.ApprovalID, tuple); err != nil {
			return nil, err
		}
	}
	if f.ctrl != nil && f.ctrl.SimulateUnknownOnNextClick.Swap(false) {
		unknown = true
		return nil, safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME", "simulated disconnect", "resolve", false, nil)
	}
	f.mu.Lock()
	f.gen++
	gen := f.gen
	f.mu.Unlock()
	return &agent.ActionResult{OK: true, Generation: gen, Settled: true}, nil
}

func (f *fakeSessionBackend) Fill(_ context.Context, in agent.FillInput) (*agent.ActionResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if in.SnapshotID != f.latestSnap || in.Ref <= 0 {
		return nil, safety.NewError(safety.ErrCodeStaleRef, "STALE_REF", "stale ref", "snapshot", true, nil)
	}
	f.gen++
	return &agent.ActionResult{OK: true, Generation: f.gen, Settled: true}, nil
}

func (f *fakeSessionBackend) FillForm(_ context.Context, in agent.FillFormInput) (*agent.FillFormResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if in.SnapshotID != f.latestSnap || len(in.Fields) == 0 {
		return nil, safety.NewError(safety.ErrCodeStaleRef, "STALE_REF", "stale ref", "snapshot", true, nil)
	}
	f.gen++
	results := make([]agent.FillFieldResult, len(in.Fields))
	for i, fld := range in.Fields {
		results[i] = agent.FillFieldResult{Ref: fld.Ref, Status: "filled"}
	}
	return &agent.FillFormResult{OK: true, Generation: f.gen, Settled: true, Results: results}, nil
}

func (f *fakeSessionBackend) Select(_ context.Context, in agent.SelectInput) (*agent.ActionResult, error) {
	return &agent.ActionResult{OK: true, Generation: f.Generation(), Settled: true}, nil
}

func (f *fakeSessionBackend) PressKey(_ context.Context, in agent.PressKeyInput) (*agent.ActionResult, error) {
	return &agent.ActionResult{OK: true, Generation: f.Generation(), Settled: true}, nil
}

func (f *fakeSessionBackend) Scroll(_ context.Context, in agent.ScrollInput) (*agent.ActionResult, error) {
	return &agent.ActionResult{OK: true, Generation: f.Generation(), Settled: true}, nil
}

func (f *fakeSessionBackend) Screenshot(_ context.Context, _ agent.ScreenshotInput) (*agent.ScreenshotResult, error) {
	return &agent.ScreenshotResult{PNG: []byte("PNG"), MimeType: "image/png", UntrustedData: true}, nil
}

func (f *fakeSessionBackend) ResolveUnknownOutcome(res agent.UnknownResolution) error {
	if res.ResolvedBy == "" || res.Note == "" {
		return errors.New("resolved_by and note required")
	}
	return f.ledger.Resolve(res)
}
