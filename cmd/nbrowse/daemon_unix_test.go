//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type unixFakeSession struct {
	id         string
	tid        string
	mode       safety.Mode
	profile    string
	store      *safety.ApprovalStore
	ledger     *agent.OutcomeLedger
	mu         sync.Mutex
	state      string
	gen        uint64
	snapSeq    int
	latestSnap string
	url        string
	failNext   bool
}

func (f *unixFakeSession) SessionID() string { return f.id }
func (f *unixFakeSession) TargetID() string  { return f.tid }
func (f *unixFakeSession) Mode() string      { return string(f.mode) }
func (f *unixFakeSession) Profile() string   { return f.profile }
func (f *unixFakeSession) EnginePid() int    { return 0 }
func (f *unixFakeSession) Approver() safety.Approver {
	return f.store.Approver()
}
func (f *unixFakeSession) State() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.state
}
func (f *unixFakeSession) Close() error {
	f.mu.Lock()
	f.state = "closed"
	f.mu.Unlock()
	return nil
}

func (f *unixFakeSession) Goto(_ context.Context, in agent.GotoInput) (*agent.GotoResult, error) {
	finish, err := f.ledger.AcquireMutation(safety.ActionGoto)
	if err != nil {
		return nil, err
	}
	defer finish(false, "")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.url = in.URL
	f.gen++
	return &agent.GotoResult{URL: f.url, Title: "Daemon Page", Generation: f.gen, UntrustedData: true}, nil
}

func (f *unixFakeSession) Snapshot(_ context.Context) (*agent.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snapSeq++
	if f.gen == 0 {
		f.gen = 1
	}
	f.latestSnap = fmt.Sprintf("snap_%04d", f.snapSeq)
	return &agent.Snapshot{
		SchemaVersion: 1,
		SessionID:     f.id,
		TargetID:      f.tid,
		SnapshotID:    f.latestSnap,
		Generation:    f.gen,
		FrameID:       "main",
		URL:           f.url,
		Title:         "Daemon Page",
		UntrustedData: true,
		Nodes: []agent.SnapshotNode{
			{Ref: 1, Role: "button", Name: "Pay now", FrameID: "main"},
			{Ref: 2, Role: "button", Name: "Toggle", FrameID: "main"},
		},
	}, nil
}

func (f *unixFakeSession) Extract(_ context.Context) (*agent.ExtractResult, error) {
	return &agent.ExtractResult{URL: f.url, Title: "Daemon Page", Generation: f.gen, UntrustedData: true}, nil
}

func (f *unixFakeSession) Click(_ context.Context, in agent.ActionInput) (*agent.ActionResult, error) {
	finish, err := f.ledger.AcquireMutation(safety.ActionClick)
	if err != nil {
		return nil, err
	}
	unknown := false
	defer func() { finish(unknown, "") }()

	f.mu.Lock()
	latest := f.latestSnap
	pageURL := f.url
	fail := f.failNext
	f.failNext = false
	f.mu.Unlock()
	if in.SnapshotID != latest {
		return nil, safety.NewError(safety.ErrCodeStaleRef, "STALE_REF", "stale ref", "snapshot", true, nil)
	}
	if in.Ref == 1 {
		fp := agent.ComputeFingerprint("button", "Pay now", "main", "button", "", pageURL, "")
		tuple := safety.Tuple{SessionID: f.id, TargetID: f.tid, SnapshotID: in.SnapshotID, Action: safety.ActionClick, Ref: in.Ref, Fingerprint: fp, URL: pageURL}
		if in.ApprovalID == "" {
			_, sErr := f.store.Gate().Request(tuple, safety.Summary{Action: safety.ActionClick, Origin: pageURL, Role: "button", Name: "Pay now", AgentIntent: in.Intent})
			return nil, sErr
		}
		if err := f.store.Gate().Consume(in.ApprovalID, tuple); err != nil {
			return nil, err
		}
	}
	if fail {
		unknown = true
		return nil, safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME", "simulated disconnect", "resolve", false, nil)
	}
	f.mu.Lock()
	f.gen++
	g := f.gen
	f.mu.Unlock()
	return &agent.ActionResult{OK: true, Generation: g, Settled: true}, nil
}

func (f *unixFakeSession) Fill(_ context.Context, _ agent.FillInput) (*agent.ActionResult, error) {
	return &agent.ActionResult{OK: true, Generation: f.gen, Settled: true}, nil
}
func (f *unixFakeSession) FillForm(_ context.Context, _ agent.FillFormInput) (*agent.FillFormResult, error) {
	return &agent.FillFormResult{OK: true, Generation: f.gen, Settled: true}, nil
}
func (f *unixFakeSession) Select(_ context.Context, _ agent.SelectInput) (*agent.ActionResult, error) {
	return &agent.ActionResult{OK: true, Generation: f.gen, Settled: true}, nil
}
func (f *unixFakeSession) PressKey(_ context.Context, _ agent.PressKeyInput) (*agent.ActionResult, error) {
	return &agent.ActionResult{OK: true, Generation: f.gen, Settled: true}, nil
}
func (f *unixFakeSession) Scroll(_ context.Context, _ agent.ScrollInput) (*agent.ActionResult, error) {
	return &agent.ActionResult{OK: true, Generation: f.gen, Settled: true}, nil
}
func (f *unixFakeSession) Screenshot(_ context.Context, _ agent.ScreenshotInput) (*agent.ScreenshotResult, error) {
	return &agent.ScreenshotResult{PNG: []byte("PNG"), MimeType: "image/png", UntrustedData: true}, nil
}
func (f *unixFakeSession) ResolveUnknownOutcome(res agent.UnknownResolution) error {
	return f.ledger.Resolve(res)
}

func TestUnixDaemonDualSocketPermissionsAndEndToEndFlow(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Seed a stale state file for a guaranteed-dead PID to verify crash reaping.
	stalePath := filepath.Join(runDir, "s_dead.state.json")
	if err := os.WriteFile(stalePath, []byte(`{"session_id":"s_dead","pid":999999}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var created *unixFakeSession
	var mu sync.Mutex
	openFn := func(_ context.Context, cfg agent.SessionConfig) (daemonSession, error) {
		mu.Lock()
		defer mu.Unlock()
		s := &unixFakeSession{
			id:      "s_unix_1",
			tid:     "t_unix_1",
			mode:    cfg.Mode,
			profile: cfg.ProfileMode,
			store:   safety.NewApprovalStore(safety.ApprovalConfig{}),
			ledger:  agent.NewOutcomeLedger(nil),
			state:   "running",
			url:     "https://example.com/",
		}
		created = s
		return s, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- serveDaemonUnix(ctx, runDir, 250*time.Millisecond, openFn)
	}()

	agentSock := filepath.Join(runDir, agentSocketName)
	adminSock := filepath.Join(runDir, adminSocketName)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := sendIPC(agentSock, "ping", nil); err == nil {
			if _, err := sendIPC(adminSock, "ping", nil); err == nil {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Dead state file must have been reaped.
	if _, err := os.Stat(stalePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale state file to be reaped, stat err=%v", err)
	}

	// Verify 0700 runDir and 0600 sockets.
	if info, err := os.Lstat(agentSock); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("agent.sock perm = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}
	if info, err := os.Lstat(adminSock); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("admin.sock perm = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// Security guarantee: agent.sock MUST reject approve/reject/resolve_unknown.
	for _, forbidden := range []string{"approve", "reject", "resolve_unknown", "inspect_approval"} {
		if _, err := sendIPC(agentSock, forbidden, map[string]any{"approval_id": "apr_x"}); err == nil {
			t.Fatalf("agent.sock must reject %s", forbidden)
		}
	}

	var ttyPrompts []string
	newDeps := func(confirmErr error) (cliDeps, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		return cliDeps{
			runDirFn:     func() (string, error) { return runDir, nil },
			ensureDaemon: func(string, time.Duration) error { return nil },
			sendIPC:      sendIPC,
			confirmTTY: func(line string) error {
				ttyPrompts = append(ttyPrompts, line)
				return confirmErr
			},
			lookupEnv: os.Getenv,
			stdout:    &out,
			stderr:    &errBuf,
		}, &out, &errBuf
	}

	// CLI start -> goto -> snapshot -> click (APPROVAL_REQUIRED, exit 3).
	d, out, errBuf := newDeps(nil)
	if code := runCLI(ctx, []string{"start", "--run-dir", runDir}, d); code != 0 {
		t.Fatalf("start exit=%d (%s)", code, errBuf.String())
	}
	var startRes map[string]any
	_ = json.Unmarshal(out.Bytes(), &startRes)
	sid := startRes["session_id"].(string)

	d, _, errBuf = newDeps(nil)
	if code := runCLI(ctx, []string{"goto", "--run-dir", runDir, "--session", sid, "https://example.com/pay"}, d); code != 0 {
		t.Fatalf("goto exit=%d (%s)", code, errBuf.String())
	}
	d, out, errBuf = newDeps(nil)
	if code := runCLI(ctx, []string{"snapshot", "--run-dir", runDir, "--session", sid}, d); code != 0 {
		t.Fatalf("snapshot exit=%d (%s)", code, errBuf.String())
	}
	var snapRes agent.Snapshot
	_ = json.Unmarshal(out.Bytes(), &snapRes)

	// Sensitive click -> exit 3 (APPROVAL_REQUIRED).
	d, _, errBuf = newDeps(nil)
	if code := runCLI(ctx, []string{"click", "--run-dir", runDir, "--session", sid, "--snapshot", snapRes.SnapshotID, "--intent", "line1\nline2", "1"}, d); code != 3 {
		t.Fatalf("sensitive click exit=%d, want 3 (%s)", code, errBuf.String())
	}
	var env cliErrorEnvelope
	_ = json.Unmarshal(errBuf.Bytes(), &env)
	approvalID := env.Error.Details["approval_id"].(string)

	// Without /dev/tty confirmation -> approve fails with exit 3 and does NOT grant.
	d, _, errBuf = newDeps(errors.New("no /dev/tty"))
	if code := runCLI(ctx, []string{"approve", "--run-dir", runDir, approvalID}, d); code != 3 {
		t.Fatalf("approve without tty exit=%d, want 3", code)
	}
	// Approve with TTY challenge via admin.sock succeeds.
	d, _, errBuf = newDeps(nil)
	if code := runCLI(ctx, []string{"approve", "--run-dir", runDir, approvalID}, d); code != 0 {
		t.Fatalf("approve exit=%d (%s)", code, errBuf.String())
	}
	if len(ttyPrompts) == 0 || strings.ContainsAny(ttyPrompts[len(ttyPrompts)-1], "\r\n") {
		t.Fatalf("invalid TTY prompt formatting: %v", ttyPrompts)
	}

	// Execute approved click -> exit 0.
	d, _, errBuf = newDeps(nil)
	if code := runCLI(ctx, []string{"click", "--run-dir", runDir, "--session", sid, "--snapshot", snapRes.SnapshotID, "--approval-id", approvalID, "1"}, d); code != 0 {
		t.Fatalf("approved click exit=%d (%s)", code, errBuf.String())
	}

	// Trigger UNKNOWN_OUTCOME -> exit 5 -> resolve-unknown via admin.sock + TTY -> exit 0.
	d, out, errBuf = newDeps(nil)
	_ = runCLI(ctx, []string{"snapshot", "--run-dir", runDir, "--session", sid}, d)
	_ = json.Unmarshal(out.Bytes(), &snapRes)
	mu.Lock()
	created.failNext = true
	mu.Unlock()
	d, _, errBuf = newDeps(nil)
	if code := runCLI(ctx, []string{"click", "--run-dir", runDir, "--session", sid, "--snapshot", snapRes.SnapshotID, "2"}, d); code != 5 {
		t.Fatalf("unknown outcome click exit=%d, want 5 (%s)", code, errBuf.String())
	}
	d, _, errBuf = newDeps(nil)
	if code := runCLI(ctx, []string{"resolve-unknown", "--run-dir", runDir, "--session", sid, "--note", "checked page unchanged"}, d); code != 0 {
		t.Fatalf("resolve-unknown exit=%d (%s)", code, errBuf.String())
	}

	// Close session -> daemon should auto-exit via --exit-after-idle (250ms).
	d, _, errBuf = newDeps(nil)
	if code := runCLI(ctx, []string{"close", "--run-dir", runDir, "--session", sid}, d); code != 0 {
		t.Fatalf("close exit=%d (%s)", code, errBuf.String())
	}
	select {
	case err := <-srvErrCh:
		if err != nil {
			t.Fatalf("daemon exited with error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("daemon did not exit after --exit-after-idle")
	}
}
