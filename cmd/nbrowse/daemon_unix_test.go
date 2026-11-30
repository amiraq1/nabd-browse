//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type unixFakeSession struct {
	id         string
	tid        string
	mode       safety.Mode
	profile    string
	profileDir string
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

func (f *unixFakeSession) SessionID() string  { return f.id }
func (f *unixFakeSession) TargetID() string   { return f.tid }
func (f *unixFakeSession) Mode() string       { return string(f.mode) }
func (f *unixFakeSession) Profile() string    { return f.profile }
func (f *unixFakeSession) ProfileDir() string { return f.profileDir }
func (f *unixFakeSession) EnginePid() int     { return 0 }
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

func (f *unixFakeSession) Snapshot(ctx context.Context) (*agent.Snapshot, error) {
	return f.SnapshotWithOptions(ctx, agent.SnapshotOptions{})
}

func (f *unixFakeSession) SnapshotWithOptions(_ context.Context, opts agent.SnapshotOptions) (*agent.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snapSeq++
	if f.gen == 0 {
		f.gen = 1
	}
	f.latestSnap = fmt.Sprintf("snap_%04d", f.snapSeq)
	nodes := []agent.SnapshotNode{
		{Ref: 1, Role: "button", Name: "Pay now", FrameID: "main"},
		{Ref: 2, Role: "button", Name: "Toggle", FrameID: "main"},
	}
	filtered := 0
	if !opts.InteractiveOnly {
		nodes = append(nodes, agent.SnapshotNode{Ref: 3, Role: "heading", Name: "Daemon Page", FrameID: "main"})
	} else {
		filtered = 1
	}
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
		FilteredCount: filtered,
		Nodes:         nodes,
	}, nil
}

func (f *unixFakeSession) Extract(ctx context.Context) (*agent.ExtractResult, error) {
	return f.ExtractWithOptions(ctx, agent.ExtractOptions{Format: agent.ExtractFormatText})
}

func (f *unixFakeSession) ExtractWithOptions(_ context.Context, opts agent.ExtractOptions) (*agent.ExtractResult, error) {
	fmtStr := strings.ToLower(strings.TrimSpace(string(opts.Format)))
	if fmtStr == "" {
		fmtStr = string(agent.ExtractFormatText)
	}
	if fmtStr != string(agent.ExtractFormatText) && fmtStr != string(agent.ExtractFormatMarkdown) {
		return nil, safety.NewPolicyDenied("INVALID_EXTRACT_FORMAT", "unsupported extract format")
	}
	md := ""
	if fmtStr == string(agent.ExtractFormatMarkdown) {
		md = "# Daemon Page"
	}
	return &agent.ExtractResult{
		URL:           f.url,
		Title:         "Daemon Page",
		Generation:    f.gen,
		UntrustedData: true,
		Format:        fmtStr,
		Markdown:      md,
	}, nil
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
		fp := agent.ComputeFingerprint("button", "Pay now", "main", "button", "", "", pageURL, "", false)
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
	t.Setenv("NBROWSE_AUDIT_DIR", filepath.Join(t.TempDir(), "audit"))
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
	for _, forbidden := range []string{"approve", "reject", "resolve_unknown", "inspect_approval", "begin_resolve_unknown"} {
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

func TestF04F06F11DaemonAuditChallengesEngineMatchAndConnDeadlines(t *testing.T) {
	auditDir := filepath.Join(t.TempDir(), "daemon-audit")
	t.Setenv("NBROWSE_AUDIT_DIR", auditDir)
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var fake *unixFakeSession
	openFn := func(_ context.Context, cfg agent.SessionConfig) (daemonSession, error) {
		if cfg.AuditLogger == nil {
			t.Fatal("daemon did not wire AuditLogger into SessionConfig (F-04)")
		}
		_, _ = cfg.AuditLogger.Append(audit.Entry{
			SessionID: "s_f06",
			Action:    "start",
			Decision:  audit.DecisionAllow,
			Outcome:   audit.OutcomeConfirmed,
		})
		fake = &unixFakeSession{
			id:         "s_f06",
			tid:        "t_f06",
			mode:       cfg.Mode,
			profile:    cfg.ProfileMode,
			profileDir: "/tmp/nabd-profile-f06",
			store:      safety.NewApprovalStore(safety.ApprovalConfig{}),
			ledger:     agent.NewOutcomeLedger(nil),
			state:      "running",
			url:        "https://example.com/",
		}
		return fake, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- serveDaemonUnixWithAudit(ctx, runDir, auditDir, 0, openFn)
	}()

	agentSock := filepath.Join(runDir, agentSocketName)
	adminSock := filepath.Join(runDir, adminSocketName)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := sendIPC(adminSock, "ping", nil); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Start session and trigger APPROVAL_REQUIRED.
	if _, err := sendIPC(agentSock, "start", map[string]any{}); err != nil {
		t.Fatal(err)
	}
	snapRaw, err := sendIPC(agentSock, "snapshot", map[string]any{"session_id": "s_f06"})
	if err != nil {
		t.Fatal(err)
	}
	var snap agent.Snapshot
	_ = json.Unmarshal(snapRaw, &snap)

	_, clkErr := sendIPC(agentSock, "click", map[string]any{"session_id": "s_f06", "snapshot_id": snap.SnapshotID, "ref": 1})
	var se *safety.SafetyError
	if !errors.As(clkErr, &se) || se.Code != safety.ErrCodeApprovalRequired {
		t.Fatalf("expected APPROVAL_REQUIRED, got %v", clkErr)
	}
	apID := se.Details["approval_id"].(string)

	// F-06: direct approve over admin.sock WITHOUT inspect_approval challenge MUST fail.
	if _, err := sendIPC(adminSock, "approve", map[string]any{"approval_id": apID, "challenge": ""}); err == nil {
		t.Fatal("approve without daemon challenge succeeded")
	}

	// Inspect issues a daemon challenge; submitting wrong challenge fails AND consumes attempt.
	sumRaw, err := sendIPC(adminSock, "inspect_approval", map[string]any{"approval_id": apID})
	if err != nil {
		t.Fatal(err)
	}
	var insp struct {
		Challenge string `json:"challenge"`
	}
	_ = json.Unmarshal(sumRaw, &insp)
	if strings.TrimSpace(insp.Challenge) == "" {
		t.Fatal("inspect_approval did not return daemon challenge")
	}
	if _, err := sendIPC(adminSock, "approve", map[string]any{"approval_id": apID, "challenge": "WRONGC0D"}); err == nil {
		t.Fatal("wrong admin challenge must fail")
	}
	// Original challenge was invalidated by the failed attempt (single-attempt).
	if _, err := sendIPC(adminSock, "approve", map[string]any{"approval_id": apID, "challenge": insp.Challenge}); err == nil {
		t.Fatal("burned challenge after failed attempt must not succeed")
	}

	// Re-inspect issues a fresh valid challenge that succeeds once, then cannot be replayed.
	sumRaw2, err := sendIPC(adminSock, "inspect_approval", map[string]any{"approval_id": apID})
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(sumRaw2, &insp)
	if _, err := sendIPC(adminSock, "approve", map[string]any{"approval_id": apID, "challenge": insp.Challenge}); err != nil {
		t.Fatalf("approve with fresh daemon challenge failed: %v", err)
	}
	if _, err := sendIPC(adminSock, "approve", map[string]any{"approval_id": apID, "challenge": insp.Challenge}); err == nil {
		t.Fatal("replayed daemon challenge must fail")
	}

	// confirmTTYChallenge must fail closed if promptLine has no daemon-issued challenge.
	if err := confirmTTYChallenge(`APPROVAL id="apr_1" action="click"`); err == nil {
		t.Fatal("confirmTTYChallenge must reject prompt without daemon challenge")
	}

	// F-11: matchesManagedEngineCmdline enforces exact --remote-debugging-pipe + profileDir.
	goodCmd := []byte("/usr/bin/chromium\x00--headless=new\x00--remote-debugging-pipe\x00--user-data-dir=/tmp/nabd-profile-f06\x00")
	if !matchesManagedEngineCmdline(goodCmd, "/tmp/nabd-profile-f06") {
		t.Fatal("expected exact managed engine cmdline match")
	}
	wrongProfile := []byte("/usr/bin/chromium\x00--remote-debugging-pipe\x00--user-data-dir=/tmp/other-profile\x00")
	if matchesManagedEngineCmdline(wrongProfile, "/tmp/nabd-profile-f06") {
		t.Fatal("must not match mismatched profileDir")
	}
	proxyOnly := []byte("/usr/bin/chrome\x00--proxy-server=http://127.0.0.1:8080\x00")
	if matchesManagedEngineCmdline(proxyOnly, "/tmp/nabd-profile-f06") {
		t.Fatal("must not match process only having --proxy-server=")
	}

	// F-11: half-open idle connection on agent.sock does not stall daemon shutdown.
	idleConn, err := net.Dial("unix", agentSock)
	if err != nil {
		t.Fatal(err)
	}
	defer idleConn.Close()
	cancel()
	select {
	case err := <-srvErrCh:
		if err != nil {
			t.Fatalf("daemon exited with error: %v", err)
		}
	case <-time.After(7 * time.Second):
		t.Fatal("half-open connection stalled daemon shutdown")
	}

	// F-04: verify flushed HMAC audit chain written by daemon.
	keys, err := audit.LoadKeys(filepath.Join(auditDir, "keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := audit.Verify(filepath.Join(auditDir, "logs"), filepath.Join(auditDir, "checkpoint.json"), keys)
	if err != nil || !res.CheckpointMatched || res.Records < 1 {
		t.Fatalf("daemon audit verify failed: %+v err=%v", res, err)
	}
}

func TestUnixDaemonPhase2InteractiveSnapshotAndMarkdownExtractIPC(t *testing.T) {
	t.Setenv("NBROWSE_AUDIT_DIR", filepath.Join(t.TempDir(), "audit"))
	runDir := filepath.Join(t.TempDir(), "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}

	openFn := func(_ context.Context, cfg agent.SessionConfig) (daemonSession, error) {
		return &unixFakeSession{
			id:      "s_unix_p2",
			tid:     "t_unix_p2",
			mode:    cfg.Mode,
			profile: cfg.ProfileMode,
			store:   safety.NewApprovalStore(safety.ApprovalConfig{}),
			ledger:  agent.NewOutcomeLedger(nil),
			state:   "running",
			url:     "https://example.com/",
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvErrCh := make(chan error, 1)
	go func() {
		srvErrCh <- serveDaemonUnix(ctx, runDir, 250*time.Millisecond, openFn)
	}()

	agentSock := filepath.Join(runDir, agentSocketName)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := sendIPC(agentSock, "ping", nil); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	newDeps := func() (cliDeps, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		return cliDeps{
			runDirFn:     func() (string, error) { return runDir, nil },
			ensureDaemon: func(string, time.Duration) error { return nil },
			sendIPC:      sendIPC,
			lookupEnv:    os.Getenv,
			stdout:       &out,
			stderr:       &errBuf,
		}, &out, &errBuf
	}

	d, out, errBuf := newDeps()
	if code := runCLI(ctx, []string{"start", "--run-dir", runDir}, d); code != 0 {
		t.Fatalf("start exit=%d (%s)", code, errBuf.String())
	}
	var startRes map[string]any
	_ = json.Unmarshal(out.Bytes(), &startRes)
	sid := startRes["session_id"].(string)

	// snapshot -i over real agent.sock Unix IPC.
	d, out, errBuf = newDeps()
	if code := runCLI(ctx, []string{"snapshot", "--run-dir", runDir, "--session", sid, "-i"}, d); code != 0 {
		t.Fatalf("snapshot -i exit=%d (%s)", code, errBuf.String())
	}
	var snapRes agent.Snapshot
	if err := json.Unmarshal(out.Bytes(), &snapRes); err != nil {
		t.Fatalf("unmarshal snapshot -i: %v (%s)", err, out.String())
	}
	if snapRes.FilteredCount != 1 {
		t.Fatalf("daemon snapshot -i filtered_count=%d, want 1", snapRes.FilteredCount)
	}

	// extract --markdown over real agent.sock Unix IPC.
	d, out, errBuf = newDeps()
	if code := runCLI(ctx, []string{"extract", "--run-dir", runDir, "--session", sid, "--markdown"}, d); code != 0 {
		t.Fatalf("extract --markdown exit=%d (%s)", code, errBuf.String())
	}
	var extRes agent.ExtractResult
	if err := json.Unmarshal(out.Bytes(), &extRes); err != nil {
		t.Fatalf("unmarshal extract --markdown: %v (%s)", err, out.String())
	}
	if extRes.Format != "markdown" || !strings.Contains(extRes.Markdown, "# Daemon Page") {
		t.Fatalf("unexpected daemon extract result: %+v", extRes)
	}

	// Unsupported extract format over IPC returns POLICY_DENIED error.
	if _, err := sendIPC(agentSock, "extract", map[string]any{
		"session_id": sid,
		"format":     "csv",
	}); err == nil {
		t.Fatal("expected IPC error for unsupported extract format")
	} else {
		var se *safety.SafetyError
		if !errors.As(err, &se) || se.Code != safety.ErrCodePolicyDenied {
			t.Fatalf("unexpected IPC error %v, want POLICY_DENIED", err)
		}
	}

	cancel()
	if err := <-srvErrCh; err != nil {
		t.Fatalf("daemon Serve exit err=%v", err)
	}
}
