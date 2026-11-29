package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

const (
	defaultDaemonExitAfterIdle = 60 * time.Second
	agentSocketName            = "agent.sock"
	adminSocketName            = "admin.sock"
)

type daemonStateFile struct {
	SessionID   string `json:"session_id"`
	PID         int    `json:"pid"`
	AgentSocket string `json:"agent_socket"`
	AdminSocket string `json:"admin_socket"`
	StartedAt   string `json:"started_at"`
	EnginePID   int    `json:"engine_pid"`
	Mode        string `json:"mode"`
	Profile     string `json:"profile"`
}

// daemonSession is the narrow session abstraction inside the daemon so tests can
// inject deterministic fake sessions on Unix without launching Chromium.
type daemonSession interface {
	SessionID() string
	TargetID() string
	Mode() string
	Profile() string
	EnginePid() int
	State() string
	Close() error
	Goto(ctx context.Context, in agent.GotoInput) (*agent.GotoResult, error)
	Snapshot(ctx context.Context) (*agent.Snapshot, error)
	Extract(ctx context.Context) (*agent.ExtractResult, error)
	Click(ctx context.Context, in agent.ActionInput) (*agent.ActionResult, error)
	Fill(ctx context.Context, in agent.FillInput) (*agent.ActionResult, error)
	FillForm(ctx context.Context, in agent.FillFormInput) (*agent.FillFormResult, error)
	Select(ctx context.Context, in agent.SelectInput) (*agent.ActionResult, error)
	PressKey(ctx context.Context, in agent.PressKeyInput) (*agent.ActionResult, error)
	Scroll(ctx context.Context, in agent.ScrollInput) (*agent.ActionResult, error)
	Screenshot(ctx context.Context, in agent.ScreenshotInput) (*agent.ScreenshotResult, error)
	Approver() safety.Approver
	ResolveUnknownOutcome(res agent.UnknownResolution) error
}

type liveDaemonSession struct {
	m *agent.ManagedAgent
}

func (l *liveDaemonSession) SessionID() string     { return l.m.SessionID() }
func (l *liveDaemonSession) TargetID() string      { return l.m.TargetID() }
func (l *liveDaemonSession) Mode() string          { return string(l.m.Mode()) }
func (l *liveDaemonSession) Profile() string       { return l.m.ProfileMode() }
func (l *liveDaemonSession) EnginePid() int        { return l.m.EnginePid() }
func (l *liveDaemonSession) State() string         { return l.m.State() }
func (l *liveDaemonSession) Close() error          { return l.m.Close() }
func (l *liveDaemonSession) Approver() safety.Approver { return l.m.Approver() }
func (l *liveDaemonSession) Goto(ctx context.Context, in agent.GotoInput) (*agent.GotoResult, error) {
	return l.m.Agent().Goto(ctx, in)
}
func (l *liveDaemonSession) Snapshot(ctx context.Context) (*agent.Snapshot, error) {
	return l.m.Agent().Snapshot(ctx)
}
func (l *liveDaemonSession) Extract(ctx context.Context) (*agent.ExtractResult, error) {
	return l.m.Agent().Extract(ctx)
}
func (l *liveDaemonSession) Click(ctx context.Context, in agent.ActionInput) (*agent.ActionResult, error) {
	return l.m.Agent().Click(ctx, in)
}
func (l *liveDaemonSession) Fill(ctx context.Context, in agent.FillInput) (*agent.ActionResult, error) {
	return l.m.Agent().Fill(ctx, in)
}
func (l *liveDaemonSession) FillForm(ctx context.Context, in agent.FillFormInput) (*agent.FillFormResult, error) {
	return l.m.Agent().FillForm(ctx, in)
}
func (l *liveDaemonSession) Select(ctx context.Context, in agent.SelectInput) (*agent.ActionResult, error) {
	return l.m.Agent().Select(ctx, in)
}
func (l *liveDaemonSession) PressKey(ctx context.Context, in agent.PressKeyInput) (*agent.ActionResult, error) {
	return l.m.Agent().PressKey(ctx, in)
}
func (l *liveDaemonSession) Scroll(ctx context.Context, in agent.ScrollInput) (*agent.ActionResult, error) {
	return l.m.Agent().Scroll(ctx, in)
}
func (l *liveDaemonSession) Screenshot(ctx context.Context, in agent.ScreenshotInput) (*agent.ScreenshotResult, error) {
	return l.m.Agent().Screenshot(ctx, in)
}
func (l *liveDaemonSession) ResolveUnknownOutcome(res agent.UnknownResolution) error {
	return l.m.Agent().ResolveUnknownOutcome(res)
}

type daemonOpenFunc func(ctx context.Context, cfg agent.SessionConfig) (daemonSession, error)

func defaultDaemonOpen(ctx context.Context, cfg agent.SessionConfig) (daemonSession, error) {
	m, err := agent.OpenManaged(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &liveDaemonSession{m: m}, nil
}

type daemonCore struct {
	runDir        string
	exitAfterIdle time.Duration
	openFn        daemonOpenFunc
	nowFn         func() time.Time

	mu              sync.Mutex
	sessions        map[string]daemonSession
	approvalSession map[string]string
	lastZeroAt      time.Time
	hasHadSession   bool
}

func newDaemonCore(runDir string, exitAfterIdle time.Duration, openFn daemonOpenFunc) *daemonCore {
	if openFn == nil {
		openFn = defaultDaemonOpen
	}
	return &daemonCore{
		runDir:          runDir,
		exitAfterIdle:   exitAfterIdle,
		openFn:          openFn,
		nowFn:           time.Now,
		sessions:        make(map[string]daemonSession),
		approvalSession: make(map[string]string),
		lastZeroAt:      time.Now(),
	}
}

func (d *daemonCore) shouldExitIdle() bool {
	if d.exitAfterIdle <= 0 {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	active := 0
	for sid, sess := range d.sessions {
		if sess.State() == "running" {
			active++
		} else {
			d.removeStateFileLocked(sid)
			delete(d.sessions, sid)
		}
	}
	if active > 0 {
		d.lastZeroAt = d.nowFn()
		return false
	}
	if !d.hasHadSession {
		return false
	}
	return d.nowFn().Sub(d.lastZeroAt) >= d.exitAfterIdle
}

func (d *daemonCore) removeStateFileLocked(sid string) {
	if d.runDir == "" || sid == "" {
		return
	}
	_ = os.Remove(filepath.Join(d.runDir, sid+".state.json"))
}

func (d *daemonCore) writeStateFile(sess daemonSession) {
	if d.runDir == "" {
		return
	}
	st := daemonStateFile{
		SessionID:   sess.SessionID(),
		PID:         os.Getpid(),
		AgentSocket: filepath.Join(d.runDir, agentSocketName),
		AdminSocket: filepath.Join(d.runDir, adminSocketName),
		StartedAt:   d.nowFn().UTC().Format(time.RFC3339),
		EnginePID:   sess.EnginePid(),
		Mode:        sess.Mode(),
		Profile:     sess.Profile(),
	}
	b, _ := json.Marshal(st)
	_ = os.WriteFile(filepath.Join(d.runDir, sess.SessionID()+".state.json"), append(b, '\n'), 0o600)
}

func (d *daemonCore) closeAll() {
	d.mu.Lock()
	sesses := make([]daemonSession, 0, len(d.sessions))
	for sid, sess := range d.sessions {
		sesses = append(sesses, sess)
		d.removeStateFileLocked(sid)
	}
	d.sessions = make(map[string]daemonSession)
	d.approvalSession = make(map[string]string)
	d.mu.Unlock()
	for _, s := range sesses {
		_ = s.Close()
	}
}

func (d *daemonCore) getSession(sid string) (daemonSession, error) {
	d.mu.Lock()
	s, ok := d.sessions[sid]
	d.mu.Unlock()
	if !ok {
		return nil, safety.NewError(
			safety.ErrCodeSessionDead,
			"SESSION_NOT_FOUND",
			"unknown session_id in daemon",
			"call start to create a new session",
			false,
			map[string]any{"session_id": sid},
		)
	}
	return s, nil
}

func (d *daemonCore) trackApprovalErr(sid string, err error) {
	var se *safety.SafetyError
	if !errors.As(err, &se) || se.Code != safety.ErrCodeApprovalRequired {
		return
	}
	aid, _ := se.Details["approval_id"].(string)
	if aid == "" {
		return
	}
	d.mu.Lock()
	d.approvalSession[aid] = sid
	d.mu.Unlock()
}

// handleAgent strictly rejects admin-only human operations (approve, reject, resolve_unknown).
func (d *daemonCore) handleAgent(ctx context.Context, req ipcRequest) ipcResponse {
	switch req.Op {
	case "approve", "reject", "resolve_unknown", "inspect_approval", "shutdown":
		return ipcResponse{
			OK: false,
			Error: safety.NewPolicyDenied(
				"ADMIN_CHANNEL_REQUIRED",
				"approval and unknown-outcome resolution are forbidden on agent.sock; use admin.sock via /dev/tty",
			),
		}
	case "ping":
		return ipcResponse{OK: true, Data: json.RawMessage(`{"pong":true,"channel":"agent"}`)}
	case "start":
		var in struct {
			Mode        string `json:"mode"`
			Profile     string `json:"profile"`
			UserDataDir string `json:"user_data_dir"`
			IdleTimeout string `json:"idle_timeout"`
			ExecPath    string `json:"exec_path"`
			NoSandbox   bool   `json:"no_sandbox"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		mode := safety.ModeInteractiveApproval
		if strings.TrimSpace(in.Mode) != "" {
			parsed, err := safety.ParseMode(in.Mode)
			if err != nil {
				return ipcResponse{OK: false, Error: toSafetyError(err)}
			}
			mode = parsed
		}
		var idleDur time.Duration
		if strings.TrimSpace(in.IdleTimeout) != "" {
			dur, err := time.ParseDuration(in.IdleTimeout)
			if err != nil {
				return ipcResponse{OK: false, Error: toSafetyError(fmt.Errorf("invalid idle_timeout: %w", err))}
			}
			idleDur = dur
		}
		prof := strings.TrimSpace(in.Profile)
		if prof == "" {
			prof = agent.ProfileEphemeral
		}
		sess, err := d.openFn(ctx, agent.SessionConfig{
			Mode:        mode,
			ProfileMode: prof,
			UserDataDir: in.UserDataDir,
			IdleTimeout: idleDur,
			ExecPath:    in.ExecPath,
			NoSandbox:   in.NoSandbox,
		})
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		d.mu.Lock()
		d.sessions[sess.SessionID()] = sess
		d.hasHadSession = true
		d.lastZeroAt = d.nowFn()
		d.mu.Unlock()
		d.writeStateFile(sess)
		data, _ := json.Marshal(map[string]any{
			"session_id": sess.SessionID(),
			"target_id":  sess.TargetID(),
			"mode":       sess.Mode(),
			"profile":    sess.Profile(),
		})
		return ipcResponse{OK: true, Data: data}

	case "close", "stop":
		var in struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		cerr := sess.Close()
		d.mu.Lock()
		delete(d.sessions, in.SessionID)
		d.removeStateFileLocked(in.SessionID)
		d.lastZeroAt = d.nowFn()
		d.mu.Unlock()
		if cerr != nil {
			return ipcResponse{OK: false, Error: toSafetyError(cerr)}
		}
		data, _ := json.Marshal(map[string]any{"ok": true, "session_id": in.SessionID})
		return ipcResponse{OK: true, Data: data}

	case "goto":
		var in struct {
			SessionID  string `json:"session_id"`
			URL        string `json:"url"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		res, gerr := sess.Goto(ctx, agent.GotoInput{URL: in.URL, ApprovalID: in.ApprovalID, Intent: in.Intent})
		if gerr != nil {
			d.trackApprovalErr(in.SessionID, gerr)
			return ipcResponse{OK: false, Error: toSafetyError(gerr)}
		}
		data, _ := json.Marshal(res)
		return ipcResponse{OK: true, Data: data}

	case "snapshot":
		var in struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		snap, serr := sess.Snapshot(ctx)
		if serr != nil {
			return ipcResponse{OK: false, Error: toSafetyError(serr)}
		}
		data, _ := json.Marshal(snap)
		return ipcResponse{OK: true, Data: data}

	case "extract":
		var in struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		res, eerr := sess.Extract(ctx)
		if eerr != nil {
			return ipcResponse{OK: false, Error: toSafetyError(eerr)}
		}
		data, _ := json.Marshal(res)
		return ipcResponse{OK: true, Data: data}

	case "click":
		var in struct {
			SessionID  string `json:"session_id"`
			SnapshotID string `json:"snapshot_id"`
			Ref        int    `json:"ref"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		res, cerr := sess.Click(ctx, agent.ActionInput{
			SnapshotID: in.SnapshotID, Ref: in.Ref, ApprovalID: in.ApprovalID, Intent: in.Intent,
		})
		if cerr != nil {
			d.trackApprovalErr(in.SessionID, cerr)
			return ipcResponse{OK: false, Error: toSafetyError(cerr)}
		}
		data, _ := json.Marshal(res)
		return ipcResponse{OK: true, Data: data}

	case "fill":
		var in struct {
			SessionID  string `json:"session_id"`
			SnapshotID string `json:"snapshot_id"`
			Ref        int    `json:"ref"`
			Value      string `json:"value"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		res, ferr := sess.Fill(ctx, agent.FillInput{
			SnapshotID: in.SnapshotID, Ref: in.Ref, Value: in.Value, ApprovalID: in.ApprovalID, Intent: in.Intent,
		})
		if ferr != nil {
			d.trackApprovalErr(in.SessionID, ferr)
			return ipcResponse{OK: false, Error: toSafetyError(ferr)}
		}
		data, _ := json.Marshal(res)
		return ipcResponse{OK: true, Data: data}

	case "fill-form":
		var in struct {
			SessionID  string                `json:"session_id"`
			SnapshotID string                `json:"snapshot_id"`
			Fields     []agent.FillFormField `json:"fields"`
			ApprovalID string                `json:"approval_id"`
			Intent     string                `json:"intent"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		res, ferr := sess.FillForm(ctx, agent.FillFormInput{
			SnapshotID: in.SnapshotID, Fields: in.Fields, ApprovalID: in.ApprovalID, Intent: in.Intent,
		})
		if ferr != nil {
			d.trackApprovalErr(in.SessionID, ferr)
			return ipcResponse{OK: false, Error: toSafetyError(ferr)}
		}
		data, _ := json.Marshal(res)
		return ipcResponse{OK: true, Data: data}

	case "select":
		var in struct {
			SessionID  string `json:"session_id"`
			SnapshotID string `json:"snapshot_id"`
			Ref        int    `json:"ref"`
			Option     string `json:"option"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		res, serr := sess.Select(ctx, agent.SelectInput{
			SnapshotID: in.SnapshotID, Ref: in.Ref, Option: in.Option, ApprovalID: in.ApprovalID, Intent: in.Intent,
		})
		if serr != nil {
			d.trackApprovalErr(in.SessionID, serr)
			return ipcResponse{OK: false, Error: toSafetyError(serr)}
		}
		data, _ := json.Marshal(res)
		return ipcResponse{OK: true, Data: data}

	case "press", "press-key":
		var in struct {
			SessionID  string `json:"session_id"`
			SnapshotID string `json:"snapshot_id"`
			Ref        int    `json:"ref"`
			Key        string `json:"key"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		res, perr := sess.PressKey(ctx, agent.PressKeyInput{
			SnapshotID: in.SnapshotID, Ref: in.Ref, Key: in.Key, ApprovalID: in.ApprovalID, Intent: in.Intent,
		})
		if perr != nil {
			d.trackApprovalErr(in.SessionID, perr)
			return ipcResponse{OK: false, Error: toSafetyError(perr)}
		}
		data, _ := json.Marshal(res)
		return ipcResponse{OK: true, Data: data}

	case "scroll":
		var in struct {
			SessionID  string `json:"session_id"`
			SnapshotID string `json:"snapshot_id"`
			Ref        int    `json:"ref"`
			Direction  string `json:"direction"`
			Intent     string `json:"intent"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		res, serr := sess.Scroll(ctx, agent.ScrollInput{
			SnapshotID: in.SnapshotID, Ref: in.Ref, Direction: in.Direction, Intent: in.Intent,
		})
		if serr != nil {
			return ipcResponse{OK: false, Error: toSafetyError(serr)}
		}
		data, _ := json.Marshal(res)
		return ipcResponse{OK: true, Data: data}

	case "screenshot":
		var in struct {
			SessionID  string `json:"session_id"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		res, serr := sess.Screenshot(ctx, agent.ScreenshotInput{ApprovalID: in.ApprovalID, Intent: in.Intent})
		if serr != nil {
			d.trackApprovalErr(in.SessionID, serr)
			return ipcResponse{OK: false, Error: toSafetyError(serr)}
		}
		data, _ := json.Marshal(res)
		return ipcResponse{OK: true, Data: data}

	default:
		return ipcResponse{OK: false, Error: toSafetyError(fmt.Errorf("unknown op %q", req.Op))}
	}
}

// handleAdmin serves human-only out-of-band operations over admin.sock.
func (d *daemonCore) handleAdmin(_ context.Context, req ipcRequest) ipcResponse {
	switch req.Op {
	case "ping":
		return ipcResponse{OK: true, Data: json.RawMessage(`{"pong":true,"channel":"admin"}`)}
	case "inspect_approval":
		var in struct {
			ApprovalID string `json:"approval_id"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, ok := d.findApproverSession(in.ApprovalID)
		if !ok || sess.Approver() == nil {
			return ipcResponse{OK: false, Error: toSafetyError(errors.New("unknown approval_id"))}
		}
		sum, found := sess.Approver().Inspect(in.ApprovalID)
		if !found {
			return ipcResponse{OK: false, Error: toSafetyError(errors.New("unknown approval_id"))}
		}
		data, _ := json.Marshal(sum)
		return ipcResponse{OK: true, Data: data}

	case "approve":
		var in struct {
			ApprovalID string `json:"approval_id"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, ok := d.findApproverSession(in.ApprovalID)
		if !ok || sess.Approver() == nil {
			return ipcResponse{OK: false, Error: toSafetyError(errors.New("unknown approval_id"))}
		}
		if err := sess.Approver().Approve(in.ApprovalID); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		data, _ := json.Marshal(map[string]any{"ok": true, "approval_id": in.ApprovalID, "decision": "approved"})
		return ipcResponse{OK: true, Data: data}

	case "reject":
		var in struct {
			ApprovalID string `json:"approval_id"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, ok := d.findApproverSession(in.ApprovalID)
		if !ok || sess.Approver() == nil {
			return ipcResponse{OK: false, Error: toSafetyError(errors.New("unknown approval_id"))}
		}
		if err := sess.Approver().Reject(in.ApprovalID); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		data, _ := json.Marshal(map[string]any{"ok": true, "approval_id": in.ApprovalID, "decision": "rejected"})
		return ipcResponse{OK: true, Data: data}

	case "resolve_unknown":
		var in struct {
			SessionID  string `json:"session_id"`
			ResolvedBy string `json:"resolved_by"`
			Note       string `json:"note"`
		}
		if err := json.Unmarshal(req.Payload, &in); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		sess, err := d.getSession(in.SessionID)
		if err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		if err := sess.ResolveUnknownOutcome(agent.UnknownResolution{
			ResolvedBy: in.ResolvedBy,
			Note:       in.Note,
		}); err != nil {
			return ipcResponse{OK: false, Error: toSafetyError(err)}
		}
		data, _ := json.Marshal(map[string]any{"ok": true, "session_id": in.SessionID, "resolved_by": in.ResolvedBy})
		return ipcResponse{OK: true, Data: data}

	default:
		return ipcResponse{OK: false, Error: toSafetyError(fmt.Errorf("unknown admin op %q", req.Op))}
	}
}

func (d *daemonCore) findApproverSession(approvalID string) (daemonSession, bool) {
	d.mu.Lock()
	sid, ok := d.approvalSession[approvalID]
	var sess daemonSession
	if ok {
		sess = d.sessions[sid]
	}
	d.mu.Unlock()
	if ok && sess != nil {
		return sess, true
	}
	// Fallback scan if untracked.
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, s := range d.sessions {
		if s.Approver() != nil {
			if _, found := s.Approver().Inspect(approvalID); found {
				return s, true
			}
		}
	}
	return nil, false
}
