// Package mcp implements the lightweight JSON-RPC 2.0 stdio MCP server of
// docs/design.md §7.3 without any external dependencies or internal/cdp imports.
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

const (
	// DefaultProtocolVersion is the primary MCP protocol revision supported.
	DefaultProtocolVersion = "2025-03-26"
	maxRPCMessageBytes     = 4 << 20 // 4 MiB line frame cap
)

var validSecretName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// StartInput configures Backend.StartSession.
type StartInput struct {
	Mode        string `json:"mode,omitempty"`
	Profile     string `json:"profile,omitempty"`
	UserDataDir string `json:"user_data_dir,omitempty"`
}

// StartResult is returned by browser_start.
type StartResult struct {
	SessionID string `json:"session_id"`
	TargetID  string `json:"target_id"`
	Mode      string `json:"mode"`
	Profile   string `json:"profile"`
}

// SessionHandle represents one live guarded session managed by Backend.
// Notice it exposes NO Approve, Reject, Eval, Expand, or ResolveUnknownOutcome methods.
type SessionHandle interface {
	ID() string
	TargetID() string
	Mode() string
	Close() error
	Goto(ctx context.Context, in agent.GotoInput) (*agent.GotoResult, error)
	Snapshot(ctx context.Context) (*agent.Snapshot, error)
	SnapshotWithOptions(ctx context.Context, opts agent.SnapshotOptions) (*agent.Snapshot, error)
	Extract(ctx context.Context) (*agent.ExtractResult, error)
	ExtractWithOptions(ctx context.Context, opts agent.ExtractOptions) (*agent.ExtractResult, error)
	Click(ctx context.Context, in agent.ActionInput) (*agent.ActionResult, error)
	Fill(ctx context.Context, in agent.FillInput) (*agent.ActionResult, error)
	FillForm(ctx context.Context, in agent.FillFormInput) (*agent.FillFormResult, error)
	Select(ctx context.Context, in agent.SelectInput) (*agent.ActionResult, error)
	PressKey(ctx context.Context, in agent.PressKeyInput) (*agent.ActionResult, error)
	Scroll(ctx context.Context, in agent.ScrollInput) (*agent.ActionResult, error)
	Screenshot(ctx context.Context, in agent.ScreenshotInput) (*agent.ScreenshotResult, error)
}

// Backend creates, resolves, and closes sessions for the MCP server.
type Backend interface {
	StartSession(ctx context.Context, in StartInput) (SessionHandle, error)
	GetSession(sessionID string) (SessionHandle, bool)
	CloseSession(sessionID string) error
}

// SecretResolver resolves human-configured secret_ref names (docs/design.md §6.6).
type SecretResolver func(name string) (string, error)

// DefaultEnvSecretResolver looks up secret_ref names in NBROWSE_SECRET_<UPPER_NAME>
// (replacing '-' and '.' with '_'). Fails closed if unset.
func DefaultEnvSecretResolver(name string) (string, error) {
	if !validSecretName.MatchString(name) {
		return "", safety.NewPolicyDenied("INVALID_SECRET_REF", "invalid secret_ref identifier")
	}
	envKey := "NBROWSE_SECRET_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(name))
	val, ok := os.LookupEnv(envKey)
	if !ok {
		return "", safety.NewPolicyDenied("SECRET_REF_NOT_FOUND", "referenced secret is not configured in environment")
	}
	return val, nil
}

// ManagedBackendConfig configures NewManagedBackendWithConfig.
type ManagedBackendConfig struct {
	// AuditDir configures the 0700 base directory for HMAC-signed audit logs
	// (logs/, checkpoint.json, keys.json). Defaults to $XDG_STATE_HOME/nbrowse/mcp-audit
	// or ~/.local/state/nbrowse/mcp-audit when empty.
	AuditDir string
	// DefaultMode overrides the safety mode when browser_start omits mode.
	// Defaults to safety.ModeInteractiveApproval.
	DefaultMode safety.Mode
	// ProfileBaseDir confines browser_start's user_data_dir: persistent profiles must live
	// strictly inside it. Defaults to $NBROWSE_PROFILE_BASE, then
	// $XDG_STATE_HOME/nbrowse/profiles or ~/.local/state/nbrowse/profiles.
	ProfileBaseDir string
	// OnSessionOpen optionally exposes each new session's out-of-band human
	// control hooks to a host application. Never exposed over MCP tools.
	OnSessionOpen func(sessionID string, approver safety.Approver, resolveUnknown func(agent.UnknownResolution) error)
}

// ManagedBackend implements Backend over internal/agent.OpenManaged without
// exposing any Layer-2 CDP or session types.
type ManagedBackend struct {
	cfg      ManagedBackendConfig
	mu       sync.Mutex
	sessions map[string]*managedHandle
	audit    *audit.Logger
	closed   bool
}

// NewManagedBackend constructs a live MCP Backend backed by agent.OpenManaged
// with default audit logging enabled.
func NewManagedBackend() *ManagedBackend {
	return &ManagedBackend{
		sessions: make(map[string]*managedHandle),
	}
}

// NewManagedBackendWithConfig constructs a live MCP Backend with explicit audit
// and optional out-of-band host human-approval configuration.
func NewManagedBackendWithConfig(cfg ManagedBackendConfig) (*ManagedBackend, error) {
	if cfg.DefaultMode != "" {
		parsed, err := safety.ParseMode(string(cfg.DefaultMode))
		if err != nil {
			return nil, err
		}
		cfg.DefaultMode = parsed
	}
	b := &ManagedBackend{
		cfg:      cfg,
		sessions: make(map[string]*managedHandle),
	}
	if strings.TrimSpace(cfg.AuditDir) != "" {
		aud, err := openMCPAuditLogger(cfg.AuditDir)
		if err != nil {
			return nil, err
		}
		b.audit = aud
	}
	return b, nil
}

// HasHostApprover reports whether an out-of-band human approval host callback
// is wired to this ManagedBackend.
func (b *ManagedBackend) HasHostApprover() bool {
	return b.cfg.OnSessionOpen != nil
}

// Approver returns the out-of-band human Approver for sessionID.
// Host-side only; never exposed on SessionHandle or MCP tools.
func (b *ManagedBackend) Approver(sessionID string) (safety.Approver, bool) {
	b.mu.Lock()
	h, ok := b.sessions[sessionID]
	b.mu.Unlock()
	if !ok {
		return nil, false
	}
	return h.m.Approver(), true
}

// ResolveUnknownOutcome lifts a session's UNKNOWN_OUTCOME lock on behalf of a
// host-verified human operator. Never exposed as an MCP tool.
func (b *ManagedBackend) ResolveUnknownOutcome(sessionID string, res agent.UnknownResolution) error {
	b.mu.Lock()
	h, ok := b.sessions[sessionID]
	b.mu.Unlock()
	if !ok {
		return unknownSessionError(sessionID)
	}
	return h.m.Agent().ResolveUnknownOutcome(res)
}

func resolveMCPAuditBaseDir(explicit string) string {
	if s := strings.TrimSpace(explicit); s != "" {
		return filepath.Clean(s)
	}
	if s := strings.TrimSpace(os.Getenv("NBROWSE_AUDIT_DIR")); s != "" {
		return filepath.Clean(s)
	}
	if s := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); s != "" {
		return filepath.Join(s, "nbrowse", "mcp-audit")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(os.TempDir(), "nbrowse-mcp-audit")
	}
	return filepath.Join(home, ".local", "state", "nbrowse", "mcp-audit")
}

func openMCPAuditLogger(explicitDir string) (*audit.Logger, error) {
	baseDir := resolveMCPAuditBaseDir(explicitDir)
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, safety.NewPolicyDenied("AUDIT_INIT_FAILED", "failed to initialize 0700 audit directory")
	}
	keysPath := filepath.Join(baseDir, "keys.json")
	keys, err := audit.LoadOrCreateKeys(keysPath)
	if err != nil {
		return nil, safety.NewPolicyDenied("AUDIT_INIT_FAILED", "failed to initialize 0700 audit keys (directory must be 0700 and owned by current user)")
	}
	logger, err := audit.Open(audit.Config{
		Dir:            filepath.Join(baseDir, "logs"),
		CheckpointPath: filepath.Join(baseDir, "checkpoint.json"),
		KeysPath:       keysPath,
		Keys:           keys,
	})
	if err != nil {
		return nil, safety.NewPolicyDenied("AUDIT_INIT_FAILED", "failed to open 0700 audit log (directory must be 0700 and owned by current user)")
	}
	return logger, nil
}

type managedHandle struct {
	m *agent.ManagedAgent
}

func (h *managedHandle) ID() string       { return h.m.SessionID() }
func (h *managedHandle) TargetID() string { return h.m.TargetID() }
func (h *managedHandle) Mode() string     { return string(h.m.Mode()) }
func (h *managedHandle) Close() error     { return h.m.Close() }
func (h *managedHandle) Goto(ctx context.Context, in agent.GotoInput) (*agent.GotoResult, error) {
	return h.m.Agent().Goto(ctx, in)
}
func (h *managedHandle) Snapshot(ctx context.Context) (*agent.Snapshot, error) {
	return h.m.Agent().Snapshot(ctx)
}
func (h *managedHandle) SnapshotWithOptions(ctx context.Context, opts agent.SnapshotOptions) (*agent.Snapshot, error) {
	return h.m.Agent().SnapshotWithOptions(ctx, opts)
}
func (h *managedHandle) Extract(ctx context.Context) (*agent.ExtractResult, error) {
	return h.m.Agent().Extract(ctx)
}
func (h *managedHandle) ExtractWithOptions(ctx context.Context, opts agent.ExtractOptions) (*agent.ExtractResult, error) {
	return h.m.Agent().ExtractWithOptions(ctx, opts)
}
func (h *managedHandle) Click(ctx context.Context, in agent.ActionInput) (*agent.ActionResult, error) {
	return h.m.Agent().Click(ctx, in)
}
func (h *managedHandle) Fill(ctx context.Context, in agent.FillInput) (*agent.ActionResult, error) {
	return h.m.Agent().Fill(ctx, in)
}
func (h *managedHandle) FillForm(ctx context.Context, in agent.FillFormInput) (*agent.FillFormResult, error) {
	return h.m.Agent().FillForm(ctx, in)
}
func (h *managedHandle) Select(ctx context.Context, in agent.SelectInput) (*agent.ActionResult, error) {
	return h.m.Agent().Select(ctx, in)
}
func (h *managedHandle) PressKey(ctx context.Context, in agent.PressKeyInput) (*agent.ActionResult, error) {
	return h.m.Agent().PressKey(ctx, in)
}
func (h *managedHandle) Scroll(ctx context.Context, in agent.ScrollInput) (*agent.ActionResult, error) {
	return h.m.Agent().Scroll(ctx, in)
}
func (h *managedHandle) Screenshot(ctx context.Context, in agent.ScreenshotInput) (*agent.ScreenshotResult, error) {
	return h.m.Agent().Screenshot(ctx, in)
}

func (b *ManagedBackend) StartSession(ctx context.Context, in StartInput) (SessionHandle, error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, safety.NewPolicyDenied("BACKEND_CLOSED", "MCP backend is closed")
	}
	if b.audit == nil {
		aud, err := openMCPAuditLogger(b.cfg.AuditDir)
		if err != nil {
			b.mu.Unlock()
			return nil, err
		}
		b.audit = aud
	}
	aud := b.audit
	b.mu.Unlock()

	mode := b.cfg.DefaultMode
	if mode == "" {
		mode = safety.ModeInteractiveApproval
	}
	if strings.TrimSpace(in.Mode) != "" {
		parsed, err := safety.ParseMode(in.Mode)
		if err != nil {
			return nil, err
		}
		mode = parsed
	}
	prof := agent.ProfileEphemeral
	if strings.TrimSpace(in.Profile) != "" {
		prof = strings.TrimSpace(in.Profile)
	}
	userDataDir, err := confineProfileDir(resolveProfileBaseDir(b.cfg.ProfileBaseDir), prof, in.UserDataDir)
	if err != nil {
		return nil, err
	}
	m, err := agent.OpenManaged(ctx, agent.SessionConfig{
		Mode:        mode,
		ProfileMode: prof,
		UserDataDir: userDataDir,
		AuditLogger: aud,
	})
	if err != nil {
		return nil, err
	}
	h := &managedHandle{m: m}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		_ = m.Close()
		return nil, safety.NewPolicyDenied("BACKEND_CLOSED", "MCP backend is closed")
	}
	b.sessions[h.ID()] = h
	onOpen := b.cfg.OnSessionOpen
	b.mu.Unlock()
	if onOpen != nil {
		onOpen(h.ID(), m.Approver(), m.Agent().ResolveUnknownOutcome)
	}
	return h, nil
}

func (b *ManagedBackend) GetSession(sessionID string) (SessionHandle, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	h, ok := b.sessions[sessionID]
	if !ok {
		return nil, false
	}
	return h, true
}

func (b *ManagedBackend) CloseSession(sessionID string) error {
	b.mu.Lock()
	h, ok := b.sessions[sessionID]
	if ok {
		delete(b.sessions, sessionID)
	}
	b.mu.Unlock()
	if !ok {
		return unknownSessionError(sessionID)
	}
	return h.Close()
}

// Close shuts down all active sessions and cleanly flushes/closes the audit logger.
func (b *ManagedBackend) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	handles := make([]*managedHandle, 0, len(b.sessions))
	for id, h := range b.sessions {
		handles = append(handles, h)
		delete(b.sessions, id)
	}
	aud := b.audit
	b.audit = nil
	b.mu.Unlock()

	var errs []error
	for _, h := range handles {
		if err := h.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if aud != nil {
		if err := aud.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Config configures NewServer.
type Config struct {
	Backend        Backend
	SecretResolver SecretResolver
	Stderr         io.Writer
	ServerName     string
	ServerVersion  string
}

// Server serves JSON-RPC 2.0 MCP requests over stdio.
type Server struct {
	backend Backend
	secrets SecretResolver
	stderr  io.Writer
	name    string
	version string
	tools   []Tool
}

// NewServer constructs an MCP stdio Server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Backend == nil {
		return nil, errors.New("mcp: Backend is required")
	}
	secrets := cfg.SecretResolver
	if secrets == nil {
		secrets = DefaultEnvSecretResolver
	}
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	name := cfg.ServerName
	if name == "" {
		name = "nbrowse"
	}
	ver := cfg.ServerVersion
	if ver == "" {
		ver = "0.1.0"
	}
	return &Server{
		backend: cfg.Backend,
		secrets: secrets,
		stderr:  stderr,
		name:    name,
		version: ver,
		tools:   MVPRegistry(),
	}, nil
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve reads newline-delimited JSON-RPC 2.0 messages from r and writes responses
// strictly to w until r reaches EOF or ctx is canceled. All backend resources
// (active sessions and audit logger) are closed cleanly on return.
func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) (retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	defer func() {
		if c, ok := s.backend.(io.Closer); ok {
			if err := c.Close(); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("close backend: %w", err))
			}
		}
	}()

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxRPCMessageBytes)

	var writeMu sync.Mutex
	writeResp := func(resp rpcResponse) error {
		b, err := json.Marshal(resp)
		if err != nil {
			return err
		}
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err = w.Write(append(b, '\n'))
		return err
	}

	type scanItem struct {
		line []byte
		err  error
		eof  bool
	}
	lineCh := make(chan scanItem)
	go func() {
		defer close(lineCh)
		for scanner.Scan() {
			cp := append([]byte(nil), scanner.Bytes()...)
			select {
			case lineCh <- scanItem{line: cp}:
			case <-ctx.Done():
				return
			}
		}
		if err := scanner.Err(); err != nil {
			select {
			case lineCh <- scanItem{err: err}:
			case <-ctx.Done():
			}
			return
		}
		select {
		case lineCh <- scanItem{eof: true}:
		case <-ctx.Done():
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case item, ok := <-lineCh:
			if !ok || item.eof {
				return nil
			}
			if item.err != nil {
				fmt.Fprintf(s.stderr, "nbrowse mcp: stdin read error: %v\n", item.err)
				return item.err
			}
			line := bytes.TrimSpace(item.line)
			if len(line) == 0 {
				continue
			}
			var req rpcRequest
			if err := json.Unmarshal(line, &req); err != nil {
				if err := writeResp(rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &rpcError{Code: -32700, Message: "parse error"},
				}); err != nil {
					return err
				}
				continue
			}
			if req.JSONRPC != "2.0" || req.Method == "" {
				id := req.ID
				if len(id) == 0 {
					id = json.RawMessage("null")
				}
				if err := writeResp(rpcResponse{
					JSONRPC: "2.0",
					ID:      id,
					Error:   &rpcError{Code: -32600, Message: "invalid JSON-RPC 2.0 request"},
				}); err != nil {
					return err
				}
				continue
			}
			// Notifications carry no id and expect no response.
			if len(bytes.TrimSpace(req.ID)) == 0 {
				continue
			}
			resp := s.dispatch(ctx, req)
			if err := writeResp(resp); err != nil {
				return err
			}
		}
	}
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		ver := DefaultProtocolVersion
		if p.ProtocolVersion == "2024-11-05" || p.ProtocolVersion == "2025-03-26" {
			ver = p.ProtocolVersion
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ver,
				"capabilities": map[string]any{
					"tools": map[string]any{
						"listChanged": false,
					},
				},
				"serverInfo": map[string]any{
					"name":    s.name,
					"version": s.version,
				},
			},
		}
	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.tools,
			},
		}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Error:   &rpcError{Code: -32602, Message: "invalid tools/call params"},
			}
		}
		res, rpcErr := s.callTool(ctx, p.Name, p.Arguments)
		if rpcErr != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: rpcErr}
		}
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: res}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found"},
		}
	}
}

func (s *Server) callTool(ctx context.Context, name string, rawArgs json.RawMessage) (map[string]any, *rpcError) {
	switch name {
	case "browser_start":
		var in StartInput
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		h, err := s.backend.StartSession(ctx, in)
		if err != nil {
			return toolErrorResult(err), nil
		}
		prof := strings.TrimSpace(in.Profile)
		if prof == "" {
			prof = agent.ProfileEphemeral
		}
		return toolJSONResult(StartResult{
			SessionID: h.ID(),
			TargetID:  h.TargetID(),
			Mode:      h.Mode(),
			Profile:   prof,
		}), nil

	case "browser_close":
		var in struct {
			SessionID string `json:"session_id"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := s.backend.CloseSession(in.SessionID); err != nil {
			return toolErrorResult(err), nil
		}
		return toolJSONResult(map[string]any{"ok": true, "session_id": in.SessionID}), nil

	case "browser_goto":
		var in struct {
			SessionID  string `json:"session_id"`
			URL        string `json:"url"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("url", in.URL); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		res, err := sess.Goto(ctx, agent.GotoInput{URL: in.URL, ApprovalID: in.ApprovalID, Intent: in.Intent})
		if err != nil {
			return toolErrorResult(err), nil
		}
		return toolJSONResult(res), nil

	case "browser_snapshot":
		var in struct {
			SessionID       string `json:"session_id"`
			InteractiveOnly bool   `json:"interactive_only"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		snap, err := sess.SnapshotWithOptions(ctx, agent.SnapshotOptions{InteractiveOnly: in.InteractiveOnly})
		if err != nil {
			return toolErrorResult(err), nil
		}
		return toolJSONResult(snap), nil

	case "browser_extract":
		var in struct {
			SessionID string `json:"session_id"`
			Format    string `json:"format"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		normFmt := strings.ToLower(strings.TrimSpace(in.Format))
		if normFmt != "" && normFmt != string(agent.ExtractFormatText) && normFmt != string(agent.ExtractFormatMarkdown) {
			return nil, &rpcError{Code: -32602, Message: fmt.Sprintf("unsupported format %q (expected text or markdown)", in.Format)}
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		res, err := sess.ExtractWithOptions(ctx, agent.ExtractOptions{Format: agent.ExtractFormat(normFmt)})
		if err != nil {
			return toolErrorResult(err), nil
		}
		return toolJSONResult(res), nil

	case "browser_click":
		var in struct {
			SessionID  string `json:"session_id"`
			SnapshotID string `json:"snapshot_id"`
			Ref        int    `json:"ref"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("snapshot_id", in.SnapshotID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if in.Ref < 1 {
			return nil, &rpcError{Code: -32602, Message: "ref must be >= 1"}
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		res, err := sess.Click(ctx, agent.ActionInput{
			SnapshotID: in.SnapshotID, Ref: in.Ref, ApprovalID: in.ApprovalID, Intent: in.Intent,
		})
		if err != nil {
			return toolErrorResult(err), nil
		}
		return toolJSONResult(res), nil

	case "browser_fill":
		var in struct {
			SessionID  string  `json:"session_id"`
			SnapshotID string  `json:"snapshot_id"`
			Ref        int     `json:"ref"`
			Value      *string `json:"value"`
			SecretRef  *string `json:"secret_ref"`
			ApprovalID string  `json:"approval_id"`
			Intent     string  `json:"intent"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("snapshot_id", in.SnapshotID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if in.Ref < 1 {
			return nil, &rpcError{Code: -32602, Message: "ref must be >= 1"}
		}
		if err := validateValueSource(in.Value, in.SecretRef); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		val, isInline, err := s.resolveValueSource(in.Value, in.SecretRef)
		if err != nil {
			return toolErrorResult(err), nil
		}
		res, err := sess.Fill(ctx, agent.FillInput{
			SnapshotID:  in.SnapshotID,
			Ref:         in.Ref,
			Value:       val,
			InlineValue: isInline,
			ApprovalID:  in.ApprovalID,
			Intent:      in.Intent,
		})
		if err != nil {
			return toolErrorResult(err), nil
		}
		return toolJSONResult(res), nil

	case "browser_fill_form":
		var in struct {
			SessionID  string `json:"session_id"`
			SnapshotID string `json:"snapshot_id"`
			Fields     []struct {
				Ref       int     `json:"ref"`
				Value     *string `json:"value"`
				SecretRef *string `json:"secret_ref"`
			} `json:"fields"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("snapshot_id", in.SnapshotID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if len(in.Fields) == 0 {
			return nil, &rpcError{Code: -32602, Message: "fields must not be empty"}
		}
		for _, f := range in.Fields {
			if f.Ref < 1 {
				return nil, &rpcError{Code: -32602, Message: "field ref must be >= 1"}
			}
			if err := validateValueSource(f.Value, f.SecretRef); err != nil {
				return nil, &rpcError{Code: -32602, Message: err.Error()}
			}
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		agFields := make([]agent.FillFormField, len(in.Fields))
		for i, f := range in.Fields {
			val, isInline, err := s.resolveValueSource(f.Value, f.SecretRef)
			if err != nil {
				return toolErrorResult(err), nil
			}
			agFields[i] = agent.FillFormField{Ref: f.Ref, Value: val, InlineValue: isInline}
		}
		res, err := sess.FillForm(ctx, agent.FillFormInput{
			SnapshotID: in.SnapshotID,
			Fields:     agFields,
			ApprovalID: in.ApprovalID,
			Intent:     in.Intent,
		})
		if err != nil {
			if res != nil {
				return toolErrorWithData(err, res), nil
			}
			return toolErrorResult(err), nil
		}
		return toolJSONResult(res), nil

	case "browser_select":
		var in struct {
			SessionID  string  `json:"session_id"`
			SnapshotID string  `json:"snapshot_id"`
			Ref        int     `json:"ref"`
			Option     *string `json:"option"`
			ApprovalID string  `json:"approval_id"`
			Intent     string  `json:"intent"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("snapshot_id", in.SnapshotID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if in.Ref < 1 || in.Option == nil {
			return nil, &rpcError{Code: -32602, Message: "ref >= 1 and option are required"}
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		res, err := sess.Select(ctx, agent.SelectInput{
			SnapshotID: in.SnapshotID, Ref: in.Ref, Option: *in.Option, ApprovalID: in.ApprovalID, Intent: in.Intent,
		})
		if err != nil {
			return toolErrorResult(err), nil
		}
		return toolJSONResult(res), nil

	case "browser_press":
		var in struct {
			SessionID  string `json:"session_id"`
			SnapshotID string `json:"snapshot_id"`
			Ref        int    `json:"ref"`
			Key        string `json:"key"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("snapshot_id", in.SnapshotID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if in.Ref < 1 || strings.TrimSpace(in.Key) == "" {
			return nil, &rpcError{Code: -32602, Message: "ref >= 1 and key are required"}
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		res, err := sess.PressKey(ctx, agent.PressKeyInput{
			SnapshotID: in.SnapshotID, Ref: in.Ref, Key: in.Key, ApprovalID: in.ApprovalID, Intent: in.Intent,
		})
		if err != nil {
			return toolErrorResult(err), nil
		}
		return toolJSONResult(res), nil

	case "browser_scroll":
		var in struct {
			SessionID  string `json:"session_id"`
			SnapshotID string `json:"snapshot_id"`
			Ref        *int   `json:"ref"`
			Direction  string `json:"direction"`
			Intent     string `json:"intent"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("snapshot_id", in.SnapshotID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		switch in.Direction {
		case "up", "down", "left", "right":
		default:
			return nil, &rpcError{Code: -32602, Message: "direction must be one of up, down, left, right"}
		}
		ref := 0
		if in.Ref != nil {
			if *in.Ref < 1 {
				return nil, &rpcError{Code: -32602, Message: "ref must be >= 1 when provided"}
			}
			ref = *in.Ref
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		res, err := sess.Scroll(ctx, agent.ScrollInput{
			SnapshotID: in.SnapshotID, Ref: ref, Direction: in.Direction, Intent: in.Intent,
		})
		if err != nil {
			return toolErrorResult(err), nil
		}
		return toolJSONResult(res), nil

	case "browser_screenshot":
		var in struct {
			SessionID  string `json:"session_id"`
			ApprovalID string `json:"approval_id"`
			Intent     string `json:"intent"`
		}
		if err := decodeStrictArgs(rawArgs, &in); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		if err := requireNonEmpty("session_id", in.SessionID); err != nil {
			return nil, &rpcError{Code: -32602, Message: err.Error()}
		}
		sess, ok := s.backend.GetSession(in.SessionID)
		if !ok {
			return toolErrorResult(unknownSessionError(in.SessionID)), nil
		}
		res, err := sess.Screenshot(ctx, agent.ScreenshotInput{ApprovalID: in.ApprovalID, Intent: in.Intent})
		if err != nil {
			return toolErrorResult(err), nil
		}
		meta, _ := json.Marshal(map[string]any{
			"mime_type":      res.MimeType,
			"untrusted_data": res.UntrustedData,
		})
		return map[string]any{
			"content": []map[string]any{
				{
					"type":     "image",
					"data":     base64.StdEncoding.EncodeToString(res.PNG),
					"mimeType": res.MimeType,
				},
				{
					"type": "text",
					"text": string(meta),
				},
			},
			"isError": false,
		}, nil

	default:
		// browser_resolve_unknown, browser_approve, eval, expand are intentionally absent.
		return nil, &rpcError{Code: -32601, Message: fmt.Sprintf("unknown tool %q", name)}
	}
}

func validateValueSource(val, secretRef *string) error {
	hasVal := val != nil
	hasRef := secretRef != nil
	if hasVal == hasRef {
		return errors.New("exactly one of value or secret_ref must be provided")
	}
	if hasRef && strings.TrimSpace(*secretRef) == "" {
		return errors.New("secret_ref must not be empty")
	}
	return nil
}

func (s *Server) resolveValueSource(val, secretRef *string) (string, bool, error) {
	if err := validateValueSource(val, secretRef); err != nil {
		return "", false, err
	}
	if secretRef != nil {
		secret, err := s.secrets(strings.TrimSpace(*secretRef))
		if err != nil {
			return "", false, err
		}
		return secret, false, nil
	}
	return *val, true, nil
}

func unknownSessionError(sessionID string) *safety.SafetyError {
	return safety.NewError(
		safety.ErrCodeSessionDead,
		"SESSION_NOT_FOUND",
		"unknown or closed session_id",
		"call browser_start to open a new session explicitly",
		false,
		map[string]any{"session_id": sessionID},
	)
}

func toolJSONResult(v any) map[string]any {
	b, _ := json.Marshal(v)
	return map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": string(b),
			},
		},
		"isError": false,
	}
}

type errEnvelope struct {
	Error any `json:"error"`
}

func toolErrorResult(err error) map[string]any {
	return toolErrorWithData(err, nil)
}

func sanitizeInternalToolError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "browser operation timed out"
	case errors.Is(err, context.Canceled):
		return "browser operation canceled"
	default:
		return "internal browser operation failed"
	}
}

func toolErrorWithData(err error, partial any) map[string]any {
	var se *safety.SafetyError
	var body map[string]any
	if errors.As(err, &se) {
		body = map[string]any{
			"error": se,
		}
	} else {
		body = map[string]any{
			"error": map[string]any{
				"code":      "INTERNAL_ERROR",
				"message":   sanitizeInternalToolError(err),
				"retryable": false,
				"next_step": "inspect session state and retry only if safe",
			},
		}
	}
	if partial != nil {
		body["partial_result"] = partial
	}
	b, _ := json.Marshal(body)
	return map[string]any{
		"content": []map[string]any{
			{
				"type": "text",
				"text": string(b),
			},
		},
		"isError": true,
	}
}
