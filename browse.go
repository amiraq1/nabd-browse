// Package nabdbrowse provides the public Go API for Nabd Browse (docs/design.md §7.2).
//
// It wraps internal/agent without exposing any internal/cdp or internal/session types.
// Approval and UNKNOWN_OUTCOME resolution live exclusively on HumanControl (or a
// host-supplied HumanUnknownResolver) and never on Session itself.
package nabdbrowse

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

// Mode is the session safety operating mode (docs/design.md §6.5).
type Mode string

const (
	ModeReadOnly            Mode = Mode(safety.ModeReadOnly)
	ModeInteractiveApproval Mode = Mode(safety.ModeInteractiveApproval)
	ModeCustom              Mode = Mode(safety.ModeCustom)
)

// ProfileMode selects ephemeral vs persistent browser storage (docs/design.md §8.6).
type ProfileMode string

const (
	ProfileEphemeral  ProfileMode = ProfileMode(agent.ProfileEphemeral)
	ProfilePersistent ProfileMode = ProfileMode(agent.ProfilePersistent)
)

// DecisionLevel is a policy tier for CustomPolicy overrides.
type DecisionLevel string

const (
	DecisionAllow   DecisionLevel = DecisionLevel(safety.DecisionAllow)
	DecisionApprove DecisionLevel = DecisionLevel(safety.DecisionApprove)
	DecisionDeny    DecisionLevel = DecisionLevel(safety.DecisionDeny)
)

// ErrorCode enumerates structured error codes from docs/design.md §6.7.
type ErrorCode string

const (
	ErrCodeStaleRef          ErrorCode = ErrorCode(safety.ErrCodeStaleRef)
	ErrCodeSessionDead       ErrorCode = ErrorCode(safety.ErrCodeSessionDead)
	ErrCodePolicyDenied      ErrorCode = ErrorCode(safety.ErrCodePolicyDenied)
	ErrCodeApprovalRequired  ErrorCode = ErrorCode(safety.ErrCodeApprovalRequired)
	ErrCodeApprovalStale     ErrorCode = ErrorCode(safety.ErrCodeApprovalStale)
	ErrCodeSSRFBlocked       ErrorCode = ErrorCode(safety.ErrCodeSSRFBlocked)
	ErrCodeNavTimeout        ErrorCode = ErrorCode(safety.ErrCodeNavTimeout)
	ErrCodeSnapshotTruncated ErrorCode = ErrorCode(safety.ErrCodeSnapshotTruncated)
	ErrCodeNotInteractable   ErrorCode = ErrorCode(safety.ErrCodeNotInteractable)
	ErrCodeUnknownOutcome    ErrorCode = ErrorCode(safety.ErrCodeUnknownOutcome)
)

// Error is the public structured error returned across the API (docs/design.md §6.7).
type Error struct {
	Code      ErrorCode      `json:"code"`
	Message   string         `json:"message"`
	Reason    string         `json:"reason,omitempty"`
	Retryable bool           `json:"retryable"`
	NextStep  string         `json:"next_step"`
	Details   map[string]any `json:"details,omitempty"`
}

func (e *Error) Error() string {
	if e.Reason != "" {
		return string(e.Code) + " (" + e.Reason + "): " + e.Message
	}
	return string(e.Code) + ": " + e.Message
}

func wrapErr(err error) error {
	if err == nil {
		return nil
	}
	var pub *Error
	if errors.As(err, &pub) {
		return pub
	}
	var se *safety.SafetyError
	if errors.As(err, &se) {
		var details map[string]any
		if len(se.Details) > 0 {
			details = sanitizeDetails(se.Details)
		}
		return &Error{
			Code:      ErrorCode(se.Code),
			Message:   se.Message,
			Reason:    se.Reason,
			Retryable: se.Retryable,
			NextStep:  se.NextStep,
			Details:   details,
		}
	}
	return err
}

func sanitizeDetails(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		if sum, ok := v.(safety.Summary); ok {
			out[k] = ApprovalSummary{
				Action:      sum.Action,
				Origin:      sum.Origin,
				Role:        sum.Role,
				Name:        sum.Name,
				Reasons:     append([]string(nil), sum.Reasons...),
				AgentIntent: sum.AgentIntent,
				ExpiresAt:   sum.ExpiresAt,
			}
			continue
		}
		out[k] = v
	}
	return maps.Clone(out)
}

// CustomPolicy narrows permissions without ever relaxing hard security blocks.
type CustomPolicy struct {
	ActionOverrides  map[string]DecisionLevel
	SensitiveOrigins []string
	ExtraKeywords    []string
}

// ApprovalSummary describes a pending out-of-band human approval.
type ApprovalSummary struct {
	Action      string    `json:"action"`
	Origin      string    `json:"origin,omitempty"`
	Role        string    `json:"role,omitempty"`
	Name        string    `json:"name,omitempty"`
	Reasons     []string  `json:"reasons,omitempty"`
	AgentIntent string    `json:"agent_intent,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// UnknownResolution describes an explicit human decision lifting UNKNOWN_OUTCOME.
type UnknownResolution struct {
	ResolvedBy string `json:"resolved_by"`
	Note       string `json:"note"`
}

// HumanUnknownResolver is an optional host-provided human confirmation channel
// used when Session.ResolveUnknownOutcome is invoked. If omitted, callers must
// resolve UNKNOWN_OUTCOME through the out-of-band HumanControl handle directly.
type HumanUnknownResolver interface {
	ConfirmUnknownOutcome(ctx context.Context, sessionID string, note string) (UnknownResolution, error)
}

// Options configures Open and OpenWithControl.
type Options struct {
	Mode        Mode
	ProfileMode ProfileMode
	UserDataDir string

	// AuditDir, AuditCheckpointPath, and AuditKeysPath optionally enable signed
	// HMAC audit logging for the session (docs/design.md §8.7). On POSIX, parent
	// directories must have 0700 permissions and checkpoint/keys paths must reside
	// outside AuditDir; when omitted while AuditDir is set, sibling files next to
	// AuditDir are used.
	AuditDir            string
	AuditCheckpointPath string
	AuditKeysPath       string

	IdleTimeout      time.Duration
	MemoryLimitBytes int64
	ExecPath         string
	NoSandbox        bool
	EnginePrefix     []string
	ExtraArgs        []string
	// DevBypassEgress requests bypassing an unenforced egress canary check for
	// local development (e.g. Termux/PRoot). It only has effect when built with
	// -tags nbrowse_dev_bypass; default production builds remain fail-closed.
	DevBypassEgress    bool
	CustomPolicy       *CustomPolicy
	ApprovalTTL        time.Duration
	SnapshotMaxBytes   int
	DOMQuiet           time.Duration
	DOMQuietCeiling    time.Duration
	Now                func() time.Time
	UnknownResolver    HumanUnknownResolver
	OnHumanControl     func(*HumanControl)
	testSessionFactory func(ctx context.Context, cfg Options) (sessionBackend, error)
}

type sessionBackend interface {
	ID() string
	TargetID() string
	Mode() safety.Mode
	Generation() uint64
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
	ResolveUnknownOutcome(res agent.UnknownResolution) error
	Approver() safety.Approver
}

type managedBackend struct {
	m *agent.ManagedAgent
}

func (b *managedBackend) ID() string                { return b.m.SessionID() }
func (b *managedBackend) TargetID() string          { return b.m.TargetID() }
func (b *managedBackend) Mode() safety.Mode         { return b.m.Mode() }
func (b *managedBackend) Generation() uint64        { return b.m.Agent().Generation() }
func (b *managedBackend) Close() error              { return b.m.Close() }
func (b *managedBackend) Approver() safety.Approver { return b.m.Approver() }
func (b *managedBackend) Goto(ctx context.Context, in agent.GotoInput) (*agent.GotoResult, error) {
	return b.m.Agent().Goto(ctx, in)
}
func (b *managedBackend) Snapshot(ctx context.Context) (*agent.Snapshot, error) {
	return b.m.Agent().Snapshot(ctx)
}
func (b *managedBackend) SnapshotWithOptions(ctx context.Context, opts agent.SnapshotOptions) (*agent.Snapshot, error) {
	return b.m.Agent().SnapshotWithOptions(ctx, opts)
}
func (b *managedBackend) Extract(ctx context.Context) (*agent.ExtractResult, error) {
	return b.m.Agent().Extract(ctx)
}
func (b *managedBackend) ExtractWithOptions(ctx context.Context, opts agent.ExtractOptions) (*agent.ExtractResult, error) {
	return b.m.Agent().ExtractWithOptions(ctx, opts)
}
func (b *managedBackend) Click(ctx context.Context, in agent.ActionInput) (*agent.ActionResult, error) {
	return b.m.Agent().Click(ctx, in)
}
func (b *managedBackend) Fill(ctx context.Context, in agent.FillInput) (*agent.ActionResult, error) {
	return b.m.Agent().Fill(ctx, in)
}
func (b *managedBackend) FillForm(ctx context.Context, in agent.FillFormInput) (*agent.FillFormResult, error) {
	return b.m.Agent().FillForm(ctx, in)
}
func (b *managedBackend) Select(ctx context.Context, in agent.SelectInput) (*agent.ActionResult, error) {
	return b.m.Agent().Select(ctx, in)
}
func (b *managedBackend) PressKey(ctx context.Context, in agent.PressKeyInput) (*agent.ActionResult, error) {
	return b.m.Agent().PressKey(ctx, in)
}
func (b *managedBackend) Scroll(ctx context.Context, in agent.ScrollInput) (*agent.ActionResult, error) {
	return b.m.Agent().Scroll(ctx, in)
}
func (b *managedBackend) Screenshot(ctx context.Context, in agent.ScreenshotInput) (*agent.ScreenshotResult, error) {
	return b.m.Agent().Screenshot(ctx, in)
}
func (b *managedBackend) ResolveUnknownOutcome(res agent.UnknownResolution) error {
	return b.m.Agent().ResolveUnknownOutcome(res)
}

// HumanControl is the out-of-band human decision interface (docs/design.md §7.2, §8.4).
// Session deliberately exposes no Approve/Reject methods.
type HumanControl struct {
	backend sessionBackend
}

// Approve grants a pending human approval by ID.
func (h *HumanControl) Approve(id string) error {
	if h == nil || h.backend == nil || h.backend.Approver() == nil {
		return errors.New("nabdbrowse: human control unavailable")
	}
	return wrapErr(h.backend.Approver().Approve(id))
}

// Reject denies a pending human approval by ID.
func (h *HumanControl) Reject(id string) error {
	if h == nil || h.backend == nil || h.backend.Approver() == nil {
		return errors.New("nabdbrowse: human control unavailable")
	}
	return wrapErr(h.backend.Approver().Reject(id))
}

// Inspect returns the verified context summary for an approval ID.
func (h *HumanControl) Inspect(id string) (ApprovalSummary, bool) {
	if h == nil || h.backend == nil || h.backend.Approver() == nil {
		return ApprovalSummary{}, false
	}
	sum, ok := h.backend.Approver().Inspect(id)
	if !ok {
		return ApprovalSummary{}, false
	}
	return ApprovalSummary{
		Action:      sum.Action,
		Origin:      sum.Origin,
		Role:        sum.Role,
		Name:        sum.Name,
		Reasons:     append([]string(nil), sum.Reasons...),
		AgentIntent: sum.AgentIntent,
		ExpiresAt:   sum.ExpiresAt,
	}, true
}

// ResolveUnknownOutcome explicitly lifts the UNKNOWN_OUTCOME lock on behalf of a human operator.
func (h *HumanControl) ResolveUnknownOutcome(res UnknownResolution) error {
	if h == nil || h.backend == nil {
		return errors.New("nabdbrowse: human control unavailable")
	}
	return wrapErr(h.backend.ResolveUnknownOutcome(agent.UnknownResolution{
		ResolvedBy: res.ResolvedBy,
		Note:       res.Note,
	}))
}

// Session represents a single browser session without approval privileges.
type Session struct {
	backend     sessionBackend
	resolver    HumanUnknownResolver
	auditCloser io.Closer
	closeOnce   sync.Once
	closeErr    error
}

// Open starts a guarded browser session. Use Options.OnHumanControl (or OpenWithControl)
// to wire out-of-band human approval handling.
func Open(ctx context.Context, opts Options) (*Session, error) {
	sess, _, err := OpenWithControl(ctx, opts)
	return sess, err
}

func openSessionAudit(opts Options) (*audit.Logger, error) {
	dir := strings.TrimSpace(opts.AuditDir)
	ckpt := strings.TrimSpace(opts.AuditCheckpointPath)
	keysPath := strings.TrimSpace(opts.AuditKeysPath)
	if dir == "" {
		if ckpt != "" || keysPath != "" {
			return nil, safety.NewPolicyDenied("INVALID_AUDIT_CONFIG", "AuditCheckpointPath and AuditKeysPath require AuditDir")
		}
		return nil, nil
	}
	cleanDir := filepath.Clean(dir)
	parent := filepath.Dir(cleanDir)
	base := filepath.Base(cleanDir)
	if ckpt == "" {
		ckpt = filepath.Join(parent, base+".checkpoint")
	}
	if keysPath == "" {
		keysPath = filepath.Join(parent, base+".keys")
	}
	keysPath = filepath.Clean(keysPath)
	if err := os.MkdirAll(filepath.Dir(keysPath), 0o700); err != nil {
		return nil, safety.NewPolicyDenied("AUDIT_INIT_FAILED", fmt.Sprintf("create audit keys directory: %v", err))
	}
	keys, err := audit.LoadOrCreateKeys(keysPath)
	if err != nil {
		return nil, safety.NewPolicyDenied("AUDIT_INIT_FAILED", fmt.Sprintf("load audit keys: %v", err))
	}
	logger, err := audit.Open(audit.Config{
		Dir:            cleanDir,
		CheckpointPath: filepath.Clean(ckpt),
		KeysPath:       keysPath,
		Keys:           keys,
		Now:            opts.Now,
	})
	if err != nil {
		return nil, safety.NewPolicyDenied("AUDIT_INIT_FAILED", fmt.Sprintf("open audit log: %v", err))
	}
	return logger, nil
}

// OpenWithControl starts a guarded browser session and returns its separate
// out-of-band HumanControl handle.
func OpenWithControl(ctx context.Context, opts Options) (*Session, *HumanControl, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	audLogger, audErr := openSessionAudit(opts)
	if audErr != nil {
		return nil, nil, wrapErr(audErr)
	}
	var aud agent.AuditLogger
	var auditCloser io.Closer
	if audLogger != nil {
		aud = audLogger
		auditCloser = audLogger
	}

	var backend sessionBackend
	var err error
	if opts.testSessionFactory != nil {
		backend, err = opts.testSessionFactory(ctx, opts)
	} else {
		var custom *safety.CustomPolicy
		if opts.CustomPolicy != nil {
			ov := make(map[string]safety.DecisionLevel, len(opts.CustomPolicy.ActionOverrides))
			for k, v := range opts.CustomPolicy.ActionOverrides {
				ov[k] = safety.DecisionLevel(v)
			}
			custom = &safety.CustomPolicy{
				ActionOverrides:  ov,
				SensitiveOrigins: append([]string(nil), opts.CustomPolicy.SensitiveOrigins...),
				ExtraKeywords:    append([]string(nil), opts.CustomPolicy.ExtraKeywords...),
			}
		}
		m, openErr := agent.OpenManaged(ctx, agent.SessionConfig{
			Mode:             safety.Mode(opts.Mode),
			ProfileMode:      string(opts.ProfileMode),
			UserDataDir:      opts.UserDataDir,
			IdleTimeout:      opts.IdleTimeout,
			MemoryLimitBytes: opts.MemoryLimitBytes,
			ExecPath:         opts.ExecPath,
			NoSandbox:        opts.NoSandbox,
			EnginePrefix:     append([]string(nil), opts.EnginePrefix...),
			ExtraArgs:        append([]string(nil), opts.ExtraArgs...),
			DevBypassEgress:  opts.DevBypassEgress,
			ApprovalTTL:      opts.ApprovalTTL,
			CustomPolicy:     custom,
			AuditLogger:      aud,
			SnapshotMaxBytes: opts.SnapshotMaxBytes,
			DOMQuiet:         opts.DOMQuiet,
			DOMQuietCeiling:  opts.DOMQuietCeiling,
			Now:              opts.Now,
		})
		if openErr != nil {
			if auditCloser != nil {
				_ = auditCloser.Close()
			}
			return nil, nil, wrapErr(openErr)
		}
		backend = &managedBackend{m: m}
	}
	if err != nil {
		if auditCloser != nil {
			_ = auditCloser.Close()
		}
		return nil, nil, wrapErr(err)
	}
	ctrl := &HumanControl{backend: backend}
	if opts.OnHumanControl != nil {
		opts.OnHumanControl(ctrl)
	}
	return &Session{
		backend:     backend,
		resolver:    opts.UnknownResolver,
		auditCloser: auditCloser,
	}, ctrl, nil
}

// Ref is an opaque numeric element handle bound to a specific Snapshot.
// It can only be obtained via Snapshot.Ref(n) or Snapshot.Page().
type Ref struct {
	sessionID  string
	targetID   string
	snapshotID string
	num        int
	pageBound  bool
}

// Number returns the numeric reference ID.
func (r Ref) Number() int { return r.num }

// SnapshotID returns the bound snapshot ID.
func (r Ref) SnapshotID() string { return r.snapshotID }

// SnapshotNode is a semantic node in Snapshot.
type SnapshotNode struct {
	Ref             int      `json:"ref"`
	Role            string   `json:"role"`
	Name            string   `json:"name"`
	NameSanitized   bool     `json:"name_sanitized,omitempty"`
	NameTruncated   bool     `json:"name_truncated,omitempty"`
	Value           string   `json:"value,omitempty"`
	Redacted        bool     `json:"redacted,omitempty"`
	States          []string `json:"states,omitempty"`
	Depth           int      `json:"depth"`
	FrameID         string   `json:"frame_id"`
	ItemsTotal      *int     `json:"items_total,omitempty"`
	ItemsTotalKnown *bool    `json:"items_total_known,omitempty"`
	ItemsIncluded   *int     `json:"items_included,omitempty"`
}

// SnapshotOptions configures Session.SnapshotWithOptions.
type SnapshotOptions struct {
	InteractiveOnly bool `json:"interactive_only,omitempty"`
}

// ExtractFormat selects the output format for Session.ExtractWithOptions.
type ExtractFormat string

const (
	ExtractFormatText     ExtractFormat = ExtractFormat(agent.ExtractFormatText)
	ExtractFormatMarkdown ExtractFormat = ExtractFormat(agent.ExtractFormatMarkdown)
)

// ExtractOptions configures Session.ExtractWithOptions.
type ExtractOptions struct {
	Format ExtractFormat `json:"format,omitempty"`
}

// Snapshot is the strict JSON accessibility snapshot contract.
type Snapshot struct {
	SchemaVersion int            `json:"schema_version"`
	SessionID     string         `json:"session_id"`
	TargetID      string         `json:"target_id"`
	SnapshotID    string         `json:"snapshot_id"`
	Generation    uint64         `json:"generation"`
	FrameID       string         `json:"frame_id"`
	URL           string         `json:"url"`
	Title         string         `json:"title"`
	UntrustedData bool           `json:"untrusted_data"`
	Truncated     bool           `json:"truncated"`
	OmittedCount  int            `json:"omitted_count"`
	FilteredCount int            `json:"filtered_count,omitempty"`
	StatusCode    *string        `json:"status_code"`
	Nodes         []SnapshotNode `json:"nodes"`
}

// Ref returns an explicit numeric reference bound to this snapshot.
// Name-based lookup is intentionally disallowed (docs/design.md §7.2).
func (s *Snapshot) Ref(n int) Ref {
	if s == nil || n <= 0 {
		return Ref{}
	}
	return Ref{
		sessionID:  s.SessionID,
		targetID:   s.TargetID,
		snapshotID: s.SnapshotID,
		num:        n,
	}
}

// Page returns a snapshot-bound reference targeting the whole page for Scroll.
func (s *Snapshot) Page() Ref {
	if s == nil {
		return Ref{}
	}
	return Ref{
		sessionID:  s.SessionID,
		targetID:   s.TargetID,
		snapshotID: s.SnapshotID,
		num:        0,
		pageBound:  true,
	}
}

// CallOption configures optional call parameters such as ApprovalID and Intent.
type CallOption func(*callCfg)

type callCfg struct {
	approvalID string
	intent     string
}

// WithApprovalID attaches a human-approved approval_id to the retry request.
func WithApprovalID(id string) CallOption {
	return func(c *callCfg) { c.approvalID = strings.TrimSpace(id) }
}

// WithIntent attaches an agent intent claim (treated as untrusted metadata in audits).
func WithIntent(intent string) CallOption {
	return func(c *callCfg) { c.intent = intent }
}

func collectCallCfg(opts []CallOption) callCfg {
	var c callCfg
	for _, opt := range opts {
		if opt != nil {
			opt(&c)
		}
	}
	return c
}

// GotoResult is returned by Goto.
type GotoResult struct {
	URL           string `json:"url"`
	Title         string `json:"title"`
	Generation    uint64 `json:"generation"`
	UntrustedData bool   `json:"untrusted_data"`
}

// ExtractItem is one sanitized readable item returned by Extract.
type ExtractItem struct {
	Ref      int    `json:"ref"`
	Role     string `json:"role"`
	Name     string `json:"name,omitempty"`
	Value    string `json:"value,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
}

// ExtractResult is returned by Extract and ExtractWithOptions.
type ExtractResult struct {
	URL           string        `json:"url"`
	Title         string        `json:"title"`
	Generation    uint64        `json:"generation"`
	UntrustedData bool          `json:"untrusted_data"`
	Format        string        `json:"format"`
	Markdown      string        `json:"markdown,omitempty"`
	Items         []ExtractItem `json:"items"`
}

// ActionResult is returned by single mutating actions.
type ActionResult struct {
	OK         bool   `json:"ok"`
	Generation uint64 `json:"generation"`
	Settled    bool   `json:"settled"`
}

// FillFormField binds a snapshot Ref to its input value (never logged).
type FillFormField struct {
	Ref   Ref
	Value string `json:"-"`
}

// FillFieldResult reports one field's outcome in FillForm.
type FillFieldResult struct {
	Ref    int    `json:"ref"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// FillFormResult is returned by FillForm.
type FillFormResult struct {
	OK             bool              `json:"ok"`
	PartialFailure bool              `json:"partial_failure,omitempty"`
	Generation     uint64            `json:"generation"`
	Settled        bool              `json:"settled"`
	Results        []FillFieldResult `json:"results"`
	Snapshot       *Snapshot         `json:"snapshot,omitempty"`
}

// ScreenshotResult is returned by Screenshot.
type ScreenshotResult struct {
	PNG           []byte `json:"png"`
	MimeType      string `json:"mime_type"`
	UntrustedData bool   `json:"untrusted_data"`
}

// ID returns the session ID.
func (s *Session) ID() string { return s.backend.ID() }

// TargetID returns the primary target ID.
func (s *Session) TargetID() string { return s.backend.TargetID() }

// Mode returns the operating mode.
func (s *Session) Mode() Mode { return Mode(s.backend.Mode()) }

// Generation returns the current page generation counter.
func (s *Session) Generation() uint64 { return s.backend.Generation() }

// Close terminates the session, closes any session-managed audit log, and
// cleans up ephemeral state idempotently.
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		err := s.backend.Close()
		if s.auditCloser != nil {
			if cerr := s.auditCloser.Close(); cerr != nil {
				err = errors.Join(err, cerr)
			}
		}
		s.closeErr = wrapErr(err)
	})
	return s.closeErr
}

// Goto navigates to rawURL.
func (s *Session) Goto(ctx context.Context, rawURL string, opts ...CallOption) (*GotoResult, error) {
	cfg := collectCallCfg(opts)
	res, err := s.backend.Goto(ctx, agent.GotoInput{
		URL:        rawURL,
		ApprovalID: cfg.approvalID,
		Intent:     cfg.intent,
	})
	if err != nil {
		return nil, wrapErr(err)
	}
	return &GotoResult{
		URL:           res.URL,
		Title:         res.Title,
		Generation:    res.Generation,
		UntrustedData: res.UntrustedData,
	}, nil
}

// Snapshot captures and returns a sanitized JSON AX snapshot.
func (s *Session) Snapshot(ctx context.Context) (*Snapshot, error) {
	return s.SnapshotWithOptions(ctx, SnapshotOptions{})
}

// SnapshotWithOptions captures a sanitized JSON AX snapshot configured by opts.
func (s *Session) SnapshotWithOptions(ctx context.Context, opts SnapshotOptions) (*Snapshot, error) {
	snap, err := s.backend.SnapshotWithOptions(ctx, agent.SnapshotOptions{
		InteractiveOnly: opts.InteractiveOnly,
	})
	if err != nil {
		return nil, wrapErr(err)
	}
	return convertSnapshot(snap), nil
}

// Extract returns sanitized readable items from the current page without JS evaluation.
func (s *Session) Extract(ctx context.Context) (*ExtractResult, error) {
	return s.ExtractWithOptions(ctx, ExtractOptions{Format: ExtractFormatText})
}

// ExtractWithOptions returns sanitized readable items (and optional Markdown)
// from the current page without JS evaluation.
func (s *Session) ExtractWithOptions(ctx context.Context, opts ExtractOptions) (*ExtractResult, error) {
	res, err := s.backend.ExtractWithOptions(ctx, agent.ExtractOptions{
		Format: agent.ExtractFormat(opts.Format),
	})
	if err != nil {
		return nil, wrapErr(err)
	}
	items := make([]ExtractItem, len(res.Items))
	for i, it := range res.Items {
		items[i] = ExtractItem{
			Ref:      it.Ref,
			Role:     it.Role,
			Name:     it.Name,
			Value:    it.Value,
			Redacted: it.Redacted,
		}
	}
	return &ExtractResult{
		URL:           res.URL,
		Title:         res.Title,
		Generation:    res.Generation,
		UntrustedData: res.UntrustedData,
		Format:        res.Format,
		Markdown:      res.Markdown,
		Items:         items,
	}, nil
}

// Click clicks the element referenced by ref.
func (s *Session) Click(ctx context.Context, ref Ref, opts ...CallOption) (*ActionResult, error) {
	if ref.sessionID != "" && ref.sessionID != s.backend.ID() {
		return nil, staleRefMismatch("ref belongs to a different session")
	}
	cfg := collectCallCfg(opts)
	res, err := s.backend.Click(ctx, agent.ActionInput{
		SnapshotID: ref.snapshotID,
		Ref:        ref.num,
		ApprovalID: cfg.approvalID,
		Intent:     cfg.intent,
	})
	return toActionResult(res, err)
}

// Fill deterministically inserts value into the element referenced by ref.
func (s *Session) Fill(ctx context.Context, ref Ref, value string, opts ...CallOption) (*ActionResult, error) {
	if ref.sessionID != "" && ref.sessionID != s.backend.ID() {
		return nil, staleRefMismatch("ref belongs to a different session")
	}
	cfg := collectCallCfg(opts)
	res, err := s.backend.Fill(ctx, agent.FillInput{
		SnapshotID: ref.snapshotID,
		Ref:        ref.num,
		Value:      value,
		ApprovalID: cfg.approvalID,
		Intent:     cfg.intent,
	})
	return toActionResult(res, err)
}

// FillForm fills multiple fields within one snapshot atomically against ref staleness.
func (s *Session) FillForm(ctx context.Context, snap *Snapshot, fields []FillFormField, opts ...CallOption) (*FillFormResult, error) {
	if snap == nil || snap.SnapshotID == "" {
		return nil, staleRefMismatch("snapshot is required")
	}
	if snap.SessionID != "" && snap.SessionID != s.backend.ID() {
		return nil, staleRefMismatch("snapshot belongs to a different session")
	}
	cfg := collectCallCfg(opts)
	agFields := make([]agent.FillFormField, len(fields))
	for i, f := range fields {
		if f.Ref.snapshotID != "" && f.Ref.snapshotID != snap.SnapshotID {
			return nil, staleRefMismatch("field ref does not match snapshot_id")
		}
		if f.Ref.sessionID != "" && f.Ref.sessionID != s.backend.ID() {
			return nil, staleRefMismatch("field ref belongs to a different session")
		}
		agFields[i] = agent.FillFormField{
			Ref:   f.Ref.num,
			Value: f.Value,
		}
	}
	res, err := s.backend.FillForm(ctx, agent.FillFormInput{
		SnapshotID: snap.SnapshotID,
		Fields:     agFields,
		ApprovalID: cfg.approvalID,
		Intent:     cfg.intent,
	})
	var out *FillFormResult
	if res != nil {
		fr := make([]FillFieldResult, len(res.Results))
		for i, r := range res.Results {
			fr[i] = FillFieldResult{Ref: r.Ref, Status: r.Status, Error: r.Error}
		}
		out = &FillFormResult{
			OK:             res.OK,
			PartialFailure: res.PartialFailure,
			Generation:     res.Generation,
			Settled:        res.Settled,
			Results:        fr,
			Snapshot:       convertSnapshot(res.Snapshot),
		}
	}
	return out, wrapErr(err)
}

// Select chooses option on the element referenced by ref.
func (s *Session) Select(ctx context.Context, ref Ref, option string, opts ...CallOption) (*ActionResult, error) {
	if ref.sessionID != "" && ref.sessionID != s.backend.ID() {
		return nil, staleRefMismatch("ref belongs to a different session")
	}
	cfg := collectCallCfg(opts)
	res, err := s.backend.Select(ctx, agent.SelectInput{
		SnapshotID: ref.snapshotID,
		Ref:        ref.num,
		Option:     option,
		ApprovalID: cfg.approvalID,
		Intent:     cfg.intent,
	})
	return toActionResult(res, err)
}

// PressKey dispatches key to the element referenced by ref.
func (s *Session) PressKey(ctx context.Context, ref Ref, key string, opts ...CallOption) (*ActionResult, error) {
	if ref.sessionID != "" && ref.sessionID != s.backend.ID() {
		return nil, staleRefMismatch("ref belongs to a different session")
	}
	cfg := collectCallCfg(opts)
	res, err := s.backend.PressKey(ctx, agent.PressKeyInput{
		SnapshotID: ref.snapshotID,
		Ref:        ref.num,
		Key:        key,
		ApprovalID: cfg.approvalID,
		Intent:     cfg.intent,
	})
	return toActionResult(res, err)
}

// Scroll scrolls an element reference (from snap.Ref(n)) or the whole page (snap.Page()).
func (s *Session) Scroll(ctx context.Context, ref Ref, direction string, opts ...CallOption) (*ActionResult, error) {
	if ref.sessionID != "" && ref.sessionID != s.backend.ID() {
		return nil, staleRefMismatch("ref belongs to a different session")
	}
	cfg := collectCallCfg(opts)
	res, err := s.backend.Scroll(ctx, agent.ScrollInput{
		SnapshotID: ref.snapshotID,
		Ref:        ref.num,
		Direction:  direction,
		Intent:     cfg.intent,
	})
	return toActionResult(res, err)
}

// Screenshot captures a PNG screenshot. Sensitivity is inherited from the page.
func (s *Session) Screenshot(ctx context.Context, opts ...CallOption) (*ScreenshotResult, error) {
	cfg := collectCallCfg(opts)
	res, err := s.backend.Screenshot(ctx, agent.ScreenshotInput{
		ApprovalID: cfg.approvalID,
		Intent:     cfg.intent,
	})
	if err != nil {
		return nil, wrapErr(err)
	}
	return &ScreenshotResult{
		PNG:           res.PNG,
		MimeType:      res.MimeType,
		UntrustedData: res.UntrustedData,
	}, nil
}

// ResolveUnknownOutcome requests human confirmation via Options.UnknownResolver
// to lift an UNKNOWN_OUTCOME mutation lock. Fails closed with POLICY_DENIED if
// no trusted HumanUnknownResolver was configured; callers without one must
// resolve via the out-of-band HumanControl handle directly.
func (s *Session) ResolveUnknownOutcome(ctx context.Context, note string) error {
	if s.resolver == nil {
		return &Error{
			Code:      ErrCodePolicyDenied,
			Reason:    "HUMAN_RESOLVER_REQUIRED",
			Message:   "lifting UNKNOWN_OUTCOME lock requires a configured human verifier or out-of-band HumanControl",
			Retryable: false,
			NextStep:  "verify state via snapshot and invoke ResolveUnknownOutcome through HumanControl or a trusted HumanUnknownResolver",
		}
	}
	res, err := s.resolver.ConfirmUnknownOutcome(ctx, s.backend.ID(), note)
	if err != nil {
		return wrapErr(err)
	}
	return wrapErr(s.backend.ResolveUnknownOutcome(agent.UnknownResolution{
		ResolvedBy: res.ResolvedBy,
		Note:       res.Note,
	}))
}

func staleRefMismatch(msg string) *Error {
	return &Error{
		Code:      ErrCodeStaleRef,
		Reason:    "STALE_REF",
		Message:   msg,
		Retryable: true,
		NextStep:  "call snapshot and use a fresh ref",
	}
}

func toActionResult(res *agent.ActionResult, err error) (*ActionResult, error) {
	if err != nil {
		return nil, wrapErr(err)
	}
	return &ActionResult{
		OK:         res.OK,
		Generation: res.Generation,
		Settled:    res.Settled,
	}, nil
}

func convertSnapshot(s *agent.Snapshot) *Snapshot {
	if s == nil {
		return nil
	}
	nodes := make([]SnapshotNode, len(s.Nodes))
	for i, n := range s.Nodes {
		nodes[i] = SnapshotNode{
			Ref:             n.Ref,
			Role:            n.Role,
			Name:            n.Name,
			NameSanitized:   n.NameSanitized,
			NameTruncated:   n.NameTruncated,
			Value:           n.Value,
			Redacted:        n.Redacted,
			States:          append([]string(nil), n.States...),
			Depth:           n.Depth,
			FrameID:         n.FrameID,
			ItemsTotal:      n.ItemsTotal,
			ItemsTotalKnown: n.ItemsTotalKnown,
			ItemsIncluded:   n.ItemsIncluded,
		}
	}
	var statusCopy *string
	if s.StatusCode != nil {
		v := *s.StatusCode
		statusCopy = &v
	}
	return &Snapshot{
		SchemaVersion: s.SchemaVersion,
		SessionID:     s.SessionID,
		TargetID:      s.TargetID,
		SnapshotID:    s.SnapshotID,
		Generation:    s.Generation,
		FrameID:       s.FrameID,
		URL:           s.URL,
		Title:         s.Title,
		UntrustedData: s.UntrustedData,
		Truncated:     s.Truncated,
		OmittedCount:  s.OmittedCount,
		FilteredCount: s.FilteredCount,
		StatusCode:    statusCopy,
		Nodes:         nodes,
	}
}
