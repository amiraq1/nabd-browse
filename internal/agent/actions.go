package agent

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/navoutcome"
	"github.com/amiraq1/nabd-browse/internal/safety"
	"github.com/amiraq1/nabd-browse/internal/session"
)

// Config configures New.
type Config struct {
	Gate            safety.AgentGate
	CustomPolicy    *safety.CustomPolicy
	SnapshotMaxByte int
	DOMQuiet        time.Duration
	DOMQuietCeiling time.Duration
	Now             func() time.Time

	// testClient overrides the CDP client in package-internal unit tests.
	testClient browserClient
}

// Agent executes Layer-3 browser actions over a guarded session without exposing
// internal/cdp types.
type Agent struct {
	sess         *session.Session
	client       browserClient
	gate         safety.AgentGate
	customPolicy *safety.CustomPolicy
	maxSnapBytes int
	domQuiet     time.Duration
	domCeiling   time.Duration
	now          func() time.Time

	redactor *StickyRedactor
	refs     *RefRegistry
	ledger   *OutcomeLedger

	gen         atomic.Uint64
	snapSeq     atomic.Uint64
	stateMu     sync.Mutex
	lastURL     string
	lastSens    bool
	lastSnapGen uint64
}

// New constructs an Agent bound to sess.
func New(sess *session.Session, cfg Config) (*Agent, error) {
	if sess == nil {
		return nil, errors.New("agent: session is required")
	}
	if cfg.Gate == nil {
		return nil, errors.New("agent: safety.AgentGate is required")
	}
	client := cfg.testClient
	if client == nil {
		client = newCDPClient(sess)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	maxBytes := cfg.SnapshotMaxByte
	if maxBytes <= 0 || maxBytes > SnapshotMaxBytes {
		maxBytes = SnapshotMaxBytes
	}
	quiet := cfg.DOMQuiet
	if quiet <= 0 {
		quiet = DefaultDOMQuiet
	}
	ceiling := cfg.DOMQuietCeiling
	if ceiling <= 0 {
		ceiling = DefaultDOMQuietCeiling
	}
	a := &Agent{
		sess:         sess,
		client:       client,
		gate:         cfg.Gate,
		customPolicy: cfg.CustomPolicy,
		maxSnapBytes: maxBytes,
		domQuiet:     quiet,
		domCeiling:   ceiling,
		now:          nowFn,
		redactor:     NewStickyRedactor(),
		refs:         NewRefRegistry(),
		ledger:       NewOutcomeLedger(nowFn),
	}
	a.gen.Store(1)
	return a, nil
}

// Generation returns the current target generation counter.
func (a *Agent) Generation() uint64 { return a.gen.Load() }

// GotoInput configures Goto.
type GotoInput struct {
	URL        string
	ApprovalID string
	Intent     string
}

// GotoResult is returned by Goto.
type GotoResult struct {
	URL           string `json:"url"`
	Title         string `json:"title"`
	Generation    uint64 `json:"generation"`
	UntrustedData bool   `json:"untrusted_data"`

	// Typed outcome (WP-B). Additive: existing consumers keep reading url/title.
	Transport     string `json:"transport,omitempty"`
	Document      string `json:"document,omitempty"`
	HTTPStatus    int    `json:"http_status,omitempty"`
	HasHTTPStatus bool   `json:"has_http_status,omitempty"`
	ProxyVerdict  string `json:"proxy_verdict,omitempty"`
}

// ExtractItem is one sanitized readable entry returned by Extract.
type ExtractItem struct {
	Ref      int    `json:"ref"`
	Role     string `json:"role"`
	Name     string `json:"name,omitempty"`
	Value    string `json:"value,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
}

// ExtractResult is returned by Extract and ExtractWithOptions (pure read).
type ExtractResult struct {
	URL           string        `json:"url"`
	Title         string        `json:"title"`
	Generation    uint64        `json:"generation"`
	UntrustedData bool          `json:"untrusted_data"`
	Format        string        `json:"format"`
	Markdown      string        `json:"markdown,omitempty"`
	Items         []ExtractItem `json:"items"`
}

// ActionInput configures Click.
type ActionInput struct {
	SnapshotID string
	Ref        int
	ApprovalID string
	Intent     string
}

// FillInput configures Fill. Value must never be logged or embedded in errors.
type FillInput struct {
	SnapshotID  string
	Ref         int
	Value       string `json:"-"`
	InlineValue bool   `json:"-"` // When true (e.g. MCP literal `value`), sensitive fields reject inline input.
	ApprovalID  string
	Intent      string
}

// FillFormField is one field in FillFormInput.
type FillFormField struct {
	Ref         int
	Value       string `json:"-"`
	InlineValue bool   `json:"-"`
}

// FillFormInput configures FillForm.
type FillFormInput struct {
	SnapshotID string
	Fields     []FillFormField
	ApprovalID string
	Intent     string
}

// FillFieldResult reports the execution status of one field in FillForm.
type FillFieldResult struct {
	Ref    int    `json:"ref"`
	Status string `json:"status"` // "filled", "failed", or "skipped"
	Error  string `json:"error,omitempty"`
}

// FillFormResult is returned by FillForm. FillForm is NOT atomic: if a field
// fails mid-batch, prior fields remain filled and Results records each status.
type FillFormResult struct {
	OK             bool              `json:"ok"`
	PartialFailure bool              `json:"partial_failure,omitempty"`
	Generation     uint64            `json:"generation"`
	Settled        bool              `json:"settled"`
	Results        []FillFieldResult `json:"results"`
	Snapshot       *Snapshot         `json:"snapshot,omitempty"`
}

// SelectInput configures Select.
type SelectInput struct {
	SnapshotID string
	Ref        int
	Option     string
	ApprovalID string
	Intent     string
}

// PressKeyInput configures PressKey.
type PressKeyInput struct {
	SnapshotID string
	Ref        int
	Key        string
	ApprovalID string
	Intent     string
}

// ScrollInput configures Scroll. Ref is optional (0 scrolls the page).
type ScrollInput struct {
	SnapshotID string
	Ref        int
	Direction  string
	Intent     string
}

// ScreenshotInput configures Screenshot.
type ScreenshotInput struct {
	ApprovalID string
	Intent     string
}

// ScreenshotResult is returned by Screenshot.
type ScreenshotResult struct {
	PNG           []byte `json:"png"`
	MimeType      string `json:"mime_type"`
	UntrustedData bool   `json:"untrusted_data"`
}

// ActionResult is returned by single mutating actions.
type ActionResult struct {
	OK         bool   `json:"ok"`
	Generation uint64 `json:"generation"`
	Settled    bool   `json:"settled"`
}

// Eval is explicitly excluded from MVP (docs/design.md §2.3, §6.5).
func (a *Agent) Eval(_ context.Context, _ string) error {
	err := safety.NewPolicyDenied("EVAL_EXCLUDED", "eval is excluded from MVP")
	a.auditEntry(audit.Entry{
		SessionID: a.sess.ID(),
		TargetID:  a.sess.InitialPage().TargetID(),
		Action:    safety.ActionEval,
		Decision:  audit.DecisionDeny,
		Outcome:   string(safety.ErrCodePolicyDenied),
	})
	return err
}

// ResolveUnknownOutcome explicitly lifts the session's UNKNOWN_OUTCOME lock.
func (a *Agent) ResolveUnknownOutcome(res UnknownResolution) error {
	if err := a.ledger.Resolve(res); err != nil {
		return err
	}
	a.auditEntry(audit.Entry{
		SessionID:    a.sess.ID(),
		TargetID:     a.sess.InitialPage().TargetID(),
		Action:       "resolve_unknown_outcome",
		Intent:       res.Note,
		Decision:     audit.DecisionAllow,
		ApproverKind: res.ResolvedBy,
		Outcome:      audit.OutcomeConfirmed,
	})
	return nil
}

// Snapshot captures and returns a strict JSON AX snapshot (pure read).
func (a *Agent) Snapshot(ctx context.Context) (*Snapshot, error) {
	return a.SnapshotWithOptions(ctx, SnapshotOptions{})
}

// SnapshotWithOptions captures a strict JSON AX snapshot configured by opts (pure read).
func (a *Agent) SnapshotWithOptions(ctx context.Context, opts SnapshotOptions) (*Snapshot, error) {
	if err := a.sess.CheckAlive(); err != nil {
		return nil, err
	}
	a.sess.Touch()

	if _, sErr := safety.Classify(safety.ActionInput{
		Mode:   a.sess.Mode(),
		Action: safety.ActionSnapshot,
		Custom: a.customPolicy,
	}); sErr != nil {
		return nil, sErr
	}

	snap, _, err := a.captureSnapshot(ctx, "", true, opts)
	if err != nil {
		return nil, err
	}
	a.auditEntry(audit.Entry{
		SessionID:  a.sess.ID(),
		TargetID:   a.sess.InitialPage().TargetID(),
		SnapshotID: snap.SnapshotID,
		Action:     safety.ActionSnapshot,
		URL:        snap.URL,
		Decision:   audit.DecisionAllow,
		Outcome:    audit.OutcomeConfirmed,
	})
	return snap, nil
}

// Extract returns sanitized readable items from the current page without JS eval.
func (a *Agent) Extract(ctx context.Context) (*ExtractResult, error) {
	return a.ExtractWithOptions(ctx, ExtractOptions{Format: ExtractFormatText})
}

// ExtractWithOptions returns sanitized readable items (and optional Markdown when
// opts.Format is ExtractFormatMarkdown) without JS eval.
func (a *Agent) ExtractWithOptions(ctx context.Context, opts ExtractOptions) (*ExtractResult, error) {
	if err := a.sess.CheckAlive(); err != nil {
		return nil, err
	}
	a.sess.Touch()

	normFmt, err := normalizeExtractFormat(opts.Format)
	if err != nil {
		return nil, err
	}

	if _, err := safety.Classify(safety.ActionInput{
		Mode:   a.sess.Mode(),
		Action: safety.ActionExtract,
		Custom: a.customPolicy,
	}); err != nil {
		return nil, err
	}

	cdpSID := a.sess.InitialPage().SessionID()
	domCache := make(map[int64]domNodeInfo)
	domErrCache := make(map[int64]error)
	describeCached := func(backendID int64) (domNodeInfo, error) {
		if info, ok := domCache[backendID]; ok {
			return info, nil
		}
		if cachedErr, ok := domErrCache[backendID]; ok {
			return domNodeInfo{}, cachedErr
		}
		info, dErr := a.client.DescribeNode(ctx, cdpSID, backendID)
		if dErr != nil {
			domErrCache[backendID] = dErr
			return domNodeInfo{}, dErr
		}
		domCache[backendID] = info
		return info, nil
	}

	snap, _, rawNodes, pageURL, err := a.captureSnapshotWithMeta(ctx, "", false, SnapshotOptions{}, describeCached)
	if err != nil {
		return nil, err
	}
	items := make([]ExtractItem, 0, len(snap.Nodes))
	for _, n := range snap.Nodes {
		if n.Name == "" && n.Value == "" && !n.Redacted {
			continue
		}
		items = append(items, ExtractItem{
			Ref:      n.Ref,
			Role:     n.Role,
			Name:     n.Name,
			Value:    n.Value,
			Redacted: n.Redacted,
		})
	}
	md := ""
	if normFmt == ExtractFormatMarkdown {
		md = buildExtractMarkdown(pageURL, rawNodes, describeCached, a.redactor)
	}
	a.auditEntry(audit.Entry{
		SessionID:  a.sess.ID(),
		TargetID:   a.sess.InitialPage().TargetID(),
		SnapshotID: snap.SnapshotID,
		Action:     safety.ActionExtract,
		URL:        snap.URL,
		Decision:   audit.DecisionAllow,
		Outcome:    audit.OutcomeConfirmed,
	})
	return &ExtractResult{
		URL:           snap.URL,
		Title:         snap.Title,
		Generation:    snap.Generation,
		UntrustedData: true,
		Format:        string(normFmt),
		Markdown:      md,
		Items:         items,
	}, nil
}

// Goto navigates to in.URL, resetting sticky per-document redaction and incrementing generation.
func (a *Agent) Goto(ctx context.Context, in GotoInput) (*GotoResult, error) {
	if err := a.sess.CheckAlive(); err != nil {
		return nil, err
	}
	a.sess.Touch()

	finish, err := a.ledger.AcquireMutation(safety.ActionGoto)
	if err != nil {
		return nil, err
	}
	unknown := false
	detail := ""
	defer func() { finish(unknown, detail) }()

	class, sErr := safety.Classify(safety.ActionInput{
		Mode:   a.sess.Mode(),
		Action: safety.ActionGoto,
		URL:    in.URL,
		Method: "GET",
		Custom: a.customPolicy,
	})
	if sErr != nil && class.Level == safety.DecisionDeny {
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
			Action: safety.ActionGoto, URL: in.URL, Intent: in.Intent,
			Decision: audit.DecisionDeny, Outcome: string(sErr.Code),
		})
		return nil, sErr
	}
	decision := audit.DecisionAllow
	if class.Level == safety.DecisionApprove {
		decision = audit.DecisionApproval
		tuple := safety.Tuple{
			SessionID: a.sess.ID(),
			TargetID:  a.sess.InitialPage().TargetID(),
			Action:    safety.ActionGoto,
			URL:       in.URL,
		}
		if err := a.enforceApproval(in.ApprovalID, tuple, safety.Summary{
			Action:      safety.ActionGoto,
			Origin:      originOfURL(in.URL),
			Reasons:     class.Reasons,
			AgentIntent: in.Intent,
		}, in.URL, in.Intent); err != nil {
			return nil, err
		}
	}

	prevOrigin := a.sess.PageOrigin()
	a.stateMu.Lock()
	prevPageURL := a.lastURL
	a.stateMu.Unlock()
	if prevPageURL == "" {
		prevPageURL = prevOrigin
	}
	a.sess.SetPageOrigin(in.URL)
	proxyBlockMark := a.sess.ProxyBlockSeq()
	proxyEventMark := a.sess.ProxyEventSeq()
	if err := a.client.Navigate(ctx, in.URL); err != nil {
		a.sess.SetPageOrigin(prevOrigin)
		a.stateMu.Lock()
		a.lastSnapGen = 0
		a.stateMu.Unlock()
		if strings.Contains(err.Error(), "ERR_TUNNEL_CONNECTION_FAILED") || strings.Contains(err.Error(), "ERR_BLOCKED_BY_CLIENT") {
			a.auditEntry(audit.Entry{
				SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
				Action: safety.ActionGoto, URL: in.URL, Intent: in.Intent,
				Decision: audit.DecisionDeny, ApprovalID: in.ApprovalID, Outcome: string(safety.ErrCodeSSRFBlocked),
			})
			return nil, safety.NewSSRFBlocked("NAV_BLOCKED", "navigation blocked by proxy or fetch policy")
		}
		if reason, blocked := a.sess.BlockedHostSince(proxyBlockMark); blocked {
			a.auditEntry(audit.Entry{
				SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
				Action: safety.ActionGoto, URL: in.URL, Intent: in.Intent,
				Decision: audit.DecisionDeny, ApprovalID: in.ApprovalID, Outcome: string(safety.ErrCodeSSRFBlocked),
			})
			return nil, safety.NewSSRFBlocked("NAV_BLOCKED", fmt.Sprintf("navigation blocked by proxy policy: %s", reason))
		}
		if errors.Is(err, context.DeadlineExceeded) {
			a.auditEntry(audit.Entry{
				SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
				Action: safety.ActionGoto, URL: in.URL, Intent: in.Intent,
				Decision: decision, ApprovalID: in.ApprovalID, Outcome: string(safety.ErrCodeNavTimeout),
			})
			return nil, safety.NewError(safety.ErrCodeNavTimeout, "NAV_TIMEOUT", "navigation timed out", "retry goto or inspect with snapshot", true, nil)
		}
		unknown = true
		detail = err.Error()
		a.gen.Add(1)
		uErr := safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME", "navigation outcome unknown after dispatch", "inspect with snapshot and call ResolveUnknownOutcome", false, nil)
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
			Action: safety.ActionGoto, URL: in.URL, Intent: in.Intent,
			Decision: decision, ApprovalID: in.ApprovalID, Outcome: string(safety.ErrCodeUnknownOutcome),
		})
		return nil, uErr
	}

	pageURL, title, _ := a.client.PageInfo(ctx, a.sess.InitialPage().SessionID())
	if reason, blocked := a.sess.BlockedHostSince(proxyBlockMark); blocked {
		// Chromium renders HTTP 403 responses from an HTTP proxy on plain http://
		// navigations (or 302 redirects into loopback/private IPs) as page loads;
		// restore the previous page origin and convert to SSRF_BLOCKED.
		a.gen.Add(1)
		a.sess.SetPageOrigin(prevOrigin)
		a.stateMu.Lock()
		a.lastSnapGen = 0
		a.stateMu.Unlock()
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
			Action: safety.ActionGoto, URL: in.URL, Intent: in.Intent,
			Decision: audit.DecisionDeny, ApprovalID: in.ApprovalID, Outcome: string(safety.ErrCodeSSRFBlocked),
		})
		return nil, safety.NewSSRFBlocked("NAV_BLOCKED", fmt.Sprintf("navigation blocked by proxy policy: %s", reason))
	}

	// Typed outcome (WP-B): the renderer must have observed a document for a
	// navigation to count as successful. An engine that answers Page.navigate
	// with no error but never loads a document must not be reported as success.
	outcome := navoutcome.Derive(navoutcome.Input{
		ProxyEvents: a.sess.ProxyEventsSince(proxyEventMark),
		DocumentURL: pageURL,
		RequestURL:  in.URL,
	})
	if !outcome.Success() {
		if outcome.Transport != navoutcome.TransportOK {
			a.auditEntry(audit.Entry{
				SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
				Action: safety.ActionGoto, URL: in.URL, Intent: in.Intent,
				Decision: audit.DecisionDeny, ApprovalID: in.ApprovalID, Outcome: string(outcome.Transport),
			})
			return nil, safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME",
				fmt.Sprintf("navigation transport failed: %s", outcome.Transport), "inspect with snapshot", false, nil)
		}
		a.gen.Add(1)
		a.sess.SetPageOrigin(prevOrigin)
		a.stateMu.Lock()
		a.lastSnapGen = 0
		a.stateMu.Unlock()
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
			Action: safety.ActionGoto, URL: in.URL, Intent: in.Intent,
			Decision: decision, ApprovalID: in.ApprovalID, Outcome: string(safety.ErrCodeUnknownOutcome),
		})
		return nil, safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME",
			"navigation reported no document; the outcome cannot be established",
			"inspect with snapshot and call ResolveUnknownOutcome", false, nil)
	}

	// Document navigation starts a fresh document epoch for sticky redaction,
	// unless this is a same-document #fragment navigation.
	sameDocFragment := isSameDocumentFragmentNav(prevPageURL, in.URL) && (pageURL == "" || stripFragment(pageURL) == stripFragment(prevPageURL))
	if !sameDocFragment {
		a.redactor.ResetDocument()
	}
	gen := a.gen.Add(1)
	if pageURL == "" {
		pageURL = in.URL
	}
	a.sess.SetPageOrigin(pageURL)
	a.stateMu.Lock()
	a.lastURL = pageURL
	if !sameDocFragment {
		a.lastSens = false
	}
	a.lastSnapGen = 0
	a.stateMu.Unlock()

	cleanTitle, _, _ := SanitizeText(title, NameMaxRunes)
	cleanURL, _, _ := SanitizeText(pageURL, 0)
	a.auditEntry(audit.Entry{
		SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
		Action: safety.ActionGoto, URL: cleanURL, Intent: in.Intent,
		Decision: decision, ApprovalID: in.ApprovalID, Outcome: audit.OutcomeConfirmed,
	})
	return &GotoResult{
		URL:           cleanURL,
		Title:         cleanTitle,
		Generation:    gen,
		UntrustedData: true,
		Transport:     string(outcome.Transport),
		Document:      string(outcome.Document),
		HTTPStatus:    outcome.HTTPStatus,
		HasHTTPStatus: outcome.HasHTTPStatus,
		ProxyVerdict:  outcome.ProxyVerdict,
	}, nil
}

// Click performs a single deterministic click on the referenced element.
func (a *Agent) Click(ctx context.Context, in ActionInput) (*ActionResult, error) {
	return a.runRefMutation(ctx, safety.ActionClick, in.SnapshotID, in.Ref, in.ApprovalID, in.Intent, nil, nil,
		func(entry RefEntry, pageURL string) safety.ActionInput {
			return safety.ActionInput{
				Mode:                  a.sess.Mode(),
				Action:                safety.ActionClick,
				URL:                   entry.FormActionOrigin,
				PageOrigin:            originOfURL(pageURL),
				PageURL:               pageURL,
				Role:                  entry.Role,
				Name:                  entry.Name,
				Field:                 fieldSpecFromEntry(entry),
				PageHasSensitiveField: entry.Sensitive,
				Custom:                a.customPolicy,
			}
		},
		func(entry RefEntry) error {
			return a.client.ClickNode(ctx, a.sess.InitialPage().SessionID(), entry.BackendNodeID)
		},
	)
}

// Fill fills one field deterministically. Value is never placed in errors or audit logs.
func (a *Agent) Fill(ctx context.Context, in FillInput) (*ActionResult, error) {
	return a.runRefMutation(ctx, safety.ActionFill, in.SnapshotID, in.Ref, in.ApprovalID, in.Intent,
		func(entry RefEntry) []audit.Field {
			return []audit.Field{{Ref: entry.Ref, Sensitivity: auditSensitivity(entry), Value: in.Value}}
		},
		func(entry RefEntry) error {
			if in.InlineValue && isInlineForbiddenField(entry) {
				return safety.NewPolicyDenied("INLINE_SENSITIVE_VALUE_FORBIDDEN", "sensitive field requires stdin, fd, or secret_ref instead of inline value")
			}
			return nil
		},
		func(entry RefEntry, pageURL string) safety.ActionInput {
			return safety.ActionInput{
				Mode:       a.sess.Mode(),
				Action:     safety.ActionFill,
				URL:        entry.FormActionOrigin,
				PageOrigin: originOfURL(pageURL),
				PageURL:    pageURL,
				Role:       entry.Role,
				Name:       entry.Name,
				Field:      fieldSpecFromEntry(entry),
				Custom:     a.customPolicy,
			}
		},
		func(entry RefEntry) error {
			return a.client.InsertText(ctx, a.sess.InitialPage().SessionID(), entry.BackendNodeID, in.Value)
		},
	)
}

// Select chooses an option on a select/combobox element.
func (a *Agent) Select(ctx context.Context, in SelectInput) (*ActionResult, error) {
	return a.runRefMutation(ctx, safety.ActionSelect, in.SnapshotID, in.Ref, in.ApprovalID, in.Intent, nil, nil,
		func(entry RefEntry, pageURL string) safety.ActionInput {
			return safety.ActionInput{
				Mode:       a.sess.Mode(),
				Action:     safety.ActionSelect,
				URL:        entry.FormActionOrigin,
				PageOrigin: originOfURL(pageURL),
				PageURL:    pageURL,
				Role:       entry.Role,
				Name:       entry.Name,
				Field:      fieldSpecFromEntry(entry),
				Custom:     a.customPolicy,
			}
		},
		func(entry RefEntry) error {
			return a.client.SelectOption(ctx, a.sess.InitialPage().SessionID(), entry.BackendNodeID, in.Option)
		},
	)
}

// PressKey dispatches a key press on the referenced element.
func (a *Agent) PressKey(ctx context.Context, in PressKeyInput) (*ActionResult, error) {
	return a.runRefMutation(ctx, safety.ActionPressKey, in.SnapshotID, in.Ref, in.ApprovalID, in.Intent, nil, nil,
		func(entry RefEntry, pageURL string) safety.ActionInput {
			return safety.ActionInput{
				Mode:       a.sess.Mode(),
				Action:     safety.ActionPressKey,
				URL:        entry.FormActionOrigin,
				PageOrigin: originOfURL(pageURL),
				PageURL:    pageURL,
				Role:       entry.Role,
				Name:       entry.Name,
				Field:      fieldSpecFromEntry(entry),
				Custom:     a.customPolicy,
			}
		},
		func(entry RefEntry) error {
			return a.client.PressKey(ctx, a.sess.InitialPage().SessionID(), entry.BackendNodeID, in.Key)
		},
	)
}

// Scroll scrolls either the element referenced by Ref (when Ref > 0) or the whole page (Ref == 0).
func (a *Agent) Scroll(ctx context.Context, in ScrollInput) (*ActionResult, error) {
	if err := a.sess.CheckAlive(); err != nil {
		return nil, err
	}
	a.sess.Touch()

	finish, err := a.ledger.AcquireMutation(safety.ActionScroll)
	if err != nil {
		return nil, err
	}
	unknown := false
	detail := ""
	defer func() { finish(unknown, detail) }()

	var backendID int64
	if in.Ref > 0 {
		entry, err := a.resolveAndVerifyLive(ctx, in.SnapshotID, in.Ref)
		if err != nil {
			return nil, err
		}
		backendID = entry.BackendNodeID
	} else if in.Ref == 0 {
		if err := a.refs.ResolveSnapshot(a.sess.ID(), a.sess.InitialPage().TargetID(), in.SnapshotID, a.gen.Load()); err != nil {
			return nil, err
		}
	} else {
		return nil, staleRefError("ref must be >= 0")
	}

	if _, sErr := safety.Classify(safety.ActionInput{
		Mode:   a.sess.Mode(),
		Action: safety.ActionScroll,
		Custom: a.customPolicy,
	}); sErr != nil {
		return nil, sErr
	}

	if err := a.client.Scroll(ctx, a.sess.InitialPage().SessionID(), backendID, in.Direction); err != nil {
		var se *safety.SafetyError
		if errors.As(err, &se) {
			return nil, se
		}
		unknown = true
		detail = err.Error()
		a.gen.Add(1)
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: in.SnapshotID,
			Action: safety.ActionScroll, Ref: in.Ref, Intent: in.Intent,
			Decision: audit.DecisionAllow, Outcome: string(safety.ErrCodeUnknownOutcome),
		})
		return nil, safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME", "scroll outcome unknown after dispatch", "inspect with snapshot and call ResolveUnknownOutcome", false, nil)
	}

	settled := waitDOMQuiet(ctx, a.client, a.sess.InitialPage().SessionID(), a.domQuiet, a.domCeiling)
	gen := a.gen.Add(1)
	a.auditEntry(audit.Entry{
		SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: in.SnapshotID,
		Action: safety.ActionScroll, Ref: in.Ref, Intent: in.Intent,
		Decision: audit.DecisionAllow, Outcome: audit.OutcomeConfirmed,
	})
	return &ActionResult{OK: true, Generation: gen, Settled: settled}, nil
}

// FillForm validates all field references before filling any field, executes
// sequentially stopping on first error, increments generation once, waits for
// DOM quiet, and captures one final snapshot.
func (a *Agent) FillForm(ctx context.Context, in FillFormInput) (*FillFormResult, error) {
	if err := a.sess.CheckAlive(); err != nil {
		return nil, err
	}
	a.sess.Touch()

	if len(in.Fields) == 0 {
		return nil, safety.NewPolicyDenied("EMPTY_FILL_FORM", "fill_form requires at least one field")
	}

	finish, err := a.ledger.AcquireMutation(safety.ActionFillForm)
	if err != nil {
		return nil, err
	}
	unknown := false
	detail := ""
	defer func() { finish(unknown, detail) }()

	// Pre-flight: resolve and verify live fingerprints for ALL fields BEFORE touching any field.
	entries := make([]RefEntry, len(in.Fields))
	specs := make([]safety.FieldSpec, len(in.Fields))
	auditFields := make([]audit.Field, len(in.Fields))
	var batchFPParts []string
	var actionOrigin string
	for i, f := range in.Fields {
		e, err := a.resolveAndVerifyLive(ctx, in.SnapshotID, f.Ref)
		if err != nil {
			return nil, err
		}
		if f.InlineValue && isInlineForbiddenField(e) {
			return nil, safety.NewPolicyDenied("INLINE_SENSITIVE_VALUE_FORBIDDEN", "sensitive field requires stdin, fd, or secret_ref instead of inline value")
		}
		entries[i] = e
		specs[i] = fieldSpecFromEntry(e)
		auditFields[i] = audit.Field{Ref: e.Ref, Sensitivity: auditSensitivity(e), Value: f.Value}
		batchFPParts = append(batchFPParts, fmt.Sprintf("%d:%s", e.Ref, e.Fingerprint))
		if actionOrigin == "" {
			actionOrigin = e.FormActionOrigin
		}
	}

	pageURL := a.currentPageURL(ctx)
	batchFP := ComputeFingerprint(safety.ActionFillForm, "", "main", "form", "", "", actionOrigin, strings.Join(batchFPParts, ","), false)
	class, sErr := safety.Classify(safety.ActionInput{
		Mode:       a.sess.Mode(),
		Action:     safety.ActionFillForm,
		URL:        actionOrigin,
		PageOrigin: originOfURL(pageURL),
		PageURL:    pageURL,
		Fields:     specs,
		Custom:     a.customPolicy,
	})
	if sErr != nil && class.Level == safety.DecisionDeny {
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: in.SnapshotID,
			Action: safety.ActionFillForm, Fingerprint: batchFP, URL: pageURL, Intent: in.Intent,
			Decision: audit.DecisionDeny, Outcome: string(sErr.Code), Fields: auditFields,
		})
		return nil, sErr
	}

	decision := audit.DecisionAllow
	var endWindow func()
	if class.Level == safety.DecisionApprove {
		decision = audit.DecisionApproval
		tuple := safety.Tuple{
			SessionID:   a.sess.ID(),
			TargetID:    a.sess.InitialPage().TargetID(),
			SnapshotID:  in.SnapshotID,
			Action:      safety.ActionFillForm,
			Fingerprint: batchFP,
			URL:         pageURL,
		}
		if err := a.enforceApproval(in.ApprovalID, tuple, safety.Summary{
			Action:      safety.ActionFillForm,
			Origin:      originOfURL(pageURL),
			Role:        "form",
			Name:        fmt.Sprintf("%d fields", len(in.Fields)),
			Reasons:     class.Reasons,
			AgentIntent: in.Intent,
		}, pageURL, in.Intent); err != nil {
			return nil, err
		}
		var allowed []string
		for _, e := range entries {
			if o := originOfURL(e.FormActionOrigin); o != "" {
				allowed = append(allowed, o)
			}
		}
		if len(allowed) == 0 {
			if o := originOfURL(pageURL); o != "" {
				allowed = append(allowed, o)
			}
		}
		endWindow = a.sess.BeginApprovedWindow(allowed...)
		defer endWindow()
	}

	// Sequential execution: NOT atomic; stop at first failure and report per-field status.
	results := make([]FillFieldResult, len(in.Fields))
	for i := range results {
		results[i] = FillFieldResult{Ref: in.Fields[i].Ref, Status: "skipped"}
	}

	anyFilled := false
	for i, f := range in.Fields {
		if err := a.client.InsertText(ctx, a.sess.InitialPage().SessionID(), entries[i].BackendNodeID, f.Value); err != nil {
			if endWindow != nil {
				endWindow()
			}
			var se *safety.SafetyError
			if errors.As(err, &se) {
				results[i] = FillFieldResult{Ref: f.Ref, Status: "failed", Error: string(se.Code)}
				var settled bool
				var snap *Snapshot
				if anyFilled {
					settled = waitDOMQuiet(ctx, a.client, a.sess.InitialPage().SessionID(), a.domQuiet, a.domCeiling)
					a.gen.Add(1)
					snap, _, _ = a.captureSnapshot(ctx, "", true, SnapshotOptions{})
				}
				a.auditEntry(audit.Entry{
					SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: in.SnapshotID,
					Action: safety.ActionFillForm, Fingerprint: batchFP, URL: pageURL, Intent: in.Intent,
					Decision: decision, ApprovalID: in.ApprovalID, Outcome: string(se.Code), Fields: auditFields,
				})
				return &FillFormResult{
					OK:             false,
					PartialFailure: anyFilled,
					Generation:     a.gen.Load(),
					Settled:        settled,
					Results:        results,
					Snapshot:       snap,
				}, se
			}
			results[i] = FillFieldResult{Ref: f.Ref, Status: "failed", Error: string(safety.ErrCodeUnknownOutcome)}
			unknown = true
			detail = err.Error()
			a.gen.Add(1)
			a.auditEntry(audit.Entry{
				SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: in.SnapshotID,
				Action: safety.ActionFillForm, Fingerprint: batchFP, URL: pageURL, Intent: in.Intent,
				Decision: decision, ApprovalID: in.ApprovalID, Outcome: string(safety.ErrCodeUnknownOutcome), Fields: auditFields,
			})
			return &FillFormResult{
				OK:             false,
				PartialFailure: anyFilled,
				Generation:     a.gen.Load(),
				Results:        results,
			}, safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME", "fill_form outcome unknown after dispatch", "inspect with snapshot and call ResolveUnknownOutcome", false, nil)
		}
		results[i] = FillFieldResult{Ref: f.Ref, Status: "filled"}
		anyFilled = true
	}
	if endWindow != nil {
		endWindow()
	}

	settled := waitDOMQuiet(ctx, a.client, a.sess.InitialPage().SessionID(), a.domQuiet, a.domCeiling)
	gen := a.gen.Add(1)
	snap, _, snapErr := a.captureSnapshot(ctx, "", true, SnapshotOptions{})
	if snapErr != nil {
		return nil, snapErr
	}
	a.auditEntry(audit.Entry{
		SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: in.SnapshotID,
		Action: safety.ActionFillForm, Fingerprint: batchFP, URL: pageURL, Intent: in.Intent,
		Decision: decision, ApprovalID: in.ApprovalID, Outcome: audit.OutcomeConfirmed, Fields: auditFields,
	})
	return &FillFormResult{
		OK:         true,
		Generation: gen,
		Settled:    settled,
		Results:    results,
		Snapshot:   snap,
	}, nil
}

// Screenshot captures a PNG screenshot (inheriting page sensitivity).
func (a *Agent) Screenshot(ctx context.Context, in ScreenshotInput) (*ScreenshotResult, error) {
	if err := a.sess.CheckAlive(); err != nil {
		return nil, err
	}
	a.sess.Touch()

	genNow := a.gen.Load()
	pageURL, title, _ := a.client.PageInfo(ctx, a.sess.InitialPage().SessionID())
	a.stateMu.Lock()
	if pageURL == "" {
		pageURL = a.lastURL
	}
	hasSens := a.lastSens
	lastSnapGen := a.lastSnapGen
	a.stateMu.Unlock()

	uncertain := false
	if lastSnapGen != genNow {
		// No snapshot has been inspected at this generation (e.g., right after Goto);
		// run an internal snapshot without replacing RefRegistry, or mark uncertain.
		snap, _, err := a.captureSnapshot(ctx, pageURL, false, SnapshotOptions{})
		if err != nil {
			uncertain = true
		} else {
			if snap.URL != "" {
				pageURL = snap.URL
			}
			if snap.Title != "" {
				title = snap.Title
			}
			a.stateMu.Lock()
			hasSens = a.lastSens
			a.stateMu.Unlock()
		}
	}

	class, sErr := safety.Classify(safety.ActionInput{
		Mode:                    a.sess.Mode(),
		Action:                  safety.ActionScreenshot,
		PageURL:                 pageURL,
		PageOrigin:              originOfURL(pageURL),
		PageTitle:               title,
		PageHasSensitiveField:   hasSens,
		ClassificationUncertain: uncertain,
		Custom:                  a.customPolicy,
	})
	if sErr != nil && class.Level == safety.DecisionDeny {
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
			Action: safety.ActionScreenshot, URL: pageURL, Intent: in.Intent,
			Decision: audit.DecisionDeny, Outcome: string(sErr.Code),
		})
		return nil, sErr
	}

	decision := audit.DecisionAllow
	if class.Level == safety.DecisionApprove {
		decision = audit.DecisionApproval
		pageFP := ComputeFingerprint(safety.ActionScreenshot, "", "main", "document", "", "", originOfURL(pageURL), "", hasSens || uncertain)
		tuple := safety.Tuple{
			SessionID:   a.sess.ID(),
			TargetID:    a.sess.InitialPage().TargetID(),
			Action:      safety.ActionScreenshot,
			Fingerprint: pageFP,
			URL:         pageURL,
		}
		if err := a.enforceApproval(in.ApprovalID, tuple, safety.Summary{
			Action:      safety.ActionScreenshot,
			Origin:      originOfURL(pageURL),
			Role:        "document",
			Reasons:     class.Reasons,
			AgentIntent: in.Intent,
		}, pageURL, in.Intent); err != nil {
			return nil, err
		}
	}

	png, err := a.client.Screenshot(ctx, a.sess.InitialPage().SessionID())
	if err != nil {
		return nil, fmt.Errorf("agent: screenshot: %w", err)
	}
	a.auditEntry(audit.Entry{
		SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(),
		Action: safety.ActionScreenshot, URL: pageURL, Intent: in.Intent,
		Decision: decision, ApprovalID: in.ApprovalID, Outcome: audit.OutcomeConfirmed,
	})
	return &ScreenshotResult{
		PNG:           png,
		MimeType:      "image/png",
		UntrustedData: true,
	}, nil
}

func (a *Agent) runRefMutation(
	ctx context.Context,
	action, snapshotID string,
	ref int,
	approvalID, intent string,
	fieldsFn func(RefEntry) []audit.Field,
	preCheckFn func(RefEntry) error,
	classifyIn func(RefEntry, string) safety.ActionInput,
	execFn func(RefEntry) error,
) (*ActionResult, error) {
	if err := a.sess.CheckAlive(); err != nil {
		return nil, err
	}
	a.sess.Touch()

	finish, err := a.ledger.AcquireMutation(action)
	if err != nil {
		return nil, err
	}
	unknown := false
	detail := ""
	defer func() { finish(unknown, detail) }()

	entry, err := a.resolveAndVerifyLive(ctx, snapshotID, ref)
	if err != nil {
		return nil, err
	}

	pageURL := a.currentPageURL(ctx)
	var auditFields []audit.Field
	if fieldsFn != nil {
		auditFields = fieldsFn(entry)
	}
	if preCheckFn != nil {
		if pErr := preCheckFn(entry); pErr != nil {
			outcome := string(safety.ErrCodePolicyDenied)
			var se *safety.SafetyError
			if errors.As(pErr, &se) {
				outcome = string(se.Code)
			}
			a.auditEntry(audit.Entry{
				SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: snapshotID,
				Action: action, Ref: ref, Fingerprint: entry.Fingerprint, URL: pageURL, Intent: intent,
				Decision: audit.DecisionDeny, Outcome: outcome, Fields: auditFields,
			})
			return nil, pErr
		}
	}

	class, sErr := safety.Classify(classifyIn(entry, pageURL))
	if sErr != nil && class.Level == safety.DecisionDeny {
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: snapshotID,
			Action: action, Ref: ref, Fingerprint: entry.Fingerprint, URL: pageURL, Intent: intent,
			Decision: audit.DecisionDeny, Outcome: string(sErr.Code), Fields: auditFields,
		})
		return nil, sErr
	}

	decision := audit.DecisionAllow
	var endWindow func()
	if class.Level == safety.DecisionApprove {
		decision = audit.DecisionApproval
		// Re-verify live fingerprint and page URL right before Request/Consume (§8.4 item 6).
		liveEntry, lErr := a.resolveAndVerifyLive(ctx, snapshotID, ref)
		if lErr != nil {
			return nil, lErr
		}
		liveURL := a.currentPageURL(ctx)
		tuple := safety.Tuple{
			SessionID:   a.sess.ID(),
			TargetID:    a.sess.InitialPage().TargetID(),
			SnapshotID:  snapshotID,
			Action:      action,
			Ref:         ref,
			Fingerprint: liveEntry.Fingerprint,
			URL:         liveURL,
		}
		if err := a.enforceApproval(approvalID, tuple, safety.Summary{
			Action:      action,
			Origin:      originOfURL(liveURL),
			Role:        liveEntry.Role,
			Name:        liveEntry.Name,
			Reasons:     class.Reasons,
			AgentIntent: intent,
		}, liveURL, intent); err != nil {
			return nil, err
		}
		targetOrigin := originOfURL(liveEntry.FormActionOrigin)
		if targetOrigin == "" {
			targetOrigin = originOfURL(liveURL)
		}
		endWindow = a.sess.BeginApprovedWindow(targetOrigin)
		defer endWindow()
	}

	execErr := execFn(entry)
	if endWindow != nil {
		endWindow()
	}
	if execErr != nil {
		var se *safety.SafetyError
		if errors.As(execErr, &se) {
			a.auditEntry(audit.Entry{
				SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: snapshotID,
				Action: action, Ref: ref, Fingerprint: entry.Fingerprint, URL: pageURL, Intent: intent,
				Decision: decision, ApprovalID: approvalID, Outcome: string(se.Code), Fields: auditFields,
			})
			return nil, se
		}
		unknown = true
		detail = execErr.Error()
		a.gen.Add(1)
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: snapshotID,
			Action: action, Ref: ref, Fingerprint: entry.Fingerprint, URL: pageURL, Intent: intent,
			Decision: decision, ApprovalID: approvalID, Outcome: string(safety.ErrCodeUnknownOutcome), Fields: auditFields,
		})
		return nil, safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME", action+" outcome unknown after dispatch", "inspect with snapshot and call ResolveUnknownOutcome", false, nil)
	}

	settled := waitDOMQuiet(ctx, a.client, a.sess.InitialPage().SessionID(), a.domQuiet, a.domCeiling)
	gen := a.gen.Add(1)
	a.auditEntry(audit.Entry{
		SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: snapshotID,
		Action: action, Ref: ref, Fingerprint: entry.Fingerprint, URL: pageURL, Intent: intent,
		Decision: decision, ApprovalID: approvalID, Outcome: audit.OutcomeConfirmed, Fields: auditFields,
	})
	return &ActionResult{OK: true, Generation: gen, Settled: settled}, nil
}

func (a *Agent) enforceApproval(approvalID string, tuple safety.Tuple, summary safety.Summary, pageURL, intent string) error {
	if approvalID == "" {
		_, reqErr := a.gate.Request(tuple, summary)
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: tuple.SnapshotID,
			Action: tuple.Action, Ref: tuple.Ref, Fingerprint: tuple.Fingerprint, URL: pageURL, Intent: intent,
			Decision: audit.DecisionApproval, Outcome: string(safety.ErrCodeApprovalRequired),
		})
		return reqErr
	}
	if err := a.gate.Consume(approvalID, tuple); err != nil {
		code := string(safety.ErrCodeApprovalRequired)
		var se *safety.SafetyError
		if errors.As(err, &se) {
			code = string(se.Code)
		}
		a.auditEntry(audit.Entry{
			SessionID: a.sess.ID(), TargetID: a.sess.InitialPage().TargetID(), SnapshotID: tuple.SnapshotID,
			Action: tuple.Action, Ref: tuple.Ref, Fingerprint: tuple.Fingerprint, URL: pageURL, Intent: intent,
			Decision: audit.DecisionApproval, ApprovalID: approvalID, Outcome: code,
		})
		return err
	}
	return nil
}

func (a *Agent) resolveAndVerifyLive(ctx context.Context, snapshotID string, ref int) (RefEntry, error) {
	targetID := a.sess.InitialPage().TargetID()
	entry, err := a.refs.Resolve(a.sess.ID(), targetID, snapshotID, ref, a.gen.Load())
	if err != nil {
		return RefEntry{}, err
	}
	cdpSID := a.sess.InitialPage().SessionID()
	domInfo, err := a.client.DescribeNode(ctx, cdpSID, entry.BackendNodeID)
	if err != nil {
		return RefEntry{}, staleRefError("referenced element no longer exists in live DOM")
	}
	fOrigin := domInfo.FormActionOrigin
	if fOrigin == "" {
		if entry.OwnFormAction {
			return RefEntry{}, staleRefError("element formaction was removed since snapshot")
		}
		if entry.FormBackendNodeID > 0 {
			formInfo, fErr := a.client.DescribeNode(ctx, cdpSID, entry.FormBackendNodeID)
			if fErr != nil {
				return RefEntry{}, staleRefError("parent form no longer exists in live DOM")
			}
			fOrigin = formInfo.FormActionOrigin
			if fOrigin == "" && entry.InheritedFormAction {
				return RefEntry{}, staleRefError("parent form action was removed since snapshot")
			}
		}
		if fOrigin == "" {
			fOrigin = entry.FormActionOrigin
		}
	}
	inputType := strings.ToLower(strings.TrimSpace(domInfo.Attrs["type"]))
	ac := normalizedAutocomplete(domInfo.Attrs)
	domSens := IsSensitiveDOM(domInfo.Tag, domInfo.Attrs)
	liveFP := ComputeFingerprint(
		entry.Role,
		entry.Name,
		entry.FrameID,
		domInfo.Tag,
		inputType,
		ac,
		fOrigin,
		entry.ContainerContext,
		domSens,
	)
	if liveFP != entry.Fingerprint {
		return RefEntry{}, staleRefError("live element fingerprint changed since snapshot")
	}
	return entry, nil
}

func (a *Agent) captureSnapshot(ctx context.Context, fallbackURL string, registerRefs bool, opts SnapshotOptions) (*Snapshot, []byte, error) {
	snap, rawJSON, _, _, err := a.captureSnapshotWithMeta(ctx, fallbackURL, registerRefs, opts, nil)
	return snap, rawJSON, err
}

func (a *Agent) captureSnapshotWithMeta(
	ctx context.Context,
	fallbackURL string,
	registerRefs bool,
	opts SnapshotOptions,
	describeFn func(backendID int64) (domNodeInfo, error),
) (*Snapshot, []byte, []rawAXNode, string, error) {
	cdpSID := a.sess.InitialPage().SessionID()
	targetID := a.sess.InitialPage().TargetID()
	pageURL, title, err := a.client.PageInfo(ctx, cdpSID)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("agent: read page info: %w", err)
	}
	if pageURL == "" {
		pageURL = fallbackURL
	}
	rawNodes, err := a.client.FullAXTree(ctx, cdpSID)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("agent: getFullAXTree: %w", err)
	}

	snapNum := a.snapSeq.Add(1)
	snapID := fmt.Sprintf("snap_%04d", snapNum)
	gen := a.gen.Load()

	if describeFn == nil {
		describeFn = func(backendID int64) (domNodeInfo, error) {
			return a.client.DescribeNode(ctx, cdpSID, backendID)
		}
	}

	built, err := buildSnapshotWithOptions(
		a.sess.ID(),
		targetID,
		snapID,
		gen,
		pageURL,
		title,
		rawNodes,
		describeFn,
		a.redactor,
		a.maxSnapBytes,
		opts,
	)
	if err != nil {
		return nil, nil, nil, "", err
	}

	if registerRefs {
		a.refs.Put(a.sess.ID(), targetID, snapID, gen, built.refs)
	}
	a.stateMu.Lock()
	a.lastURL = built.snap.URL
	if built.pageHasSensitive {
		a.lastSens = true
	}
	a.lastSnapGen = gen
	a.stateMu.Unlock()
	return built.snap, built.rawJSON, rawNodes, pageURL, nil
}

func (a *Agent) currentPageURL(ctx context.Context) string {
	u, _, err := a.client.PageInfo(ctx, a.sess.InitialPage().SessionID())
	if err == nil && u != "" {
		return u
	}
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	return a.lastURL
}

func (a *Agent) auditEntry(e audit.Entry) {
	if aud := a.sess.Audit(); aud != nil {
		_, _ = aud.Append(e)
	}
}

func fieldSpecFromEntry(e RefEntry) safety.FieldSpec {
	return safety.FieldSpec{
		Ref:          e.Ref,
		Tag:          e.DOMTag,
		InputType:    e.InputType,
		Autocomplete: e.Autocomplete,
		Name:         e.Name,
		Sensitive:    e.Sensitive,
	}
}

func isInlineForbiddenField(e RefEntry) bool {
	if e.Sensitive || strings.EqualFold(strings.TrimSpace(e.InputType), "password") {
		return true
	}
	ac := strings.ToLower(strings.TrimSpace(e.Autocomplete))
	for _, tok := range strings.Fields(ac) {
		if strings.HasPrefix(tok, "cc-") || tok == "one-time-code" || tok == "current-password" || tok == "new-password" {
			return true
		}
	}
	return false
}

func auditSensitivity(e RefEntry) audit.Sensitivity {
	if e.Sensitive || e.DOMTag == "" {
		return audit.SensitivitySensitive
	}
	return audit.SensitivityNotSensitive
}

func stripFragment(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		if idx := strings.IndexByte(raw, '#'); idx >= 0 {
			return raw[:idx]
		}
		return raw
	}
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}

func isSameDocumentFragmentNav(prevRaw, targetRaw string) bool {
	if prevRaw == "" || !strings.Contains(targetRaw, "#") {
		return false
	}
	return stripFragment(prevRaw) == stripFragment(targetRaw)
}
