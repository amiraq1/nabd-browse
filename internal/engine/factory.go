package engine

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
)

// Attempt records one startup engine probe outcome during selection.
type Attempt struct {
	Engine Kind   `json:"engine"`
	OK     bool   `json:"ok"`
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// SelectionDiagnostic describes requested vs selected engine and any startup fallback.
type SelectionDiagnostic struct {
	RequestedEngine Kind      `json:"requested_engine"`
	SelectedEngine  Kind      `json:"selected_engine"`
	DefaultEngine   Kind      `json:"default_engine"`
	FallbackUsed    bool      `json:"fallback_used"`
	Reason          string    `json:"reason,omitempty"`
	Source          string    `json:"source"`
	BinaryPath      string    `json:"binary_path,omitempty"`
	Attempts        []Attempt `json:"attempts,omitempty"`
}

// SelectionResult holds the resolved config, winning engine, binary path, and diagnostic.
type SelectionResult struct {
	Config     ResolvedConfig
	Engine     Engine
	BinaryPath string
	Diagnostic SelectionDiagnostic
}

// Registry maps engine kinds to Engine implementations.
type Registry struct {
	engines map[Kind]Engine
}

// NewRegistry creates an explicit registry from the supplied engines.
func NewRegistry(engines ...Engine) *Registry {
	m := make(map[Kind]Engine, len(engines))
	for _, e := range engines {
		if e != nil {
			m[e.Name()] = e
		}
	}
	return &Registry{engines: m}
}

// DefaultRegistry returns the built-in production engine registry.
func DefaultRegistry() *Registry {
	return NewRegistry(NewChromiumAdapter(), NewLightpandaAdapter())
}

// Get returns the Engine registered for kind.
func (r *Registry) Get(kind Kind) (Engine, bool) {
	if r == nil {
		return nil, false
	}
	e, ok := r.engines[kind]
	return e, ok
}

// AutoOrder returns the deterministic startup probe sequence for "auto" selection.
func AutoOrder(defaultEngine Kind) []Kind {
	if defaultEngine == KindLightpanda {
		return []Kind{KindLightpanda, KindChromium}
	}
	return []Kind{KindChromium, KindLightpanda}
}

// Select resolves configuration, validates explicit values, executes startup-only
// engine probing (never falling back on explicit selection), and returns structured diagnostics.
func Select(ctx context.Context, cfg Config, reg *Registry, defaultOrderKind Kind) (*SelectionResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if reg == nil {
		reg = DefaultRegistry()
	}
	if defaultOrderKind == "" || defaultOrderKind == KindAuto {
		defaultOrderKind = DefaultKind
	}

	resolved, err := ResolveConfig(cfg, defaultOrderKind)
	if err != nil {
		return nil, err
	}

	diag := SelectionDiagnostic{
		RequestedEngine: resolved.Requested,
		DefaultEngine:   defaultOrderKind,
		Source:          resolved.EngineSource,
	}

	if resolved.Requested != KindAuto {
		eng, ok := reg.Get(resolved.Requested)
		if !ok {
			uerr := &UnsupportedError{
				Engine:      resolved.Requested,
				Method:      "engine.Select",
				Detail:      "engine is not registered",
				Remediation: "use chromium or a registered engine",
			}
			diag.Attempts = []Attempt{{Engine: resolved.Requested, OK: false, Reason: uerr.Error()}}
			return &SelectionResult{Config: resolved, Diagnostic: diag}, uerr
		}
		binPath, probeErr := eng.ProbeBinary(ctx, resolved)
		if probeErr != nil {
			diag.Attempts = []Attempt{{Engine: resolved.Requested, OK: false, Path: binPath, Reason: probeErr.Error()}}
			return &SelectionResult{Config: resolved, Diagnostic: diag}, probeErr
		}
		diag.SelectedEngine = resolved.Requested
		diag.BinaryPath = binPath
		diag.Attempts = []Attempt{{Engine: resolved.Requested, OK: true, Path: binPath}}
		return &SelectionResult{
			Config:     resolved,
			Engine:     eng,
			BinaryPath: binPath,
			Diagnostic: diag,
		}, nil
	}

	// Auto selection: try fixed order at startup only, never mid-session.
	order := AutoOrder(defaultOrderKind)
	var failureMsgs []string
	var lastErr error
	for idx, kind := range order {
		eng, ok := reg.Get(kind)
		if !ok {
			msg := fmt.Sprintf("%s: not registered", kind)
			diag.Attempts = append(diag.Attempts, Attempt{Engine: kind, OK: false, Reason: msg})
			failureMsgs = append(failureMsgs, msg)
			lastErr = &UnsupportedError{Engine: kind, Detail: "engine not registered"}
			continue
		}
		binPath, probeErr := eng.ProbeBinary(ctx, resolved)
		if probeErr != nil {
			diag.Attempts = append(diag.Attempts, Attempt{Engine: kind, OK: false, Path: binPath, Reason: probeErr.Error()})
			failureMsgs = append(failureMsgs, fmt.Sprintf("%s: %s", kind, probeErr.Error()))
			lastErr = probeErr
			continue
		}
		diag.Attempts = append(diag.Attempts, Attempt{Engine: kind, OK: true, Path: binPath})
		diag.SelectedEngine = kind
		diag.BinaryPath = binPath
		if idx > 0 && len(failureMsgs) > 0 {
			diag.FallbackUsed = true
			diag.Reason = strings.Join(failureMsgs, "; ")
		}
		return &SelectionResult{
			Config:     resolved,
			Engine:     eng,
			BinaryPath: binPath,
			Diagnostic: diag,
		}, nil
	}

	if lastErr == nil {
		lastErr = &UnavailableError{Engine: KindAuto, Reason: "no configured browser engines found"}
	}
	return &SelectionResult{Config: resolved, Diagnostic: diag}, &UnavailableError{
		Engine: KindAuto,
		Reason: strings.Join(failureMsgs, "; "),
		Cause:  lastErr,
	}
}

// LogDiagnostic emits a structured warning log to stderr when engine fallback occurs.
func LogDiagnostic(d SelectionDiagnostic) {
	if !d.FallbackUsed {
		return
	}
	slog.Warn(
		"browser engine fallback applied at startup",
		"requested_engine", string(d.RequestedEngine),
		"selected_engine", string(d.SelectedEngine),
		"default_engine", string(d.DefaultEngine),
		"source", d.Source,
		"reason", d.Reason,
		"attempts", len(d.Attempts),
	)
}
