package agent

import (
	"context"
	"os"
	"runtime"
	"time"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/engine"
	"github.com/amiraq1/nabd-browse/internal/safety"
	"github.com/amiraq1/nabd-browse/internal/session"
)

// Profile mode constants matching docs/design.md §6.1 and §8.6.
const (
	ProfileEphemeral  = string(session.ProfileEphemeral)
	ProfilePersistent = string(session.ProfilePersistent)
)

// AuditLogger records audit events (satisfied by *audit.Logger).
type AuditLogger interface {
	Append(e audit.Entry) (audit.Record, error)
}

// SessionConfig configures OpenManaged without exposing Layer-2 CDP or session types.
type SessionConfig struct {
	Mode               safety.Mode
	ProfileMode        string
	UserDataDir        string
	IdleTimeout        time.Duration
	MemoryLimitBytes   int64
	MemoryPollInterval time.Duration
	CgroupMemoryPath   string

	ExecPath         string
	Engine           string
	LightpandaPath   string
	ChromePath       string
	EngineConfigPath string
	NoSandbox        bool
	EnginePrefix     []string
	ExtraArgs        []string
	DevBypassEgress  bool

	ApprovalTTL      time.Duration
	CustomPolicy     *safety.CustomPolicy
	AuditLogger      AuditLogger
	SnapshotMaxBytes int
	DOMQuiet         time.Duration
	DOMQuietCeiling  time.Duration
	Now              func() time.Time
}

// ManagedAgent binds a live browser Session, an ApprovalStore (with its human
// Approver handle kept out-of-band), and an Agent executor.
type ManagedAgent struct {
	sess  *session.Session
	store *safety.ApprovalStore
	agent *Agent
}

var openSession = session.Open

// OpenManaged opens a fail-closed guarded browser session, constructs a per-session
// single-use ApprovalStore, and wraps both in an Agent.
func OpenManaged(ctx context.Context, cfg SessionConfig) (*ManagedAgent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	profMode := session.ProfileMode(cfg.ProfileMode)
	if profMode == "" {
		profMode = session.ProfileEphemeral
	}

	var aud session.AuditLogger
	if cfg.AuditLogger != nil {
		aud = cfg.AuditLogger
	}

	sess, err := openSession(ctx, session.Options{
		Mode:               cfg.Mode,
		ProfileMode:        profMode,
		UserDataDir:        cfg.UserDataDir,
		IdleTimeout:        cfg.IdleTimeout,
		MemoryLimitBytes:   cfg.MemoryLimitBytes,
		MemoryPollInterval: cfg.MemoryPollInterval,
		CgroupMemoryPath:   cfg.CgroupMemoryPath,
		CDP: cdp.Options{
			ExecPath:  cfg.ExecPath,
			NoSandbox: cfg.NoSandbox,
			Prefix:    cfg.EnginePrefix,
			ExtraArgs: cfg.ExtraArgs,
		},
		Engine:           cfg.Engine,
		LightpandaPath:   cfg.LightpandaPath,
		ChromePath:       cfg.ChromePath,
		EngineConfigPath: cfg.EngineConfigPath,
		DevBypass:        cfg.DevBypassEgress,
		AuditLogger:      aud,
		Now:              cfg.Now,
	})
	if err != nil {
		return nil, err
	}

	store := safety.NewApprovalStore(safety.ApprovalConfig{
		TTL: cfg.ApprovalTTL,
		Now: cfg.Now,
	})
	ag, err := New(sess, Config{
		Gate:            store.Gate(),
		CustomPolicy:    cfg.CustomPolicy,
		SnapshotMaxByte: cfg.SnapshotMaxBytes,
		DOMQuiet:        cfg.DOMQuiet,
		DOMQuietCeiling: cfg.DOMQuietCeiling,
		Now:             cfg.Now,
	})
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	return &ManagedAgent{
		sess:  sess,
		store: store,
		agent: ag,
	}, nil
}

// Agent returns the Layer-3 action executor.
func (m *ManagedAgent) Agent() *Agent { return m.agent }

// Approver returns the out-of-band human approval controller for this session.
// Callers must expose it exclusively on human-controlled channels.
func (m *ManagedAgent) Approver() safety.Approver { return m.store.Approver() }

// SessionID returns the session ID.
func (m *ManagedAgent) SessionID() string { return m.sess.ID() }

// TargetID returns the primary page target ID.
func (m *ManagedAgent) TargetID() string { return m.sess.InitialPage().TargetID() }

// Mode returns the active operating mode.
func (m *ManagedAgent) Mode() safety.Mode { return m.sess.Mode() }

// ProfileMode returns the session profile mode.
func (m *ManagedAgent) ProfileMode() string { return string(m.sess.ProfileMode()) }

// ProfileDir returns the profile directory path.
func (m *ManagedAgent) ProfileDir() string { return m.sess.ProfileDir() }

// EnginePid returns the OS PID of the browser engine, or 0 if unavailable.
func (m *ManagedAgent) EnginePid() int { return m.sess.EnginePid() }

// EngineSelection returns the startup engine selection diagnostic metadata.
func (m *ManagedAgent) EngineSelection() engine.SelectionDiagnostic { return m.sess.EngineSelection() }

// Capabilities returns the active engine capabilities detected at startup.
func (m *ManagedAgent) Capabilities() engine.Capabilities { return m.sess.Capabilities() }

// State returns the session lifecycle state.
func (m *ManagedAgent) State() string { return string(m.sess.State()) }

// DeadReason returns the SESSION_DEAD reason if dead, or empty otherwise.
func (m *ManagedAgent) DeadReason() string { return string(m.sess.DeadReason()) }

// CheckAlive returns nil if the session is running, or a SESSION_DEAD error.
func (m *ManagedAgent) CheckAlive() error { return m.sess.CheckAlive() }

// Close shuts down the browser session and cleans up ephemeral state.
func (m *ManagedAgent) Close() error { return m.sess.Close() }

// DoctorOptions configures Doctor.
type DoctorOptions struct {
	ExecPath       string
	Engine         string
	LightpandaPath string
	ChromePath     string
	ConfigPath     string
	NoSandbox      bool
	EnginePrefix   []string
	ProbeTimeout   time.Duration
	SkipEgress     bool
}

// DoctorReport summarizes environment, engine, transport, and OS egress
// readiness without launching a browsing session.
type DoctorReport struct {
	OS              string               `json:"os"`
	Arch            string               `json:"arch"`
	Termux          bool                 `json:"termux"`
	Engine          string               `json:"engine,omitempty"`
	Transport       string               `json:"transport,omitempty"`
	PipeSupported   bool                 `json:"pipe_supported"`
	SandboxDisabled bool                 `json:"sandbox_disabled"`
	EngineFound     bool                 `json:"engine_found"`
	EnginePath      string               `json:"engine_path,omitempty"`
	EngineError     string               `json:"engine_error,omitempty"`
	EgressChecked   bool                 `json:"egress_checked"`
	EgressEnforced  bool                 `json:"egress_enforced"`
	EgressTCPHits   int64                `json:"egress_tcp_hits,omitempty"`
	EgressUDPHits   int64                `json:"egress_udp_hits,omitempty"`
	EgressReason    string               `json:"egress_reason,omitempty"`
	Capabilities    *engine.Capabilities `json:"capabilities,omitempty"`
	Warnings        []string             `json:"warnings,omitempty"`
	ProductionReady bool                 `json:"production_ready"`
}

type doctorLPProber struct {
	p engine.LightpandaCanaryProber
}

func (d doctorLPProber) Probe(ctx context.Context, t egress.Target) error {
	return d.p.ProbeCanary(ctx, t.TCPAddr, t.UDPAddr)
}

// Doctor inspects the host environment, browser engine binary, CDP transport support,
// and OS-level egress confinement (design §8.5 item 0, §9.3, §10.4 R10).
func Doctor(ctx context.Context, opts DoctorOptions) DoctorReport {
	if ctx == nil {
		ctx = context.Background()
	}
	rep := DoctorReport{
		OS:              runtime.GOOS,
		Arch:            runtime.GOARCH,
		PipeSupported:   runtime.GOOS != "windows",
		SandboxDisabled: opts.NoSandbox,
	}
	if _, err := os.Stat("/data/data/com.termux/files/usr/bin/chromium-browser"); err == nil {
		rep.Termux = true
		rep.Warnings = append(rep.Warnings, "Termux detected: platform is experimental; Chromium sandbox is typically unavailable (--no-sandbox)")
	}

	sel, selErr := engine.Select(ctx, engine.Config{
		Engine:         opts.Engine,
		LightpandaPath: opts.LightpandaPath,
		ChromePath:     opts.ChromePath,
		ExecPath:       opts.ExecPath,
		ConfigPath:     opts.ConfigPath,
	}, nil, engine.DefaultKind)
	if sel != nil {
		rep.Engine = string(sel.Diagnostic.SelectedEngine)
		if sel.Diagnostic.FallbackUsed {
			rep.Warnings = append(rep.Warnings, "engine fallback used: "+sel.Diagnostic.Reason)
		}
	} else {
		rep.Engine = string(engine.DefaultKind)
	}
	if selErr != nil {
		rep.EngineError = selErr.Error()
		if opts.ExecPath != "" {
			rep.EnginePath = opts.ExecPath
		}
	} else {
		rep.EngineFound = true
		rep.EnginePath = sel.BinaryPath
		if sel.Engine.Name() == engine.KindLightpanda {
			if runtime.GOOS != "windows" {
				rep.Transport = "ws-unix"
			} else {
				rep.Transport = "ws-tcp"
			}
		} else {
			rep.Transport = "pipe"
		}
	}

	if rep.Engine == string(engine.KindChromium) && !rep.PipeSupported {
		rep.Warnings = append(rep.Warnings, "Windows pipe CDP transport is unsupported in production builds and daemon /dev/tty approval is unavailable")
	}
	if rep.Engine == string(engine.KindChromium) && opts.NoSandbox {
		rep.Warnings = append(rep.Warnings, "--no-sandbox reduces browser process isolation")
	}
	if rep.Engine == string(engine.KindLightpanda) {
		rep.Warnings = append(rep.Warnings, "Lightpanda does not run Chromium's renderer sandbox; isolation relies on Linux netns + proxy + non-root OS confinement")
	}

	canProbe := rep.EngineFound && !opts.SkipEgress && (rep.Engine != string(engine.KindChromium) || rep.PipeSupported)
	if canProbe {
		rep.EgressChecked = true
		probeTimeout := opts.ProbeTimeout
		if probeTimeout <= 0 {
			probeTimeout = 20 * time.Second
		}
		var prober egress.Prober
		if rep.Engine == string(engine.KindLightpanda) {
			prefix := opts.EnginePrefix
			if len(prefix) == 0 && runtime.GOOS == "linux" && egress.NetnsSupported() {
				prefix = egress.NetnsPrefix("")
			}
			prober = doctorLPProber{p: engine.LightpandaCanaryProber{ExecPath: rep.EnginePath, Prefix: prefix}}
		} else {
			prober = egress.ChromeProber{
				Options: cdp.Options{
					ExecPath:  rep.EnginePath,
					NoSandbox: opts.NoSandbox,
					Prefix:    opts.EnginePrefix,
				},
			}
		}
		egRep, err := egress.Check(ctx, egress.Config{
			Timeout: probeTimeout,
			Prober:  prober,
		})
		rep.EgressEnforced = err == nil && egRep.Enforced
		rep.EgressTCPHits = egRep.TCPHits
		rep.EgressUDPHits = egRep.UDPHits
		rep.EgressReason = egRep.Reason
		if err != nil && rep.EgressReason == "" {
			rep.EgressReason = err.Error()
		}
	} else if !opts.SkipEgress {
		if rep.Engine == string(engine.KindChromium) && !rep.PipeSupported {
			rep.EgressReason = "pipe CDP transport unsupported on this OS"
		} else if !rep.EngineFound {
			rep.EgressReason = "engine not found"
		}
	}

	if rep.Engine == string(engine.KindLightpanda) {
		rep.ProductionReady = rep.EngineFound && rep.EgressEnforced
	} else {
		rep.ProductionReady = rep.EngineFound && rep.PipeSupported && rep.EgressEnforced
	}
	return rep
}
