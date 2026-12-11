package session

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/engine"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type engineProcessAdapter struct {
	proc engine.Process
}

func (a engineProcessAdapter) Call(ctx context.Context, sessionID, method string, params, result any) error {
	return a.proc.Call(ctx, sessionID, method, params, result)
}

func (a engineProcessAdapter) Subscribe(method string) (<-chan cdp.Event, func()) {
	return a.proc.Subscribe(method)
}

func (a engineProcessAdapter) NewPage(ctx context.Context) (Page, error) {
	return a.proc.NewPage(ctx)
}

func (a engineProcessAdapter) Pid() int                { return a.proc.Pid() }
func (a engineProcessAdapter) Exited() <-chan struct{} { return a.proc.Done() }
func (a engineProcessAdapter) ExitError() error        { return a.proc.Err() }
func (a engineProcessAdapter) Close() error            { return a.proc.Stop(context.Background()) }

func launchViaEngine(ctx context.Context, eng engine.Engine, opts cdp.Options) (Engine, error) {
	proc, err := eng.Launch(ctx, engine.LaunchOptions{
		ExecPath:     opts.ExecPath,
		UserDataDir:  opts.UserDataDir,
		ProxyAddr:    opts.ProxyAddr,
		ProbeNoProxy: opts.ProbeNoProxy,
		NoSandbox:    opts.NoSandbox,
		Headless:     opts.Headless,
		Prefix:       opts.Prefix,
		ExtraArgs:    opts.ExtraArgs,
		CDPConnOpts:  opts.Conn,
		StartTimeout: opts.StartTimeout,
	})
	if err != nil {
		return nil, err
	}
	return engineProcessAdapter{proc: proc}, nil
}

func defaultProxyStarter(cfg proxy.Config) (ProxyInstance, error) {
	return proxy.New(cfg)
}

type lpProberAdapter struct {
	prober engine.LightpandaCanaryProber
}

func (a lpProberAdapter) Probe(ctx context.Context, t egress.Target) error {
	return a.prober.ProbeCanary(ctx, t.TCPAddr, t.UDPAddr)
}

type proxyBlockEntry struct {
	seq    uint64
	host   string
	reason string
}

type proxyBlockTracker struct {
	mu    sync.Mutex
	count uint64
	items []proxyBlockEntry
}

func normalizeBlockedHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(h), "[]"), "."))
}

func (t *proxyBlockTracker) onDecision(d proxy.Decision) {
	if d.Allowed {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.count++
	if len(t.items) >= 64 {
		t.items = t.items[1:]
	}
	t.items = append(t.items, proxyBlockEntry{
		seq:    t.count,
		host:   normalizeBlockedHost(d.Host),
		reason: d.Reason,
	})
}

func (t *proxyBlockTracker) seq() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.count
}

func (t *proxyBlockTracker) findSince(afterSeq uint64, hosts ...string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.count <= afterSeq {
		return "", false
	}
	want := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if nh := normalizeBlockedHost(h); nh != "" {
			want[nh] = true
		}
	}
	for i := len(t.items) - 1; i >= 0; i-- {
		it := t.items[i]
		if it.seq <= afterSeq {
			break
		}
		if len(want) == 0 || want[it.host] {
			return it.reason, true
		}
	}
	return "", false
}

// Session owns the runtime resources of one browser session.
type Session struct {
	id           string
	mode         safety.Mode
	profileMode  ProfileMode
	profileDir   string
	sockDir      string
	initialPage  Page
	proxy        ProxyInstance
	blocks       *proxyBlockTracker
	engine       Engine
	engineDiag   engine.SelectionDiagnostic
	capabilities engine.Capabilities
	guard        *safety.FetchGuard
	audit        AuditLogger

	idleTimeout             time.Duration
	memoryLimitBytes        int64
	memoryPollInterval      time.Duration
	allowUnmeasurableMemory bool
	memReader               MemoryReader
	now                     func() time.Time

	mu            sync.Mutex
	state         State
	deadReason    DeadReason
	deadDetail    string
	lastActive    time.Time
	windowMu      sync.Mutex
	windowSeq     uint64
	activeWindows map[uint64]map[string]bool
	cleanupErr    error
	stopCh        chan struct{}
	stopOnce      sync.Once
	cleanupOnce   sync.Once
	monWG         sync.WaitGroup
}

// Open enforces fail-closed egress verification, starts the authenticated local
// proxy, launches the engine, enables FetchGuard, records the audit start event,
// and starts background lifecycle monitoring.
func Open(ctx context.Context, opts Options) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	mode := opts.Mode
	if mode == "" {
		mode = safety.ModeInteractiveApproval
	}
	parsedMode, err := safety.ParseMode(string(mode))
	if err != nil {
		return nil, err
	}

	profMode := opts.ProfileMode
	if profMode == "" {
		profMode = ProfileEphemeral
	}
	switch profMode {
	case ProfileEphemeral:
	case ProfilePersistent:
		if opts.UserDataDir == "" {
			return nil, safety.NewPolicyDenied("MISSING_USER_DATA_DIR", "persistent profile requires an explicit UserDataDir")
		}
	default:
		return nil, safety.NewPolicyDenied("UNKNOWN_PROFILE_MODE", "unknown profile mode")
	}

	idleTimeout := opts.IdleTimeout
	if idleTimeout == 0 {
		idleTimeout = DefaultIdleTimeout
	}
	memLimit := opts.MemoryLimitBytes
	if memLimit == 0 {
		memLimit = DefaultMemoryLimitBytes
	}
	memPoll := opts.MemoryPollInterval
	if memPoll <= 0 {
		memPoll = DefaultMemoryPollInterval
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	rnd := opts.Rand
	if rnd == nil {
		rnd = rand.Reader
	}
	egressFn := opts.EgressCheck
	if egressFn == nil {
		egressFn = egress.Check
	}
	cdpOpts := opts.CDP
	engineDiag := engine.SelectionDiagnostic{
		RequestedEngine: engine.DefaultKind,
		SelectedEngine:  engine.DefaultKind,
		DefaultEngine:   engine.DefaultKind,
		Source:          "default",
	}
	engCfg := engine.Config{
		Engine:         opts.Engine,
		LightpandaPath: opts.LightpandaPath,
		ChromePath:     opts.ChromePath,
		ExecPath:       opts.CDP.ExecPath,
		ConfigPath:     opts.EngineConfigPath,
	}
	var selectedSel *engine.SelectionResult
	if opts.Launcher == nil || opts.Engine != "" || opts.EngineConfigPath != "" {
		resCfg, cfgErr := engine.ResolveConfig(engCfg, engine.DefaultKind)
		if cfgErr != nil {
			return nil, engine.ToSafetyError(cfgErr)
		}
		engineDiag.RequestedEngine = resCfg.Requested
		engineDiag.Source = resCfg.EngineSource
		if opts.Launcher == nil {
			switch resCfg.Requested {
			case engine.KindAuto, engine.KindLightpanda:
				sel, selErr := engine.Select(ctx, engCfg, opts.EngineRegistry, engine.DefaultKind)
				if selErr != nil {
					return nil, engine.ToSafetyError(selErr)
				}
				selectedSel = sel
			case engine.KindChromium:
				if resCfg.ChromePath != "" {
					cdpOpts.ExecPath = resCfg.ChromePath
				}
			}
		}
	}
	if selectedSel != nil {
		engineDiag = selectedSel.Diagnostic
		engine.LogDiagnostic(engineDiag)
		if opts.OnEngineSelect != nil {
			opts.OnEngineSelect(engineDiag)
		}
		if selectedSel.BinaryPath != "" {
			cdpOpts.ExecPath = selectedSel.BinaryPath
		}
	}
	if profMode == ProfilePersistent && engineDiag.SelectedEngine == engine.KindLightpanda {
		return nil, engine.ToSafetyError(&engine.UnsupportedError{
			Engine:      engine.KindLightpanda,
			Method:      "session.Open(profile=persistent)",
			Detail:      "Lightpanda 1.0.6 does not support persistent --user-data-dir profiles",
			Remediation: "use profile=ephemeral or select engine=chromium",
		})
	}
	launcher := opts.Launcher
	if launcher == nil {
		launcher = func(ctx context.Context, launchCDP cdp.Options) (Engine, error) {
			if selectedSel == nil {
				sel, selErr := engine.Select(ctx, engCfg, opts.EngineRegistry, engine.DefaultKind)
				if selErr != nil {
					return nil, selErr
				}
				selectedSel = sel
				engineDiag = sel.Diagnostic
				engine.LogDiagnostic(engineDiag)
				if opts.OnEngineSelect != nil {
					opts.OnEngineSelect(engineDiag)
				}
				if sel.BinaryPath != "" {
					launchCDP.ExecPath = sel.BinaryPath
				}
			}
			return launchViaEngine(ctx, selectedSel.Engine, launchCDP)
		}
	}
	proxyStarter := opts.StartProxy
	if proxyStarter == nil {
		proxyStarter = defaultProxyStarter
	}
	memReader := opts.MemoryReader
	if memReader == nil {
		memReader = newPlatformMemoryReader(opts.CgroupMemoryPath)
	}

	sid, err := randomHexID("s_", 16, rnd)
	if err != nil {
		return nil, safety.NewPolicyDenied("SESSION_ID_GENERATION_FAILED", fmt.Sprintf("cannot generate session id: %v", err))
	}
	authToken, err := randomHexID("", 32, rnd)
	if err != nil {
		return nil, safety.NewPolicyDenied("AUTH_TOKEN_GENERATION_FAILED", fmt.Sprintf("cannot generate proxy auth token: %v", err))
	}

	// Step 3: Fail-closed egress check BEFORE starting proxy or browser.
	useNetns := runtime.GOOS == "linux" &&
		len(cdpOpts.Prefix) == 0 &&
		opts.Launcher == nil &&
		opts.EngineRegistry == nil &&
		opts.StartProxy == nil &&
		egress.NetnsSupported()
	var sockDir, sockPath, bridgeAddr string
	if useNetns {
		var sErr error
		sockDir, sErr = os.MkdirTemp("", "nabd-proxy-*")
		if sErr != nil {
			return nil, fmt.Errorf("session: create proxy socket dir: %w", sErr)
		}
		sockPath = filepath.Join(sockDir, "proxy.sock")
		bPort, pErr := randomBridgePort(rnd)
		if pErr != nil {
			_ = os.RemoveAll(sockDir)
			return nil, fmt.Errorf("session: allocate netns bridge port: %w", pErr)
		}
		bridgeAddr = fmt.Sprintf("127.0.0.1:%d", bPort)
	}

	prober := opts.EgressProber
	if prober == nil {
		probeCDP := cdpOpts
		if useNetns {
			probeCDP.Prefix = egress.NetnsPrefix("")
		}
		if engineDiag.SelectedEngine == engine.KindLightpanda {
			prober = lpProberAdapter{
				prober: engine.LightpandaCanaryProber{
					ExecPath:  probeCDP.ExecPath,
					Prefix:    probeCDP.Prefix,
					ExtraArgs: probeCDP.ExtraArgs,
				},
			}
		} else {
			prober = egress.ChromeProber{Options: probeCDP}
		}
	}
	rep, eErr := egressFn(ctx, egress.Config{
		Prober:    prober,
		Timeout:   opts.EgressTimeout,
		DevBypass: opts.DevBypass,
	})
	if eErr != nil || (!rep.Enforced && !rep.Bypassed) {
		if sockDir != "" {
			_ = os.RemoveAll(sockDir)
		}
		if opts.AuditLogger != nil {
			_, _ = opts.AuditLogger.Append(audit.Entry{
				SessionID: sid,
				Action:    "start",
				Decision:  audit.DecisionDeny,
				Outcome:   string(safety.ErrCodePolicyDenied),
			})
		}
		reason := egress.Code
		msg := "egress isolation could not be verified; refusing to start session"
		if eErr != nil {
			msg = fmt.Sprintf("egress isolation check failed (%s): %v", egress.Code, eErr)
		}
		return nil, safety.NewError(
			safety.ErrCodePolicyDenied,
			reason,
			msg,
			"run inside verified OS-level network egress confinement; production cannot start without it",
			false,
			map[string]any{"reason": reason},
		)
	}

	// Prepare profile directory.
	profileDir := opts.UserDataDir
	if profMode == ProfileEphemeral && profileDir == "" {
		profileDir, err = os.MkdirTemp("", "nabd-profile-*")
		if err != nil {
			if sockDir != "" {
				_ = os.RemoveAll(sockDir)
			}
			return nil, fmt.Errorf("session: create ephemeral profile: %w", err)
		}
	} else {
		if err := os.MkdirAll(profileDir, 0o700); err != nil {
			if sockDir != "" {
				_ = os.RemoveAll(sockDir)
			}
			return nil, fmt.Errorf("session: create profile dir: %w", err)
		}
	}

	var px ProxyInstance
	var eng Engine
	var guard *safety.FetchGuard
	committed := false
	defer func() {
		if committed {
			return
		}
		if guard != nil {
			guard.Close()
		}
		if eng != nil {
			_ = eng.Close()
		}
		if px != nil {
			_ = px.Close()
		}
		if sockDir != "" {
			_ = os.RemoveAll(sockDir)
		}
		if profMode == ProfileEphemeral && profileDir != "" {
			_ = os.RemoveAll(filepath.Clean(profileDir))
		}
	}()

	// Step 4: Start authenticated local proxy.
	testHost := opts.TestOriginHost
	testHandler := opts.TestOriginHandler
	if testHost == "" && testHandler == nil {
		testHost, testHandler = testOriginFromContext(ctx)
	}
	blockTracker := &proxyBlockTracker{}
	proxyCfg := proxy.Config{
		AuthToken:         authToken,
		UnixSocketPath:    sockPath,
		TestOriginHost:    testHost,
		TestOriginHandler: testHandler,
		OnDecision:        blockTracker.onDecision,
	}
	px, err = proxyStarter(proxyCfg)
	if err != nil {
		return nil, fmt.Errorf("session: start proxy: %w", err)
	}

	// Step 5: Launch engine with proxy address and isolated profile.
	trustedProxy := px.Addr()
	if useNetns {
		cdpOpts.Prefix = egress.NetnsPrefix(sockPath)
		cdpOpts.ProxyAddr = bridgeAddr
		trustedProxy = bridgeAddr
	} else {
		cdpOpts.ProxyAddr = px.Addr()
	}
	cdpOpts.UserDataDir = profileDir
	cdpOpts.ProbeNoProxy = false
	eng, err = launcher(ctx, cdpOpts)
	if err != nil {
		return nil, engine.ToSafetyError(fmt.Errorf("session: launch engine: %w", err))
	}

	// Step 6: Enable FetchGuard on initial page BEFORE exposing the session.
	page, err := eng.NewPage(ctx)
	if err != nil {
		return nil, fmt.Errorf("session: create initial page: %w", err)
	}
	var caps engine.Capabilities
	if pa, ok := eng.(engineProcessAdapter); ok {
		caps = pa.proc.Capabilities()
	}
	s := &Session{
		id:                      sid,
		mode:                    parsedMode,
		profileMode:             profMode,
		profileDir:              profileDir,
		sockDir:                 sockDir,
		initialPage:             page,
		proxy:                   px,
		blocks:                  blockTracker,
		engine:                  eng,
		engineDiag:              engineDiag,
		capabilities:            caps,
		audit:                   opts.AuditLogger,
		idleTimeout:             idleTimeout,
		memoryLimitBytes:        memLimit,
		memoryPollInterval:      memPoll,
		allowUnmeasurableMemory: opts.AllowUnmeasurableMemory,
		memReader:               memReader,
		now:                     nowFn,
		state:                   StateRunning,
		lastActive:              nowFn(),
		activeWindows:           make(map[uint64]map[string]bool),
		stopCh:                  make(chan struct{}),
	}
	windowFn := func(pr safety.PausedRequest) bool {
		return s.isOriginApproved(pr.URL)
	}
	var onViolation func(safety.Violation)
	if opts.AuditLogger != nil {
		onViolation = guardFailureAuditor(opts.AuditLogger, sid, page.TargetID())
	}
	guard, err = safety.NewFetchGuard(eng, safety.FetchGuardConfig{
		SessionID:                 page.SessionID(),
		Mode:                      parsedMode,
		TrustedProxyAddr:          trustedProxy,
		ProxyAuthUser:             "nabd",
		ProxyAuthToken:            authToken,
		AllowEmptyProxyAuthOrigin: engineDiag.SelectedEngine == engine.KindLightpanda,
		AllowNonGetWithinWindow:   windowFn,
		AllowCrossOrigin:          windowFn,
		OnViolation:               onViolation,
	})
	if err != nil {
		return nil, fmt.Errorf("session: init fetch guard: %w", err)
	}
	if err := guard.Start(ctx); err != nil {
		return nil, fmt.Errorf("session: start fetch guard: %w", err)
	}
	s.guard = guard

	// Step 7: Audit session start.
	if opts.AuditLogger != nil {
		if _, err := opts.AuditLogger.Append(audit.Entry{
			SessionID: sid,
			TargetID:  page.TargetID(),
			Action:    "start",
			Decision:  audit.DecisionAllow,
			Outcome:   audit.OutcomeConfirmed,
		}); err != nil {
			return nil, fmt.Errorf("session: audit start: %w", err)
		}
	}

	committed = true
	s.startMonitor()
	return s, nil
}

func randomHexID(prefix string, numBytes int, rnd io.Reader) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := io.ReadFull(rnd, buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

func randomBridgePort(rnd io.Reader) (int, error) {
	var buf [2]byte
	if _, err := io.ReadFull(rnd, buf[:]); err != nil {
		return 0, err
	}
	n := binary.BigEndian.Uint16(buf[:])
	// Ephemeral port range 32768..60767 inside the fresh isolated netns.
	return 32768 + int(n%28000), nil
}

// ID returns the unique session ID.
func (s *Session) ID() string { return s.id }

// Mode returns the session safety mode.
func (s *Session) Mode() safety.Mode { return s.mode }

// ProfileMode returns whether the profile is ephemeral or persistent.
func (s *Session) ProfileMode() ProfileMode { return s.profileMode }

// ProfileDir returns the profile directory path.
func (s *Session) ProfileDir() string { return s.profileDir }

// ProxyAddr returns host:port of the session's local SSRF proxy.
func (s *Session) ProxyAddr() string { return s.proxy.Addr() }

// InitialPage returns the initial attached page target guarded by FetchGuard.
func (s *Session) InitialPage() Page { return s.initialPage }

// ProxyBlockSeq returns the monotonic counter of SSRF/policy blocks observed by
// the session's local proxy.
func (s *Session) ProxyBlockSeq() uint64 {
	if s.blocks == nil {
		return 0
	}
	return s.blocks.seq()
}

// BlockedHostSince reports whether the session's proxy blocked any of hosts
// strictly after afterSeq.
func (s *Session) BlockedHostSince(afterSeq uint64, hosts ...string) (string, bool) {
	if s.blocks == nil {
		return "", false
	}
	return s.blocks.findSince(afterSeq, hosts...)
}

// EnginePid returns the OS PID of the browser engine, or 0 if unavailable.
func (s *Session) EnginePid() int {
	if s.engine == nil {
		return 0
	}
	return s.engine.Pid()
}

// EngineSelection returns startup engine selection metadata and any fallback diagnostic.
func (s *Session) EngineSelection() engine.SelectionDiagnostic { return s.engineDiag }

// Capabilities returns the probed capability summary for the active engine.
func (s *Session) Capabilities() engine.Capabilities { return s.capabilities }

// CDP returns the underlying CDP connection for internal layers (not exposed
// outside internal/).
func (s *Session) CDP() safety.CDPConn { return s.engine }

// Audit returns the session's configured AuditLogger (may be nil).
func (s *Session) Audit() AuditLogger { return s.audit }

// PageOrigin returns the FetchGuard's currently tracked top-level origin.
func (s *Session) PageOrigin() string {
	if s.guard == nil {
		return ""
	}
	return s.guard.PageOrigin()
}

// SetPageOrigin updates the FetchGuard's tracked top-level origin.
func (s *Session) SetPageOrigin(rawURL string) {
	if s.guard != nil {
		s.guard.SetPageOrigin(rawURL)
	}
}

func normalizeOrigin(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func (s *Session) isOriginApproved(rawURL string) bool {
	reqOrigin := normalizeOrigin(rawURL)
	if reqOrigin == "" {
		return false
	}
	s.windowMu.Lock()
	defer s.windowMu.Unlock()
	for _, allowed := range s.activeWindows {
		if allowed[reqOrigin] {
			return true
		}
	}
	return false
}

// BeginApprovedWindow opens an origin-scoped approved action window so FetchGuard
// permits side-effect requests targeting allowedOrigins during a human-approved
// action dispatch. Callers must invoke the returned end function immediately
// after the action dispatch completes.
func (s *Session) BeginApprovedWindow(allowedOrigins ...string) func() {
	origins := make(map[string]bool, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		if o := normalizeOrigin(raw); o != "" {
			origins[o] = true
		}
	}
	if len(origins) == 0 {
		return func() {}
	}
	s.windowMu.Lock()
	if s.activeWindows == nil {
		s.activeWindows = make(map[uint64]map[string]bool)
	}
	s.windowSeq++
	id := s.windowSeq
	s.activeWindows[id] = origins
	s.windowMu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.windowMu.Lock()
			delete(s.activeWindows, id)
			s.windowMu.Unlock()
		})
	}
}

// State returns the current lifecycle state.
func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// DeadReason returns the SESSION_DEAD reason if the session died, or empty otherwise.
func (s *Session) DeadReason() DeadReason {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deadReason
}

// Touch records activity to reset the idle timeout while the session is running.
func (s *Session) Touch() {
	s.mu.Lock()
	if s.state == StateRunning {
		s.lastActive = s.now()
	}
	s.mu.Unlock()
}

// CheckAlive returns nil if the session is running, or a SESSION_DEAD SafetyError.
func (s *Session) CheckAlive() error {
	s.mu.Lock()
	st := s.state
	dr := s.deadReason
	detail := s.deadDetail
	s.mu.Unlock()

	if st == StateRunning {
		return nil
	}
	reason := string(dr)
	if reason == "" {
		reason = "SESSION_CLOSED"
	}
	details := map[string]any{"reason": reason}
	if detail != "" {
		details["detail"] = detail
	}
	return safety.NewError(
		safety.ErrCodeSessionDead,
		reason,
		fmt.Sprintf("session is not alive (%s)", reason),
		"call start to create a new session explicitly; login state is never silently recovered",
		false,
		details,
	)
}

// Close stops monitoring, shuts down FetchGuard, engine, and proxy, deletes
// ephemeral profiles, and logs the close event. It is idempotent and safe for
// concurrent calls, returning all cleanup errors joined.
func (s *Session) Close() error {
	s.stopOnce.Do(func() { close(s.stopCh) })
	s.monWG.Wait()

	s.mu.Lock()
	wasRunning := s.state == StateRunning
	if wasRunning {
		s.state = StateClosed
	}
	s.mu.Unlock()

	action := "close"
	decision := audit.DecisionAllow
	outcome := audit.OutcomeConfirmed
	if !wasRunning {
		action = ""
	}
	return s.teardown(action, decision, outcome)
}

func (s *Session) teardown(auditAction string, decision audit.Decision, outcome string) error {
	s.cleanupOnce.Do(func() {
		var errs []error
		if s.guard != nil {
			s.guard.Close()
		}
		if s.engine != nil {
			if err := s.engine.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close engine: %w", err))
			}
		}
		if s.proxy != nil {
			if err := s.proxy.Close(); err != nil {
				errs = append(errs, fmt.Errorf("close proxy: %w", err))
			}
		}
		if s.profileMode == ProfileEphemeral && s.profileDir != "" {
			if err := os.RemoveAll(filepath.Clean(s.profileDir)); err != nil {
				errs = append(errs, fmt.Errorf("remove ephemeral profile: %w", err))
			}
		}
		if s.sockDir != "" {
			if err := os.RemoveAll(filepath.Clean(s.sockDir)); err != nil {
				errs = append(errs, fmt.Errorf("remove proxy socket dir: %w", err))
			}
		}
		if s.audit != nil && auditAction != "" {
			tid := ""
			if s.initialPage != nil {
				tid = s.initialPage.TargetID()
			}
			if _, err := s.audit.Append(audit.Entry{
				SessionID: s.id,
				TargetID:  tid,
				Action:    auditAction,
				Decision:  decision,
				Outcome:   outcome,
			}); err != nil {
				errs = append(errs, fmt.Errorf("audit %s: %w", auditAction, err))
			}
		}
		s.cleanupErr = errors.Join(errs...)
	})
	return s.cleanupErr
}
