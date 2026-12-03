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
	"github.com/amiraq1/nabd-browse/internal/navoutcome"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type cdpPageAdapter struct {
	p *cdp.Page
}

func (a cdpPageAdapter) TargetID() string  { return a.p.TargetID }
func (a cdpPageAdapter) SessionID() string { return a.p.SessionID }
func (a cdpPageAdapter) Navigate(ctx context.Context, url string) error {
	return a.p.Navigate(ctx, url)
}

type cdpBrowserAdapter struct {
	b *cdp.Browser
}

func (a cdpBrowserAdapter) Call(ctx context.Context, sessionID, method string, params, result any) error {
	return a.b.Call(ctx, sessionID, method, params, result)
}

func (a cdpBrowserAdapter) Subscribe(method string) (<-chan cdp.Event, func()) {
	return a.b.Subscribe(method)
}

func (a cdpBrowserAdapter) NewPage(ctx context.Context) (Page, error) {
	p, err := a.b.NewPage(ctx)
	if err != nil {
		return nil, err
	}
	return cdpPageAdapter{p: p}, nil
}

func (a cdpBrowserAdapter) Pid() int                { return a.b.Pid() }
func (a cdpBrowserAdapter) Endpoint() string        { return a.b.Endpoint() }
func (a cdpBrowserAdapter) Product() string         { return a.b.Product() }
func (a cdpBrowserAdapter) Exited() <-chan struct{} { return a.b.Exited() }
func (a cdpBrowserAdapter) ExitError() error        { return a.b.ExitError() }
func (a cdpBrowserAdapter) Close() error            { return a.b.Close() }

func defaultLauncher(ctx context.Context, opts cdp.Options) (Engine, error) {
	b, _, err := engine.Launch(ctx, opts)
	if err != nil {
		return nil, err
	}
	return cdpBrowserAdapter{b: b}, nil
}

func defaultProxyStarter(cfg proxy.Config) (ProxyInstance, error) {
	return proxy.New(cfg)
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

// proxyEventTracker keeps the recent proxy decisions (allowed and denied) with
// their proxy-assigned sequence numbers, so a navigation can be correlated with
// the decisions it caused. The proxy is per-session, so these events are
// session-attributable.
type proxyEventTracker struct {
	mu    sync.Mutex
	last  uint64
	items []navoutcome.ProxyEvent
}

const maxTrackedProxyEvents = 256

func (t *proxyEventTracker) onDecision(d proxy.Decision) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.items) >= maxTrackedProxyEvents {
		t.items = t.items[1:]
	}
	t.items = append(t.items, navoutcome.ProxyEvent{
		Seq:     d.Seq,
		Method:  d.Method,
		Host:    d.Host,
		Allowed: d.Allowed,
		Reason:  d.Reason,
	})
	if d.Seq > t.last {
		t.last = d.Seq
	}
}

func (t *proxyEventTracker) seq() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.last
}

func (t *proxyEventTracker) since(afterSeq uint64) []navoutcome.ProxyEvent {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]navoutcome.ProxyEvent, 0, 8)
	for _, ev := range t.items {
		if ev.Seq > afterSeq {
			out = append(out, ev)
		}
	}
	return out
}

// Session owns the runtime resources of one browser session.
type Session struct {
	id          string
	mode        safety.Mode
	profileMode ProfileMode
	profileDir  string
	sockDir     string
	initialPage Page
	proxy       ProxyInstance
	blocks      *proxyBlockTracker
	events      *proxyEventTracker
	engine      Engine
	engineInfo  EngineInfo
	guard       *safety.FetchGuard
	audit       AuditLogger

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
	launcher := opts.Launcher
	if launcher == nil {
		launcher = defaultLauncher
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
		len(opts.CDP.Prefix) == 0 &&
		opts.Launcher == nil &&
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

	// Lightpanda inside a network namespace cannot answer a proxy auth
	// challenge for CONNECT (measured: no Fetch.authRequired for tunnels), so
	// the namespace boundary replaces proxy credentials: the proxy listens on a
	// 0600 Unix socket in a 0700 directory reachable only through the bridge,
	// and the engine carries no credential at all.
	engineName := opts.CDP.Engine
	if engineName == "" {
		if k, kerr := engine.RequestedFromEnv(nil); kerr == nil && k != engine.KindAuto {
			engineName = string(k)
		}
	}
	lightpandaNetns := useNetns && engineName == string(engine.KindLightpanda)
	proxyAuthToken := authToken
	if lightpandaNetns {
		proxyAuthToken = ""
	}

	prober := opts.EgressProber
	if prober == nil {
		probeCDP := opts.CDP
		if useNetns {
			probeCDP.Prefix = egress.NetnsPrefix("")
		}
		prober = egress.ChromeProber{Options: probeCDP}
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
	eventTracker := &proxyEventTracker{}
	proxyCfg := proxy.Config{
		AuthToken:         proxyAuthToken,
		UnixSocketPath:    sockPath,
		TestOriginHost:    testHost,
		TestOriginHandler: testHandler,
		OnDecision: func(d proxy.Decision) {
			blockTracker.onDecision(d)
			eventTracker.onDecision(d)
		},
	}
	px, err = proxyStarter(proxyCfg)
	if err != nil {
		return nil, fmt.Errorf("session: start proxy: %w", err)
	}

	// Step 5: Launch engine with proxy address and isolated profile.
	cdpOpts := opts.CDP
	trustedProxy := px.Addr()
	if useNetns {
		cdpOpts.Prefix = egress.NetnsPrefix(sockPath)
		cdpOpts.ProxyAddr = bridgeAddr
		trustedProxy = bridgeAddr
		if lightpandaNetns && sockDir != "" {
			cdpOpts.CDPUnixSocket = filepath.Join(sockDir, "cdp.sock")
		}
	} else {
		cdpOpts.ProxyAddr = px.Addr()
	}
	cdpOpts.UserDataDir = profileDir
	cdpOpts.ProbeNoProxy = false

	// Record the engine decision as session metadata. When a test injects a
	// Launcher, selection belongs to the caller and is not re-derived here.
	var engineSel engine.Selection
	if opts.Launcher == nil {
		engineSel, err = engine.Resolve(engine.Kind(cdpOpts.Engine), cdpOpts.ExecPath)
		if err != nil {
			return nil, err
		}
		cdpOpts.Engine = string(engineSel.Selected)
	}
	eng, err = launcher(ctx, cdpOpts)
	if err != nil {
		return nil, fmt.Errorf("session: launch engine: %w", err)
	}
	engineInfo := EngineInfo{
		Requested: string(engineSel.Requested),
		Selected:  string(engineSel.Selected),
		Reason:    engineSel.Reason,
	}
	if ep, ok := eng.(interface{ Endpoint() string }); ok {
		engineInfo.Endpoint = ep.Endpoint()
	}
	if pr, ok := eng.(interface{ Product() string }); ok {
		engineInfo.Product = pr.Product()
	}
	if engineInfo.Selected == "" {
		engineInfo.Selected = string(engine.KindChromium)
	}

	// Step 6: Enable FetchGuard on initial page BEFORE exposing the session.
	page, err := eng.NewPage(ctx)
	if err != nil {
		return nil, fmt.Errorf("session: create initial page: %w", err)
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
		events:                  eventTracker,
		engine:                  eng,
		engineInfo:              engineInfo,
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
	guard, err = safety.NewFetchGuard(eng, safety.FetchGuardConfig{
		SessionID:               page.SessionID(),
		Mode:                    parsedMode,
		TrustedProxyAddr:        trustedProxy,
		ProxyAuthUser:           "nabd",
		ProxyAuthToken:          proxyAuthToken,
		AllowNonGetWithinWindow: windowFn,
		AllowCrossOrigin:        windowFn,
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

// ProxyEventSeq returns the sequence number of the last proxy decision, used as
// a mark before a navigation.
func (s *Session) ProxyEventSeq() uint64 {
	if s.events == nil {
		return 0
	}
	return s.events.seq()
}

// ProxyEventsSince returns the proxy decisions recorded after afterSeq.
func (s *Session) ProxyEventsSince(afterSeq uint64) []navoutcome.ProxyEvent {
	if s.events == nil {
		return nil
	}
	return s.events.since(afterSeq)
}

// BlockedHostSince reports whether the session's proxy blocked any of hosts
// strictly after afterSeq.
func (s *Session) BlockedHostSince(afterSeq uint64, hosts ...string) (string, bool) {
	if s.blocks == nil {
		return "", false
	}
	return s.blocks.findSince(afterSeq, hosts...)
}

// EngineInfo returns which engine was selected and why (session metadata).
func (s *Session) EngineInfo() EngineInfo { return s.engineInfo }

// EnginePid returns the OS PID of the browser engine, or 0 if unavailable.
func (s *Session) EnginePid() int {
	if s.engine == nil {
		return 0
	}
	return s.engine.Pid()
}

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
