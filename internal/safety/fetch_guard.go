package safety

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
)

// CDPConn is the thin transport interface satisfied by *cdp.Conn, keeping
// FetchGuard testable without launching a browser.
type CDPConn interface {
	Call(ctx context.Context, sessionID, method string, params, result any) error
	Subscribe(method string) (<-chan cdp.Event, func())
}

// PausedRequest is a parsed Fetch.requestPaused event.
type PausedRequest struct {
	RequestID           string
	RedirectedRequestID string
	ResourceType        string
	URL                 string
	Method              string
}

// Violation records a blocked request, rejected auth challenge, or observed
// policy anomaly.
type Violation struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"`
	Method string    `json:"method,omitempty"`
	Origin string    `json:"origin,omitempty"`
	Reason string    `json:"reason"`
}

// FetchGuardConfig configures FetchGuard.
type FetchGuardConfig struct {
	SessionID string
	Mode      Mode
	// PageOrigin is the initial top-level page origin (updated via SetPageOrigin).
	PageOrigin string
	// TrustedProxyAddr must be host:port of the local internal/proxy instance.
	TrustedProxyAddr string
	ProxyAuthUser    string
	ProxyAuthToken   string
	// BlockUnauthorizedCrossOrigin blocks cross-origin subresources/navigations
	// when PageOrigin is set unless AllowCrossOrigin returns true.
	BlockUnauthorizedCrossOrigin bool
	// AllowNonGetWithinWindow authorizes a non-GET/HEAD request during an active
	// human-approved action window. Never consulted in read-only mode.
	AllowNonGetWithinWindow func(PausedRequest) bool
	// AllowCrossOrigin authorizes a cross-origin request or redirect.
	AllowCrossOrigin func(PausedRequest) bool
	OnViolation      func(Violation)
	CallTimeout      time.Duration
}

// FetchGuard enforces Layer-2 CDP Fetch policies and scoped proxy authentication
// (docs/design.md §8.4 item 7 and §8.5 item 4).
//
// CDP capability note: Network.webSocketCreated is an observation-only event in
// CDP and cannot cancel a WebSocket handshake by itself; actual WebSocket network
// enforcement relies on Chromium's --proxy-server=http://... (sending CONNECT
// through internal/proxy) and OS-level egress confinement.
const maxPrevURLs = 4096

type FetchGuard struct {
	conn CDPConn
	cfg  FetchGuardConfig

	originMu   sync.RWMutex
	pageOrigin string

	mu        sync.Mutex
	prevURL   map[string]string
	prevOrder []string
	prevHead  int
	cancel    context.CancelFunc
	wg        sync.WaitGroup

	// authTries bounds credential retries per request. An engine that keeps
	// re-challenging (wrong/expired token) must not hammer the proxy: after
	// maxProxyAuthTries the challenge is cancelled, which fails closed.
	authMu    sync.Mutex
	authTries map[string]int
}

// maxProxyAuthTries is the maximum number of credential answers per request.
const maxProxyAuthTries = 3

// NewFetchGuard constructs a FetchGuard over conn.
func NewFetchGuard(conn CDPConn, cfg FetchGuardConfig) (*FetchGuard, error) {
	if conn == nil {
		return nil, errors.New("safety: FetchGuard requires a non-nil CDPConn")
	}
	mode, err := ParseMode(string(cfg.Mode))
	if err != nil {
		return nil, err
	}
	cfg.Mode = mode
	if cfg.ProxyAuthUser == "" {
		cfg.ProxyAuthUser = "nabd"
	}
	if cfg.CallTimeout <= 0 {
		cfg.CallTimeout = 5 * time.Second
	}
	return &FetchGuard{
		conn:       conn,
		cfg:        cfg,
		pageOrigin: originOf(cfg.PageOrigin),
		prevURL:    map[string]string{},
		authTries:  map[string]int{},
	}, nil
}

// SetPageOrigin updates the current top-level page origin for cross-origin checks.
func (g *FetchGuard) SetPageOrigin(rawURL string) {
	o := originOf(rawURL)
	g.originMu.Lock()
	g.pageOrigin = o
	g.originMu.Unlock()
}

func (g *FetchGuard) currentPageOrigin() string {
	g.originMu.RLock()
	defer g.originMu.RUnlock()
	return g.pageOrigin
}

// PageOrigin returns the current tracked top-level page origin.
func (g *FetchGuard) PageOrigin() string {
	return g.currentPageOrigin()
}

// Start enables CDP Fetch interception (with handleAuthRequests=true) and
// Network monitoring using ctx only for the initial enable calls, then runs
// the persistent event loop on an internal context canceled strictly on Close.
func (g *FetchGuard) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	pausedCh, unsubPaused := g.conn.Subscribe("Fetch.requestPaused")
	authCh, unsubAuth := g.conn.Subscribe("Fetch.authRequired")
	wsCh, unsubWS := g.conn.Subscribe("Network.webSocketCreated")

	cleanupSubs := func() {
		unsubPaused()
		unsubAuth()
		unsubWS()
	}

	if err := g.conn.Call(ctx, g.cfg.SessionID, "Fetch.enable", map[string]any{
		"patterns":           []map[string]any{{"urlPattern": "*", "requestStage": "Request"}},
		"handleAuthRequests": true,
	}, nil); err != nil {
		cleanupSubs()
		return err
	}
	if err := g.conn.Call(ctx, g.cfg.SessionID, "Network.enable", nil, nil); err != nil {
		cleanupSubs()
		return err
	}

	lctx, cancel := context.WithCancel(context.Background())
	g.mu.Lock()
	g.cancel = cancel
	g.mu.Unlock()

	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		defer cleanupSubs()
		for {
			select {
			case <-lctx.Done():
				return
			case ev, ok := <-pausedCh:
				if !ok {
					return
				}
				if g.matchSession(ev.SessionID) {
					g.handlePaused(lctx, ev.Params)
				}
			case ev, ok := <-authCh:
				if !ok {
					return
				}
				if g.matchSession(ev.SessionID) {
					g.handleAuthRequired(lctx, ev.Params)
				}
			case ev, ok := <-wsCh:
				if !ok {
					return
				}
				if g.matchSession(ev.SessionID) {
					g.handleWebSocketCreated(ev.Params)
				}
			}
		}
	}()
	return nil
}

// Close stops the guard loop and waits for it to exit.
func (g *FetchGuard) Close() {
	g.mu.Lock()
	cancel := g.cancel
	g.cancel = nil
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	g.wg.Wait()
}

func (g *FetchGuard) matchSession(sid string) bool {
	return g.cfg.SessionID == "" || sid == "" || sid == g.cfg.SessionID
}

type pausedWire struct {
	RequestID           string `json:"requestId"`
	RedirectedRequestID string `json:"redirectedRequestId"`
	ResourceType        string `json:"resourceType"`
	Request             struct {
		URL    string `json:"url"`
		Method string `json:"method"`
	} `json:"request"`
}

func (g *FetchGuard) handlePaused(ctx context.Context, raw json.RawMessage) {
	var pw pausedWire
	if err := json.Unmarshal(raw, &pw); err != nil || pw.RequestID == "" {
		return
	}
	pr := PausedRequest{
		RequestID:           pw.RequestID,
		RedirectedRequestID: pw.RedirectedRequestID,
		ResourceType:        pw.ResourceType,
		URL:                 pw.Request.URL,
		Method:              strings.ToUpper(strings.TrimSpace(pw.Request.Method)),
	}

	g.mu.Lock()
	prevURL := ""
	if pr.RedirectedRequestID != "" {
		prevURL = g.prevURL[pr.RedirectedRequestID]
	}
	if _, exists := g.prevURL[pr.RequestID]; !exists {
		if len(g.prevOrder) < maxPrevURLs {
			g.prevOrder = append(g.prevOrder, pr.RequestID)
		} else {
			evict := g.prevOrder[g.prevHead]
			delete(g.prevURL, evict)
			g.prevOrder[g.prevHead] = pr.RequestID
			g.prevHead = (g.prevHead + 1) % maxPrevURLs
		}
	}
	g.prevURL[pr.RequestID] = pr.URL
	g.mu.Unlock()

	block, reason := g.decidePaused(pr, prevURL)
	cctx, cancel := context.WithTimeout(ctx, g.cfg.CallTimeout)
	defer cancel()
	if block {
		g.emitViolation(Violation{
			Time:   time.Now(),
			Kind:   "fetch_blocked",
			Method: pr.Method,
			Origin: originOf(pr.URL),
			Reason: reason,
		})
		_ = g.conn.Call(cctx, g.cfg.SessionID, "Fetch.failRequest", map[string]any{
			"requestId":   pr.RequestID,
			"errorReason": "BlockedByClient",
		}, nil)
		return
	}
	_ = g.conn.Call(cctx, g.cfg.SessionID, "Fetch.continueRequest", map[string]any{
		"requestId": pr.RequestID,
	}, nil)
}

func (g *FetchGuard) decidePaused(pr PausedRequest, prevURL string) (bool, string) {
	u, err := url.Parse(strings.TrimSpace(pr.URL))
	if err != nil {
		return true, "invalid_url"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return true, "forbidden_scheme_" + scheme
	}
	if u.Host == "" {
		return true, "missing_host"
	}
	if u.User != nil {
		return true, "embedded_credentials"
	}

	reqOrigin := originOf(pr.URL)
	isMutation := pr.Method != "GET" && pr.Method != "HEAD"

	if isMutation {
		if g.cfg.Mode == ModeReadOnly {
			return true, "read_only_non_get_" + pr.Method
		}
		if g.cfg.AllowNonGetWithinWindow == nil || !g.cfg.AllowNonGetWithinWindow(pr) {
			return true, "unauthorized_method_" + pr.Method
		}
	}

	if prevURL != "" {
		if prevOrigin := originOf(prevURL); prevOrigin != "" && prevOrigin != reqOrigin {
			if g.cfg.Mode == ModeReadOnly || g.cfg.AllowCrossOrigin == nil || !g.cfg.AllowCrossOrigin(pr) {
				return true, "unauthorized_cross_origin_redirect"
			}
		}
	}

	if po := g.currentPageOrigin(); po != "" && reqOrigin != po {
		if isMutation {
			if g.cfg.AllowCrossOrigin == nil || !g.cfg.AllowCrossOrigin(pr) {
				return true, "unauthorized_cross_origin_mutation"
			}
		} else if g.cfg.BlockUnauthorizedCrossOrigin {
			if g.cfg.AllowCrossOrigin == nil || !g.cfg.AllowCrossOrigin(pr) {
				return true, "unauthorized_cross_origin_request"
			}
		}
	}

	return false, ""
}

type authRequiredWire struct {
	RequestID     string `json:"requestId"`
	AuthChallenge struct {
		Source string `json:"source"`
		Origin string `json:"origin"`
		Scheme string `json:"scheme"`
		Realm  string `json:"realm"`
	} `json:"authChallenge"`
}

func (g *FetchGuard) handleAuthRequired(ctx context.Context, raw json.RawMessage) {
	var ar authRequiredWire
	if err := json.Unmarshal(raw, &ar); err != nil || ar.RequestID == "" {
		return
	}

	cctx, cancel := context.WithTimeout(ctx, g.cfg.CallTimeout)
	defer cancel()

	if g.shouldProvideProxyAuth(ar) {
		if !g.allowAuthAttempt(ar.RequestID) {
			g.emitViolation(Violation{
				Time:   time.Now(),
				Kind:   "auth_challenge_cancelled",
				Origin: ar.AuthChallenge.Origin,
				Reason: "proxy_auth_retry_limit",
			})
			_ = g.conn.Call(cctx, g.cfg.SessionID, "Fetch.continueWithAuth", map[string]any{
				"requestId": ar.RequestID,
				"authChallengeResponse": map[string]any{
					"response": "CancelAuth",
				},
			}, nil)
			return
		}
		_ = g.conn.Call(cctx, g.cfg.SessionID, "Fetch.continueWithAuth", map[string]any{
			"requestId": ar.RequestID,
			"authChallengeResponse": map[string]any{
				"response": "ProvideCredentials",
				"username": g.cfg.ProxyAuthUser,
				"password": g.cfg.ProxyAuthToken,
			},
		}, nil)
		return
	}

	g.emitViolation(Violation{
		Time:   time.Now(),
		Kind:   "auth_challenge_cancelled",
		Origin: ar.AuthChallenge.Origin,
		Reason: "untrusted_or_non_proxy_auth_challenge",
	})
	_ = g.conn.Call(cctx, g.cfg.SessionID, "Fetch.continueWithAuth", map[string]any{
		"requestId": ar.RequestID,
		"authChallengeResponse": map[string]any{
			"response": "CancelAuth",
		},
	}, nil)
}

// allowAuthAttempt records one credential answer and reports whether the
// request is still under the retry cap.
func (g *FetchGuard) allowAuthAttempt(requestID string) bool {
	if requestID == "" {
		return true
	}
	g.authMu.Lock()
	defer g.authMu.Unlock()
	g.authTries[requestID]++
	if len(g.authTries) > 4096 {
		g.authTries = map[string]int{}
	}
	return g.authTries[requestID] <= maxProxyAuthTries
}

func (g *FetchGuard) shouldProvideProxyAuth(ar authRequiredWire) bool {
	if g.cfg.ProxyAuthToken == "" || g.cfg.TrustedProxyAddr == "" {
		return false
	}
	if ar.AuthChallenge.Source != "Proxy" {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(ar.AuthChallenge.Scheme), "Basic") {
		return false
	}
	// Engines differ in how much they report about the challenge. Chromium
	// supplies authChallenge.origin, which is matched exactly. Lightpanda 1.0.6
	// sends source=Proxy, scheme=basic and an EMPTY origin (measured), so an
	// empty origin is accepted only when a trusted loopback proxy is configured:
	// that engine has exactly one proxy (--http-proxy, loopback-validated), the
	// credential is only ever sent to it, and the proxy strips
	// Proxy-Authorization before forwarding to any origin.
	if strings.TrimSpace(ar.AuthChallenge.Origin) == "" {
		return true
	}
	return matchesTrustedProxyOrigin(ar.AuthChallenge.Origin, g.cfg.TrustedProxyAddr)
}

func matchesTrustedProxyOrigin(challengeOrigin, trustedAddr string) bool {
	tHost, tPort, err := net.SplitHostPort(strings.TrimSpace(trustedAddr))
	if err != nil || tPort == "" {
		return false
	}
	tIP, err := netip.ParseAddr(strings.Trim(tHost, "[]"))
	if err != nil || !tIP.IsLoopback() {
		return false
	}

	co := strings.TrimSpace(challengeOrigin)
	if co == "" {
		return false
	}
	if strings.Contains(co, "://") {
		u, err := url.Parse(co)
		if err != nil || u.Host == "" {
			return false
		}
		co = u.Host
	}
	cHost, cPort, err := net.SplitHostPort(co)
	if err != nil || cPort != tPort {
		return false
	}
	cIP, err := netip.ParseAddr(strings.Trim(cHost, "[]"))
	if err != nil {
		return false
	}
	return cIP.Unmap() == tIP.Unmap()
}

type wsCreatedWire struct {
	URL string `json:"url"`
}

func (g *FetchGuard) handleWebSocketCreated(raw json.RawMessage) {
	var ws wsCreatedWire
	if err := json.Unmarshal(raw, &ws); err != nil || ws.URL == "" {
		return
	}
	u, err := url.Parse(strings.TrimSpace(ws.URL))
	if err != nil {
		g.emitViolation(Violation{Time: time.Now(), Kind: "websocket_observed", Reason: "invalid_ws_url"})
		return
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		g.emitViolation(Violation{Time: time.Now(), Kind: "websocket_observed", Origin: originOf(ws.URL), Reason: "non_ws_scheme_" + scheme})
		return
	}
	if u.User != nil {
		g.emitViolation(Violation{Time: time.Now(), Kind: "websocket_observed", Origin: originOf(ws.URL), Reason: "embedded_credentials"})
		return
	}
	if po := g.currentPageOrigin(); po != "" && g.cfg.BlockUnauthorizedCrossOrigin {
		wsOrigin := originOf(ws.URL)
		// Map ws->http / wss->https host comparison when page origin is checked.
		if !sameHostPort(po, wsOrigin) {
			g.emitViolation(Violation{Time: time.Now(), Kind: "websocket_observed", Origin: wsOrigin, Reason: "cross_origin_websocket"})
		}
	}
}

func sameHostPort(originA, originB string) bool {
	ua, err1 := url.Parse(originA)
	ub, err2 := url.Parse(originB)
	if err1 != nil || err2 != nil {
		return false
	}
	return strings.EqualFold(ua.Host, ub.Host)
}

func (g *FetchGuard) emitViolation(v Violation) {
	if g.cfg.OnViolation != nil {
		g.cfg.OnViolation(v)
	}
}
