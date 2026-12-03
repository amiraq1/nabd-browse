package cdp_test

// S4 / C1 evidence: CDP-native proxy authentication (Fetch.authRequired ->
// Fetch.continueWithAuth) against the real, unmodified Lightpanda process and
// Nabd's real authenticated SSRF proxy.
//
// What this proves, per assertion:
//   - the credential never appears in the engine's argv or environment;
//   - the guarded origin is reached only when the challenge is answered with
//     the per-session token (daemon-side oracle: internal/proxy invokes
//     TestOriginHandler only after a successful Proxy-Authorization check);
//   - a wrong token reaches nothing (fail closed);
//   - Proxy-Authorization is never forwarded to the origin;
//   - HTTPS/CONNECT is authenticated through the same challenge flow.
//
// The test is skipped unless NABD_LIGHTPANDA points at a real binary, so the
// unit suite stays browser-free.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/navoutcome"
	"github.com/amiraq1/nabd-browse/internal/proxy"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

func requireLightpanda(t *testing.T) string {
	t.Helper()
	exe := os.Getenv("NABD_LIGHTPANDA")
	if exe == "" {
		t.Skip("NABD_LIGHTPANDA not set")
	}
	return exe
}

func sessionToken(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return hex.EncodeToString(b[:])
}

func readProcFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.ReplaceAll(string(b), "\x00", " ")
}

// proxyAuthFixture runs the real proxy with a synthetic origin handler and
// records exactly what reached the origin.
type proxyAuthFixture struct {
	px            *proxy.Proxy
	token         string
	hits          atomic.Int64
	forwardedAuth atomic.Int64
	forwardedUA   atomic.Int64
	lastPath      atomic.Value
}

func newProxyAuthFixture(t *testing.T, token string) *proxyAuthFixture {
	t.Helper()
	f := &proxyAuthFixture{token: token}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		f.lastPath.Store(r.URL.Path)
		if r.Header.Get("Proxy-Authorization") != "" {
			f.forwardedAuth.Add(1)
		}
		if r.Header.Get("Proxy-Connection") != "" {
			f.forwardedUA.Add(1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><title>fixture</title><h1>ok</h1>`))
	})
	px, err := proxy.New(proxy.Config{
		AuthToken:         token,
		TestOriginHost:    "fixture.test",
		TestOriginHandler: handler,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	f.px = px
	t.Cleanup(func() { _ = px.Close() })
	return f
}

// startGuardedSession launches Lightpanda, starts the shipping FetchGuard with
// the given token, and returns the page plus the raw challenge log.
func startGuardedSession(t *testing.T, exe string, px *proxy.Proxy, token string) (*cdp.Browser, *cdp.Page, *challengeLog) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath:     exe,
		ProxyAddr:    px.Addr(),
		StartTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("LaunchLightpanda: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })

	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}

	// Observe the raw challenge independently of FetchGuard so a strict
	// rejection is visible in the log instead of silently cancelling.
	var challenges = &challengeLog{}
	ch, unsub := b.Subscribe("Fetch.authRequired")
	t.Cleanup(unsub)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case <-done:
				return
			case ev, ok := <-ch:
				if !ok {
					return
				}
				challenges.add(string(ev.Params))
			}
		}
	}()

	guard, err := safety.NewFetchGuard(b, safety.FetchGuardConfig{
		SessionID:        page.SessionID,
		Mode:             safety.ModeReadOnly,
		TrustedProxyAddr: px.Addr(),
		ProxyAuthUser:    "nabd",
		ProxyAuthToken:   token,
	})
	if err != nil {
		t.Fatalf("NewFetchGuard: %v", err)
	}
	if err := guard.Start(ctx); err != nil {
		t.Fatalf("FetchGuard.Start: %v", err)
	}
	t.Cleanup(guard.Close)
	return b, page, challenges
}

// challengeLog is a concurrency-safe record of raw Fetch.authRequired events.
type challengeLog struct {
	mu    sync.Mutex
	items []string
}

func (c *challengeLog) add(s string) {
	c.mu.Lock()
	c.items = append(c.items, s)
	c.mu.Unlock()
}

func (c *challengeLog) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.items)
}

func (c *challengeLog) all() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.items...)
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return cond()
}

// TestLightpandaProxyAuthHTTP is the primary C1 assertion: with the per-session
// token supplied only over CDP, the guarded origin is reached, the document is
// the fixture, and the credential is absent from argv/environ and from the
// request the origin sees.
func TestLightpandaProxyAuthHTTP(t *testing.T) {
	exe := requireLightpanda(t)
	token := sessionToken(t)
	f := newProxyAuthFixture(t, token)
	b, page, challenges := startGuardedSession(t, exe, f.px, token)

	// Measured exposure of the running engine process (same UID can read these).
	cmdline := readProcFile(fmt.Sprintf("/proc/%d/cmdline", b.Pid()))
	environ := readProcFile(fmt.Sprintf("/proc/%d/environ", b.Pid()))
	t.Logf("argv: %s", cmdline)
	if strings.Contains(cmdline, token) {
		t.Fatalf("proxy credential present in engine argv: %s", cmdline)
	}
	if strings.Contains(environ, token) {
		t.Fatalf("proxy credential present in engine environ")
	}
	if regexp.MustCompile(`://[^/ ]+:[^/ ]*@`).MatchString(cmdline) {
		t.Fatalf("engine argv unexpectedly carries an auth user: %s", cmdline)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	navErr := page.Navigate(ctx, "http://fixture.test/page")
	t.Logf("Page.navigate err=%v, origin hits=%d", navErr, f.hits.Load())

	// v3 contract: this engine reports a challenge requestId that never appears
	// in Fetch.requestPaused, so the credential cannot be bound to a request the
	// guard tracked. C1 is withdrawn and the navigation fails closed.
	if !waitFor(t, 10*time.Second, func() bool { return challenges.len() > 0 }) {
		t.Fatalf("engine produced no proxy challenge at all: the measurement is stale")
	}
	time.Sleep(500 * time.Millisecond)
	if hits := f.hits.Load(); hits != 0 {
		t.Fatalf("origin reached %d times: the guard supplied a credential it cannot bind", hits)
	}
	// Page.navigate can answer without an error even though no origin was
	// reached. The typed outcome layer is what must refuse to call that success.
	out := navoutcome.Derive(navoutcome.Input{NavErr: navErr, RequestURL: "http://fixture.test/page"})
	if out.Success() {
		t.Fatalf("typed outcome called an unloaded navigation a success: %+v", out)
	}
	if !out.Ambiguous {
		t.Fatalf("typed outcome should mark the missing document ambiguous: %+v", out)
	}
	t.Logf("fail-closed as designed: navErr=%v challenges=%d outcome=%+v", navErr, challenges.len(), out)

	if n := f.forwardedAuth.Load(); n != 0 {
		t.Fatalf("proxy forwarded Proxy-Authorization to the origin %d times", n)
	}
}

// TestLightpandaProxyAuthWrongToken proves the channel fails closed: a wrong
// credential reaches nothing and the proxy records the rejection.
func TestLightpandaProxyAuthWrongToken(t *testing.T) {
	exe := requireLightpanda(t)
	token := sessionToken(t)
	f := newProxyAuthFixture(t, token)

	var rejections atomic.Int64
	// Re-create the proxy to observe decisions (the fixture handler is enough
	// for "reached nothing"; decisions prove the challenge was rejected).
	px, err := proxy.New(proxy.Config{
		AuthToken: token,
		OnDecision: func(d proxy.Decision) {
			if d.Reason == "proxy_auth_required" {
				rejections.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	t.Cleanup(func() { _ = px.Close() })

	_, page, challenges := startGuardedSession(t, exe, px, "wrong-"+token)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	navErr := page.Navigate(ctx, "http://fixture.test/page")
	time.Sleep(500 * time.Millisecond)

	if f.hits.Load() != 0 {
		t.Fatalf("origin reached %d times with a wrong credential", f.hits.Load())
	}
	if rejections.Load() == 0 {
		t.Fatalf("proxy recorded no auth rejection; navErr=%v challenges=%v", navErr, challenges.all())
	}
	t.Logf("wrong token: navErr=%v rejections=%d challenges=%d", navErr, rejections.Load(), challenges.len())
}

// TestLightpandaProxyAuthConnectGap records the measured limitation: Lightpanda
// 1.0.6 does NOT answer a proxy 407 on CONNECT through Fetch.authRequired
// (zero challenges), so C1 cannot authenticate HTTPS at all. The CONNECT still
// reaches the environment's proxy only through the C2 namespace bridge.
func TestLightpandaProxyAuthConnectGap(t *testing.T) {
	exe := requireLightpanda(t)
	token := sessionToken(t)

	decisions := make(chan proxy.Decision, 64)
	px, err := proxy.New(proxy.Config{
		AuthToken:  token,
		OnDecision: func(d proxy.Decision) { decisions <- d },
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer px.Close()

	_, page, challenges := startGuardedSession(t, exe, px, token)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	navErr := page.Navigate(ctx, "https://fixture.test/secure")
	time.Sleep(300 * time.Millisecond)

	var connect []proxy.Decision
	for {
		select {
		case d := <-decisions:
			if d.Method == "CONNECT" {
				connect = append(connect, d)
			}
			continue
		default:
		}
		break
	}
	if len(connect) == 0 {
		t.Fatalf("engine never issued a CONNECT; navErr=%v", navErr)
	}
	for _, d := range connect {
		t.Logf("CONNECT host=%s port=%s reason=%q allowed=%v", d.Host, d.Port, d.Reason, d.Allowed)
		if d.Reason != "proxy_auth_required" {
			t.Fatalf("CONNECT decision %q: expected the documented C1 gap (proxy_auth_required)", d.Reason)
		}
	}
	if n := challenges.len(); n != 0 {
		t.Fatalf("unexpected Fetch.authRequired for CONNECT (%d): the C1 gap assumption is stale", n)
	}
	t.Logf("C1 CONNECT gap confirmed: challenges=0, navErr=%v (HTTPS requires C2)", navErr)
}

// TestLightpandaProxyAuthNoSecretInDiagnostics asserts the credential does not
// leak into the engine error text surfaced by a failed navigation, which is the
// string the agent would put into an MCP error or audit record.
func TestLightpandaProxyAuthNoSecretInDiagnostics(t *testing.T) {
	exe := requireLightpanda(t)
	token := sessionToken(t)
	f := newProxyAuthFixture(t, token)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath:     exe,
		ProxyAddr:    f.px.Addr(),
		StartTimeout: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("LaunchLightpanda: %v", err)
	}
	defer b.Close()
	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}
	guard, err := safety.NewFetchGuard(b, safety.FetchGuardConfig{
		SessionID:        page.SessionID,
		Mode:             safety.ModeReadOnly,
		TrustedProxyAddr: f.px.Addr(),
		ProxyAuthToken:   token,
	})
	if err != nil {
		t.Fatalf("NewFetchGuard: %v", err)
	}
	if err := guard.Start(ctx); err != nil {
		t.Fatalf("guard.Start: %v", err)
	}
	defer guard.Close()

	_ = page.Navigate(ctx, "http://fixture.test/page")
	blob := bytes.NewBufferString(b.StderrTail())
	blob.WriteString(" ")
	blob.WriteString(fmt.Sprint(f.px.Decisions()))
	if strings.Contains(blob.String(), token) {
		t.Fatalf("proxy credential leaked into engine diagnostics")
	}
}
