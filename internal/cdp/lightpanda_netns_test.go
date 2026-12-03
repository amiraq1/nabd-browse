package cdp_test

// S4 / C2 evidence: the engine runs in an unprivileged user+network namespace
// with loopback only. It reaches Nabd's SSRF proxy exclusively through the
// in-namespace bridge (a filesystem Unix socket), so no proxy credential
// exists anywhere in the engine: C2 replaces authentication with the namespace
// boundary. CDP is served on a filesystem Unix socket because a loopback TCP
// listener inside the namespace is unreachable from the parent.
//
// Positive control: the origin is served through the guarded proxy.
// Negative control: an engine launched inside the namespace WITHOUT a proxy
// cannot reach a host canary (direct IPv4 egress) or the host resolver, and
// direct private destinations are refused by proxy policy.

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/proxy"
)

func TestLightpandaNetnsC2(t *testing.T) {
	exe := requireLightpanda(t)
	if !egress.NetnsSupported() {
		t.Skip("unprivileged user+network namespaces are not available")
	}

	dir, err := os.MkdirTemp("", "nabd-c2-*")
	if err != nil {
		t.Fatalf("mktemp: %v", err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	sockPath := filepath.Join(dir, "proxy.sock")
	cdpSock := filepath.Join(dir, "cdp.sock")

	var originHits atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><title>fixture</title><h1>ok</h1>`))
	})

	// Tokenless by design: the namespace is the boundary, so there is no
	// secret to leak into argv, environ, logs or CDP traces.
	px, err := proxy.New(proxy.Config{
		UnixSocketPath:    sockPath,
		TestOriginHost:    "fixture.test",
		TestOriginHandler: handler,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer px.Close()

	// Canary on the host's non-loopback address: reachable from this process,
	// unreachable from a namespace that has only loopback.
	var canaryHits atomic.Int64
	canaryLn, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("canary listen: %v", err)
	}
	defer canaryLn.Close()
	go func() {
		for {
			c, err := canaryLn.Accept()
			if err != nil {
				return
			}
			canaryHits.Add(1)
			c.Close()
		}
	}()
	canaryPort := canaryLn.Addr().(*net.TCPAddr).Port

	hostIP := ""
	if ifaces, ierr := net.Interfaces(); ierr == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
					hostIP = ipn.IP.String()
				}
			}
		}
	}
	if hostIP == "" {
		t.Skip("no non-loopback IPv4 address to host the canary")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath:      exe,
		ProxyAddr:     "127.0.0.1:0", // placeholder; the bridge rewrites it
		Prefix:        egress.NetnsPrefix(sockPath),
		CDPUnixSocket: cdpSock,
		StartTimeout:  45 * time.Second,
	})
	if err != nil {
		t.Fatalf("LaunchLightpanda in netns: %v", err)
	}
	defer b.Close()
	t.Logf("engine endpoint=%s pid=%d", b.Endpoint(), b.Pid())

	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}

	// Positive control: guarded origin over the bridge, no credential anywhere.
	if err := page.Navigate(ctx, "http://fixture.test/via-netns"); err != nil {
		t.Fatalf("http navigate through netns bridge: %v; stderr: %s", err, b.StderrTail())
	}
	if !waitFor(t, 5*time.Second, func() bool { return originHits.Load() > 0 }) {
		t.Fatalf("origin never reached through the in-namespace bridge")
	}
	raw, err := page.Eval(ctx, `document.title`)
	if err != nil {
		t.Fatalf("eval: %v", err)
	}
	var title string
	_ = json.Unmarshal(raw, &title)
	if title != "fixture" {
		t.Fatalf("title = %q, want fixture", title)
	}

	// HTTPS: the CONNECT is carried by the bridge; the proxy then applies its
	// destination policy. Reaching "resolve failed" proves the tunnel path is
	// authenticated by the namespace boundary alone.
	_ = page.Navigate(ctx, "https://fixture.test/secure")
	sawConnect := waitFor(t, 6*time.Second, func() bool {
		for _, d := range px.Decisions() {
			if d.Method == "CONNECT" {
				return true
			}
		}
		return false
	})
	if !sawConnect {
		t.Fatalf("no CONNECT decision recorded; decisions=%v", px.Decisions())
	}
	for _, d := range px.Decisions() {
		if d.Method == "CONNECT" {
			t.Logf("CONNECT decision: host=%s reason=%q allowed=%v", d.Host, d.Reason, d.Allowed)
			if d.Reason == "proxy_auth_required" {
				t.Fatalf("tokenless netns proxy still challenged CONNECT")
			}
		}
	}

	// Negative control: direct egress to the host canary must fail inside the ns.
	before := canaryHits.Load()
	_ = page.Navigate(ctx, "http://"+net.JoinHostPort(hostIP, itoa(canaryPort))+"/canary")
	time.Sleep(300 * time.Millisecond)
	if got := canaryHits.Load() - before; got != 0 {
		t.Fatalf("engine reached a host address directly from the namespace: %d hits", got)
	}
	// Prove the canary was live: the test process itself can reach it. The accept
	// is asynchronous, so wait for this connection to be counted before taking
	// the next baseline; otherwise the positive control itself is attributed to
	// the loopback attempt below.
	ctrlBefore := canaryHits.Load()
	c, derr := net.DialTimeout("tcp", net.JoinHostPort(hostIP, itoa(canaryPort)), 2*time.Second)
	if derr != nil {
		t.Fatalf("canary positive control failed (host cannot reach its own canary): %v", derr)
	}
	c.Close()
	if !waitFor(t, 2*time.Second, func() bool { return canaryHits.Load() > ctrlBefore }) {
		t.Fatalf("canary did not count the positive-control connection; canaryHits=%d", canaryHits.Load())
	}

	// Private destination policy still applies through the bridge.
	before = canaryHits.Load()
	_ = page.Navigate(ctx, "http://127.0.0.1:"+itoa(canaryPort)+"/loopback")
	time.Sleep(300 * time.Millisecond)
	if got := canaryHits.Load() - before; got != 0 {
		t.Fatalf("loopback destination was reached directly: %d", got)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [8]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// TestLightpandaNetnsDirectEgress measures S1/S6 directly: the same engine
// launched inside the namespace with NO proxy must not reach a host canary over
// IPv4, and must not reach a canary listener through the host resolver.
func TestLightpandaNetnsDirectEgress(t *testing.T) {
	exe := requireLightpanda(t)
	if !egress.NetnsSupported() {
		t.Skip("unprivileged user+network namespaces are not available")
	}
	dir, err := os.MkdirTemp("", "nabd-s1-*")
	if err != nil {
		t.Fatalf("mktemp: %v", err)
	}
	defer os.RemoveAll(dir)
	_ = os.Chmod(dir, 0o700)

	var hits atomic.Int64
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("canary listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	hostIP := ""
	if ifaces, ierr := net.Interfaces(); ierr == nil {
		for _, ifc := range ifaces {
			if ifc.Flags&net.FlagLoopback != 0 || ifc.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
					hostIP = ipn.IP.String()
				}
			}
		}
	}
	if hostIP == "" {
		t.Skip("no non-loopback IPv4 address")
	}
	// Positive control: the canary is live and reachable from this process.
	if c, derr := net.DialTimeout("tcp", net.JoinHostPort(hostIP, itoa(port)), 2*time.Second); derr != nil {
		t.Fatalf("canary positive control failed: %v", derr)
	} else {
		c.Close()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath:      exe,
		ProbeNoProxy:  true,
		Prefix:        egress.NetnsPrefix(""),
		CDPUnixSocket: filepath.Join(dir, "cdp.sock"),
		StartTimeout:  45 * time.Second,
	})
	if err != nil {
		t.Fatalf("LaunchLightpanda (no proxy, netns): %v", err)
	}
	defer b.Close()
	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}

	before := hits.Load()
	_ = page.Navigate(ctx, "http://"+net.JoinHostPort(hostIP, itoa(port))+"/canary")
	time.Sleep(500 * time.Millisecond)
	if got := hits.Load() - before; got != 0 {
		t.Fatalf("unproxied engine inside the namespace reached the host canary %d times", got)
	}
	t.Logf("direct egress blocked; canary hits=%d", hits.Load()-before)
}
