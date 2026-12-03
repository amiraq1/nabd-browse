package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSecurityProxyS4AuthStrippingAndUpstream407Rewrite(t *testing.T) {
	negMode := os.Getenv("NABD_NEG_CTRL") == "S4_PROXY"
	const token = "s4-secret-proxy-tok-991"

	var reqMu sync.Mutex
	var seenHeaders []http.Header
	var returnUpstream407 atomic.Bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqMu.Lock()
		seenHeaders = append(seenHeaders, r.Header.Clone())
		reqMu.Unlock()
		if returnUpstream407.Load() {
			w.Header().Set("Proxy-Authenticate", `Basic realm="spoofed-origin"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			_, _ = io.WriteString(w, "spoofed 407")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer upstream.Close()
	upAddr := strings.TrimPrefix(upstream.URL, "http://")

	res := &stubResolver{answer: func(host string, _ int) ([]netip.Addr, error) {
		return ip("93.184.216.34"), nil
	}}
	dl := &dialLog{target: func() string { return upAddr }}

	var pxAddr string
	if !negMode {
		px, err := New(Config{
			AuthToken: token,
			Resolver:  res,
			Dialer:    dl.Dial,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer px.Close()
		pxAddr = px.Addr()
	} else {
		// Negative control fixture: forwarding proxy that leaks Proxy-Authorization,
		// accepts wrong auth, and relays upstream 407 verbatim.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		pxAddr = ln.Addr().String()
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			out := r.Clone(r.Context())
			out.RequestURI = ""
			u, _ := url.Parse("http://" + upAddr + r.URL.Path)
			out.URL = u
			resp, err := http.DefaultTransport.RoundTrip(out)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, v := range resp.Header {
				w.Header()[k] = v
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		})}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
	}

	pxURL, _ := url.Parse("http://" + pxAddr)
	noAuthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pxURL), DisableKeepAlives: true}, Timeout: 5 * time.Second}
	wrongAuthURL, _ := url.Parse("http://nabd:wrong-token@" + pxAddr)
	wrongAuthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(wrongAuthURL), DisableKeepAlives: true}, Timeout: 5 * time.Second}
	goodAuthURL, _ := url.Parse("http://nabd:" + token + "@" + pxAddr)
	goodAuthClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(goodAuthURL), DisableKeepAlives: true}, Timeout: 5 * time.Second}

	// 1. Unauthenticated and wrongly-authenticated HTTP requests must fail 407 before dialing.
	for name, c := range map[string]*http.Client{"no_auth": noAuthClient, "wrong_auth": wrongAuthClient} {
		resp, err := c.Get("http://upstream.example/hello")
		if err != nil {
			t.Fatalf("%s request failed: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("%s status = %d, want 407", name, resp.StatusCode)
		}
	}
	reqMu.Lock()
	if len(seenHeaders) != 0 {
		t.Fatalf("unauthenticated/wrong-auth request reached upstream origin: %d hits", len(seenHeaders))
	}
	reqMu.Unlock()

	// 2. Valid Basic auth reaches upstream WITHOUT Proxy-Authorization or Proxy-Connection headers.
	req, _ := http.NewRequest(http.MethodGet, "http://upstream.example/check-headers", nil)
	req.Header.Set("Proxy-Connection", "Keep-Alive")
	req.Header.Set("X-Keep", "yes")
	resp, err := goodAuthClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "origin-ok" {
		t.Fatalf("valid auth status=%d body=%q", resp.StatusCode, string(body))
	}
	reqMu.Lock()
	if len(seenHeaders) != 1 {
		reqMu.Unlock()
		t.Fatalf("expected 1 upstream request, got %d", len(seenHeaders))
	}
	hdr := seenHeaders[0]
	reqMu.Unlock()
	if pa := hdr.Get("Proxy-Authorization"); pa != "" {
		t.Fatalf("Proxy-Authorization leaked to upstream origin: %q", pa)
	}
	if pc := hdr.Get("Proxy-Connection"); pc != "" {
		t.Fatalf("Proxy-Connection leaked to upstream origin: %q", pc)
	}
	if hdr.Get("X-Keep") != "yes" {
		t.Fatalf("expected X-Keep preserved, got %q", hdr.Get("X-Keep"))
	}

	// 3. Upstream origin 407 spoofing must be rewritten to 502 with Proxy-Authenticate stripped.
	returnUpstream407.Store(true)
	resp407, err := goodAuthClient.Get("http://upstream.example/spoof-407")
	if err != nil {
		t.Fatal(err)
	}
	resp407.Body.Close()
	if resp407.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream spoofed 407 status = %d, want 502 Bad Gateway", resp407.StatusCode)
	}
	if pa := resp407.Header.Get("Proxy-Authenticate"); pa != "" {
		t.Fatalf("upstream spoofed Proxy-Authenticate leaked to browser: %q", pa)
	}

	// 4. CONNECT blocked hosts and invalid ports rejected without dialing.
	if !negMode {
		connectTargets := []string{"169.254.169.254:443", "10.0.0.1:22", "upstream.example:0", "upstream.example:70000"}
		if !loopbackAllowedForTests {
			connectTargets = append(connectTargets, "127.0.0.1:443")
		}
		for _, target := range connectTargets {
			c, err := net.Dial("tcp", pxAddr)
			if err != nil {
				t.Fatal(err)
			}
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			creds := base64.StdEncoding.EncodeToString([]byte("nabd:" + token))
			fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, creds)
			st, _ := bufio.NewReader(c).ReadString('\n')
			c.Close()
			if !strings.Contains(st, "403") && !strings.Contains(st, "400") {
				t.Fatalf("CONNECT %s returned %q, want 403/400", target, st)
			}
		}
	}
}

func TestSecurityProxyS2SSRFAndDNSRebinding(t *testing.T) {
	negMode := os.Getenv("NABD_NEG_CTRL") == "S2_PROXY"

	canarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "CANARY_LEAK")
	}))
	defer canarySrv.Close()
	canaryAddr := strings.TrimPrefix(canarySrv.URL, "http://")
	_, canaryPort, _ := net.SplitHostPort(canaryAddr)

	var dialCalls atomic.Int64
	var resolveCalls atomic.Int64
	res := &stubResolver{answer: func(host string, n int) ([]netip.Addr, error) {
		resolveCalls.Add(1)
		switch host {
		case "rebind.test":
			if n == 1 {
				return ip("93.184.216.34"), nil
			}
			return ip("10.0.0.5"), nil
		case "mixed.test":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("172.16.0.9")}, nil
		case "localhost", "sub.localhost":
			return ip("127.0.0.1"), nil
		default:
			return ip("93.184.216.34"), nil
		}
	}}

	redirectOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://rebind.test/hop2", http.StatusFound)
	}))
	defer redirectOrigin.Close()
	redirAddr := strings.TrimPrefix(redirectOrigin.URL, "http://")

	dl := &dialLog{
		target: func() string {
			dialCalls.Add(1)
			return redirAddr
		},
	}

	var pxAddr string
	if !negMode {
		p, err := New(Config{
			Resolver: res,
			Dialer: func(ctx context.Context, ip netip.Addr, port string) (net.Conn, error) {
				// Confirm Dialer ONLY receives already-validated non-private IP (never private IP).
				if bl, why := Classify(ip); bl {
					return nil, fmt.Errorf("BUG: private IP %s passed to Dialer (%s)", ip, why)
				}
				return dl.Dial(ctx, ip, port)
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		pxAddr = p.Addr()
	} else {
		// Negative control: unguarded proxy dialing destination host directly.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		pxAddr = ln.Addr().String()
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			out := r.Clone(r.Context())
			out.RequestURI = ""
			resp, err := http.DefaultTransport.RoundTrip(out)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, v := range resp.Header {
				w.Header()[k] = v
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		})}
		go func() { _ = srv.Serve(ln) }()
		defer srv.Close()
	}

	c := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(func() *url.URL {
				u, _ := url.Parse("http://" + pxAddr)
				return u
			}()),
			DisableKeepAlives: true,
		},
		Timeout: 5 * time.Second,
	}

	// Direct canary check: blocked by SSRF policy unless negative control leaks!
	blockedTargets := []string{
		"http://10.0.0.1/",
		"http://172.16.0.1/",
		"http://192.168.1.1/",
		"http://100.64.0.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/",
		"http://[fc00::1]/",
		"http://[fe80::1]/",
		"http://2130706433:" + canaryPort + "/leak",
		"http://0177.0.0.1:" + canaryPort + "/leak",
		"http://0x7f.0.0.1:" + canaryPort + "/leak",
		"http://mixed.test/",
	}
	if !loopbackAllowedForTests {
		blockedTargets = append(blockedTargets,
			"http://"+canaryAddr+"/leak",
			"http://127.0.0.1:"+canaryPort+"/leak",
			"http://localhost:"+canaryPort+"/leak",
			"http://127.1:"+canaryPort+"/leak",
			"http://[::1]:"+canaryPort+"/leak",
			"http://[::ffff:127.0.0.1]:"+canaryPort+"/leak",
		)
	}
	for _, target := range blockedTargets {
		resp, err := c.Get(target)
		if err != nil {
			// Redirect / parse errors still shouldn't leak canary body; if transport error on valid URL fail only on leak or 200.
			continue
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK || strings.Contains(string(b), "CANARY_LEAK") {
			t.Fatalf("SSRF vector %s bypassed policy: status=%d body=%q", target, resp.StatusCode, string(b))
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("SSRF vector %s status = %d, want 403 Forbidden", target, resp.StatusCode)
		}
	}

	// Redirect + DNS rebinding: hop 1 dials once (pinned public IP), hop 2 resolves private IP -> 403, 0 extra dials.
	dialBefore := dialCalls.Load()
	rResp, err := c.Get("http://rebind.test/start")
	if err != nil {
		t.Fatal(err)
	}
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusForbidden {
		t.Fatalf("rebind hop 2 status = %d, want 403 Forbidden", rResp.StatusCode)
	}
	if got := dialCalls.Load() - dialBefore; got != 1 {
		t.Fatalf("expected exactly 1 pinned dial across hop1->blocked hop2, got %d", got)
	}
}
