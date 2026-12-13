package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type stubResolver struct {
	mu     sync.Mutex
	calls  map[string]int
	answer func(host string, n int) ([]netip.Addr, error)
}

func (r *stubResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	if r.calls == nil {
		r.calls = map[string]int{}
	}
	r.calls[host]++
	n := r.calls[host]
	r.mu.Unlock()
	return r.answer(host, n)
}

func (r *stubResolver) total() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := 0
	for _, n := range r.calls {
		t += n
	}
	return t
}

type dialLog struct {
	mu    sync.Mutex
	dials []string
	// target: العنوان الفعلي الذي تتصل به الاختبارات بدل الـ IP المُتحقَّق منه
	target func() string
	err    error
}

func (d *dialLog) Dial(ctx context.Context, ip netip.Addr, port string) (net.Conn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, net.JoinHostPort(ip.String(), port))
	d.mu.Unlock()
	if d.err != nil {
		return nil, d.err
	}
	return net.Dial("tcp", d.target())
}

func (d *dialLog) list() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dials...)
}

// testPublicHost is the address stubbed resolvers return for "a public host".
// It must stay outside every blocked range in policy.go (TEST-NET-3 is now
// blocked, so a documentation address cannot be used here).
const testPublicHost = "8.8.8.8"

func ip(s string) []netip.Addr { return []netip.Addr{netip.MustParseAddr(s)} }

func newTestProxy(t *testing.T, res *stubResolver, dl *dialLog) *Proxy {
	t.Helper()
	p, err := New(Config{Resolver: res, Dialer: dl.Dial})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func client(p *Proxy) *http.Client {
	u, _ := url.Parse("http://" + p.Addr())
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}, Timeout: 10 * time.Second}
}

func get(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func upstream(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redir" {
			http.Redirect(w, r, "http://127.0.0.1:8080/secret", http.StatusFound)
			return
		}
		fmt.Fprint(w, "hello "+r.Header.Get("Proxy-Authorization")+r.Header.Get("Proxy-Connection"))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestAllowedPublicIsDialedByVerifiedIP(t *testing.T) {
	up := upstream(t)
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
	dl := &dialLog{target: func() string { return up.Listener.Addr().String() }}
	p := newTestProxy(t, res, dl)
	code, body := get(t, client(p), "http://site.test/hello")
	if code != 200 || body != "hello " {
		t.Fatalf("got %d %q (hop-by-hop proxy headers must be stripped)", code, body)
	}
	if got := dl.list(); len(got) != 1 || got[0] != testPublicHost+":80" {
		t.Fatalf("dials = %v", got)
	}
	if res.total() != 1 {
		t.Fatalf("resolver calls = %d, want 1", res.total())
	}
	ds := p.Decisions()
	if len(ds) != 1 || !ds[0].Allowed || ds[0].Dialed != testPublicHost+":80" {
		t.Fatalf("decisions = %+v", ds)
	}
}

func TestBlockedDestinationsNeverDial(t *testing.T) {
	if loopbackAllowedForTests {
		t.Skip("nbrowse_testloopback build")
	}
	answers := map[string][]netip.Addr{
		"loop.test":   ip("127.0.0.1"),
		"loop6.test":  ip("::1"),
		"priv.test":   ip("10.0.0.5"),
		"meta.test":   ip("169.254.169.254"),
		"nat64.test":  ip("64:ff9b::7f00:1"),
		"nat64l.test": ip("64:ff9b:1::808:808"),
		"mapped.test": ip("::ffff:127.0.0.1"),
		"ula.test":    ip("fc00::1"),
		"mixed.test":  {netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("127.0.0.1")},
		"mixed6.test": {netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("fd00::1")},
	}
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return answers[h], nil }}
	dl := &dialLog{target: func() string { return "127.0.0.1:1" }}
	p := newTestProxy(t, res, dl)
	c := client(p)
	for h := range answers {
		if code, _ := get(t, c, "http://"+h+"/"); code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", h, code)
		}
	}
	if n := len(dl.list()); n != 0 {
		t.Fatalf("blocked destinations were dialed: %v", dl.list())
	}
}

func TestLiteralAndNumericHostsBlockedWithoutResolving(t *testing.T) {
	if loopbackAllowedForTests {
		t.Skip("nbrowse_testloopback build")
	}
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip("1.1.1.1"), nil }}
	dl := &dialLog{target: func() string { return "127.0.0.1:1" }}
	p := newTestProxy(t, res, dl)
	c := client(p)
	for _, h := range []string{
		"127.0.0.1", "[::1]", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.100.100.200",
		"[fd00:ec2::254]", "[::ffff:7f00:1]", "[64:ff9b::7f00:1]", "[64:ff9b:1::1]",
		"2130706433", "0177.0.0.1", "0x7f.1", "127.1", "metadata.google.internal", "metadata",
	} {
		if code, _ := get(t, c, "http://"+h+"/"); code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", h, code)
		}
	}
	if res.total() != 0 {
		t.Errorf("literal/numeric/metadata hosts must not reach the resolver, calls=%d", res.total())
	}
	if len(dl.list()) != 0 {
		t.Errorf("dialed: %v", dl.list())
	}
}

// DNS rebinding: الإجابة الأولى عامة، والثانية loopback. يجب الاتصال بالإجابة المُتحقَّق منها
// وحدها، وحل واحد لكل طلب، ورفض الطلب الذي تتغير إجابته إلى عنوان محجوب.
func TestDNSRebindingIsPinned(t *testing.T) {
	if loopbackAllowedForTests {
		t.Skip("nbrowse_testloopback build")
	}
	up := upstream(t)
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) {
		if n == 1 {
			return ip(testPublicHost), nil
		}
		return ip("127.0.0.1"), nil
	}}
	dl := &dialLog{target: func() string { return up.Listener.Addr().String() }}
	p := newTestProxy(t, res, dl)
	c := client(p)
	if code, _ := get(t, c, "http://rebind.test/"); code != 200 {
		t.Fatalf("first request status %d", code)
	}
	if code, _ := get(t, c, "http://rebind.test/"); code != http.StatusForbidden {
		t.Fatalf("second request status %d, want 403", code)
	}
	if got := dl.list(); len(got) != 1 || got[0] != testPublicHost+":80" {
		t.Fatalf("dials = %v, want only the verified public IP", got)
	}
	if res.total() != 2 {
		t.Fatalf("resolver calls = %d, want exactly one per request", res.total())
	}
}

func TestRedirectToLoopbackIsBlocked(t *testing.T) {
	if loopbackAllowedForTests {
		t.Skip("nbrowse_testloopback build")
	}
	up := upstream(t)
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
	dl := &dialLog{target: func() string { return up.Listener.Addr().String() }}
	p := newTestProxy(t, res, dl)
	// العميل يتبع إعادة التوجيه افتراضياً؛ الطلب الثاني إلى 127.0.0.1 يجب أن يُرفض.
	code, _ := get(t, client(p), "http://site.test/redir")
	if code != http.StatusForbidden {
		t.Fatalf("status after redirect = %d, want 403", code)
	}
	if len(dl.list()) != 1 {
		t.Fatalf("dials = %v, want exactly 1 (the first hop)", dl.list())
	}
}

func rawConnect(t *testing.T, p *Proxy, target string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	return c, br, strings.TrimSpace(line)
}

func TestConnectTunnelAllowedAndBlocked(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
	dl := &dialLog{target: func() string { return echo.Addr().String() }}
	p := newTestProxy(t, res, dl)

	c, br, status := rawConnect(t, p, "site.test:443")
	if !strings.Contains(status, "200") {
		t.Fatalf("status = %q", status)
	}
	br.ReadString('\n') // السطر الفارغ بعد الاستجابة
	fmt.Fprint(c, "ping")
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo through tunnel: %q %v", buf, err)
	}
	if got := dl.list(); len(got) != 1 || got[0] != testPublicHost+":443" {
		t.Fatalf("dials = %v", got)
	}

	if loopbackAllowedForTests {
		return
	}
	for _, target := range []string{"127.0.0.1:443", "[::1]:443", "10.0.0.1:443", "169.254.169.254:80", "[64:ff9b:1::1]:443", "2130706433:443"} {
		_, _, st := rawConnect(t, p, target)
		if !strings.Contains(st, "403") {
			t.Errorf("CONNECT %s: %q, want 403", target, st)
		}
	}
	if _, _, st := rawConnect(t, p, "site.test:0"); !strings.Contains(st, "403") {
		t.Errorf("invalid port: %q, want 403", st)
	}
	if len(dl.list()) != 1 {
		t.Fatalf("blocked CONNECT targets were dialed: %v", dl.list())
	}
}

func TestFailureModes(t *testing.T) {
	t.Run("resolver error is blocked", func(t *testing.T) {
		res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return nil, errors.New("nxdomain") }}
		dl := &dialLog{target: func() string { return "127.0.0.1:1" }}
		p := newTestProxy(t, res, dl)
		if code, _ := get(t, client(p), "http://nx.test/"); code != http.StatusForbidden {
			t.Fatalf("status %d", code)
		}
		if len(dl.list()) != 0 {
			t.Fatal("dialed after resolver error")
		}
	})
	t.Run("empty answer is blocked", func(t *testing.T) {
		res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return nil, nil }}
		dl := &dialLog{target: func() string { return "127.0.0.1:1" }}
		p := newTestProxy(t, res, dl)
		if code, _ := get(t, client(p), "http://empty.test/"); code != http.StatusForbidden {
			t.Fatalf("status %d", code)
		}
	})
	t.Run("dial failure is 502 not 403", func(t *testing.T) {
		res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
		dl := &dialLog{err: errors.New("refused")}
		p := newTestProxy(t, res, dl)
		if code, _ := get(t, client(p), "http://down.test/"); code != http.StatusBadGateway {
			t.Fatalf("status %d, want 502", code)
		}
		ds := p.Decisions()
		if len(ds) != 1 || !ds[0].Allowed || ds[0].Dialed != "" {
			t.Fatalf("decisions %+v", ds)
		}
	})
	t.Run("non-proxy request is 400", func(t *testing.T) {
		res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
		p := newTestProxy(t, res, &dialLog{target: func() string { return "127.0.0.1:1" }})
		resp, err := http.Get("http://" + p.Addr() + "/direct")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d", resp.StatusCode)
		}
	})
	t.Run("on-decision callback", func(t *testing.T) {
		var mu sync.Mutex
		var seen []Decision
		res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip("10.1.1.1"), nil }}
		p, err := New(Config{Resolver: res, Dialer: (&dialLog{}).Dial, OnDecision: func(d Decision) { mu.Lock(); seen = append(seen, d); mu.Unlock() }})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		get(t, client(p), "http://x.test/")
		mu.Lock()
		defer mu.Unlock()
		if len(seen) != 1 || seen[0].Allowed || seen[0].Reason == "" {
			t.Fatalf("seen %+v", seen)
		}
	})
	t.Run("decision log is bounded", func(t *testing.T) {
		res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip("10.1.1.1"), nil }}
		p, _ := New(Config{Resolver: res, Dialer: (&dialLog{}).Dial, MaxDecisions: 3})
		defer p.Close()
		c := client(p)
		for i := 0; i < 8; i++ {
			get(t, c, fmt.Sprintf("http://h%d.test/", i))
		}
		if n := len(p.Decisions()); n != 3 {
			t.Fatalf("retained %d, want 3", n)
		}
	})
}

func TestCloseClosesTunnelsAndListener(t *testing.T) {
	echo, _ := net.Listen("tcp", "127.0.0.1:0")
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
	dl := &dialLog{target: func() string { return echo.Addr().String() }}
	p, _ := New(Config{Resolver: res, Dialer: dl.Dial})
	c, br, st := rawConnect(t, p, "site.test:443")
	if !strings.Contains(st, "200") {
		t.Fatal(st)
	}
	br.ReadString('\n')
	p.Close()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("tunnel should be closed after Close")
	}
	if _, err := net.DialTimeout("tcp", p.Addr(), time.Second); err == nil {
		t.Fatal("listener should be closed")
	}
}

func TestProxyAuth(t *testing.T) {
	up := upstream(t)
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
	dl := &dialLog{target: func() string { return up.Listener.Addr().String() }}
	const token = "s3cr3t-session-token"
	p, err := New(Config{Resolver: res, Dialer: dl.Dial, AuthToken: token})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })

	// 1. HTTP without auth -> 407 + Proxy-Authenticate; never dials upstream.
	code, _ := get(t, client(p), "http://site.test/hello")
	if code != http.StatusProxyAuthRequired {
		t.Fatalf("HTTP without auth status = %d, want 407", code)
	}

	// 2. HTTP with wrong auth -> 407.
	badProxyURL, _ := url.Parse("http://nabd:wrong@" + p.Addr())
	badClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(badProxyURL), DisableKeepAlives: true}, Timeout: 5 * time.Second}
	if code, _ = get(t, badClient, "http://site.test/hello"); code != http.StatusProxyAuthRequired {
		t.Fatalf("HTTP with wrong auth status = %d, want 407", code)
	}

	// 3. CONNECT without auth and with wrong auth -> 407.
	_, _, st := rawConnect(t, p, "site.test:443")
	if !strings.Contains(st, "407") {
		t.Fatalf("CONNECT without auth status = %q, want 407", st)
	}
	if len(dl.list()) != 0 {
		t.Fatalf("unauthenticated requests must not dial upstream: %v", dl.list())
	}

	// 4. HTTP with valid Basic auth -> 200, and Proxy-Authorization stripped upstream.
	goodProxyURL, _ := url.Parse("http://nabd:" + token + "@" + p.Addr())
	goodClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(goodProxyURL), DisableKeepAlives: true}, Timeout: 5 * time.Second}
	code, body := get(t, goodClient, "http://site.test/hello")
	if code != http.StatusOK || body != "hello " {
		t.Fatalf("HTTP with valid auth = %d %q, want 200 %q", code, body, "hello ")
	}

	// 5. CONNECT with valid Basic auth -> 200.
	c, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	creds := base64.StdEncoding.EncodeToString([]byte("nabd:" + token))
	fmt.Fprintf(c, "CONNECT site.test:443 HTTP/1.1\r\nHost: site.test:443\r\nProxy-Authorization: Basic %s\r\n\r\n", creds)
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("CONNECT with valid auth = %q %v", line, err)
	}
}

func TestConcurrentPostDecisionsAccurate(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.Method)
	}))
	defer up.Close()
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
	dl := &dialLog{target: func() string { return up.Listener.Addr().String() }}

	var mu sync.Mutex
	var recorded []Decision
	p, err := New(Config{
		Resolver: res,
		Dialer:   dl.Dial,
		OnDecision: func(d Decision) {
			mu.Lock()
			recorded = append(recorded, d)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	const n = 12
	var wg sync.WaitGroup
	c := client(p)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := c.Post("http://site.test/submit", "text/plain", strings.NewReader("x=1"))
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		}()
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(recorded) != n {
		t.Fatalf("OnDecision calls = %d, want %d", len(recorded), n)
	}
	for i, d := range recorded {
		if d.Method != http.MethodPost {
			t.Errorf("decision[%d].Method = %q, want POST", i, d.Method)
		}
		if d.Dialed != testPublicHost+":80" {
			t.Errorf("decision[%d].Dialed = %q, want %s:80", i, d.Dialed, testPublicHost)
		}
	}
}

func TestHopByHopStrippedFromResponse(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				bufio.NewReader(c).ReadString('\n')
				fmt.Fprint(c, "HTTP/1.1 200 OK\r\n"+
					"Content-Length: 2\r\n"+
					"Connection: Keep-Alive, X-Custom-Hop\r\n"+
					"Keep-Alive: timeout=5\r\n"+
					"Upgrade: h2c\r\n"+
					"Proxy-Authenticate: Basic realm=\"evil\"\r\n"+
					"Trailer: X-After\r\n"+
					"X-Custom-Hop: secret-hop\r\n"+
					"X-End-To-End: preserved\r\n"+
					"\r\nok")
			}(c)
		}
	}()
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
	dl := &dialLog{target: func() string { return ln.Addr().String() }}
	p := newTestProxy(t, res, dl)

	resp, err := client(p).Get("http://site.test/headers")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	for _, stripped := range []string{"Keep-Alive", "Upgrade", "Proxy-Authenticate", "Trailer", "X-Custom-Hop"} {
		if v := resp.Header.Get(stripped); v != "" {
			t.Errorf("hop-by-hop response header %s leaked: %q", stripped, v)
		}
	}
	if got := resp.Header.Get("X-End-To-End"); got != "preserved" {
		t.Errorf("X-End-To-End = %q, want preserved", got)
	}
}

// maxUnixSocketPath is the usable length of an AF_UNIX path (sun_path is 108
// bytes on Linux and Windows, including the terminating NUL).
const maxUnixSocketPath = 107

// shortSocketPath returns a socket path inside a fresh 0700 directory with
// deliberately short names. t.TempDir embeds the test name, which pushes the
// path past sun_path when TEMP is long (common on Windows CI runners), and the
// failure then looks like a proxy bug ("bind: invalid argument").
func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "nb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sockDir := filepath.Join(dir, "s")
	if err := os.Mkdir(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(sockDir, "p.sock")
	if len(sockPath) > maxUnixSocketPath {
		t.Skipf("socket path is %d bytes, over the %d-byte sun_path limit; TEMP (%q) is too long for AF_UNIX",
			len(sockPath), maxUnixSocketPath, os.TempDir())
	}
	return sockPath
}

func TestProxyUnixSocket_BasicAndCleanup(t *testing.T) {
	sockPath := shortSocketPath(t)

	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) { return ip(testPublicHost), nil }}
	dl := &dialLog{target: func() string { return "127.0.0.1:0" }}

	p, err := New(Config{
		Resolver:       res,
		Dialer:         dl.Dial,
		AuthToken:      "test-auth-123",
		UnixSocketPath: sockPath,
	})
	if err != nil {
		t.Fatalf("New with UnixSocketPath failed: %v", err)
	}
	if p.SocketPath() != sockPath {
		t.Errorf("SocketPath() = %q, want %q", p.SocketPath(), sockPath)
	}
	if p.Addr() != sockPath {
		t.Errorf("Addr() = %q, want %q", p.Addr(), sockPath)
	}

	// Verify socket file was created
	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("os.Lstat(sockPath): %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode()&os.ModeSocket == 0 {
		t.Errorf("sockPath mode = %v, expected ModeSocket", fi.Mode())
	}

	// HTTP client communicating over Unix socket
	c := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sockPath)
			},
		},
	}

	// Request without auth token: must be rejected with 407
	reqNoAuth, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	respNoAuth, err := c.Do(reqNoAuth)
	if err != nil {
		t.Fatalf("request over unix socket failed: %v", err)
	}
	respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("unauth status = %d, want 407", respNoAuth.StatusCode)
	}

	// Close proxy and ensure socket file is removed
	if err := p.Close(); err != nil {
		t.Fatalf("p.Close(): %v", err)
	}
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Errorf("sockPath still exists after Close()")
	}
}

func TestProxyUnixSocket_ParentDirValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits not applicable on Windows")
	}
	dir := t.TempDir()
	badPermDir := filepath.Join(dir, "badperm")
	if err := os.Mkdir(badPermDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(badPermDir, "proxy.sock")

	_, err := New(Config{UnixSocketPath: sockPath})
	if err == nil {
		t.Fatal("expected error for 0755 parent dir permissions, got nil")
	}
	if !strings.Contains(err.Error(), "0700") {
		t.Errorf("unexpected error message: %v", err)
	}
}

func TestProxy_TestOriginHandler(t *testing.T) {
	res := &stubResolver{answer: func(h string, n int) ([]netip.Addr, error) {
		if h == "blocked.private" || h == "e2e.test" {
			return ip("10.0.0.1"), nil
		}
		return ip(testPublicHost), nil
	}}
	dl := &dialLog{target: func() string { return "127.0.0.1:0" }}

	originCalled := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originCalled = true
		w.Header().Set("X-Test-Page", "ok")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "test page content")
	})

	p, err := New(Config{
		Resolver:          res,
		Dialer:            dl.Dial,
		AuthToken:         "tok-secret",
		TestOriginHost:    "e2e.test",
		TestOriginHandler: handler,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	u, _ := url.Parse("http://" + p.Addr())
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}

	// 1. Without auth -> 407
	req1, _ := http.NewRequest(http.MethodGet, "http://e2e.test/hello", nil)
	resp1, err := c.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("unauth status = %d, want 407", resp1.StatusCode)
	}

	// 2. With auth -> served by handler
	req2, _ := http.NewRequest(http.MethodGet, "http://e2e.test/hello", nil)
	req2.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("user:tok-secret")))
	resp2, err := c.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp2.StatusCode)
	}
	if string(body) != "test page content" {
		t.Errorf("body = %q, want 'test page content'", string(body))
	}
	if !originCalled {
		t.Error("TestOriginHandler was not called")
	}

	// 3. Private destination -> blocked with 403 Forbidden even with TestOriginHandler configured
	req3, _ := http.NewRequest(http.MethodGet, "http://blocked.private/secret", nil)
	req3.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("user:tok-secret")))
	resp3, err := c.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Errorf("blocked destination status = %d, want 403", resp3.StatusCode)
	}

	// 4. CONNECT targeting TestOriginHost MUST go through handleConnect SSRF check (403),
	// never short-circuit to TestOriginHandler (F-12).
	originCalled = false
	conn, _, status := func() (net.Conn, *bufio.Reader, string) {
		cDial, dErr := net.Dial("tcp", p.Addr())
		if dErr != nil {
			t.Fatal(dErr)
		}
		t.Cleanup(func() { cDial.Close() })
		_ = cDial.SetDeadline(time.Now().Add(5 * time.Second))
		auth := base64.StdEncoding.EncodeToString([]byte("user:tok-secret"))
		fmt.Fprintf(cDial, "CONNECT e2e.test:443 HTTP/1.1\r\nHost: e2e.test:443\r\nProxy-Authorization: Basic %s\r\n\r\n", auth)
		br := bufio.NewReader(cDial)
		stLine, rErr := br.ReadString('\n')
		if rErr != nil {
			t.Fatal(rErr)
		}
		return cDial, br, strings.TrimSpace(stLine)
	}()
	_ = conn
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT to TestOriginHost returned %q, want 403 Forbidden", status)
	}
	if originCalled {
		t.Fatal("CONNECT to TestOriginHost bypassed handleConnect into TestOriginHandler")
	}
}
