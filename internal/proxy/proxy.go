package proxy

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrBlocked is returned (wrapped) whenever policy rejects a destination.
var ErrBlocked = errors.New("blocked by nabd-browse proxy policy")

// Resolver resolves a host name to IP addresses. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer connects to an already verified IP. It must not resolve names.
type Dialer func(ctx context.Context, ip netip.Addr, port string) (net.Conn, error)

// Decision records one policy decision. Seq is monotonic per proxy instance so
// a caller can correlate a navigation with the decisions it caused.
type Decision struct {
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`
	Method  string    `json:"method"`
	Host    string    `json:"host"`
	Port    string    `json:"port,omitempty"`
	IPs     []string  `json:"ips,omitempty"`
	Allowed bool      `json:"allowed"`
	Reason  string    `json:"reason,omitempty"`
	Dialed  string    `json:"dialed,omitempty"`
}

// Config configures a Proxy. Zero values select production defaults.
type Config struct {
	Resolver       Resolver
	Dialer         Dialer
	OnDecision     func(Decision)
	ResolveTimeout time.Duration // default 5s
	DialTimeout    time.Duration // default 10s
	MaxDecisions   int           // retained decisions, default 10000
	// AuthToken, when non-empty, requires HTTP Basic Proxy-Authorization whose
	// password matches AuthToken (constant-time) on every HTTP and CONNECT
	// request. Optional only until CDP Fetch.authRequired wiring lands;
	// production sessions must set a per-session random token.
	AuthToken string

	// UnixSocketPath, when non-empty, makes the proxy listen on a Unix domain
	// socket at the specified path instead of 127.0.0.1:0.
	// On POSIX, parent directory must have 0700 permissions and the socket is
	// chmod 0600. Symlinks are rejected.
	UnixSocketPath string

	// TestOriginHost, when set alongside TestOriginHandler, configures an isolated
	// scoped handler for requests targeting this synthetic hostname (e.g. "e2e.test").
	// Proxy-Authorization is still strictly required. All other destinations and
	// all private addresses remain guarded by the SSRF policy without exception.
	TestOriginHost    string
	TestOriginHandler http.Handler
}

// Proxy is a local HTTP/CONNECT proxy that enforces the SSRF policy.
type Proxy struct {
	cfg      Config
	ln       net.Listener
	sockPath string
	srv      *http.Server
	tr       *http.Transport

	mu        sync.Mutex
	decisions []Decision
	conns     map[net.Conn]struct{}
	closed    bool
	seq       uint64
}

type methodCtxKey struct{}

func withMethod(ctx context.Context, method string) context.Context {
	return context.WithValue(ctx, methodCtxKey{}, method)
}

func methodFrom(ctx context.Context) string {
	if m, ok := ctx.Value(methodCtxKey{}).(string); ok && m != "" {
		return m
	}
	return http.MethodGet
}

// New starts a proxy listening on 127.0.0.1 with a random port.
func New(cfg Config) (*Proxy, error) {
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	if cfg.ResolveTimeout == 0 {
		cfg.ResolveTimeout = 5 * time.Second
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.MaxDecisions == 0 {
		cfg.MaxDecisions = 10000
	}
	if cfg.Dialer == nil {
		d := net.Dialer{}
		cfg.Dialer = func(ctx context.Context, ip netip.Addr, port string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		}
	}
	var ln net.Listener
	var sockPath string
	if cfg.UnixSocketPath != "" {
		clean := filepath.Clean(cfg.UnixSocketPath)
		if !filepath.IsAbs(clean) {
			return nil, errors.New("proxy: unix socket path must be absolute")
		}
		parent := filepath.Dir(clean)
		fi, err := os.Lstat(parent)
		if err != nil {
			return nil, fmt.Errorf("proxy: parent directory: %w", err)
		}
		if !fi.IsDir() {
			return nil, errors.New("proxy: parent path is not a directory")
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("proxy: parent directory must not be a symlink")
		}
		if err := checkPathOwner(fi, "parent directory"); err != nil {
			return nil, err
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			return nil, fmt.Errorf("proxy: parent directory permissions %04o; must be 0700", fi.Mode().Perm())
		}
		sfi, err := os.Lstat(clean)
		if err == nil {
			if sfi.Mode()&os.ModeSymlink != 0 {
				return nil, errors.New("proxy: socket path is a symlink")
			}
			if err := checkPathOwner(sfi, "existing socket"); err != nil {
				return nil, err
			}
			if sfi.Mode()&os.ModeSocket != 0 {
				_ = os.Remove(clean)
			} else {
				return nil, errors.New("proxy: socket path exists and is not a socket")
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		uLn, err := net.Listen("unix", clean)
		if err != nil {
			return nil, fmt.Errorf("proxy: listen unix: %w", err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(clean, 0o600); err != nil {
				_ = uLn.Close()
				_ = os.Remove(clean)
				return nil, fmt.Errorf("proxy: chmod unix socket: %w", err)
			}
		}
		ln = uLn
		sockPath = clean
	} else {
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		ln = tcpLn
	}
	p := &Proxy{cfg: cfg, ln: ln, sockPath: sockPath, conns: map[net.Conn]struct{}{}}
	p.tr = &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return p.connect(ctx, methodFrom(ctx), host, port)
		},
		DisableKeepAlives:  true,
		DisableCompression: true,
		Proxy:              nil,
	}
	p.srv = &http.Server{Handler: http.HandlerFunc(p.handle), ReadHeaderTimeout: 10 * time.Second}
	go p.srv.Serve(ln)
	return p, nil
}

// Addr returns the address of the listener (host:port or unix socket path).
func (p *Proxy) Addr() string { return p.ln.Addr().String() }

// SocketPath returns the unix socket path if listening on a unix domain socket.
func (p *Proxy) SocketPath() string { return p.sockPath }

// Close stops the proxy and closes open tunnels. If listening on a unix domain
// socket, the socket file is removed.
func (p *Proxy) Close() error {
	p.mu.Lock()
	p.closed = true
	for c := range p.conns {
		c.Close()
	}
	p.mu.Unlock()
	err := p.srv.Close()
	p.tr.CloseIdleConnections()
	if p.sockPath != "" {
		_ = os.Remove(p.sockPath)
	}
	return err
}

// DecisionSeq returns the monotonic sequence number of the last decision.
func (p *Proxy) DecisionSeq() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seq
}

// DecisionsSince returns the retained decisions with Seq > afterSeq.
func (p *Proxy) DecisionsSince(afterSeq uint64) []Decision {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]Decision, 0, 8)
	for _, d := range p.decisions {
		if d.Seq > afterSeq {
			out = append(out, d)
		}
	}
	return out
}

// Decisions returns a copy of the retained decisions.
func (p *Proxy) Decisions() []Decision {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Decision(nil), p.decisions...)
}

func (p *Proxy) record(d Decision) int {
	d.Time = time.Now()
	p.mu.Lock()
	p.seq++
	d.Seq = p.seq
	if len(p.decisions) >= p.cfg.MaxDecisions {
		p.decisions = p.decisions[1:]
	}
	p.decisions = append(p.decisions, d)
	n := len(p.decisions) - 1
	p.mu.Unlock()
	if p.cfg.OnDecision != nil {
		p.cfg.OnDecision(d)
	}
	return n
}

func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

// verify resolves host exactly once and checks every address. Any blocked
// address rejects the whole request and records the decision immediately.
// Literal IPs are not resolved. On success, the caller records the decision
// once dialing completes (or fails) so Dialed is populated accurately.
func (p *Proxy) verify(ctx context.Context, method, host, port string) ([]netip.Addr, Decision, error) {
	d := Decision{Method: method, Host: host, Port: port}
	reject := func(reason string) ([]netip.Addr, Decision, error) {
		d.Reason = reason
		p.record(d)
		return nil, d, fmt.Errorf("%w: %s", ErrBlocked, reason)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return reject("invalid port")
	}
	h := strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if h == "" {
		return reject("empty host")
	}
	if metaHosts[h] {
		return reject("metadata host")
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(h); err == nil {
		addrs = []netip.Addr{a}
	} else if HostEndsInNumber(h) {
		return reject("non-canonical numeric host")
	} else {
		rctx, cancel := context.WithTimeout(ctx, p.cfg.ResolveTimeout)
		defer cancel()
		got, err := p.cfg.Resolver.LookupNetIP(rctx, "ip", h)
		if err != nil {
			return reject("resolve failed: " + err.Error())
		}
		if len(got) == 0 {
			return reject("resolve returned no addresses")
		}
		addrs = got
	}
	for _, a := range addrs {
		d.IPs = append(d.IPs, a.String())
	}
	for _, a := range addrs {
		if bl, why := Classify(a); bl {
			return reject(a.String() + " -> " + why)
		}
	}
	d.Allowed = true
	return addrs, d, nil
}

// connect verifies and then dials the verified IP itself (DNS pinning).
func (p *Proxy) connect(ctx context.Context, method, host, port string) (net.Conn, error) {
	addrs, d, err := p.verify(ctx, method, host, port)
	if err != nil {
		return nil, err
	}
	var last error
	for _, a := range addrs {
		dctx, cancel := context.WithTimeout(ctx, p.cfg.DialTimeout)
		c, err := p.cfg.Dialer(dctx, a.Unmap(), port)
		cancel()
		if err == nil {
			d.Dialed = net.JoinHostPort(a.Unmap().String(), port)
			p.record(d)
			return c, nil
		}
		last = err
	}
	p.record(d)
	return nil, fmt.Errorf("dial failed: %w", last)
}

// reqHost returns the requested destination host without any credential or
// port noise, for decision records only.
func reqHost(r *http.Request) string {
	if r.URL != nil {
		if h := r.URL.Hostname(); h != "" {
			return h
		}
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return host
}

// VerdictHeader marks a proxy-originated response so a rendered error page can
// never be mistaken for destination content. It is advisory metadata: the CDP
// navigation path still correlates internal proxy decisions, because engines
// may hide response headers from the renderer.
const VerdictHeader = "X-Nabd-Verdict"

func deny(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrBlocked) {
		w.Header().Set(VerdictHeader, "blocked")
		http.Error(w, "blocked by nabd-browse proxy (nabd-verdict: blocked)", http.StatusForbidden)
		return
	}
	w.Header().Set(VerdictHeader, "upstream_unavailable")
	http.Error(w, "upstream connection failed (nabd-verdict: upstream_unavailable)", http.StatusBadGateway)
}

var hopByHop = []string{
	"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func stripHopByHop(h http.Header) {
	for _, conn := range h.Values("Connection") {
		for _, tok := range strings.Split(conn, ",") {
			if name := strings.TrimSpace(tok); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHop {
		h.Del(name)
	}
}

func (p *Proxy) authorized(r *http.Request) bool {
	if p.cfg.AuthToken == "" {
		return true
	}
	hdr := r.Header.Get("Proxy-Authorization")
	if len(hdr) <= len("Basic ") || !strings.EqualFold(hdr[:len("Basic ")], "Basic ") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(hdr[len("Basic "):]))
	if err != nil {
		return false
	}
	_, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(pass), []byte(p.cfg.AuthToken)) == 1
}

func (p *Proxy) handle(w http.ResponseWriter, r *http.Request) {
	if !p.authorized(r) {
		// Record the rejection daemon-side. Engines do not reliably surface a
		// proxy 407 as a navigation failure (Lightpanda 1.0.6 renders an error
		// page and reports success), so this decision is what lets the agent
		// turn such a navigation into an explicit failure instead of a false
		// success. Host is the requested destination; no credential is logged.
		p.record(Decision{
			Method:  r.Method,
			Host:    reqHost(r),
			Allowed: false,
			Reason:  "proxy_auth_required",
		})
		w.Header().Set("Proxy-Authenticate", `Basic realm="nabd-browse"`)
		http.Error(w, "proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	// Scoped test origin handler: serves fixture pages for a synthetic host (e.g. "e2e.test")
	// without weakening the SSRF policy for any real destination or private IP.
	if p.cfg.TestOriginHandler != nil && p.cfg.TestOriginHost != "" {
		reqHost := r.URL.Hostname()
		if reqHost == "" {
			reqHost = r.Host
			if h, _, err := net.SplitHostPort(reqHost); err == nil {
				reqHost = h
			}
		}
		if strings.EqualFold(reqHost, p.cfg.TestOriginHost) {
			p.record(Decision{
				Method:  r.Method,
				Host:    reqHost,
				Port:    r.URL.Port(),
				Allowed: true,
				Reason:  "test origin handler",
			})
			stripHopByHop(r.Header)
			p.cfg.TestOriginHandler.ServeHTTP(w, r)
			return
		}
	}
	if !r.URL.IsAbs() || r.URL.Scheme != "http" {
		http.Error(w, "absolute http URL required", http.StatusBadRequest)
		return
	}
	out := r.Clone(withMethod(r.Context(), r.Method))
	out.RequestURI = ""
	stripHopByHop(out.Header)
	resp, err := p.tr.RoundTrip(out)
	if err != nil {
		deny(w, err)
		return
	}
	defer resp.Body.Close()
	stripHopByHop(resp.Header)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "bad CONNECT target", http.StatusBadRequest)
		return
	}
	up, err := p.connect(r.Context(), "CONNECT", host, port)
	if err != nil {
		deny(w, err)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		up.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	c, rw, err := hj.Hijack()
	if err != nil {
		up.Close()
		return
	}
	if !p.track(c) {
		c.Close()
		up.Close()
		return
	}
	if !p.track(up) {
		p.untrack(c)
		c.Close()
		up.Close()
		return
	}
	cleanup := func() {
		c.Close()
		up.Close()
		p.untrack(c)
		p.untrack(up)
	}
	if _, err := c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		cleanup()
		return
	}
	if n := rw.Reader.Buffered(); n > 0 {
		buf := make([]byte, n)
		if _, err := io.ReadFull(rw.Reader, buf); err != nil {
			cleanup()
			return
		}
		if _, err := up.Write(buf); err != nil {
			cleanup()
			return
		}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			dst.Close()
			return
		}
		if tc, ok := dst.(interface{ CloseWrite() error }); ok {
			tc.CloseWrite()
		} else {
			dst.Close()
		}
	}
	go pipe(up, c)
	go pipe(c, up)
	go func() {
		wg.Wait()
		cleanup()
	}()
}
