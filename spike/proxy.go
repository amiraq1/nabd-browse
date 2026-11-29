package main

// بروكسي SSRF تجريبي وفق design.md §8.5: يحل DNS، يتحقق من كل العناوين،
// ويتصل بالـ IP المُتحقَّق منه نفسه. للتجربة فقط.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

var blockedV4 = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4")
var blockedV6 = mustPrefixes("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8", "2002::/16", "2001::/32")
var nat64Wk = netip.MustParsePrefix("64:ff9b::/96")
var nat64Local = netip.MustParsePrefix("64:ff9b:1::/48")
var metaHosts = map[string]bool{"metadata.google.internal": true, "metadata": true}
var metaIPs = mustPrefixes("169.254.169.254/32", "fd00:ec2::254/128", "100.100.100.200/32")

func mustPrefixes(s ...string) []netip.Prefix {
	var o []netip.Prefix
	for _, x := range s {
		o = append(o, netip.MustParsePrefix(x))
	}
	return o
}

// classify يرجع (محجوب؟، السبب).
func classify(a netip.Addr) (bool, string) {
	a = a.Unmap() // IPv4-mapped
	for _, p := range metaIPs {
		if p.Contains(a) {
			return true, "metadata " + p.String()
		}
	}
	if a.Is6() {
		if nat64Wk.Contains(a) {
			b := a.As16()
			v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
			if bl, why := classify(v4); bl {
				return true, "NAT64 64:ff9b::/96 -> " + why
			}
			return false, ""
		}
		if nat64Local.Contains(a) {
			// انحراف عن design.md: البادئة المحلية 64:ff9b:1::/48 يختلف موضع الـ IPv4 فيها؛ نحجبها كلها.
			return true, "NAT64 local-use 64:ff9b:1::/48 (unprovable embedding)"
		}
		for _, p := range blockedV6 {
			if p.Contains(a) {
				return true, "v6 " + p.String()
			}
		}
		return false, ""
	}
	for _, p := range blockedV4 {
		if p.Contains(a) {
			return true, "v4 " + p.String()
		}
	}
	return false, ""
}

var numericish = regexp.MustCompile(`^[0-9a-fA-Fx.]+$`)

type Decision struct {
	T       string   `json:"t"`
	Method  string   `json:"method"`
	Host    string   `json:"host"`
	IPs     []string `json:"ips,omitempty"`
	Allowed bool     `json:"allowed"`
	Reason  string   `json:"reason,omitempty"`
	Dialed  string   `json:"dialed,omitempty"`
}

type Proxy struct {
	ln       net.Listener
	mu       sync.Mutex
	Log      []Decision
	Lookups  map[string]int                                               // عدد مرات الحل لكل مضيف
	Resolver func(ctx context.Context, host string) ([]netip.Addr, error) // قابل للاستبدال
	DialIP   func(ctx context.Context, ip netip.Addr, port string) (net.Conn, error)
}

func defaultResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func defaultDial(ctx context.Context, ip netip.Addr, port string) (net.Conn, error) {
	var d net.Dialer
	d.Timeout = 8 * time.Second
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
}

func NewProxy() (*Proxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &Proxy{ln: ln, Lookups: map[string]int{}, Resolver: defaultResolver, DialIP: defaultDial}
	srv := &http.Server{Handler: http.HandlerFunc(p.handle)}
	go srv.Serve(ln)
	return p, nil
}

func (p *Proxy) Addr() string { return p.ln.Addr().String() }
func (p *Proxy) Close()       { p.ln.Close() }

func (p *Proxy) record(d Decision) {
	d.T = time.Now().Format("15:04:05.000")
	p.mu.Lock()
	p.Log = append(p.Log, d)
	p.mu.Unlock()
}

func (p *Proxy) Snapshot() []Decision {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]Decision(nil), p.Log...)
}

var errBlocked = errors.New("blocked")

// verify يحل الاسم مرة واحدة ويتحقق من كل العناوين؛ أي عنوان محجوب يرفض الكل.
func (p *Proxy) verify(ctx context.Context, method, host string) ([]netip.Addr, error) {
	d := Decision{Method: method, Host: host}
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if metaHosts[h] {
		d.Reason = "metadata host"
		p.record(d)
		return nil, errBlocked
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		addrs = []netip.Addr{a}
	} else if numericish.MatchString(h) && h[0] >= '0' && h[0] <= '9' {
		d.Reason = "non-canonical numeric host"
		p.record(d)
		return nil, errBlocked
	} else {
		p.mu.Lock()
		p.Lookups[h]++
		p.mu.Unlock()
		var err error
		addrs, err = p.Resolver(ctx, h)
		if err != nil || len(addrs) == 0 {
			d.Reason = fmt.Sprintf("resolve failed: %v", err)
			p.record(d)
			return nil, errBlocked
		}
	}
	for _, a := range addrs {
		d.IPs = append(d.IPs, a.String())
	}
	for _, a := range addrs {
		if bl, why := classify(a); bl {
			d.Reason = a.String() + " -> " + why
			p.record(d)
			return nil, errBlocked
		}
	}
	d.Allowed = true
	p.record(d)
	return addrs, nil
}

// connect: يتحقق ثم يتصل بالـ IP المُتحقَّق منه نفسه (لا إعادة حل).
func (p *Proxy) connect(ctx context.Context, method, host, port string) (net.Conn, error) {
	addrs, err := p.verify(ctx, method, host)
	if err != nil {
		return nil, err
	}
	var last error
	for _, a := range addrs {
		c, err := p.DialIP(ctx, a, port)
		if err == nil {
			p.mu.Lock()
			if n := len(p.Log); n > 0 {
				p.Log[n-1].Dialed = net.JoinHostPort(a.String(), port)
			}
			p.mu.Unlock()
			return c, nil
		}
		last = err
	}
	return nil, last
}

func (p *Proxy) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		host, port, err := net.SplitHostPort(r.Host)
		if err != nil {
			http.Error(w, "bad host", 400)
			return
		}
		up, err := p.connect(r.Context(), "CONNECT", host, port)
		if err != nil {
			http.Error(w, "blocked by nabd-browse proxy", 403)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			up.Close()
			return
		}
		c, _, _ := hj.Hijack()
		c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		go func() { io.Copy(up, c); up.Close() }()
		go func() { io.Copy(c, up); c.Close() }()
		return
	}
	if !r.URL.IsAbs() {
		http.Error(w, "proxy only", 400)
		return
	}
	port := r.URL.Port()
	if port == "" {
		port = "80"
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return p.connect(ctx, r.Method, r.URL.Hostname(), port)
	}, DisableKeepAlives: true}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, "blocked by nabd-browse proxy", 403)
		return
	}
	defer resp.Body.Close()
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}
