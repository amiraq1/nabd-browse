package proxy

// WP-A hostile-407 relay: an origin that answers 407 with Proxy-Authenticate
// must not have that header relayed, otherwise an origin could pose as the
// proxy and lure a credential out of an engine. The proxy's own 407 still
// carries Proxy-Authenticate (that is a genuine proxy challenge).
//
// The upstream is a real local HTTP server reached through an injected Dialer
// (the resolver maps the synthetic name to a documentation IP that policy
// allows), so the normal relay path and its header sanitising are exercised.

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestProxyStripsOriginProxyAuthenticate(t *testing.T) {
	var upstreamClose func()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="hostile-origin"`)
		w.Header().Set("WWW-Authenticate", `Basic realm="origin-realm"`)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusProxyAuthRequired)
		_, _ = io.WriteString(w, "hostile origin body")
	}))
	upstreamClose = upstream.Close
	defer upstreamClose()
	upAddr := strings.TrimPrefix(upstream.URL, "http://")

	px, err := New(Config{
		Resolver: netipResolver{addr: netip.MustParseAddr("203.0.113.10")},
		Dialer: func(ctx context.Context, _ netip.Addr, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", upAddr)
		},
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer px.Close()

	proxyURL, err := url.Parse("http://" + px.Addr())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	req, _ := http.NewRequest(http.MethodGet, "http://hostile.test/relay407", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("through proxy: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status through proxy = %d, want 407 (the status itself is origin content)", resp.StatusCode)
	}
	if got := resp.Header.Get("Proxy-Authenticate"); got != "" {
		t.Fatalf("proxy relayed the origin's Proxy-Authenticate: %q", got)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != `Basic realm="origin-realm"` {
		t.Fatalf("origin WWW-Authenticate should survive as origin content, got %q", got)
	}
	if string(body) != "hostile origin body" {
		t.Fatalf("body = %q, want the origin body", body)
	}

	// Negative control: the header really was present at the origin, so the
	// absence above is the sanitiser and not a fixture that never set it.
	direct, err := http.Get(upstream.URL + "/relay407")
	if err != nil {
		t.Fatalf("direct: %v", err)
	}
	defer direct.Body.Close()
	if got := direct.Header.Get("Proxy-Authenticate"); got == "" {
		t.Fatal("upstream did not set Proxy-Authenticate: the strip assertion above proves nothing")
	}
}

// Positive control for the distinction: the proxy's own 407 does carry
// Proxy-Authenticate, so an engine can still answer a genuine challenge.
func TestProxyOwnChallengeCarriesHeader(t *testing.T) {
	px, err := New(Config{AuthToken: "expected-token"})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	defer px.Close()
	proxyURL, _ := url.Parse("http://" + px.Addr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	req, _ := http.NewRequest(http.MethodGet, "http://fixture.test/x", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want 407", resp.StatusCode)
	}
	if got := resp.Header.Get("Proxy-Authenticate"); !strings.Contains(got, "nabd-browse") {
		t.Fatalf("proxy challenge header = %q", got)
	}
	var saw bool
	for _, d := range px.Decisions() {
		if d.Reason == "proxy_auth_required" && !d.Allowed {
			saw = true
		}
	}
	if !saw {
		t.Fatal("proxy did not record the auth rejection decision")
	}
}

type netipResolver struct{ addr netip.Addr }

func (r netipResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{r.addr}, nil
}
