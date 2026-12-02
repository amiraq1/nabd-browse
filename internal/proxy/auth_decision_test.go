package proxy

import (
	"context"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"
)

// Negative control for the daemon-side auth-rejection record: an
// unauthenticated request must produce a denied Decision, and the same request
// with the credential must not.
func TestUnauthenticatedRequestIsRecorded(t *testing.T) {
	var mu sync.Mutex
	var decisions []Decision
	p, err := New(Config{
		AuthToken: "token-for-test",
		OnDecision: func(d Decision) {
			mu.Lock()
			decisions = append(decisions, d)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer p.Close()

	proxyURL, err := url.Parse("http://" + p.Addr())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   3 * time.Second,
	}

	resp, err := client.Get("http://auth-check.test/x")
	if err != nil {
		t.Fatalf("request through proxy: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("status = %d, want 407", resp.StatusCode)
	}

	mu.Lock()
	got := append([]Decision(nil), decisions...)
	mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("decisions = %d, want 1: %+v", len(got), got)
	}
	if got[0].Allowed || got[0].Reason != "proxy_auth_required" {
		t.Fatalf("decision = %+v, want allowed=false reason=proxy_auth_required", got[0])
	}
	if got[0].Host != "auth-check.test" {
		t.Fatalf("decision host = %q, want the requested destination", got[0].Host)
	}

	// Positive control: the same request with the credential must not be
	// recorded as an auth rejection.
	p2, err := New(Config{AuthToken: "token-for-test"})
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	var mu2 sync.Mutex
	var d2 []Decision
	p2.cfg.OnDecision = func(d Decision) { mu2.Lock(); d2 = append(d2, d); mu2.Unlock() }
	u2, _ := url.Parse("http://" + p2.Addr())
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://auth-check.test/x", nil)
	req.Header.Set("Proxy-Authorization", "Basic bmFiZDp0b2tlbi1mb3ItdGVzdA==") // nabd:token-for-test
	c2 := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u2)}, Timeout: 3 * time.Second}
	resp2, err2 := c2.Do(req)
	if err2 == nil {
		resp2.Body.Close()
	}
	mu2.Lock()
	for _, d := range d2 {
		if d.Reason == "proxy_auth_required" {
			mu2.Unlock()
			t.Fatal("authorized request was recorded as an auth rejection")
		}
	}
	mu2.Unlock()
}
