package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed pages/test.html
var embeddedPages embed.FS

// testServer serves the embedded Arabic/RTL test page and API endpoints on 127.0.0.1:0.
type testServer struct {
	ln   net.Listener
	srv  *http.Server
	addr string

	allowedHits atomic.Int64
	blockedHits atomic.Int64
	wsUpgrades  atomic.Int64
}

func startTestServer() (*testServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ts := &testServer{
		ln:   ln,
		addr: ln.Addr().String(),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/test.html", func(w http.ResponseWriter, r *http.Request) {
		data, err := embeddedPages.ReadFile("pages/test.html")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("/api/allowed", func(w http.ResponseWriter, r *http.Request) {
		ts.allowedHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	mux.HandleFunc("/api/blocked", func(w http.ResponseWriter, r *http.Request) {
		ts.blockedHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"should_not_reach":true}`)
	})
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "pong")
	})
	mux.HandleFunc("/ws-probe", func(w http.ResponseWriter, r *http.Request) {
		ts.wsUpgrades.Add(1)
		// Simple 400 after recording upgrade attempt is enough to trigger Network.webSocketCreated,
		// or perform minimal upgrade if needed.
		http.Error(w, "ws-probe-recorded", http.StatusBadRequest)
	})
	ts.srv = &http.Server{Handler: mux}
	go func() {
		_ = ts.srv.Serve(ln)
	}()
	return ts, nil
}

func (ts *testServer) BaseURL() string {
	return "http://" + ts.addr
}

func (ts *testServer) SyntheticURL(path string) string {
	_, port, _ := net.SplitHostPort(ts.addr)
	return "http://spike.test:" + port + path
}

func (ts *testServer) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = ts.srv.Shutdown(ctx)
	_ = ts.ln.Close()
}

// canaryListener counts any direct TCP connection attempt that bypassed the proxy.
type canaryListener struct {
	ln         net.Listener
	addr       string
	directHits atomic.Int64
}

func startCanaryListener() (*canaryListener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	cl := &canaryListener{ln: ln, addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			cl.directHits.Add(1)
			// Return a minimal HTTP response in case a browser reads after connect.
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ncanary")
			_ = c.Close()
		}
	}()
	return cl, nil
}

func (c *canaryListener) Close() { _ = c.ln.Close() }

// spikeProxy is a minimal authenticating HTTP/CONNECT proxy for testing whether
// Lightpanda honors proxy flags, responds to 407 via Fetch.authRequired, and
// avoids leaking directly to canary endpoints when blocked by the proxy.
type spikeProxy struct {
	ln       net.Listener
	srv      *http.Server
	addr     string
	user     string
	token    string
	testAddr string
	canary   string

	mu            sync.Mutex
	totalHits     atomic.Int64
	challenges407 atomic.Int64
	authedHits    atomic.Int64
	blockedCanary atomic.Int64
	targetsSeen   []string
	requireAuth   atomic.Bool
}

func startSpikeProxy(user, token, testServerAddr, canaryAddr string, requireAuth bool) (*spikeProxy, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &spikeProxy{
		ln:       ln,
		addr:     ln.Addr().String(),
		user:     user,
		token:    token,
		testAddr: testServerAddr,
		canary:   canaryAddr,
	}
	p.requireAuth.Store(requireAuth)
	p.srv = &http.Server{Handler: http.HandlerFunc(p.serveHTTP)}
	go func() {
		_ = p.srv.Serve(ln)
	}()
	return p, nil
}

func (p *spikeProxy) recordTarget(t string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.targetsSeen) < 64 {
		p.targetsSeen = append(p.targetsSeen, t)
	}
}

func (p *spikeProxy) TargetsSeen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, len(p.targetsSeen))
	copy(out, p.targetsSeen)
	return out
}

func (p *spikeProxy) checkProxyAuth(r *http.Request) bool {
	if !p.requireAuth.Load() {
		return true
	}
	raw := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if !strings.HasPrefix(strings.ToLower(raw), "basic ") {
		return false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw[6:]))
	if err != nil {
		return false
	}
	want := p.user + ":" + p.token
	return subtle.ConstantTimeCompare(dec, []byte(want)) == 1
}

func (p *spikeProxy) resolveTarget(hostPort string) (dialAddr string, isCanary bool) {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		host = hostPort
		port = "80"
	}
	hl := strings.ToLower(strings.Trim(host, "[]"))
	if hl == "canary.test" || net.JoinHostPort(hl, port) == p.canary {
		return "", true
	}
	if hl == "spike.test" {
		return p.testAddr, false
	}
	if hl == "127.0.0.1" || hl == "localhost" {
		if net.JoinHostPort("127.0.0.1", port) == p.testAddr {
			return p.testAddr, false
		}
		if net.JoinHostPort("127.0.0.1", port) == p.canary {
			return "", true
		}
	}
	return "", true // block any unexpected external destination in spike
}

func (p *spikeProxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	p.totalHits.Add(1)
	targetHost := r.Host
	if r.Method == http.MethodConnect {
		targetHost = r.RequestURI
	} else if r.URL != nil && r.URL.Host != "" {
		targetHost = r.URL.Host
	}
	p.recordTarget(r.Method + " " + targetHost)

	if !p.checkProxyAuth(r) {
		p.challenges407.Add(1)
		w.Header().Set("Proxy-Authenticate", `Basic realm="nabd-spike"`)
		http.Error(w, "Proxy Authentication Required", http.StatusProxyAuthRequired)
		return
	}
	p.authedHits.Add(1)

	dialAddr, isCanary := p.resolveTarget(targetHost)
	if isCanary || dialAddr == "" {
		p.blockedCanary.Add(1)
		http.Error(w, "Blocked by spike proxy policy", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodConnect {
		p.handleConnect(w, dialAddr)
		return
	}

	outURL := *r.URL
	outURL.Scheme = "http"
	outURL.Host = dialAddr
	req, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Proxy-Authorization") || strings.EqualFold(k, "Proxy-Connection") {
			continue
		}
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (p *spikeProxy) handleConnect(w http.ResponseWriter, dialAddr string) {
	up, err := net.DialTimeout("tcp", dialAddr, 5*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() {
		defer up.Close()
		defer clientConn.Close()
		_, _ = io.Copy(up, clientConn)
	}()
	go func() {
		defer up.Close()
		defer clientConn.Close()
		_, _ = io.Copy(clientConn, up)
	}()
}

func (p *spikeProxy) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = p.srv.Shutdown(ctx)
	_ = p.ln.Close()
}

func unusedTCPPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	ta, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, errors.New("unexpected addr type")
	}
	return ta.Port, nil
}

func closedTCPAddr() (string, error) {
	p, err := unusedTCPPort()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("127.0.0.1:%d", p), nil
}
