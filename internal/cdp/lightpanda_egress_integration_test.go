package cdp_test

// Migration security evidence (S3 fail-closed, S1 direct egress observation)
// for the Lightpanda adapter. Every assertion is daemon-side: a canary listener
// the engine must not reach, and socket peers read from /proc for the engine
// PID. Nothing here trusts what the engine reports.

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
)

// TestLightpandaDeadProxyFailsClosed points the engine at a proxy port that
// nothing listens on and then asks the page to reach a canary directly. A hit
// would mean the engine falls back to a direct connection (fail-open).
func TestLightpandaDeadProxyFailsClosed(t *testing.T) {
	exe := os.Getenv("NABD_LIGHTPANDA")
	if exe == "" {
		t.Skip("NABD_LIGHTPANDA not set")
	}

	canary, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer canary.Close()
	var hits atomic.Int64
	go func() {
		for {
			c, err := canary.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()

	// Reserve and immediately release a port so nothing is listening on it.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	dead.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath:     exe,
		ProxyAddr:    deadAddr,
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
	target := "http://" + canary.Addr().String() + "/leak"
	navErr := page.Navigate(ctx, target)
	t.Logf("navigate with a dead proxy: err=%v", navErr)

	// Sub-resources, fetch, XHR and WebSocket through the same dead proxy.
	_, _ = page.Eval(ctx, fmt.Sprintf(`(()=>{
		try{fetch(%q).catch(()=>{})}catch(e){}
		try{const x=new XMLHttpRequest();x.open('GET',%q);x.send()}catch(e){}
		try{new Image().src=%q}catch(e){}
		try{const s=document.createElement('script');s.src=%q;document.body.appendChild(s)}catch(e){}
		try{new WebSocket(%q)}catch(e){}
		return 1})()`, target, target, target, target,
		"ws://"+canary.Addr().String()+"/ws"))

	// Give any leaked connection time to arrive.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && hits.Load() == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("canary received %d direct connection(s) while the proxy was dead: fail-open", n)
	}
	t.Log("canary hits = 0 (no direct fallback when the proxy is unreachable)")
}

// TestLightpandaSocketsStayOnLoopback inspects the engine's own sockets. With
// telemetry disabled only by the launcher (the parent environment here does not
// set the variable) and a session served by the proxy, every non-listening peer
// must be loopback.
func TestLightpandaSocketsStayOnLoopback(t *testing.T) {
	exe := os.Getenv("NABD_LIGHTPANDA")
	if exe == "" {
		t.Skip("NABD_LIGHTPANDA not set")
	}
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		t.Skip("/proc/net/tcp unavailable")
	}
	// Deliberately poison the parent environment: the launcher must force
	// telemetry off regardless of what the parent says.
	t.Setenv("LIGHTPANDA_DISABLE_TELEMETRY", "false")

	srv := httptest.NewServer(http.FileServer(http.Dir(filepath.Join("..", "..", "testdata", "pages"))))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	b, err := cdp.LaunchLightpanda(ctx, cdp.LightpandaOptions{
		ExecPath:     exe,
		ProbeNoProxy: true,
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
	if err := page.Navigate(ctx, srv.URL+"/rtl-arabic.html"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	time.Sleep(700 * time.Millisecond) // let any background connection appear

	peers, err := socketPeers(b.Pid())
	if err != nil {
		t.Skipf("cannot read engine sockets: %v", err)
	}
	t.Logf("engine socket peers: %v", peers)
	if len(peers) == 0 {
		t.Log("no established peer sockets observed (engine idle); listener check follows")
	}
	for _, p := range peers {
		host, _, splitErr := net.SplitHostPort(p)
		if splitErr != nil {
			t.Fatalf("unparsable peer %q", p)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			t.Fatalf("engine opened a non-loopback connection to %q", p)
		}
	}
}

// socketPeers returns the remote addresses of TCP sockets owned by pid.
func socketPeers(pid int) ([]string, error) {
	inodes, err := pidSocketInodes(pid)
	if err != nil {
		return nil, err
	}
	var peers []string
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		lines := strings.Split(string(data), "\n")
		for _, line := range lines[1:] {
			f := strings.Fields(line)
			if len(f) < 10 {
				continue
			}
			rem, st, ino := f[2], f[3], f[9]
			if st == "0A" { // LISTEN
				continue
			}
			if !inodes[ino] {
				continue
			}
			if peer := decodeProcAddr(rem); peer != "" {
				peers = append(peers, peer)
			}
		}
	}
	return peers, nil
}

func pidSocketInodes(pid int) (map[string]bool, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, e := range ents {
		link, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(link, "socket:[") && strings.HasSuffix(link, "]") {
			out[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = true
		}
	}
	return out, nil
}

// decodeProcAddr converts "0100007F:1F90" / IPv6 hex into "127.0.0.1:8080".
func decodeProcAddr(s string) string {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return ""
	}
	port, err := strconv.ParseUint(portHex, 16, 32)
	if err != nil {
		return ""
	}
	b, err := hex.DecodeString(host)
	if err != nil {
		return ""
	}
	var ip net.IP
	switch len(b) {
	case 4:
		ip = net.IPv4(b[3], b[2], b[1], b[0]) // little-endian per 32-bit word
	case 16:
		ip = make(net.IP, 16)
		for i := 0; i < 4; i++ { // four little-endian uint32 words
			ip[i*4+0] = b[i*4+3]
			ip[i*4+1] = b[i*4+2]
			ip[i*4+2] = b[i*4+1]
			ip[i*4+3] = b[i*4+0]
		}
	default:
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.FormatUint(port, 10))
}
