//go:build linux

package session

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

func findLightpandaPIDByProfile(t *testing.T, lpBinary, marker string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Base(lpBinary)
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 1 {
			continue
		}
		rawCmd, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
		if err != nil || len(rawCmd) == 0 {
			continue
		}
		argv := strings.Split(string(rawCmd), "\x00")
		argv0Base := filepath.Base(argv[0])
		joined := strings.Join(argv, " ")
		if (argv0Base == base || strings.HasPrefix(argv0Base, "lightpanda")) && strings.Contains(joined, marker) {
			return pid
		}
	}
	t.Fatalf("could not locate live Lightpanda PID matching %q in /proc", marker)
	return 0
}

type procSocketPeer struct {
	proto      string
	localHex   string
	remoteHex  string
	remoteIP   net.IP
	stateHex   string
	isLoopback bool
	isAny      bool
}

func parseProcNetSockets(t *testing.T, pid int) []procSocketPeer {
	t.Helper()
	var peers []procSocketPeer
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", pid, proto))
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) < 4 {
				continue
			}
			localHex, remoteHex, st := fields[1], fields[2], fields[3]
			remHostHex, _, ok := strings.Cut(remoteHex, ":")
			locHostHex, _, ok2 := strings.Cut(localHex, ":")
			if !ok || !ok2 {
				continue
			}
			remIP := decodeProcHexIP(remHostHex)
			locIP := decodeProcHexIP(locHostHex)
			remAllZero := remIP == nil || remIP.IsUnspecified()
			locAny := locIP == nil || locIP.IsUnspecified()
			remLoop := remIP != nil && remIP.IsLoopback()
			locLoop := locIP != nil && locIP.IsLoopback()
			peers = append(peers, procSocketPeer{
				proto:      proto,
				localHex:   localHex,
				remoteHex:  remoteHex,
				remoteIP:   remIP,
				stateHex:   st,
				isLoopback: (remLoop || remAllZero) && (locLoop || locAny),
				isAny:      locAny && st == "0A", // TCP_LISTEN on 0.0.0.0 or ::
			})
		}
	}
	return peers
}

func decodeProcHexIP(h string) net.IP {
	raw, err := hex.DecodeString(h)
	if err != nil {
		return nil
	}
	if len(raw) == 4 {
		// /proc/net/tcp stores IPv4 in host/little-endian word order on x86_64.
		return net.IPv4(raw[3], raw[2], raw[1], raw[0])
	}
	if len(raw) == 16 {
		out := make(net.IP, 16)
		for word := 0; word < 4; word++ {
			off := word * 4
			out[off+0] = raw[off+3]
			out[off+1] = raw[off+2]
			out[off+2] = raw[off+1]
			out[off+3] = raw[off+0]
		}
		return out
	}
	return nil
}

func TestSecurityS3LightpandaMidSessionProxyKillAndProcTelemetry(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping live Lightpanda security S3 test in -short mode")
	}
	lpPath := os.Getenv("NABD_LIGHTPANDA")
	if lpPath == "" {
		t.Skip("skipping TestSecurityS3LightpandaMidSessionProxyKillAndProcTelemetry: set NABD_LIGHTPANDA")
	}
	if !egress.NetnsSupported() {
		t.Skip("skipping: unprivileged netns unavailable")
	}

	negDrop := os.Getenv("NABD_NEG_CTRL") == "S3_PROXY_KEEPALIVE"
	negTelemetry := os.Getenv("NABD_NEG_CTRL") == "S1_ENV_TELEMETRY"

	// Canary listener to detect any direct fallback when proxy dies or env is poisoned.
	canaryLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer canaryLn.Close()
	var canaryHits atomic.Int64
	go func() {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			canaryHits.Add(1)
			http.Error(w, "canary leak", http.StatusOK)
		})}
		_ = srv.Serve(canaryLn)
	}()
	canaryProxyURL := "http://" + canaryLn.Addr().String()

	// Poison all proxy env vars & set LIGHTPANDA_DISABLE_TELEMETRY=false in parent env.
	t.Setenv("LIGHTPANDA_DISABLE_TELEMETRY", "false")
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, canaryProxyURL)
	}
	t.Setenv("NO_PROXY", "*")
	t.Setenv("no_proxy", "*")

	shortProfDir, err := os.MkdirTemp("", "nb-s3-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortProfDir)
	_ = os.Chmod(shortProfDir, 0o700)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var page1Hits, page2Hits atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/page1" {
			page1Hits.Add(1)
		}
		if r.URL.Path == "/page2" {
			page2Hits.Add(1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<!doctype html><html><title>ok %s</title><body>ok %s</body></html>", r.URL.Path, r.URL.Path)
	})
	s, err := Open(ctx, Options{
		Engine:            "lightpanda",
		LightpandaPath:    lpPath,
		Mode:              safety.ModeInteractiveApproval,
		ProfileMode:       ProfileEphemeral,
		UserDataDir:       shortProfDir,
		TestOriginHost:    "e2e.test",
		TestOriginHandler: handler,
	})
	if err != nil {
		t.Fatalf("session.Open(lightpanda): %v", err)
	}
	defer s.Close()

	// Locate live child PID and verify cmdline, env, non-root UID, and idle sockets.
	sockMarker := filepath.Join(shortProfDir, "lp-cdp.sock")
	pid := findLightpandaPIDByProfile(t, lpPath, sockMarker)

	rawCmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		t.Fatalf("read /proc/%d/cmdline: %v", pid, err)
	}
	cmdJoined := strings.ReplaceAll(string(rawCmd), "\x00", " ")
	for _, forbidden := range []string{"@127.0.0.1", "Basic ", "Bearer "} {
		if strings.Contains(cmdJoined, forbidden) {
			t.Fatalf("credential fragment %q found in cmdline: %s", forbidden, cmdJoined)
		}
	}
	for _, reqFlag := range []string{"--disable-metrics", "--cdp-max-connections", "--unix-socket", "--http-proxy"} {
		if !strings.Contains(cmdJoined, reqFlag) {
			t.Fatalf("missing security flag %s in cmdline: %s", reqFlag, cmdJoined)
		}
	}

	rawEnv, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		t.Fatalf("read /proc/%d/environ: %v", pid, err)
	}
	envStr := string(bytes.ReplaceAll(rawEnv, []byte{0}, []byte{'\n'}))
	if negTelemetry {
		// Deliberate negative control check: demand telemetry=false which launcher blocks!
		if !strings.Contains(envStr, "LIGHTPANDA_DISABLE_TELEMETRY=false") {
			t.Fatalf("NEG-CTRL S1_ENV_TELEMETRY caught blocked override: expected false got:\n%s", envStr)
		}
	}
	if !strings.Contains(envStr, "LIGHTPANDA_DISABLE_TELEMETRY=true") {
		t.Fatalf("LIGHTPANDA_DISABLE_TELEMETRY=true missing in child env:\n%s", envStr)
	}
	for _, badVar := range []string{"HTTP_PROXY=", "http_proxy=", "HTTPS_PROXY=", "https_proxy=", "ALL_PROXY=", "all_proxy=", "NO_PROXY=", "no_proxy="} {
		if strings.Contains(envStr, badVar) {
			t.Fatalf("poisoned proxy env var %s survived into child env", badVar)
		}
	}

	statusBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(statusBytes), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == "0" && os.Getuid() != 0 {
				t.Fatalf("Lightpanda running as unexpected root UID 0: %s", line)
			}
		}
	}

	// Idle telemetry check via real CDP no-op round-trip + /proc/<pid>/net/{tcp,tcp6,udp,udp6}.
	_ = s.CDP().Call(ctx, s.InitialPage().SessionID(), "Runtime.evaluate", map[string]any{"expression": "1+1"}, nil)
	for phase, peers := range map[string][]procSocketPeer{
		"idle": parseProcNetSockets(t, pid),
	} {
		for _, p := range peers {
			if p.proto == "udp" || p.proto == "udp6" {
				t.Fatalf("%s: unexpected UDP socket in child netns: %+v", phase, p)
			}
			if p.isAny {
				t.Fatalf("%s: wildcard listener exposed in child netns: %+v", phase, p)
			}
			if !p.isLoopback {
				t.Fatalf("%s: non-loopback socket peer in child netns: %+v", phase, p)
			}
		}
	}

	// Page 1 must succeed through proxy despite poisoned env.
	if err := s.InitialPage().Navigate(ctx, "http://e2e.test/page1"); err != nil {
		t.Fatalf("initial Navigate(page1) failed under poisoned env: %v", err)
	}
	if canaryHits.Load() != 0 {
		t.Fatalf("poisoned HTTP_PROXY/ALL_PROXY caused %d direct canary hits", canaryHits.Load())
	}

	// Active socket scan after navigation.
	for _, p := range parseProcNetSockets(t, pid) {
		if p.proto == "udp" || p.proto == "udp6" || p.isAny || !p.isLoopback {
			t.Fatalf("active: unauthorized socket in child netns: %+v", p)
		}
	}

	// Mid-session proxy death MUST fail closed subsequent navigations with 0 canary fallback!
	if !negDrop {
		_ = s.proxy.Close()
	}
	navErr := s.InitialPage().Navigate(ctx, "http://e2e.test/page2")
	if navErr == nil {
		t.Fatalf("navigation succeeded AFTER proxy closed mid-session (expected fail-closed); page2Hits=%d", page2Hits.Load())
	}
	if page1Hits.Load() != 1 || page2Hits.Load() != 0 {
		t.Fatalf("unexpected origin hit counts: page1=%d page2=%d", page1Hits.Load(), page2Hits.Load())
	}
	if canaryHits.Load() != 0 {
		t.Fatalf("canary hit after proxy failure: %d", canaryHits.Load())
	}
}
