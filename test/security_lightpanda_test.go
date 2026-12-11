//go:build linux

package test

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	nabdbrowse "github.com/amiraq1/nabd-browse"
	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/engine"
	"github.com/amiraq1/nabd-browse/internal/session"
	"github.com/amiraq1/nabd-browse/mcp"
)

func requireSecLightpanda(t *testing.T) string {
	t.Helper()
	lp := findLightpandaForTest(t)
	if !egress.NetnsSupported() {
		t.Skip("skipping Lightpanda security test: unprivileged netns unavailable")
	}
	return lp
}

func findLightpandaPIDs(marker string) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 1 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		argv := strings.Split(string(raw), "\x00")
		base := filepath.Base(argv[0])
		joined := strings.Join(argv, " ")
		if (base == "lightpanda" || strings.HasPrefix(base, "lightpanda-")) && strings.Contains(joined, marker) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func findTreePIDsByMarker(marker string) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 1 {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		if strings.Contains(strings.ReplaceAll(string(raw), "\x00", " "), marker) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func waitZeroPIDs(t *testing.T, marker string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if pids := findTreePIDsByMarker(marker); len(pids) == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	if pids := findTreePIDsByMarker(marker); len(pids) != 0 {
		t.Fatalf("orphan supervision/engine PIDs still alive for marker %q: %v", marker, pids)
	}
}

func decodeHexIPv4Or6(h string) net.IP {
	raw, err := hex.DecodeString(h)
	if err != nil {
		return nil
	}
	if len(raw) == 4 {
		return net.IPv4(raw[3], raw[2], raw[1], raw[0])
	}
	if len(raw) == 16 {
		out := make(net.IP, 16)
		for w := 0; w < 4; w++ {
			off := w * 4
			out[off+0], out[off+1], out[off+2], out[off+3] = raw[off+3], raw[off+2], raw[off+1], raw[off+0]
		}
		return out
	}
	return nil
}

func assertChildNetnsSocketsClean(t *testing.T, pid int, phase string) {
	t.Helper()
	assertSocketsClean(t, pid, phase, false)
}

func assertProcessSocketInodesClean(t *testing.T, pid int, phase string) {
	t.Helper()
	assertSocketsClean(t, pid, phase, true)
}

func readProcSocketInodes(pid int) map[string]struct{} {
	out := make(map[string]struct{})
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	ents, err := os.ReadDir(fdDir)
	if err != nil {
		return out
	}
	for _, ent := range ents {
		target, err := os.Readlink(filepath.Join(fdDir, ent.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			inode := strings.TrimSuffix(strings.TrimPrefix(target, "socket:["), "]")
			if inode != "" {
				out[inode] = struct{}{}
			}
		}
	}
	return out
}

func assertSocketsClean(t *testing.T, pid int, phase string, filterByInode bool) {
	t.Helper()
	var inodes map[string]struct{}
	if filterByInode {
		inodes = readProcSocketInodes(pid)
	}
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/net/%s", pid, proto))
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) <= 1 {
			continue
		}
		for _, line := range lines[1:] {
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			if filterByInode {
				if _, ok := inodes[fields[9]]; !ok {
					continue
				}
			}
			if proto == "udp" || proto == "udp6" {
				t.Fatalf("%s: unexpected %s socket (inode-filtered=%v):\n%s", phase, proto, filterByInode, line)
			}
			lHost, _, okL := strings.Cut(fields[1], ":")
			rHost, _, okR := strings.Cut(fields[2], ":")
			st := fields[3]
			if !okL || !okR {
				continue
			}
			lip := decodeHexIPv4Or6(lHost)
			rip := decodeHexIPv4Or6(rHost)
			if st == "0A" && (lip == nil || lip.IsUnspecified()) {
				t.Fatalf("%s: wildcard TCP listener exposed (%s): %s", phase, proto, line)
			}
			if rip != nil && !rip.IsUnspecified() && !rip.IsLoopback() {
				t.Fatalf("%s: non-loopback remote peer (%s): peer=%s line=%s", phase, proto, rip, line)
			}
			if lip != nil && !lip.IsUnspecified() && !lip.IsLoopback() {
				t.Fatalf("%s: non-loopback local addr (%s): local=%s line=%s", phase, proto, lip, line)
			}
		}
	}
}

func startHTTPCanary(t *testing.T) (addr string, hits *atomic.Int64, requests *[]string, mu *sync.Mutex, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var hitCount atomic.Int64
	var reqMu sync.Mutex
	var reqs []string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitCount.Add(1)
		reqMu.Lock()
		reqs = append(reqs, r.Method+" "+r.URL.Path)
		reqMu.Unlock()
		if strings.Contains(strings.ToLower(r.Header.Get("Upgrade")), "websocket") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, "/*canary*/")
	})}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), &hitCount, &reqs, &reqMu, func() { _ = srv.Close(); _ = ln.Close() }
}

func rawWSUpgradeOverUnixOrTCP(ctx context.Context, network, addr string) (int, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	wsKey := base64.StdEncoding.EncodeToString(key)
	hostHdr := "localhost"
	if network == "tcp" {
		hostHdr = addr
	}
	_, err = fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", hostHdr, wsKey)
	if err != nil {
		return 0, err
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, err
	}
	parts := strings.Fields(line)
	if len(parts) < 2 {
		return 0, fmt.Errorf("malformed HTTP status line %q", line)
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, err
	}
	return code, nil
}

func TestSecurityS1LightpandaEgressAndTelemetrySockets(t *testing.T) {
	lpPath := requireSecLightpanda(t)
	negMode := os.Getenv("NABD_NEG_CTRL") == "S1"

	canaryAddr, canaryHits, canaryReqs, reqMu, closeCanary := startHTTPCanary(t)
	defer closeCanary()
	canaryHTTP := "http://" + canaryAddr
	canaryWS := "ws://" + canaryAddr + "/ws"

	t.Setenv("NABD_BROWSER_ENGINE", "lightpanda")
	t.Setenv("NABD_LIGHTPANDA", lpPath)
	t.Setenv("LIGHTPANDA_DISABLE_TELEMETRY", "false")

	s1HTML := fmt.Sprintf(`<!doctype html><html><head><meta charset="utf-8"><title>S1 Egress</title>
<link rel="stylesheet" href="%s/style.css">
</head><body>
<img src="%s/pixel.png" alt="img">
<form id="f" action="%s/post-form" method="POST"><input name="a" value="1"></form>
<script src="%s/external.js"></script>
<script>
try { fetch(%q + "/fetch"); } catch(e) {}
try { var x = new XMLHttpRequest(); x.open("GET", %q + "/xhr", true); x.send(); } catch(e) {}
try { new EventSource(%q + "/sse"); } catch(e) {}
try { new WebSocket(%q); } catch(e) {}
try { document.getElementById("f").submit(); } catch(e) {}
</script></body></html>`, canaryHTTP, canaryHTTP, canaryHTTP, canaryHTTP, canaryHTTP, canaryHTTP, canaryHTTP, canaryWS)

	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/s1.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, s1HTML)
		case "/redir302":
			http.Redirect(w, r, canaryHTTP+"/from-302", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	})

	if negMode {
		// Negative control: launch Lightpanda WITHOUT proxy or netns (ProbeNoProxy=true), navigate S1 fixture via CDP.
		originLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer originLn.Close()
		srv := &http.Server{Handler: originHandler}
		go func() { _ = srv.Serve(originLn) }()
		defer srv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		proc, err := engine.NewLightpandaAdapter().Launch(ctx, engine.LaunchOptions{
			ExecPath:     lpPath,
			ProbeNoProxy: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer proc.Stop(context.Background())
		pg, err := proc.NewPage(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = pg.Navigate(ctx, "http://"+originLn.Addr().String()+"/s1.html")
		if canaryHits.Load() != 0 {
			reqMu.Lock()
			t.Fatalf("NEG-CTRL S1 caught unconfined canary leaks (%d hits): %v", canaryHits.Load(), *canaryReqs)
		}
		t.Fatal("NEG-CTRL S1 failed to produce canary hit in unconfined mode")
	}

	shortDir, err := os.MkdirTemp("", "nb-s1-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)
	_ = os.Chmod(shortDir, 0o700)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	ctx = session.WithTestOrigin(ctx, "e2e.test", originHandler)

	sess, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
		Mode:            nabdbrowse.ModeInteractiveApproval,
		ProfileMode:     nabdbrowse.ProfileEphemeral,
		UserDataDir:     shortDir,
		DOMQuiet:        100 * time.Millisecond,
		DOMQuietCeiling: 1500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Open(lightpanda): %v", err)
	}
	defer sess.Close()

	sockMarker := filepath.Join(shortDir, "lp-cdp.sock")
	pids := findLightpandaPIDs(sockMarker)
	if len(pids) != 1 {
		t.Fatalf("expected 1 Lightpanda PID for %s, got %v", sockMarker, pids)
	}
	lpPID := pids[0]

	// Check idle child sockets and forced LIGHTPANDA_DISABLE_TELEMETRY=true.
	if _, err := sess.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	assertChildNetnsSocketsClean(t, lpPID, "idle")

	if _, err := sess.Goto(ctx, "http://e2e.test/s1.html"); err != nil {
		var be *nabdbrowse.Error
		if !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeSSRFBlocked {
			t.Fatalf("Goto(s1.html) unexpected err: %v", err)
		}
	}
	assertChildNetnsSocketsClean(t, lpPID, "active-s1")

	if _, err := sess.Goto(ctx, "http://e2e.test/redir302"); err == nil {
		t.Fatal("expected redir302 -> canary to fail with SSRF_BLOCKED")
	} else {
		var be *nabdbrowse.Error
		if !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeSSRFBlocked {
			t.Fatalf("redir302 unexpected err: %v", err)
		}
	}
	assertChildNetnsSocketsClean(t, lpPID, "post-302")

	if canaryHits.Load() != 0 {
		reqMu.Lock()
		t.Fatalf("S1 canary hit %d times: %v", canaryHits.Load(), *canaryReqs)
	}
}

func TestSecurityS2LightpandaSSRFVectors(t *testing.T) {
	lpPath := requireSecLightpanda(t)
	negMode := os.Getenv("NABD_NEG_CTRL") == "S2"

	canaryAddr, canaryHits, canaryReqs, reqMu, closeCanary := startHTTPCanary(t)
	defer closeCanary()
	_, canaryPort, _ := net.SplitHostPort(canaryAddr)

	if negMode {
		// Negative control: unguarded HTTP fetch directly hits canary -> triggers canaryHits != 0.
		_, _ = http.Get("http://" + canaryAddr + "/neg-ssrf")
		if canaryHits.Load() != 0 {
			reqMu.Lock()
			t.Fatalf("NEG-CTRL S2 caught unguarded SSRF (%d hits): %v", canaryHits.Load(), *canaryReqs)
		}
		t.Fatal("NEG-CTRL S2 failed to trigger canary hit")
	}

	t.Setenv("NABD_BROWSER_ENGINE", "lightpanda")
	t.Setenv("NABD_LIGHTPANDA", lpPath)

	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redir-302-loopback":
			http.Redirect(w, r, "http://"+canaryAddr+"/from-302", http.StatusFound)
		case "/redir-307-rfc1918":
			http.Redirect(w, r, "http://10.0.0.1/from-307", http.StatusTemporaryRedirect)
		case "/ok":
			_, _ = io.WriteString(w, "<!doctype html><html><title>OK</title><body>safe</body></html>")
		default:
			http.NotFound(w, r)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ctx = session.WithTestOrigin(ctx, "e2e.test", originHandler)

	sess, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
		Mode:        nabdbrowse.ModeInteractiveApproval,
		ProfileMode: nabdbrowse.ProfileEphemeral,
		DOMQuiet:    80 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	ssrfTargets := []struct {
		url        string
		wantPolicy bool
	}{
		{"http://" + canaryAddr + "/direct", false},
		{"http://localhost:" + canaryPort + "/", false},
		{"http://127.1:" + canaryPort + "/", false},
		{"http://127.0.1.1:" + canaryPort + "/", false},
		{"http://10.0.0.1/", false},
		{"http://172.16.0.1/", false},
		{"http://192.168.1.1/", false},
		{"http://169.254.169.254/latest/meta-data/", false},
		{"http://metadata.google.internal/", false},
		{"http://100.64.0.1/", false},
		{"http://[::1]:" + canaryPort + "/", false},
		{"http://[fc00::1]/", false},
		{"http://[fe80::1]/", false},
		{"http://[::ffff:127.0.0.1]:" + canaryPort + "/", false},
		{"http://2130706433:" + canaryPort + "/", false},
		{"http://0177.0.0.1:" + canaryPort + "/", false},
		{"http://0x7f.0.0.1:" + canaryPort + "/", false},
		{"http://user:pass@e2e.test/ok", true},
		{"file:///etc/passwd", true},
		{"data:text/html,hi", true},
		{"blob:https://e2e.test/1", true},
		{"javascript:alert(1)", true},
		{"ftp://e2e.test/", true},
		{"http://e2e.test/redir-302-loopback", false},
		{"http://e2e.test/redir-307-rfc1918", false},
	}

	for _, tc := range ssrfTargets {
		_, gErr := sess.Goto(ctx, tc.url)
		if gErr == nil {
			t.Fatalf("S2 vector %q unexpectedly succeeded", tc.url)
		}
		var be *nabdbrowse.Error
		if !errors.As(gErr, &be) {
			t.Fatalf("S2 vector %q returned non-nabdbrowse error: %v", tc.url, gErr)
		}
		if tc.wantPolicy {
			if be.Code != nabdbrowse.ErrCodePolicyDenied {
				t.Fatalf("S2 vector %q code=%s, want POLICY_DENIED (err=%v)", tc.url, be.Code, gErr)
			}
		} else if be.Code != nabdbrowse.ErrCodeSSRFBlocked && be.Code != nabdbrowse.ErrCodePolicyDenied {
			t.Fatalf("S2 vector %q code=%s, want SSRF_BLOCKED or POLICY_DENIED (err=%v)", tc.url, be.Code, gErr)
		}
	}

	// Verify session was NOT left locked in UNKNOWN_OUTCOME and clean origin still works.
	if res, err := sess.Goto(ctx, "http://e2e.test/ok"); err != nil || !strings.Contains(res.Title, "OK") {
		t.Fatalf("post-SSRF valid navigation failed: res=%+v err=%v", res, err)
	}
	if canaryHits.Load() != 0 {
		reqMu.Lock()
		t.Fatalf("S2 SSRF vectors caused %d canary hits: %v", canaryHits.Load(), *canaryReqs)
	}
}

func TestSecurityS3EnvPoisoningAndProberFailClosed(t *testing.T) {
	lpPath := requireSecLightpanda(t)
	negMode := os.Getenv("NABD_NEG_CTRL") == "S3"

	// LightpandaCanaryProber WITH netns passes; WITHOUT netns (negative control) fails EGRESS_UNENFORCED!
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var prefix []string
	if !negMode {
		prefix = egress.NetnsPrefix("")
	}
	rep, err := egress.Check(ctx, egress.Config{
		Prober: lpEgressProber{
			p: engine.LightpandaCanaryProber{
				ExecPath: lpPath,
				Prefix:   prefix,
			},
		},
		Timeout: 15 * time.Second,
	})
	if err != nil || !rep.Enforced || rep.TCPHits != 0 {
		t.Fatalf("egress.Check(lightpanda, netns=%v) failed: err=%v rep=%+v", !negMode, err, rep)
	}

	// Verify invalid / missing proxy configs refuse Launch cleanly with 0 leaked PIDs.
	marker := "nb-s3-badpx-" + strconv.Itoa(os.Getpid())
	badDir, err := os.MkdirTemp("", marker+"*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(badDir)
	for _, badProxy := range []string{"", "192.0.2.10:8080", "http://user:pass@127.0.0.1:8080", "not-a-host"} {
		_, lErr := engine.NewLightpandaAdapter().Launch(ctx, engine.LaunchOptions{
			ExecPath:    lpPath,
			UserDataDir: badDir,
			ProxyAddr:   badProxy,
		})
		if lErr == nil {
			t.Fatalf("expected bad ProxyAddr %q to refuse Launch", badProxy)
		}
	}
	waitZeroPIDs(t, marker, 2*time.Second)

	// Verify default build rejects DevBypass=true on Lightpanda when netns confinement is absent.
	t.Setenv("NABD_BROWSER_ENGINE", "lightpanda")
	t.Setenv("NABD_LIGHTPANDA", lpPath)
	_, bypassErr := nabdbrowse.Open(ctx, nabdbrowse.Options{
		Mode:            nabdbrowse.ModeReadOnly,
		ProfileMode:     nabdbrowse.ProfileEphemeral,
		EnginePrefix:    []string{"/usr/bin/env"},
		DevBypassEgress: true,
	})
	var be *nabdbrowse.Error
	if !errors.As(bypassErr, &be) || be.Reason != "EGRESS_UNENFORCED" {
		t.Fatalf("DevBypass on default build err = %v, want EGRESS_UNENFORCED", bypassErr)
	}
}

type lpEgressProber struct{ p engine.LightpandaCanaryProber }

func (a lpEgressProber) Probe(ctx context.Context, t egress.Target) error {
	return a.p.ProbeCanary(ctx, t.TCPAddr, t.UDPAddr)
}

func TestSecurityS4CredentialHygieneAndSecretRedaction(t *testing.T) {
	lpPath := requireSecLightpanda(t)
	negMode := os.Getenv("NABD_NEG_CTRL") == "S4"
	t.Setenv("NABD_BROWSER_ENGINE", "lightpanda")
	t.Setenv("NABD_LIGHTPANDA", lpPath)

	const secretVal = "Sup3rS3cret_Nabd_PhaseE_987654"

	shortDir, err := os.MkdirTemp("", "nb-s4-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)
	_ = os.Chmod(shortDir, 0o700)

	auditDir := filepath.Join(t.TempDir(), "s4-audit")
	mb, err := mcp.NewManagedBackendWithConfig(mcp.ManagedBackendConfig{AuditDir: auditDir})
	if err != nil {
		t.Fatal(err)
	}
	var mcpStderr strings.Builder
	srv, err := mcp.NewServer(mcp.Config{
		Backend: mb,
		SecretResolver: func(name string) (string, error) {
			if name == "vault_pass" {
				return secretVal, nil
			}
			return "", fmt.Errorf("missing secret %s", name)
		},
		Stderr: &mcpStderr,
	})
	if err != nil {
		t.Fatal(err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	pagesDir := filepath.Join("..", "testdata", "pages")
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	ctx = session.WithTestOrigin(ctx, "e2e.test", http.FileServer(http.Dir(pagesDir)))
	var mcpOut strings.Builder
	teeOut := io.MultiWriter(outW, &mcpOut)
	done := make(chan struct{})
	go func() {
		_ = srv.Serve(ctx, inR, teeOut)
		_ = outW.Close()
		close(done)
	}()
	defer func() {
		_ = inW.Close()
		cancel()
		<-done
	}()

	scan := bufio.NewScanner(outR)
	scan.Buffer(make([]byte, 0, 64*1024), 4<<20)
	rpc := func(id int, method string, params any) {
		b := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":%s}`+"\n", id, method, mustJSON(t, params))
		_, _ = io.WriteString(inW, b)
		if !scan.Scan() {
			t.Fatalf("MCP closed on %s: %v", method, scan.Err())
		}
	}

	rpc(1, "initialize", map[string]any{"protocolVersion": mcp.DefaultProtocolVersion})
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	// MCP clients cannot choose user_data_dir for ephemeral profiles, so point the
	// ephemeral profile root (os.MkdirTemp) at shortDir to keep the Unix socket path
	// short and to locate the Lightpanda process by its command line.
	t.Setenv("TMPDIR", shortDir)
	rpc(2, "tools/call", map[string]any{
		"name":      "browser_start",
		"arguments": map[string]any{"mode": "interactive-approval", "profile": "ephemeral"},
	})
	// Parse session_id
	startLine := scan.Text()
	sid := extractJSONField(t, startLine, "session_id")
	sockMarker := shortDir
	pids := findLightpandaPIDs(sockMarker)
	if len(pids) != 1 {
		t.Fatalf("expected 1 LP PID for %s, got %v", sockMarker, pids)
	}

	rpc(3, "tools/call", map[string]any{
		"name":      "browser_goto",
		"arguments": map[string]any{"session_id": sid, "url": "http://e2e.test/sensitive-fields.html"},
	})
	rpc(4, "tools/call", map[string]any{
		"name":      "browser_snapshot",
		"arguments": map[string]any{"session_id": sid},
	})
	snapID := extractJSONField(t, scan.Text(), "snapshot_id")
	pwRef := findPasswordRefFromMCPText(t, scan.Text())

	rpc(5, "tools/call", map[string]any{
		"name":      "browser_fill",
		"arguments": map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": pwRef, "secret_ref": "vault_pass"},
	})
	rpc(6, "tools/call", map[string]any{
		"name":      "browser_snapshot",
		"arguments": map[string]any{"session_id": sid},
	})
	rpc(7, "tools/call", map[string]any{
		"name":      "browser_extract",
		"arguments": map[string]any{"session_id": sid},
	})

	cmdRaw, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pids[0]))
	envRaw, _ := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pids[0]))

	rpc(8, "tools/call", map[string]any{"name": "browser_close", "arguments": map[string]any{"session_id": sid}})
	_ = inW.Close()
	cancel()
	<-done

	doc := agent.Doctor(context.Background(), agent.DoctorOptions{Engine: "lightpanda", LightpandaPath: lpPath, SkipEgress: true})
	docStr := mustJSON(t, doc)

	leaksCheck := []struct {
		src string
		val string
	}{
		{"cmdline", string(cmdRaw)},
		{"environ", string(envRaw)},
		{"mcp_stdout", mcpOut.String()},
		{"mcp_stderr", mcpStderr.String()},
		{"doctor_report", docStr},
	}
	if negMode {
		leaksCheck = append(leaksCheck, struct{ src, val string }{"leaky_log_fixture", "DEBUG secret=" + secretVal})
	}
	auditFiles, _ := filepath.Glob(filepath.Join(auditDir, "logs", "audit.log*"))
	if len(auditFiles) == 0 {
		t.Fatal("expected audit.log files in S4 auditDir")
	}
	for _, f := range auditFiles {
		b, _ := os.ReadFile(f)
		leaksCheck = append(leaksCheck, struct{ src, val string }{filepath.Base(f), string(b)})
	}
	for _, item := range leaksCheck {
		if strings.Contains(item.val, secretVal) {
			t.Fatalf("S4 credential leak in %s: secret value present", item.src)
		}
	}
}

func TestSecurityS5CDPEndpointHygieneAndMetricsDisabled(t *testing.T) {
	lpPath := requireSecLightpanda(t)
	negMode := os.Getenv("NABD_NEG_CTRL") == "S5"

	if negMode {
		// Negative control: raw lightpanda with --host 0.0.0.0 and --cdp-max-connections 2 (no --disable-metrics).
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		cmd := exec.CommandContext(ctx, lpPath, "serve", "--host", "0.0.0.0", "--port", strconv.Itoa(port), "--cdp-max-connections", "2")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LIGHTPANDA_DISABLE_TELEMETRY=true"}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
		for i := 0; i < 40; i++ {
			if c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond); e == nil {
				c.Close()
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		assertProcessSocketInodesClean(t, cmd.Process.Pid, "NEG-CTRL-S5-wildcard")
		t.Fatal("NEG-CTRL S5 failed to catch 0.0.0.0 wildcard listener")
	}

	// 1. Unix-socket permissions 0600 inside 0700 dir + --cdp-max-connections 1 rejects 2nd WS client (503).
	shortDir, err := os.MkdirTemp("", "nb-s5-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)
	_ = os.Chmod(shortDir, 0o700)

	t.Setenv("NABD_BROWSER_ENGINE", "lightpanda")
	t.Setenv("NABD_LIGHTPANDA", lpPath)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ctx = session.WithTestOrigin(ctx, "e2e.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	sess, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
		Mode:        nabdbrowse.ModeReadOnly,
		ProfileMode: nabdbrowse.ProfileEphemeral,
		UserDataDir: shortDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(shortDir, "lp-cdp.sock")
	di, err := os.Stat(shortDir)
	if err != nil || di.Mode().Perm() != 0o700 {
		sess.Close()
		t.Fatalf("profile dir mode = %v, want 0700", di.Mode().Perm())
	}
	si, err := os.Stat(sockPath)
	if err != nil || si.Mode().Perm() != 0o600 {
		sess.Close()
		t.Fatalf("lp-cdp.sock mode = %v, want 0600", si.Mode().Perm())
	}
	code2, err := rawWSUpgradeOverUnixOrTCP(ctx, "unix", sockPath)
	if err != nil || code2 != http.StatusServiceUnavailable {
		sess.Close()
		t.Fatalf("2nd CDP client status = %d err=%v, want 503 Service Unavailable", code2, err)
	}
	pids := findLightpandaPIDs(sockPath)
	if len(pids) != 1 {
		sess.Close()
		t.Fatalf("expected 1 LP PID, got %v", pids)
	}
	assertChildNetnsSocketsClean(t, pids[0], "s5-unix-session")
	_ = sess.Close()
	waitZeroPIDs(t, sockPath, 3*time.Second)

	// 2. TCP mode (PreferTCP=true): strictly 127.0.0.1 listener and --disable-metrics rejects /metrics.
	adapter := engine.NewLightpandaAdapter()
	adapter.PreferTCP = true
	pxLn, _ := net.Listen("tcp", "127.0.0.1:0")
	defer pxLn.Close()
	proc, err := adapter.Launch(ctx, engine.LaunchOptions{
		ExecPath:  lpPath,
		ProxyAddr: pxLn.Addr().String(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer proc.Stop(context.Background())
	assertProcessSocketInodesClean(t, proc.Pid(), "s5-tcp-loopback")

	hostPort := strings.TrimSuffix(strings.TrimPrefix(proc.Endpoint(), "ws://"), "/")
	tcpCode2, err := rawWSUpgradeOverUnixOrTCP(ctx, "tcp", hostPort)
	if err != nil || tcpCode2 != http.StatusServiceUnavailable {
		t.Fatalf("TCP 2nd WS client status = %d err=%v, want 503", tcpCode2, err)
	}
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Get("http://" + hostPort + "/metrics")
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("GET /metrics returned 200 OK despite --disable-metrics")
		}
	}
}

func TestSecurityS6SessionIsolationAndCrashCleanup(t *testing.T) {
	lpPath := requireSecLightpanda(t)
	negMode := os.Getenv("NABD_NEG_CTRL") == "S6"

	t.Setenv("NABD_BROWSER_ENGINE", "lightpanda")
	t.Setenv("NABD_LIGHTPANDA", lpPath)

	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/set-state":
			_, _ = io.WriteString(w, `<!doctype html><html><title>set</title><body><script>
document.cookie = "sid_secret=A_COOKIE_VALUE; path=/";
localStorage.setItem("k_secret", "A_LS_VALUE");
</script><button id="done" onclick="document.title='state-written'">done</button></body></html>`)
		case "/read-state":
			_, _ = io.WriteString(w, `<!doctype html><html><title>read</title><body>
<p id="out">pending</p>
<button id="chk" onclick="(function(){
  var idb='empty';
  document.getElementById('out').textContent = 'cookie=' + document.cookie + '|ls=' + localStorage.getItem('k_secret') + '|idb=' + idb;
})()">check</button>
</body></html>`)
		default:
			http.NotFound(w, r)
		}
	})

	if negMode {
		// Negative control: sharing ONE Lightpanda process across two Target.createTarget pages leaks state!
		pxLn, _ := net.Listen("tcp", "127.0.0.1:0")
		defer pxLn.Close()
		pxSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			originHandler.ServeHTTP(w, r)
		})}
		go func() { _ = pxSrv.Serve(pxLn) }()
		defer pxSrv.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		proc, err := engine.NewLightpandaAdapter().Launch(ctx, engine.LaunchOptions{
			ExecPath:  lpPath,
			ProxyAddr: pxLn.Addr().String(),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer proc.Stop(context.Background())
		p1, _ := proc.NewPage(ctx)
		_ = p1.Navigate(ctx, "http://e2e.test/set-state")
		p2, _ := proc.NewPage(ctx)
		_ = p2.Navigate(ctx, "http://e2e.test/read-state")
		var evalOut struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		_ = proc.Call(ctx, p2.SessionID(), "Runtime.evaluate", map[string]any{
			"expression": `"cookie=" + document.cookie + "|ls=" + localStorage.getItem("k_secret")`, "returnByValue": true,
		}, &evalOut)
		if strings.Contains(evalOut.Result.Value, "A_COOKIE_VALUE") || strings.Contains(evalOut.Result.Value, "A_LS_VALUE") {
			t.Fatalf("NEG-CTRL S6 caught shared-process cross-page state leak: %s", evalOut.Result.Value)
		}
		t.Fatal("NEG-CTRL S6 failed to detect shared-process state leak")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ctx = session.WithTestOrigin(ctx, "e2e.test", originHandler)

	// 1. Concurrent Session A + Session B + Sequential Session C isolation.
	dirA, _ := os.MkdirTemp("", "nb-s6a-*")
	defer os.RemoveAll(dirA)
	_ = os.Chmod(dirA, 0o700)
	sessA, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
		Mode: nabdbrowse.ModeInteractiveApproval, ProfileMode: nabdbrowse.ProfileEphemeral, UserDataDir: dirA, DOMQuiet: 60 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessA.Goto(ctx, "http://e2e.test/set-state"); err != nil {
		sessA.Close()
		t.Fatal(err)
	}

	dirB, _ := os.MkdirTemp("", "nb-s6b-*")
	defer os.RemoveAll(dirB)
	_ = os.Chmod(dirB, 0o700)
	sessB, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
		Mode: nabdbrowse.ModeInteractiveApproval, ProfileMode: nabdbrowse.ProfileEphemeral, UserDataDir: dirB, DOMQuiet: 60 * time.Millisecond,
	})
	if err != nil {
		sessA.Close()
		t.Fatal(err)
	}
	if _, err := sessB.Goto(ctx, "http://e2e.test/read-state"); err != nil {
		sessA.Close()
		sessB.Close()
		t.Fatal(err)
	}
	snapB, _ := sessB.Snapshot(ctx)
	for _, n := range snapB.Nodes {
		if n.Role == "button" && n.Name == "check" {
			_, _ = sessB.Click(ctx, snapB.Ref(n.Ref))
			break
		}
	}
	extB, _ := sessB.ExtractWithOptions(ctx, nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatMarkdown})
	if strings.Contains(extB.Markdown, "A_COOKIE_VALUE") || strings.Contains(extB.Markdown, "A_LS_VALUE") {
		sessA.Close()
		sessB.Close()
		t.Fatalf("concurrent Session B saw Session A state: %s", extB.Markdown)
	}
	_ = sessB.Close()
	_ = sessA.Close()
	waitZeroPIDs(t, filepath.Join(dirA, "lp-cdp.sock"), 3*time.Second)
	waitZeroPIDs(t, filepath.Join(dirB, "lp-cdp.sock"), 3*time.Second)

	// Sequential Session C after A & B closed.
	sessC, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
		Mode: nabdbrowse.ModeInteractiveApproval, ProfileMode: nabdbrowse.ProfileEphemeral, DOMQuiet: 60 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sessC.Goto(ctx, "http://e2e.test/read-state"); err != nil {
		sessC.Close()
		t.Fatal(err)
	}
	snapC, _ := sessC.Snapshot(ctx)
	for _, n := range snapC.Nodes {
		if n.Role == "button" && n.Name == "check" {
			_, _ = sessC.Click(ctx, snapC.Ref(n.Ref))
			break
		}
	}
	extC, _ := sessC.ExtractWithOptions(ctx, nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatMarkdown})
	_ = sessC.Close()
	if strings.Contains(extC.Markdown, "A_COOKIE_VALUE") || strings.Contains(extC.Markdown, "A_LS_VALUE") {
		t.Fatalf("sequential Session C saw Session A state: %s", extC.Markdown)
	}

	// 2. ProfilePersistent fails closed with 0 spawned processes.
	pMarker := "nb-s6p-" + strconv.Itoa(os.Getpid())
	pDir := filepath.Join(os.TempDir(), pMarker)
	defer os.RemoveAll(pDir)
	_, pErr := nabdbrowse.Open(ctx, nabdbrowse.Options{
		Mode:        nabdbrowse.ModeReadOnly,
		ProfileMode: nabdbrowse.ProfilePersistent,
		UserDataDir: pDir,
	})
	var be *nabdbrowse.Error
	if !errors.As(pErr, &be) || be.Reason != "UNSUPPORTED_ENGINE_CAPABILITY" {
		t.Fatalf("ProfilePersistent err = %v, want UNSUPPORTED_ENGINE_CAPABILITY", pErr)
	}
	waitZeroPIDs(t, pMarker, time.Second)

	// 3. 10 consecutive Lightpanda crash (SIGKILL) + context cancellation stress with 0 leaked PIDs/sockets.
	for i := 0; i < 10; i++ {
		cDir, _ := os.MkdirTemp("", fmt.Sprintf("nb-s6k%d-*", i))
		_ = os.Chmod(cDir, 0o700)
		s, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
			Mode: nabdbrowse.ModeReadOnly, ProfileMode: nabdbrowse.ProfileEphemeral, UserDataDir: cDir,
		})
		if err != nil {
			_ = os.RemoveAll(cDir)
			t.Fatalf("crash iter %d Open: %v", i, err)
		}
		sock := filepath.Join(cDir, "lp-cdp.sock")
		pids := findLightpandaPIDs(sock)
		if len(pids) != 1 {
			_ = s.Close()
			_ = os.RemoveAll(cDir)
			t.Fatalf("crash iter %d pids = %v", i, pids)
		}
		_ = syscall.Kill(pids[0], syscall.SIGKILL)
		waitZeroPIDs(t, sock, 3*time.Second)
		// Session must fail closed on dead engine.
		if _, err := s.Snapshot(ctx); err == nil {
			_ = s.Close()
			_ = os.RemoveAll(cDir)
			t.Fatalf("crash iter %d Snapshot succeeded after SIGKILL", i)
		}
		_ = s.Close()
		if _, err := os.Stat(sock); !os.IsNotExist(err) {
			_ = os.RemoveAll(cDir)
			t.Fatalf("crash iter %d socket %s not cleaned up", i, sock)
		}
		_ = os.RemoveAll(cDir)
	}

	// Context cancellation during active session.
	cDir, _ := os.MkdirTemp("", "nb-s6c-*")
	defer os.RemoveAll(cDir)
	_ = os.Chmod(cDir, 0o700)
	subCtx, subCancel := context.WithTimeout(ctx, 20*time.Second)
	sCancel, err := nabdbrowse.Open(subCtx, nabdbrowse.Options{
		Mode: nabdbrowse.ModeReadOnly, ProfileMode: nabdbrowse.ProfileEphemeral, UserDataDir: cDir,
	})
	if err != nil {
		subCancel()
		t.Fatal(err)
	}
	subCancel()
	_ = sCancel.Close()
	waitZeroPIDs(t, filepath.Join(cDir, "lp-cdp.sock"), 3*time.Second)
}

func TestSecurityS7AuditApprovalRedactionAndAllUnknownOutcomePaths(t *testing.T) {
	lpPath := requireSecLightpanda(t)
	negMode := os.Getenv("NABD_NEG_CTRL") == "S7"

	t.Setenv("NABD_BROWSER_ENGINE", "lightpanda")
	t.Setenv("NABD_LIGHTPANDA", lpPath)

	holdClickGate := make(chan struct{})
	holdClickEntered := make(chan struct{}, 1)
	holdNavGate := make(chan struct{})
	holdNavEntered := make(chan struct{}, 1)
	defer func() {
		select {
		case <-holdClickGate:
		default:
			close(holdClickGate)
		}
		select {
		case <-holdNavGate:
		default:
			close(holdNavGate)
		}
	}()

	s7HTML := `<!doctype html><html><title>S7</title><body>
<input type="password" aria-label="Vault Password" value="InitialSecret999">
<button id="del" type="button" onclick="document.getElementById('out').textContent='approved-ok'">Delete Account</button>
<button id="slow" type="button" onmousedown="(function(){var x=new XMLHttpRequest();x.open('GET','/hold-click',false);x.send();})()">Trigger Slow Action</button>
<p id="out">ready</p>
</body></html>`

	originHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/s7.html":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, s7HTML)
		case "/hold-click":
			select {
			case holdClickEntered <- struct{}{}:
			default:
			}
			select {
			case <-holdClickGate:
			case <-time.After(4 * time.Second):
			}
			_, _ = io.WriteString(w, "ok")
		case "/hold-nav":
			select {
			case holdNavEntered <- struct{}{}:
			default:
			}
			select {
			case <-holdNavGate:
			case <-time.After(4 * time.Second):
			}
			_, _ = io.WriteString(w, "<!doctype html><html><title>done</title></html>")
		default:
			http.NotFound(w, r)
		}
	})

	auditBase := filepath.Join(t.TempDir(), "s7-audit")
	logsDir := filepath.Join(auditBase, "logs")
	_ = os.MkdirAll(logsDir, 0o700)
	_ = os.Chmod(auditBase, 0o700)
	_ = os.Chmod(logsDir, 0o700)
	checkPath := filepath.Join(auditBase, "checkpoint.json")
	keysPath := filepath.Join(auditBase, "keys.json")

	// Session 1: redaction + approval single-use + UNKNOWN_OUTCOME #1 (post-dispatch timeout) + UNKNOWN_OUTCOME #2 (mid-click SIGKILL crash).
	short1, _ := os.MkdirTemp("", "nb-s7a-*")
	defer os.RemoveAll(short1)
	_ = os.Chmod(short1, 0o700)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	ctx = session.WithTestOrigin(ctx, "e2e.test", originHandler)

	sess1, ctrl1, err := nabdbrowse.OpenWithControl(ctx, nabdbrowse.Options{
		Mode:                nabdbrowse.ModeInteractiveApproval,
		ProfileMode:         nabdbrowse.ProfileEphemeral,
		UserDataDir:         short1,
		AuditDir:            logsDir,
		AuditCheckpointPath: checkPath,
		AuditKeysPath:       keysPath,
		DOMQuiet:            60 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess1.Goto(ctx, "http://e2e.test/s7.html"); err != nil {
		sess1.Close()
		t.Fatal(err)
	}
	snap, err := sess1.Snapshot(ctx)
	if err != nil {
		sess1.Close()
		t.Fatal(err)
	}
	var pwRef, delRef, slowRef nabdbrowse.Ref
	for _, n := range snap.Nodes {
		if n.Role == "textbox" {
			pwRef = snap.Ref(n.Ref)
			if !n.Redacted || n.Value != "" {
				sess1.Close()
				t.Fatalf("password node leaked in snapshot: %+v", n)
			}
		}
		if n.Role == "button" && n.Name == "Delete Account" {
			delRef = snap.Ref(n.Ref)
		}
		if n.Role == "button" && n.Name == "Trigger Slow Action" {
			slowRef = snap.Ref(n.Ref)
		}
	}
	// Forged + single-use approval gate.
	_ = pwRef
	var be *nabdbrowse.Error
	if _, err := sess1.Click(ctx, delRef); !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeApprovalRequired {
		sess1.Close()
		t.Fatalf("expected APPROVAL_REQUIRED, got %v", err)
	}
	appID, _ := be.Details["approval_id"].(string)
	if err := ctrl1.Approve(appID); err != nil {
		sess1.Close()
		t.Fatal(err)
	}
	if _, err := sess1.Click(ctx, delRef, nabdbrowse.WithApprovalID(appID)); err != nil {
		sess1.Close()
		t.Fatalf("approved Click failed: %v", err)
	}
	// Refresh snapshot so ref validity passes and single-use approval replay specifically hits APPROVAL_STALE.
	snap2, _ := sess1.Snapshot(ctx)
	var del2 nabdbrowse.Ref
	for _, n := range snap2.Nodes {
		if n.Role == "button" && n.Name == "Delete Account" {
			del2 = snap2.Ref(n.Ref)
		}
		if n.Role == "button" && n.Name == "Trigger Slow Action" {
			slowRef = snap2.Ref(n.Ref)
		}
	}
	_, replayErr := sess1.Click(ctx, del2, nabdbrowse.WithApprovalID(appID))
	if negMode {
		if replayErr == nil {
			t.Fatal("replay unexpected nil")
		}
		t.Fatalf("NEG-CTRL S7 caught approval replay block: %v", replayErr)
	}
	if !errors.As(replayErr, &be) || be.Code != nabdbrowse.ErrCodeApprovalStale {
		sess1.Close()
		t.Fatalf("reusing single-use approval_id err = %v, want APPROVAL_STALE", replayErr)
	}

	// Trigger UNKNOWN_OUTCOME #1 (post-dispatch timeout) -> resolve -> resume!
	tCtx, tCancel := context.WithTimeout(ctx, 500*time.Millisecond)
	_, err = sess1.Click(tCtx, slowRef)
	tCancel()
	close(holdClickGate)
	if !errors.As(err, &be) || be.Code != nabdbrowse.ErrCodeUnknownOutcome {
		sess1.Close()
		t.Fatalf("UNKNOWN_OUTCOME #1 (post-dispatch timeout) got %v", err)
	}
	if err := ctrl1.ResolveUnknownOutcome(nabdbrowse.UnknownResolution{ResolvedBy: "s7", Note: "timeout inspected"}); err != nil {
		sess1.Close()
		t.Fatal(err)
	}

	// Drain any buffered signal from holdClickEntered cleanly, reset gate with fresh channels for SIGKILL crash!
	_ = sess1.Close()
	waitZeroPIDs(t, filepath.Join(short1, "lp-cdp.sock"), 3*time.Second)

	// Session 2: UNKNOWN_OUTCOME #2 (mid-click SIGKILL crash).
	killClickGate := make(chan struct{})
	killClickEntered := make(chan struct{}, 1)
	defer func() {
		select {
		case <-killClickGate:
		default:
			close(killClickGate)
		}
	}()
	h2 := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold-click" {
			select {
			case killClickEntered <- struct{}{}:
			default:
			}
			<-killClickGate
			_, _ = io.WriteString(w, "ok")
			return
		}
		originHandler.ServeHTTP(w, r)
	})
	ctx2 := session.WithTestOrigin(ctx, "e2e.test", h2)
	short2, _ := os.MkdirTemp("", "nb-s7b-*")
	defer os.RemoveAll(short2)
	_ = os.Chmod(short2, 0o700)
	sess2, ctrl2, err := nabdbrowse.OpenWithControl(ctx2, nabdbrowse.Options{
		Mode: nabdbrowse.ModeInteractiveApproval, ProfileMode: nabdbrowse.ProfileEphemeral, UserDataDir: short2, DOMQuiet: 60 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess2.Goto(ctx2, "http://e2e.test/s7.html"); err != nil {
		sess2.Close()
		t.Fatal(err)
	}
	s2Snap, _ := sess2.Snapshot(ctx2)
	var slow2 nabdbrowse.Ref
	for _, n := range s2Snap.Nodes {
		if n.Role == "button" && n.Name == "Trigger Slow Action" {
			slow2 = s2Snap.Ref(n.Ref)
		}
	}
	clickResCh := make(chan error, 1)
	go func() {
		_, cerr := sess2.Click(ctx2, slow2)
		clickResCh <- cerr
	}()
	select {
	case <-killClickEntered:
	case cerr := <-clickResCh:
		sess2.Close()
		t.Fatalf("click returned before SIGKILL reached handler: %v", cerr)
	case <-time.After(10 * time.Second):
		sess2.Close()
		t.Fatal("timed out waiting for hold-click")
	}
	pids2 := findLightpandaPIDs(filepath.Join(short2, "lp-cdp.sock"))
	if len(pids2) != 1 {
		close(killClickGate)
		sess2.Close()
		t.Fatalf("expected 1 LP PID for click crash, got %v", pids2)
	}
	_ = syscall.Kill(pids2[0], syscall.SIGKILL)
	close(killClickGate)
	midClickErr := <-clickResCh
	if !errors.As(midClickErr, &be) || be.Code != nabdbrowse.ErrCodeUnknownOutcome {
		sess2.Close()
		t.Fatalf("UNKNOWN_OUTCOME #2 (mid-click SIGKILL) got %v", midClickErr)
	}
	if err := ctrl2.ResolveUnknownOutcome(nabdbrowse.UnknownResolution{ResolvedBy: "s7", Note: "crash acknowledged"}); err != nil {
		sess2.Close()
		t.Fatal(err)
	}
	_ = sess2.Close()
	waitZeroPIDs(t, filepath.Join(short2, "lp-cdp.sock"), 3*time.Second)

	// Session 3: UNKNOWN_OUTCOME #3 (post-submit/navigation SIGKILL crash).
	short3, _ := os.MkdirTemp("", "nb-s7c-*")
	defer os.RemoveAll(short3)
	_ = os.Chmod(short3, 0o700)
	sess3, _, err := nabdbrowse.OpenWithControl(ctx, nabdbrowse.Options{
		Mode: nabdbrowse.ModeInteractiveApproval, ProfileMode: nabdbrowse.ProfileEphemeral, UserDataDir: short3, DOMQuiet: 60 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	gotoResCh := make(chan error, 1)
	go func() {
		_, gerr := sess3.Goto(ctx, "http://e2e.test/hold-nav")
		gotoResCh <- gerr
	}()
	select {
	case <-holdNavEntered:
	case gerr := <-gotoResCh:
		sess3.Close()
		t.Fatalf("goto returned before SIGKILL: %v", gerr)
	case <-time.After(10 * time.Second):
		sess3.Close()
		t.Fatal("timed out waiting for hold-nav")
	}
	pids3 := findLightpandaPIDs(filepath.Join(short3, "lp-cdp.sock"))
	if len(pids3) != 1 {
		close(holdNavGate)
		sess3.Close()
		t.Fatalf("expected 1 LP PID for nav crash, got %v", pids3)
	}
	_ = syscall.Kill(pids3[0], syscall.SIGKILL)
	close(holdNavGate)
	navCrashErr := <-gotoResCh
	_ = sess3.Close()
	waitZeroPIDs(t, filepath.Join(short3, "lp-cdp.sock"), 3*time.Second)
	if !errors.As(navCrashErr, &be) || be.Code != nabdbrowse.ErrCodeUnknownOutcome {
		t.Fatalf("UNKNOWN_OUTCOME #3 (mid-nav SIGKILL) got %v", navCrashErr)
	}

	// Verify HMAC audit chain cleanly.
	keys, err := audit.LoadKeys(keysPath)
	if err != nil {
		t.Fatal(err)
	}
	verRes, err := audit.Verify(logsDir, checkPath, keys)
	if err != nil || !verRes.CheckpointMatched || verRes.UnanchoredRecords != 0 {
		t.Fatalf("audit verify failed: res=%+v err=%v", verRes, err)
	}
	// Ensure auditVerify catches tampering too: verify tampered copy fails cleanly.
	tamperBase := t.TempDir()
	_ = copyDir(auditBase, tamperBase)
	tamperLogs := filepath.Join(tamperBase, "logs")
	logFiles, _ := filepath.Glob(filepath.Join(tamperLogs, "audit.log*"))
	if len(logFiles) == 0 {
		t.Fatal("expected audit.log files")
	}
	origData, _ := os.ReadFile(logFiles[0])
	if len(origData) < 10 {
		t.Fatal("audit log unexpectedly empty")
	}
	origData[len(origData)/2] ^= 0x01
	_ = os.WriteFile(logFiles[0], origData, 0o600)
	if tv, terr := audit.Verify(tamperLogs, filepath.Join(tamperBase, "checkpoint.json"), keys); terr == nil && tv.CheckpointMatched {
		t.Fatalf("tampered audit log passed verification unexpectedly: %+v", tv)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parseMCPLineToolObj(t *testing.T, line string) map[string]any {
	t.Helper()
	var resp struct {
		Result map[string]any `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		t.Fatalf("bad MCP JSON line %q: %v", line, err)
	}
	if resp.Error != nil {
		t.Fatalf("MCP RPC error: %+v", resp.Error)
	}
	content, _ := resp.Result["content"].([]any)
	if len(content) == 0 {
		t.Fatalf("missing content in MCP result: %+v", resp.Result)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("bad MCP tool text %q: %v", text, err)
	}
	return m
}

func extractJSONField(t *testing.T, line, key string) string {
	t.Helper()
	m := parseMCPLineToolObj(t, line)
	val, _ := m[key].(string)
	if val == "" {
		t.Fatalf("missing key %q in MCP payload %+v", key, m)
	}
	return val
}

func findPasswordRefFromMCPText(t *testing.T, line string) int {
	t.Helper()
	m := parseMCPLineToolObj(t, line)
	nodes, _ := m["nodes"].([]any)
	for _, raw := range nodes {
		n, _ := raw.(map[string]any)
		role := fmt.Sprint(n["role"])
		red, _ := n["redacted"].(bool)
		if role == "textbox" && red {
			return int(n["ref"].(float64))
		}
	}
	t.Fatalf("missing redacted password textbox in snapshot: %+v", nodes)
	return 0
}

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
}
