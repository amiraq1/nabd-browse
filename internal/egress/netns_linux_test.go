//go:build linux

package egress

import (
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestParseNetnsArgsAndProxyAddr(t *testing.T) {
	sock, uid, gid, child := parseNetnsArgs([]string{
		"-uid", "1001",
		"-gid", "1002",
		"-socket", "/tmp/nabd/proxy.sock",
		"--",
		"/usr/bin/chrome",
		"--proxy-server=http://127.0.0.1:41234",
		"--headless=new",
	})
	if sock != "/tmp/nabd/proxy.sock" || uid != 1001 || gid != 1002 {
		t.Fatalf("parsed sock=%q uid=%d gid=%d", sock, uid, gid)
	}
	if len(child) != 3 || child[0] != "/usr/bin/chrome" {
		t.Fatalf("child = %v", child)
	}
	idx, addr := requestedProxyListenAddr(child)
	if idx != 1 || addr != "127.0.0.1:41234" {
		t.Fatalf("requestedProxyListenAddr = (%d, %q), want (1, 127.0.0.1:41234)", idx, addr)
	}

	idxZero, addrZero := requestedProxyListenAddr([]string{"chrome", "--proxy-server=http://127.0.0.1:0"})
	if idxZero != 1 || addrZero != "127.0.0.1:0" {
		t.Fatalf("zero port = (%d, %q)", idxZero, addrZero)
	}

	lpChild := []string{"lightpanda", "serve", "--http-proxy", "http://127.0.0.1:42345", "--disable-metrics"}
	lpIdx, lpAddr := requestedProxyListenAddr(lpChild)
	if lpIdx != 3 || lpAddr != "127.0.0.1:42345" {
		t.Fatalf("lightpanda requestedProxyListenAddr = (%d, %q), want (3, 127.0.0.1:42345)", lpIdx, lpAddr)
	}
	rewriteProxyArgAt(lpChild, lpIdx, "http://127.0.0.1:50001")
	if lpChild[2] != "--http-proxy" || lpChild[3] != "http://127.0.0.1:50001" {
		t.Fatalf("unexpected rewritten lightpanda proxy args: %v", lpChild)
	}
}

func TestForwardBridgeConnHalfClose(t *testing.T) {
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "echo.sock")
	uLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer uLn.Close()
	defer os.Remove(sockPath)

	go func() {
		for {
			c, err := uLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				req, _ := io.ReadAll(c)
				_, _ = c.Write([]byte("RESP:" + string(req)))
			}(c)
		}
	}()

	tLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tLn.Close()

	go func() {
		for {
			c, err := tLn.Accept()
			if err != nil {
				return
			}
			go forwardBridgeConn(c, sockPath)
		}
	}()

	conn, err := net.Dial("tcp", tLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello-bridge")); err != nil {
		t.Fatal(err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(string(got), "RESP:hello-bridge") {
		t.Fatalf("bridge response = %q, want RESP:hello-bridge", string(got))
	}
}

func TestF09ForwardChildSignalsAfterStartRaceFree(t *testing.T) {
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot spawn sleep: %v", err)
	}
	var exited atomic.Int32
	done := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	forwardChildSignals(sigCh, cmd.Process, func(code int) {
		exited.Store(int32(code))
		close(done)
	})

	sigCh <- syscall.SIGTERM
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatal("timed out waiting for forwardChildSignals to handle SIGTERM")
	}
	_ = cmd.Wait()
	if exited.Load() != 1 {
		t.Fatalf("exitFn code = %d, want 1", exited.Load())
	}

	// Closing sigCh when no signal arrives stops the forwarding goroutine cleanly.
	sigCh2 := make(chan os.Signal, 1)
	forwardChildSignals(sigCh2, nil, nil)
	close(sigCh2)
}

func TestNetnsProxyBridgeWithoutPipeFDs(t *testing.T) {
	if !NetnsSupported() {
		t.Skip("unprivileged netns unavailable")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(dir, "proxy.sock")
	uLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer uLn.Close()

	var hits atomic.Int64
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("BRIDGE_WITHOUT_PIPES_OK"))
	})}
	go func() { _ = srv.Serve(uLn) }()
	defer srv.Close()

	tLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bridgeAddr := tLn.Addr().String()
	_ = tLn.Close()

	prefix := NetnsPrefix(sockPath)
	args := append([]string(nil), prefix...)
	args = append(args, "sh", "-c", `exec curl -sS -m 5 -x "$2" http://example.invalid/ping`, "_", "--http-proxy", "http://"+bridgeAddr)
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("curl via netns bridge failed without pipe FDs: err=%v out=%q", err, string(out))
	}
	if strings.TrimSpace(string(out)) != "BRIDGE_WITHOUT_PIPES_OK" || hits.Load() != 1 {
		t.Fatalf("unexpected bridge output=%q hits=%d", string(out), hits.Load())
	}
}
