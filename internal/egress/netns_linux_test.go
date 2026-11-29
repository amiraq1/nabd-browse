//go:build linux

package egress

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
