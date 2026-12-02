package cdp

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLightpandaArgsUseRealFlagSyntax(t *testing.T) {
	args, err := LightpandaArgs(LightpandaOptions{ProxyAddr: "127.0.0.1:8443"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"serve",
		"--host 127.0.0.1",
		"--port 0",
		"--cdp-max-connections 1",
		"--http-proxy http://127.0.0.1:8443",
		"--disable-metrics",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("argv %q missing %q", joined, want)
		}
	}
	// Pinned binary rejects --flag=value; only --flag value is accepted.
	for _, a := range args {
		if strings.HasPrefix(a, "--") && strings.Contains(a, "=") {
			t.Fatalf("argv %q uses an equals form, which lightpanda rejects: %q", joined, a)
		}
	}
	for _, forbidden := range []string{"--no-sandbox", "--headless", "--remote-debugging", "--user-data-dir", "--insecure"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("chromium-only or unsafe flag leaked into lightpanda argv: %q", forbidden)
		}
	}
}

func TestLightpandaArgsProbeNoProxyOmitsProxy(t *testing.T) {
	args, err := LightpandaArgs(LightpandaOptions{ProbeNoProxy: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(args, " "), "--http-proxy") {
		t.Fatal("ProbeNoProxy must not pass --http-proxy")
	}
}

func TestLightpandaArgsRejectsNonLoopbackProxy(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8080", "10.0.0.5:8080", "example.com:8080", "", "127.0.0.1"} {
		if _, err := LightpandaArgs(LightpandaOptions{ProxyAddr: addr}); err == nil {
			t.Fatalf("ProxyAddr %q must be rejected", addr)
		}
	}
}

func TestLightpandaArgsRejectsControlFlags(t *testing.T) {
	for _, extra := range []string{
		"--port 9999", "--host 0.0.0.0", "--http-proxy http://127.0.0.1:1",
		"--insecure-disable-tls-host-verification", "--cdp-max-connections 64",
		"--unix-socket /tmp/x", "--cookie /tmp/c", "-x", "plain",
	} {
		if _, err := LightpandaArgs(LightpandaOptions{ProxyAddr: "127.0.0.1:9", ExtraArgs: []string{extra}}); !errors.Is(err, ErrForbiddenFlag) {
			t.Fatalf("extra %q: err = %v, want ErrForbiddenFlag", extra, err)
		}
	}
}

func TestLightpandaEnvStripsProxyAndForcesTelemetryOff(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://evil:3128")
	t.Setenv("http_proxy", "http://evil:3128")
	t.Setenv("HTTPS_PROXY", "http://evil:3128")
	t.Setenv("ALL_PROXY", "socks5://evil:1080")
	t.Setenv("NO_PROXY", "*")
	t.Setenv("LIGHTPANDA_DISABLE_TELEMETRY", "false")

	env := lightpandaEnv("/tmp/root")
	joined := strings.Join(env, "\n")
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "no_proxy"} {
		for _, line := range env {
			if strings.HasPrefix(line, key+"=") {
				t.Fatalf("child env leaked %s: %q", key, line)
			}
		}
	}
	if !strings.Contains(joined, "LIGHTPANDA_DISABLE_TELEMETRY=true") {
		t.Fatal("telemetry must be forced off for every invocation")
	}
	if strings.Count(joined, "LIGHTPANDA_DISABLE_TELEMETRY") != 1 {
		t.Fatal("telemetry variable must be set exactly once, last-wins is not acceptable")
	}
	if !strings.Contains(joined, "HOME=/tmp/root/home") || !strings.Contains(joined, "XDG_CACHE_HOME=/tmp/root/xdg/cache") {
		t.Fatalf("per-instance HOME/XDG missing: %v", env)
	}
}

func TestValidateLightpandaBinary(t *testing.T) {
	dir := t.TempDir()

	missing := filepath.Join(dir, "missing")
	var ee *EngineError
	if err := validateLightpandaBinary(missing); !errors.As(err, &ee) || ee.Code != EngineCodeNotFound {
		t.Fatalf("missing: %v", err)
	}

	noexec := filepath.Join(dir, "noexec")
	if err := os.WriteFile(noexec, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateLightpandaBinary(noexec); !errors.As(err, &ee) || ee.Code != EngineCodeNotExecutable {
		t.Fatalf("noexec: %v", err)
	}

	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateLightpandaBinary(script); !errors.As(err, &ee) || ee.Code != EngineCodeWrongBinary {
		t.Fatalf("script: %v", err)
	}

	// Correct ELF magic but the other architecture.
	wrong := filepath.Join(dir, "wrongarch")
	hdr := make([]byte, 64)
	copy(hdr, []byte{0x7F, 'E', 'L', 'F', 2, 1, 1})
	machine := uint16(0x3E) // x86-64
	if runtime.GOARCH == "amd64" {
		machine = 0xB7 // aarch64
	}
	binary.LittleEndian.PutUint16(hdr[18:20], machine)
	if err := os.WriteFile(wrong, hdr, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := validateLightpandaBinary(wrong); !errors.As(err, &ee) || ee.Code != EngineCodeWrongArch {
		t.Fatalf("wrongarch: %v", err)
	}
}

// TestWSStreamFraming checks the WebSocket projection onto Conn's NUL-terminated
// stream without needing an engine.
func TestWSStreamFraming(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := &wsConn{raw: a, br: bufio.NewReader(a), maxMsgSize: 1 << 20, writeTO: time.Second}

	// Server side: read one masked text frame.
	readFrame := func() (byte, []byte) {
		var hdr [2]byte
		if _, err := io.ReadFull(b, hdr[:]); err != nil {
			t.Fatalf("read header: %v", err)
		}
		if hdr[1]&0x80 == 0 {
			t.Fatal("client frames must be masked")
		}
		n := int(hdr[1] & 0x7F)
		var mask [4]byte
		if _, err := io.ReadFull(b, mask[:]); err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(b, payload); err != nil {
			t.Fatal(err)
		}
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
		return hdr[0] & 0x0F, payload
	}

	s := newWSStream(c)
	msg := []byte(`{"id":1,"method":"Browser.getVersion"}`)
	full := append(append([]byte{}, msg...), 0)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if n, err := s.Write(full); err != nil || n != len(full) {
			t.Errorf("Write = %d, %v; want %d", n, err, len(full))
		}
	}()
	opcode, payload := readFrame()
	if opcode != 0x1 {
		t.Fatalf("opcode = %#x, want text", opcode)
	}
	if string(payload) != string(msg) {
		t.Fatalf("payload = %q, want %q (NUL must not be sent)", payload, msg)
	}
	<-done

	// NUL inside a single Write must never merge two frames.
	go func() {
		_, _ = s.Write([]byte(`{"a":1}` + "\x00" + `{"b":2}` + "\x00"))
	}()
	if _, p1 := readFrame(); string(p1) != `{"a":1}` {
		t.Fatalf("first frame = %q", p1)
	}
	if _, p2 := readFrame(); string(p2) != `{"b":2}` {
		t.Fatalf("second frame = %q", p2)
	}
}

func TestBrowserCallReportsEngineCrash(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	exited := make(chan struct{})
	br := &Browser{Conn: NewConn(a, a, ConnOptions{}), exited: exited}
	br.Conn.Close()
	close(exited)

	err := br.Call(context.Background(), "", "Browser.getVersion", nil, nil)
	if !errors.Is(err, ErrEngineCrashed) {
		t.Fatalf("err = %v, want ErrEngineCrashed", err)
	}
	if !errors.Is(err, ErrClosed) {
		t.Fatalf("crash error must still match ErrClosed for compatibility: %v", err)
	}
}

func TestWaitLightpandaAddress(t *testing.T) {
	s := &tailBuf{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		time.Sleep(30 * time.Millisecond)
		_, _ = s.Write([]byte("$msg=\"server running\" address=127.0.0.1:45678 max_connections=1\n"))
	}()
	addr, err := waitLightpandaAddress(ctx, s)
	if err != nil || addr != "127.0.0.1:45678" {
		t.Fatalf("addr = %q, %v", addr, err)
	}
}
