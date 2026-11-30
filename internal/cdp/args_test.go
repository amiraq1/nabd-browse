package cdp

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestArgsHardened(t *testing.T) {
	args, err := Args(Options{ProxyAddr: "127.0.0.1:4455"}, "/tmp/profile")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"--headless=new", "--user-data-dir=/tmp/profile", "--remote-debugging-pipe",
		"--proxy-server=http://127.0.0.1:4455", "--proxy-bypass-list=<-loopback>", "--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--webrtc-ip-handling-policy=disable_non_proxied_udp", "--enforce-webrtc-ip-permission-check",
		"--disable-background-networking", "--disable-component-update", "--disable-domain-reliability",
		"--disable-sync", "--metrics-recording-only", "--no-first-run", "--no-default-browser-check",
		"--disable-features=OptimizationHints,MediaRouter,DialMediaRouteProvider",
	}
	for _, w := range want {
		if !slices.Contains(args, w) {
			t.Errorf("missing flag %s", w)
		}
	}
	if args[len(args)-1] != "about:blank" {
		t.Errorf("last arg = %q", args[len(args)-1])
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--remote-debugging-port") || a == "--no-sandbox" {
			t.Errorf("unexpected flag %s", a)
		}
	}
	n := 0
	for _, a := range args {
		if strings.HasPrefix(a, "--disable-features") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("--disable-features appears %d times; Chrome keeps only the last one", n)
	}
}

func TestArgsNoSandboxIsExplicit(t *testing.T) {
	args, _ := Args(Options{ProxyAddr: "127.0.0.1:1", NoSandbox: true}, "/p")
	if !slices.Contains(args, "--no-sandbox") {
		t.Error("NoSandbox=true must add --no-sandbox")
	}
}

func TestArgsProbeNoProxy(t *testing.T) {
	args, err := Args(Options{ProbeNoProxy: true}, "/p")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--proxy") || strings.Contains(a, "webrtc") || a == "--disable-quic" {
			t.Errorf("probe launch must not carry %s", a)
		}
	}
	if !slices.Contains(args, "--remote-debugging-pipe") {
		t.Error("probe still uses the pipe")
	}
}

func TestArgsRequireLoopbackProxy(t *testing.T) {
	for _, addr := range []string{"", "127.0.0.1", "10.0.0.1:80", "example.com:80", "[::1]x:1"} {
		if _, err := Args(Options{ProxyAddr: addr}, "/p"); err == nil {
			t.Errorf("ProxyAddr %q must be rejected", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:8080", "[::1]:8080"} {
		if _, err := Args(Options{ProxyAddr: addr}, "/p"); err != nil {
			t.Errorf("ProxyAddr %q: %v", addr, err)
		}
	}
}

func TestArgsRejectOverrides(t *testing.T) {
	for _, bad := range []string{
		"--remote-debugging-port=9222", "--remote-debugging-address=0.0.0.0", "--remote-allow-origins=*",
		"--proxy-server=http://evil", "--proxy-bypass-list=*", "--no-proxy-server", "--enable-quic",
		"--host-resolver-rules=MAP * 1.2.3.4", "--disable-features=X", "--enable-features=Y",
		"--user-data-dir=/x", "--headless=old", "--disable-web-security", "--ignore-certificate-errors",
		"--force-webrtc-ip-handling-policy=default", "--webrtc-ip-handling-policy=default", "--no-sandbox",
		"--single-process", "positional-arg",
	} {
		_, err := Args(Options{ProxyAddr: "127.0.0.1:1", ExtraArgs: []string{bad}}, "/p")
		if !errors.Is(err, ErrForbiddenFlag) {
			t.Errorf("%s: err = %v, want ErrForbiddenFlag", bad, err)
		}
	}
	if _, err := Args(Options{ProxyAddr: "127.0.0.1:1", ExtraArgs: []string{"--disable-gpu"}}, "/p"); err != nil {
		t.Errorf("--disable-gpu should be allowed: %v", err)
	}
}

func TestArgsRejectOverridesCaseInsensitive(t *testing.T) {
	for _, bad := range []string{
		"--PROXY-SERVER=http://evil",
		"--Proxy-Bypass-List=*",
		"--NO-SANDBOX",
		"--DISABLE-WEB-SECURITY",
		"--Remote-Debugging-Port=9222",
		"--host-rules=MAP * 127.0.0.1",
		"--ignore-ssl-errors",
		"--allow-insecure-localhost",
		"--unsafely-treat-insecure-origin-as-secure=http://evil.example",
		"--load-extension=/tmp/ext",
		"--disable-extensions-except=/tmp/ext",
	} {
		_, err := Args(Options{ProxyAddr: "127.0.0.1:1", ExtraArgs: []string{bad}}, "/p")
		if !errors.Is(err, ErrForbiddenFlag) {
			t.Errorf("%s: err = %v, want ErrForbiddenFlag", bad, err)
		}
	}
}
