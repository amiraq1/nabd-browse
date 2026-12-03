package engine

import (
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func buildMinimalELF64(machine elf.Machine, interp string) []byte {
	// 64-byte ELF header + 56-byte PT_INTERP program header (optional)
	hasInterp := interp != ""
	phoff := uint64(64)
	phnum := uint16(0)
	var interpOff uint64
	var interpBytes []byte
	if hasInterp {
		phnum = 1
		interpBytes = append([]byte(interp), 0)
		interpOff = 64 + 56
	}
	buf := make([]byte, 64+int(phnum)*56+len(interpBytes))
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_DYN))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint64(buf[32:40], phoff)
	binary.LittleEndian.PutUint16(buf[52:54], 64)
	binary.LittleEndian.PutUint16(buf[54:56], 56)
	binary.LittleEndian.PutUint16(buf[56:58], phnum)
	if hasInterp {
		p := buf[64 : 64+56]
		binary.LittleEndian.PutUint32(p[0:4], uint32(elf.PT_INTERP))
		binary.LittleEndian.PutUint32(p[4:8], uint32(elf.PF_R))
		binary.LittleEndian.PutUint64(p[8:16], interpOff)
		binary.LittleEndian.PutUint64(p[32:40], uint64(len(interpBytes)))
		binary.LittleEndian.PutUint64(p[40:48], uint64(len(interpBytes)))
		copy(buf[interpOff:], interpBytes)
	}
	return buf
}

func TestValidateLightpandaBinaryChecksArchInterpAndPerms(t *testing.T) {
	dir := t.TempDir()

	if err := ValidateLightpandaBinary(filepath.Join(dir, "missing")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing binary err = %v, want ErrUnavailable", err)
	}
	if err := ValidateLightpandaBinary(dir); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("directory err = %v, want ErrUnavailable", err)
	}

	nonExec := filepath.Join(dir, "nonexec")
	_ = os.WriteFile(nonExec, []byte("#!/bin/sh\n"), 0o600)
	if runtime.GOOS != "windows" {
		if err := ValidateLightpandaBinary(nonExec); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("non-executable err = %v, want ErrUnavailable", err)
		}
	}

	// Wrong ELF architecture for current GOARCH.
	wrongMach := elf.EM_AARCH64
	if runtime.GOARCH == "arm64" {
		wrongMach = elf.EM_X86_64
	}
	wrongArchBin := filepath.Join(dir, "wrong-arch")
	_ = os.WriteFile(wrongArchBin, buildMinimalELF64(wrongMach, ""), 0o700)
	err := ValidateLightpandaBinary(wrongArchBin)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "wrong ELF architecture") {
		t.Fatalf("wrong arch err = %v, want ErrUnavailable wrong ELF architecture", err)
	}

	// Matching arch ELF on Linux with missing PT_INTERP interpreter.
	if runtime.GOOS == "linux" {
		goodMach, ok := expectedELFMachine(runtime.GOARCH)
		if ok {
			badInterpBin := filepath.Join(dir, "bad-interp")
			_ = os.WriteFile(badInterpBin, buildMinimalELF64(goodMach, "/nonexistent/ld-missing.so.2"), 0o700)
			err := ValidateLightpandaBinary(badInterpBin)
			if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "missing ELF dynamic interpreter") {
				t.Fatalf("missing interp err = %v, want ErrUnavailable missing ELF dynamic interpreter", err)
			}
		}

		// Garbage non-ELF non-shebang file rejected on Linux.
		txt := filepath.Join(dir, "not-elf")
		_ = os.WriteFile(txt, []byte("plain text"), 0o700)
		if err := ValidateLightpandaBinary(txt); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("non-ELF text err = %v, want ErrUnavailable", err)
		}
	}
}

func TestBuildLightpandaArgsStrictSecurityPolicy(t *testing.T) {
	// Missing proxy when ProbeNoProxy=false fails closed.
	if _, err := BuildLightpandaArgs(LightpandaArgsConfig{Host: "127.0.0.1", Port: 9222}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("missing proxy err = %v, want ErrInvalidConfig", err)
	}

	// Non-loopback host or proxy fails closed.
	if _, err := BuildLightpandaArgs(LightpandaArgsConfig{Host: "0.0.0.0", Port: 9222, ProbeNoProxy: true}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("0.0.0.0 CDP host must fail: %v", err)
	}
	if _, err := BuildLightpandaArgs(LightpandaArgsConfig{Host: "127.0.0.1", Port: 9222, ProxyAddr: "10.0.0.2:8080"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("non-loopback proxy must fail: %v", err)
	}

	// Proxy credentials in ProxyAddr must fail closed.
	if _, err := BuildLightpandaArgs(LightpandaArgsConfig{Host: "127.0.0.1", Port: 9222, ProxyAddr: "http://user:pass@127.0.0.1:8080"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("credentials in ProxyAddr must fail: %v", err)
	}

	// Dangerous flags in ExtraArgs rejected.
	for _, bad := range [][]string{
		{"--insecure-disable-tls-host-verification"},
		{"--http-proxy=http://127.0.0.1:1"},
		{"--proxy-bearer-token", "tok"},
		{"--remote-allow-origins", "*"},
		{"--disable-features", "cors"},
		{"--cdp-max-connections", "99"},
		{"--user-data-dir=/tmp/x"},
		{"http://user:pass@1.2.3.4"},
	} {
		if _, err := BuildLightpandaArgs(LightpandaArgsConfig{Host: "127.0.0.1", Port: 9222, ProbeNoProxy: true, ExtraArgs: bad}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for extra args %v, got %v", bad, err)
		}
	}

	// Valid loopback TCP args check: two-token space-separated --http-proxy, metrics off, tight conn limit, no creds.
	args, err := BuildLightpandaArgs(LightpandaArgsConfig{
		Host:          "127.0.0.1",
		Port:          9333,
		ProxyAddr:     "127.0.0.1:41234",
		MaxCDPConns:   1,
		LoadResources: "stylesheet",
		ExtraArgs:     []string{"--timezone", "Africa/Cairo"},
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"serve",
		"--disable-metrics",
		"--cdp-max-connections 1",
		"--host 127.0.0.1",
		"--port 9333",
		"--http-proxy http://127.0.0.1:41234",
		"--load-resources stylesheet",
		"--timezone Africa/Cairo",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("args %q missing %q", joined, want)
		}
	}
	if strings.Contains(joined, "--proxy-server") || strings.Contains(joined, "--http-proxy=") || strings.Contains(joined, "@") {
		t.Fatalf("unexpected chromium/equals/credential syntax in %q", joined)
	}
}

func TestBuildLightpandaEnvAllowlistAndTelemetryForced(t *testing.T) {
	poison := map[string]string{
		"PATH":                         "/usr/bin:/bin",
		"LANG":                         "C.UTF-8",
		"HTTP_PROXY":                   "http://evil:1234",
		"HTTPS_PROXY":                  "http://evil:1234",
		"ALL_PROXY":                    "socks5://evil:1080",
		"NO_PROXY":                     "*",
		"http_proxy":                   "http://evil:1234",
		"https_proxy":                  "http://evil:1234",
		"all_proxy":                    "socks5://evil:1080",
		"no_proxy":                     "*",
		"LD_PRELOAD":                   "/tmp/bad.so",
		"AWS_SECRET_ACCESS_KEY":        "topsecret",
		"LIGHTPANDA_DISABLE_TELEMETRY": "false",
	}
	instDir := t.TempDir()
	env, err := BuildLightpandaEnv(instDir, func(k string) string { return poison[k] })
	if err != nil {
		t.Fatal(err)
	}
	envMap := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	for _, banned := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "all_proxy", "no_proxy",
		"LD_PRELOAD", "AWS_SECRET_ACCESS_KEY",
	} {
		if _, exists := envMap[banned]; exists {
			t.Fatalf("env variable %s leaked through allowlist", banned)
		}
	}
	if envMap["LIGHTPANDA_DISABLE_TELEMETRY"] != "true" {
		t.Fatalf("LIGHTPANDA_DISABLE_TELEMETRY = %q, want true", envMap["LIGHTPANDA_DISABLE_TELEMETRY"])
	}
	for _, dirKey := range []string{"HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "TMPDIR"} {
		if !strings.HasPrefix(envMap[dirKey], instDir) {
			t.Fatalf("%s = %q must live inside instanceDir %q", dirKey, envMap[dirKey], instDir)
		}
		if _, err := os.Stat(envMap[dirKey]); err != nil {
			t.Fatalf("expected temp dir %q to be created: %v", envMap[dirKey], err)
		}
	}
}

func TestRedactSecretsAndEarlyExitStderrTail(t *testing.T) {
	in := "connect http://nabd:supersecret@127.0.0.1:8080 header Proxy-Authorization: Basic YWJjZGVmMTIz Bearer tok_secret_abc"
	got := RedactSecrets(in)
	for _, leak := range []string{"supersecret", "YWJjZGVmMTIz", "tok_secret_abc"} {
		if strings.Contains(got, leak) {
			t.Fatalf("RedactSecrets leaked %q in %q", leak, got)
		}
	}

	if runtime.GOOS == "windows" {
		return
	}
	// Verify early exit surfaces redacted stderr fast (does not hang until StartTimeout) and cleans temp dirs.
	script := filepath.Join(t.TempDir(), "fake-lp.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho 'fatal Basic c2VjcmV0dG9rZW4= http://u:pass@127.0.0.1:9' >&2\nexit 17\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	beforeTmp, _ := filepath.Glob(filepath.Join(os.TempDir(), "nb-lp-*"))
	adapter := NewLightpandaAdapter()
	start := time.Now()
	_, err := adapter.Launch(context.Background(), LaunchOptions{
		ExecPath:     script,
		ProbeNoProxy: true,
		StartTimeout: 10 * time.Second,
	})
	elapsed := time.Since(start)
	if !errors.Is(err, ErrCrashed) {
		t.Fatalf("expected ErrCrashed on early exit, got %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("early exit took %v (should fail immediately instead of polling until StartTimeout)", elapsed)
	}
	if strings.Contains(err.Error(), "c2VjcmV0dG9rZW4=") || strings.Contains(err.Error(), ":pass@") {
		t.Fatalf("error leaked unredacted credential: %v", err)
	}
	afterTmp, _ := filepath.Glob(filepath.Join(os.TempDir(), "nb-lp-*"))
	if len(afterTmp) > len(beforeTmp) {
		t.Fatalf("leaked temp dirs on failed launch: before=%v after=%v", beforeTmp, afterTmp)
	}
}
