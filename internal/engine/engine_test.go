package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type fakeEngine struct {
	kind     Kind
	probeErr error
	binPath  string
	probed   *int
}

func (f *fakeEngine) Name() Kind { return f.kind }
func (f *fakeEngine) ProbeBinary(_ context.Context, resolved ResolvedConfig) (string, error) {
	if f.probed != nil {
		*f.probed++
	}
	if f.probeErr != nil {
		return f.binPath, f.probeErr
	}
	if f.kind == KindLightpanda && resolved.LightpandaPath != "" {
		return resolved.LightpandaPath, nil
	}
	if f.kind == KindChromium && resolved.ChromePath != "" {
		return resolved.ChromePath, nil
	}
	return f.binPath, nil
}
func (f *fakeEngine) Launch(context.Context, LaunchOptions) (Process, error) {
	return nil, errors.New("unused in factory unit test")
}
func (f *fakeEngine) Probe(context.Context, safety.CDPConn) (Capabilities, error) {
	return Capabilities{Engine: f.kind}, nil
}

type fakeCDPConn struct {
	fn func(ctx context.Context, sessionID, method string, params, result any) error
}

func (f *fakeCDPConn) Call(ctx context.Context, sessionID, method string, params, result any) error {
	return f.fn(ctx, sessionID, method, params, result)
}
func (f *fakeCDPConn) Subscribe(string) (<-chan cdp.Event, func()) {
	ch := make(chan cdp.Event)
	return ch, func() { close(ch) }
}

func TestResolveConfigPrecedenceAndSources(t *testing.T) {
	tmp := t.TempDir()
	cfgFile := filepath.Join(tmp, "config.json")
	if err := os.WriteFile(cfgFile, []byte(`{"engine":"lightpanda","chrome_path":"/cfg/chrome","lightpanda_path":"/cfg/lp"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		EnvConfigPath:    cfgFile,
		EnvBrowserEngine: "auto",
		EnvChrome:        "/env/chrome",
		EnvLightpanda:    "/env/lp",
	}
	getenv := func(k string) string { return env[k] }

	// 1. Config file wins over default when API and env engine are unset.
	delete(env, EnvBrowserEngine)
	delete(env, EnvChrome)
	delete(env, EnvLightpanda)
	res, err := ResolveConfig(Config{Getenv: getenv}, KindChromium)
	if err != nil {
		t.Fatal(err)
	}
	if res.Requested != KindLightpanda || res.EngineSource != "config" || res.ChromePath != "/cfg/chrome" || res.LightpandaPath != "/cfg/lp" {
		t.Fatalf("config precedence mismatch: %+v", res)
	}

	// 2. Env overrides config file.
	env[EnvBrowserEngine] = "auto"
	env[EnvChrome] = "/env/chrome"
	env[EnvLightpanda] = "/env/lp"
	res, err = ResolveConfig(Config{Getenv: getenv}, KindChromium)
	if err != nil {
		t.Fatal(err)
	}
	if res.Requested != KindAuto || res.EngineSource != "env" || res.ChromePath != "/env/chrome" || res.LightpandaPath != "/env/lp" {
		t.Fatalf("env precedence mismatch: %+v", res)
	}

	// 3. Explicit API overrides env and config file.
	res, err = ResolveConfig(Config{
		Engine:         "chromium",
		ChromePath:     "/api/chrome",
		LightpandaPath: "/api/lp",
		Getenv:         getenv,
	}, KindChromium)
	if err != nil {
		t.Fatal(err)
	}
	if res.Requested != KindChromium || res.EngineSource != "api" || res.ChromePath != "/api/chrome" || res.LightpandaPath != "/api/lp" {
		t.Fatalf("api precedence mismatch: %+v", res)
	}

	// 4. Unset all yields DefaultKind.
	res, err = ResolveConfig(Config{Getenv: func(string) string { return "" }}, KindChromium)
	if err != nil {
		t.Fatal(err)
	}
	if res.Requested != DefaultKind || res.EngineSource != "default" {
		t.Fatalf("default precedence mismatch: %+v", res)
	}
}

func TestResolveConfigValidationAndRejection(t *testing.T) {
	noEnv := func(string) string { return "" }

	for _, bad := range []string{"firefox", "webkit", "chrome", "lp"} {
		if _, err := ResolveConfig(Config{Engine: bad, Getenv: noEnv}, KindChromium); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for API engine %q, got %v", bad, err)
		}
		if _, err := ResolveConfig(Config{Getenv: func(k string) string {
			if k == EnvBrowserEngine {
				return bad
			}
			return ""
		}}, KindChromium); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("expected ErrInvalidConfig for env engine %q, got %v", bad, err)
		}
	}

	tmp := t.TempDir()
	unknownFieldCfg := filepath.Join(tmp, "unknown.json")
	if err := os.WriteFile(unknownFieldCfg, []byte(`{"engine":"chromium","unknown_flag":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveConfig(Config{ConfigPath: unknownFieldCfg, Getenv: noEnv}, KindChromium); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on unknown JSON field, got %v", err)
	}

	trailingCfg := filepath.Join(tmp, "trailing.json")
	if err := os.WriteFile(trailingCfg, []byte(`{"engine":"chromium"}{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveConfig(Config{ConfigPath: trailingCfg, Getenv: noEnv}, KindChromium); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on trailing JSON, got %v", err)
	}

	if _, err := ResolveConfig(Config{ConfigPath: filepath.Join(tmp, "missing.json"), Getenv: noEnv}, KindChromium); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig on explicit missing config file, got %v", err)
	}

	if runtime.GOOS != "windows" {
		target := filepath.Join(tmp, "real.json")
		link := filepath.Join(tmp, "link.json")
		_ = os.WriteFile(target, []byte(`{"engine":"chromium"}`), 0o600)
		if err := os.Symlink(target, link); err == nil {
			if _, err := ResolveConfig(Config{ConfigPath: link, Getenv: noEnv}, KindChromium); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig on symlink config file, got %v", err)
			}
		}
	}
}

func TestSelectExplicitNeverFallsBackAndAutoOrderDiagnostics(t *testing.T) {
	noEnv := func(string) string { return "" }

	// Explicit lightpanda fails -> NEVER falls back to chromium even when chromium succeeds.
	chromCalls := 0
	reg := NewRegistry(
		&fakeEngine{kind: KindChromium, binPath: "/bin/chrome", probed: &chromCalls},
		&fakeEngine{kind: KindLightpanda, probeErr: &UnavailableError{Engine: KindLightpanda, Reason: "missing binary"}},
	)
	res, err := Select(context.Background(), Config{Engine: "lightpanda", Getenv: noEnv}, reg, KindChromium)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable for explicit lightpanda, got %v", err)
	}
	if chromCalls != 0 {
		t.Fatalf("explicit lightpanda must never probe chromium, got %d calls", chromCalls)
	}
	if res == nil || res.Diagnostic.FallbackUsed {
		t.Fatalf("explicit failure must not report FallbackUsed: %+v", res)
	}

	// Explicit chromium fails -> NEVER falls back to lightpanda even when lightpanda succeeds.
	lpCalls := 0
	reg2 := NewRegistry(
		&fakeEngine{kind: KindChromium, probeErr: &UnavailableError{Engine: KindChromium, Reason: "missing chrome"}},
		&fakeEngine{kind: KindLightpanda, binPath: "/bin/lp", probed: &lpCalls},
	)
	res, err = Select(context.Background(), Config{Engine: "chromium", Getenv: noEnv}, reg2, KindChromium)
	if !errors.Is(err, ErrUnavailable) || lpCalls != 0 || res.Diagnostic.FallbackUsed {
		t.Fatalf("explicit chromium fell back or returned wrong err=%v lpCalls=%d diag=%+v", err, lpCalls, res)
	}

	// Auto with default=chromium: falls back to lightpanda ONLY when chromium fails, emitting diagnostic.
	res, err = Select(context.Background(), Config{Engine: "auto", Getenv: noEnv}, reg2, KindChromium)
	if err != nil {
		t.Fatalf("auto fallback unexpected err: %v", err)
	}
	if res.Engine.Name() != KindLightpanda || !res.Diagnostic.FallbackUsed || res.Diagnostic.RequestedEngine != KindAuto || res.Diagnostic.SelectedEngine != KindLightpanda {
		t.Fatalf("auto fallback diagnostic mismatch: %+v", res.Diagnostic)
	}
	if len(res.Diagnostic.Attempts) != 2 || res.Diagnostic.Attempts[0].Engine != KindChromium || res.Diagnostic.Attempts[0].OK || !res.Diagnostic.Attempts[1].OK {
		t.Fatalf("unexpected auto attempts trace: %+v", res.Diagnostic.Attempts)
	}

	// Verify LogDiagnostic emits structured warning only on fallback.
	var logBuf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logBuf, nil)))
	defer slog.SetDefault(prevLogger)
	LogDiagnostic(res.Diagnostic)
	if !strings.Contains(logBuf.String(), `"selected_engine":"lightpanda"`) || !strings.Contains(logBuf.String(), `"requested_engine":"auto"`) {
		t.Fatalf("structured fallback log missing expected fields: %s", logBuf.String())
	}

	// Auto with simulated flipped default=lightpanda: chooses lightpanda first without fallback.
	chromCalls = 0
	lpCalls = 0
	reg3 := NewRegistry(
		&fakeEngine{kind: KindChromium, binPath: "/bin/chrome", probed: &chromCalls},
		&fakeEngine{kind: KindLightpanda, binPath: "/bin/lp", probed: &lpCalls},
	)
	res, err = Select(context.Background(), Config{Engine: "auto", Getenv: noEnv}, reg3, KindLightpanda)
	if err != nil {
		t.Fatal(err)
	}
	if res.Engine.Name() != KindLightpanda || res.Diagnostic.FallbackUsed || chromCalls != 0 {
		t.Fatalf("post-flip auto order should pick lightpanda without touching chromium: diag=%+v chromCalls=%d", res.Diagnostic, chromCalls)
	}
}

func TestChromiumAdapterProbeBinaryAndCapabilities(t *testing.T) {
	adapter := NewChromiumAdapter()
	dir := t.TempDir()

	// Directory is rejected.
	_, err := adapter.ProbeBinary(context.Background(), ResolvedConfig{ChromePath: dir})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("directory should fail with ErrUnavailable, got %v", err)
	}

	// Non-executable file on POSIX rejected.
	bin := filepath.Join(dir, "chrome-fake")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if _, err := adapter.ProbeBinary(context.Background(), ResolvedConfig{ChromePath: bin}); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("non-executable binary should fail on Unix, got %v", err)
		}
		if err := os.Chmod(bin, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	got, err := adapter.ProbeBinary(context.Background(), ResolvedConfig{ChromePath: bin})
	if err != nil || got != bin {
		t.Fatalf("valid binary ProbeBinary failed: got=%q err=%v", got, err)
	}

	conn := &fakeCDPConn{
		fn: func(_ context.Context, _, method string, _, result any) error {
			if method != "Browser.getVersion" {
				t.Fatalf("unexpected method %s", method)
			}
			b, _ := json.Marshal(map[string]any{
				"product":         "HeadlessChrome/131.0.6778.85",
				"protocolVersion": "1.3",
			})
			return json.Unmarshal(b, result)
		},
	}
	caps, err := adapter.Probe(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	if caps.Engine != KindChromium || caps.Version != "HeadlessChrome/131.0.6778.85" || caps.Transport != "pipe" || !caps.HasScreenshot {
		t.Fatalf("unexpected chromium capabilities: %+v", caps)
	}
}

func TestToSafetyErrorMapping(t *testing.T) {
	cases := []struct {
		err      error
		wantCode safety.ErrorCode
		reason   string
	}{
		{&ConfigError{Field: "engine", Value: "bad"}, safety.ErrCodePolicyDenied, "INVALID_ENGINE_CONFIG"},
		{&UnavailableError{Engine: KindLightpanda, Reason: "missing"}, safety.ErrCodePolicyDenied, "ENGINE_UNAVAILABLE"},
		{&UnsupportedError{Engine: KindLightpanda, Method: "Page.foo"}, safety.ErrCodePolicyDenied, "UNSUPPORTED_ENGINE_CAPABILITY"},
		{&CrashedError{Engine: KindLightpanda, Cause: errors.New("exit 1")}, safety.ErrCodeSessionDead, "ENGINE_CRASH"},
	}
	for _, tc := range cases {
		mapped := ToSafetyError(tc.err)
		var se *safety.SafetyError
		if !errors.As(mapped, &se) {
			t.Fatalf("ToSafetyError(%v) did not return SafetyError: %T", tc.err, mapped)
		}
		if se.Code != tc.wantCode || se.Reason != tc.reason {
			t.Fatalf("mapped %+v, want code=%s reason=%s", se, tc.wantCode, tc.reason)
		}
	}
}
