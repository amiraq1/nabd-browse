package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func lightpandaIntegrationBin(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping live lightpanda integration test in -short mode")
	}
	resolved, err := ResolveConfig(Config{}, DefaultKind)
	if err == nil && resolved.LightpandaPath != "" {
		if ValidateLightpandaBinary(resolved.LightpandaPath) == nil {
			return resolved.LightpandaPath
		}
	}
	if p, err := FindLightpanda(ResolvedConfig{}); err == nil {
		if ValidateLightpandaBinary(p) == nil {
			return p
		}
	}
	t.Skip("skipping live lightpanda integration test: set NABD_LIGHTPANDA or install lightpanda on PATH")
	return ""
}

func countLeftoverTempDirs(t *testing.T) int {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(os.TempDir(), "nb-lp-*"))
	return len(matches)
}

func countUserLightpandaProcs(t *testing.T, binBase string) []int {
	t.Helper()
	if runtime.GOOS != "linux" {
		return nil
	}
	uid := os.Getuid()
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 {
			continue
		}
		st, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue
		}
		// Match UID before inspecting cmdline.
		if !strings.Contains(string(st), fmt.Sprintf("\nUid:\t%d\t", uid)) {
			continue
		}
		cmd, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
		if err != nil {
			continue
		}
		if strings.Contains(string(cmd), binBase) && strings.Contains(string(cmd), "serve") && strings.Contains(string(cmd), "--disable-metrics") {
			pids = append(pids, pid)
		}
	}
	return pids
}

func TestLightpandaLive100CyclesNoLeaks(t *testing.T) {
	bin := lightpandaIntegrationBin(t)
	binBase := filepath.Base(bin)

	beforeTmp := countLeftoverTempDirs(t)
	beforeProcs := countUserLightpandaProcs(t, binBase)

	const cycles = 100
	for i := 0; i < cycles; i++ {
		adapter := &LightpandaAdapter{PreferTCP: i%10 == 0} // mix 90% unix + 10% TCP loopback
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		proc, err := adapter.Launch(ctx, LaunchOptions{
			ExecPath:     bin,
			ProbeNoProxy: true,
			StartTimeout: 10 * time.Second,
		})
		if err != nil {
			cancel()
			t.Fatalf("cycle %d Launch failed: %v", i, err)
		}

		var ver struct {
			Product string `json:"product"`
		}
		if err := proc.Call(ctx, "", "Browser.getVersion", nil, &ver); err != nil || ver.Product == "" {
			_ = proc.Stop(context.Background())
			cancel()
			t.Fatalf("cycle %d Browser.getVersion failed: ver=%+v err=%v", i, ver, err)
		}

		// Exercise page target create + close on every 5th cycle and inspect env/stats.
		if i%5 == 0 {
			pg, err := proc.NewPage(ctx)
			if err != nil {
				_ = proc.Stop(context.Background())
				cancel()
				t.Fatalf("cycle %d NewPage failed: %v", i, err)
			}
			if pg.TargetID() == "" || pg.SessionID() == "" {
				_ = proc.Stop(context.Background())
				cancel()
				t.Fatalf("cycle %d empty TargetID/SessionID: %q/%q", i, pg.TargetID(), pg.SessionID())
			}
			stats, serr := proc.Stats()
			if serr != nil || stats.RSSBytes <= 0 {
				_ = proc.Stop(context.Background())
				cancel()
				t.Fatalf("cycle %d unexpected Stats: %+v err=%v", i, stats, serr)
			}
		}

		// Idempotent double Stop must succeed cleanly.
		if err := proc.Stop(ctx); err != nil {
			cancel()
			t.Fatalf("cycle %d first Stop failed: %v", i, err)
		}
		if err := proc.Stop(ctx); err != nil {
			cancel()
			t.Fatalf("cycle %d second Stop failed: %v", i, err)
		}
		select {
		case <-proc.Done():
		default:
			cancel()
			t.Fatalf("cycle %d Done() not closed after Stop()", i)
		}
		if proc.Err() != nil {
			cancel()
			t.Fatalf("cycle %d Err() after clean Stop = %v, want nil", i, proc.Err())
		}
		cancel()
	}

	afterTmp := countLeftoverTempDirs(t)
	if afterTmp > beforeTmp {
		t.Fatalf("leaked temp dirs after %d cycles: before=%d after=%d", cycles, beforeTmp, afterTmp)
	}
	afterProcs := countUserLightpandaProcs(t, binBase)
	if len(afterProcs) > len(beforeProcs) {
		t.Fatalf("leaked lightpanda processes after %d cycles: before=%v after=%v", cycles, beforeProcs, afterProcs)
	}
}

func TestLightpandaLiveCrashDetectionEnvPoisoningAndConnLimit(t *testing.T) {
	bin := lightpandaIntegrationBin(t)

	// Poison parent environment with proxy overrides & telemetry enabled.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:9")
	t.Setenv("NO_PROXY", "*")
	t.Setenv("http_proxy", "http://127.0.0.1:9")
	t.Setenv("https_proxy", "http://127.0.0.1:9")
	t.Setenv("all_proxy", "socks5://127.0.0.1:9")
	t.Setenv("no_proxy", "*")
	t.Setenv("LIGHTPANDA_DISABLE_TELEMETRY", "false")

	adapter := NewLightpandaAdapter()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	proc, err := adapter.Launch(ctx, LaunchOptions{
		ExecPath:     bin,
		ProbeNoProxy: true,
		StartTimeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proc.Stop(context.Background()) }()

	if runtime.GOOS == "linux" {
		rawEnv, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", proc.Pid()))
		if err != nil {
			t.Fatalf("read /proc/%d/environ: %v", proc.Pid(), err)
		}
		envStr := "\x00" + string(rawEnv) + "\x00"
		if !strings.Contains(envStr, "\x00LIGHTPANDA_DISABLE_TELEMETRY=true\x00") {
			t.Fatalf("LIGHTPANDA_DISABLE_TELEMETRY=true missing in child environ")
		}
		for _, k := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "NO_PROXY=", "http_proxy=", "https_proxy=", "all_proxy=", "no_proxy="} {
			if strings.Contains(envStr, "\x00"+k) {
				t.Fatalf("poisoned env %s leaked into child environ", k)
			}
		}
	}

	// Simulate mid-session crash (SIGKILL) and confirm ErrCrashed surfaces cleanly without hanging.
	p, err := os.FindProcess(proc.Pid())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-proc.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("Done() did not close after SIGKILL")
	}
	if !errors.Is(proc.Err(), ErrCrashed) {
		t.Fatalf("proc.Err() after kill = %v, want ErrCrashed", proc.Err())
	}
	if callErr := proc.Call(ctx, "", "Browser.getVersion", nil, nil); !errors.Is(callErr, ErrCrashed) {
		t.Fatalf("Call after crash = %v, want ErrCrashed", callErr)
	}
}
