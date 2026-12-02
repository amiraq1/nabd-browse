package cdp

// Benchmark harness for docs/migration/bench/. Run with:
//
//	NABD_LIGHTPANDA=/path/to/lightpanda go test ./internal/cdp/ -run '^$' \
//	    -bench 'BenchmarkLightpandaColdStart' -benchtime 30x -count 1
//
// The same harness is intended to run against Chromium once a baseline engine
// is available on the benchmarking host (see docs/migration/bench/README.md).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func BenchmarkLightpandaColdStart(b *testing.B) {
	exe := os.Getenv("NABD_LIGHTPANDA")
	if exe == "" {
		b.Skip("NABD_LIGHTPANDA not set")
	}
	// Discard warm-up samples as the brief requires.
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		br, err := LaunchLightpanda(ctx, LightpandaOptions{ExecPath: exe, ProbeNoProxy: true, StartTimeout: 25 * time.Second})
		cancel()
		if err == nil {
			_ = br.Close()
		}
	}
	b.ResetTimer()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		br, err := LaunchLightpanda(ctx, LightpandaOptions{ExecPath: exe, ProbeNoProxy: true, StartTimeout: 25 * time.Second})
		if err != nil {
			cancel()
			b.Fatalf("launch: %v", err)
		}
		var ver struct {
			Product string `json:"product"`
		}
		_ = br.Call(ctx, "", "Browser.getVersion", nil, &ver)
		cancel()
		_ = br.Close()
	}
}

// TestLightpandaMemorySample records RSS/PSS of the engine after a navigation,
// because the product's SESSION_DEAD MEMORY_LIMIT depends on it.
func TestLightpandaMemorySample(t *testing.T) {
	exe := os.Getenv("NABD_LIGHTPANDA")
	if exe == "" {
		t.Skip("NABD_LIGHTPANDA not set")
	}
	b := newLightpanda(t)
	srv := newLocalFixture(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	page, err := b.NewPage(ctx)
	if err != nil {
		t.Fatalf("NewPage: %v", err)
	}
	if err := page.Navigate(ctx, srv+"/rtl-arabic.html"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	time.Sleep(300 * time.Millisecond)

	status, err := os.ReadFile("/proc/" + strconv.Itoa(b.Pid()) + "/status")
	if err != nil {
		t.Skipf("no /proc status: %v", err)
	}
	var rssKB, hwmKB int
	for _, line := range strings.Split(string(status), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "VmRSS:":
			rssKB, _ = strconv.Atoi(f[1])
		case "VmHWM:":
			hwmKB, _ = strconv.Atoi(f[1])
		}
	}
	if rollup, err := os.ReadFile("/proc/" + strconv.Itoa(b.Pid()) + "/smaps_rollup"); err == nil {
		for _, line := range strings.Split(string(rollup), "\n") {
			if strings.HasPrefix(line, "Pss:") {
				t.Logf("PSS: %s", strings.TrimSpace(strings.TrimPrefix(line, "Pss:")))
			}
		}
	}
	t.Logf("VmRSS=%d kB VmHWM=%d kB", rssKB, hwmKB)
	if rssKB <= 0 {
		t.Fatalf("could not read engine RSS")
	}
}

func newLocalFixture(t *testing.T) (url string) {
	t.Helper()
	srv := httptest.NewServer(http.FileServer(http.Dir(filepath.Join("..", "..", "testdata", "pages"))))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestLightpandaColdStartSamples produces raw samples with p50/p95/min/max,
// which BenchmarkN alone does not report.
func TestLightpandaColdStartSamples(t *testing.T) {
	exe := os.Getenv("NABD_LIGHTPANDA")
	if exe == "" {
		t.Skip("NABD_LIGHTPANDA not set")
	}
	const n = 30
	samples := make([]time.Duration, 0, n)
	for i := 0; i < n+2; i++ { // 2 warm-up runs, discarded
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		br, err := LaunchLightpanda(ctx, LightpandaOptions{ExecPath: exe, ProbeNoProxy: true, StartTimeout: 25 * time.Second})
		if err != nil {
			cancel()
			t.Fatalf("launch %d: %v", i, err)
		}
		var ver struct {
			Product string `json:"product"`
		}
		_ = br.Call(ctx, "", "Browser.getVersion", nil, &ver)
		cancel()
		_ = br.Close()
		if i >= 2 {
			samples = append(samples, time.Since(start))
		}
	}
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	pct := func(p float64) time.Duration {
		idx := int(float64(len(samples)-1) * p)
		return samples[idx]
	}
	mean := time.Duration(0)
	for _, s := range samples {
		mean += s
	}
	mean /= time.Duration(len(samples))
	t.Logf("N=%d cold_start min=%s p50=%s p95=%s max=%s mean=%s",
		len(samples), samples[0], pct(0.50), pct(0.95), samples[len(samples)-1], mean)
	if pct(0.95) <= 0 {
		t.Fatal("p95 must be positive")
	}
}
