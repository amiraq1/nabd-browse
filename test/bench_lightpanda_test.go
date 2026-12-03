//go:build linux

package test

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	nabdbrowse "github.com/amiraq1/nabd-browse"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/session"
)

type procSample struct {
	pid   int
	ppid  int
	comm  string
	cpuMS float64
	rssKB int64
	pssKB int64
}

func readAllProcSamples() []procSample {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []procSample
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		rawStat, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "stat"))
		if err != nil {
			continue
		}
		s := string(rawStat)
		lparen := strings.IndexByte(s, '(')
		rparen := strings.LastIndexByte(s, ')')
		if lparen < 0 || rparen <= lparen || rparen+2 >= len(s) {
			continue
		}
		comm := s[lparen+1 : rparen]
		fields := strings.Fields(s[rparen+2:])
		if len(fields) < 13 {
			continue
		}
		ppid, _ := strconv.Atoi(fields[1])
		utime, _ := strconv.ParseInt(fields[11], 10, 64)
		stime, _ := strconv.ParseInt(fields[12], 10, 64)
		// Linux x86_64 USER_HZ is 100 ticks/sec => 10ms per tick.
		cpuMS := float64(utime+stime) * 10.0

		var rssKB, pssKB int64
		if st, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "status")); err == nil {
			for _, ln := range strings.Split(string(st), "\n") {
				if strings.HasPrefix(ln, "VmRSS:") {
					f := strings.Fields(ln)
					if len(f) >= 2 {
						rssKB, _ = strconv.ParseInt(f[1], 10, 64)
					}
					break
				}
			}
		}
		if sm, err := os.ReadFile(filepath.Join("/proc", ent.Name(), "smaps_rollup")); err == nil {
			for _, ln := range strings.Split(string(sm), "\n") {
				if strings.HasPrefix(ln, "Pss:") {
					f := strings.Fields(ln)
					if len(f) >= 2 {
						pssKB, _ = strconv.ParseInt(f[1], 10, 64)
					}
					break
				}
			}
		} else {
			pssKB = rssKB
		}
		out = append(out, procSample{
			pid:   pid,
			ppid:  ppid,
			comm:  comm,
			cpuMS: cpuMS,
			rssKB: rssKB,
			pssKB: pssKB,
		})
	}
	return out
}

func collectDescendantProcs(rootPID int) []procSample {
	all := readAllProcSamples()
	byParent := make(map[int][]procSample, len(all))
	for _, p := range all {
		byParent[p.ppid] = append(byParent[p.ppid], p)
	}
	var res []procSample
	queue := []int{rootPID}
	seen := map[int]bool{rootPID: true}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, ch := range byParent[cur] {
			if seen[ch.pid] {
				continue
			}
			seen[ch.pid] = true
			res = append(res, ch)
			queue = append(queue, ch.pid)
		}
	}
	return res
}

func sumTreeUsage(procs []procSample) (rssMiB, pssMiB, cpuMS float64, count int) {
	var rss, pss int64
	for _, p := range procs {
		rss += p.rssKB
		pss += p.pssKB
		cpuMS += p.cpuMS
	}
	return float64(rss) / 1024.0, float64(pss) / 1024.0, cpuMS, len(procs)
}

func waitZeroDescendantProcs(rootPID int, timeout time.Duration) int {
	deadline := time.Now().Add(timeout)
	for {
		procs := collectDescendantProcs(rootPID)
		if len(procs) == 0 || time.Now().After(deadline) {
			return len(procs)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

type benchSummaryStats struct {
	Count int     `json:"count"`
	Min   float64 `json:"min"`
	P50   float64 `json:"p50"`
	P95   float64 `json:"p95"`
	Max   float64 `json:"max"`
	Mean  float64 `json:"mean"`
}

func summarizeValues(vals []float64) benchSummaryStats {
	if len(vals) == 0 {
		return benchSummaryStats{}
	}
	sorted := append([]float64(nil), vals...)
	slices.Sort(sorted)
	var sum float64
	for _, v := range sorted {
		sum += v
	}
	pct := func(p float64) float64 {
		idx := int(math.Ceil(p*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return math.Round(sorted[idx]*1000) / 1000
	}
	return benchSummaryStats{
		Count: len(sorted),
		Min:   math.Round(sorted[0]*1000) / 1000,
		P50:   pct(0.50),
		P95:   pct(0.95),
		Max:   math.Round(sorted[len(sorted)-1]*1000) / 1000,
		Mean:  math.Round((sum/float64(len(sorted)))*1000) / 1000,
	}
}

type concurrencyBenchRow struct {
	Concurrency    int     `json:"concurrency"`
	TotalWallMS    float64 `json:"total_wall_ms"`
	SessionP50MS   float64 `json:"session_p50_ms"`
	SessionMaxMS   float64 `json:"session_max_ms"`
	PeakTreeRSSMiB float64 `json:"peak_tree_rss_mib"`
	PeakTreePSSMiB float64 `json:"peak_tree_pss_mib"`
	PeakProcCount  int     `json:"peak_proc_count"`
	Failures       int     `json:"failures"`
	LeakedPIDs     int     `json:"leaked_pids"`
}

type engineBenchReport struct {
	Engine        string                       `json:"engine"`
	BinaryPath    string                       `json:"binary_path"`
	WarmupCycles  int                          `json:"warmup_cycles"`
	MeasuredRuns  int                          `json:"measured_runs"`
	FirstOpenMS   float64                      `json:"first_open_ms"`
	Stats         map[string]benchSummaryStats `json:"stats"`
	RawSamples    map[string][]float64         `json:"raw_samples"`
	Concurrency   []concurrencyBenchRow        `json:"concurrency"`
	HeavyRSSMiB   float64                      `json:"heavy_page_tree_rss_mib"`
	HeavyPSSMiB   float64                      `json:"heavy_page_tree_pss_mib"`
	HeavyProcCnt  int                          `json:"heavy_page_proc_count"`
	WorkloadCPUMS float64                      `json:"in_session_workload_cpu_ms"`
}

func TestBenchmarkLightpandaVsChromium(t *testing.T) {
	if os.Getenv("NABD_RUN_BENCHMARKS") != "1" {
		t.Skip("set NABD_RUN_BENCHMARKS=1 (or run scripts/bench.sh) to execute benchmarks")
	}
	if testing.Short() {
		t.Skip("skipping benchmarks in -short mode")
	}
	if !egress.NetnsSupported() {
		t.Fatal("unprivileged netns required for Phase G benchmarks")
	}

	t.Setenv("NABD_PARITY_REQUIRE_BOTH", "1")
	engines := resolveParityEngines(t)
	root := findRepoRoot(t)
	pagesDir := filepath.Join(root, "testdata", "pages")
	rtlBytes, err := os.ReadFile(filepath.Join(pagesDir, "rtl-arabic.html"))
	if err != nil {
		t.Fatal(err)
	}
	hugeBytes, err := os.ReadFile(filepath.Join(pagesDir, "huge-page.html"))
	if err != nil {
		t.Fatal(err)
	}

	const interactHTML = `<!doctype html>
<html lang="ar" dir="rtl">
<head><meta charset="utf-8"><title>اختبار التفاعل المعياري</title></head>
<body>
  <h1 id="hdr">قياس الأداء</h1>
  <label for="q">المدخل</label>
  <input id="q" type="text">
  <button id="go" type="button" onclick="var c=window.__cnt=(window.__cnt||0)+1;document.getElementById('out').textContent='run:'+c;">تحديث</button>
  <p id="out">run:0</p>
</body>
</html>`

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/bench-rtl.html":
			_, _ = w.Write(rtlBytes)
		case "/bench-huge.html":
			_, _ = w.Write(hugeBytes)
		case "/bench-interact.html":
			_, _ = io.WriteString(w, interactHTML)
		default:
			http.NotFound(w, r)
		}
	})

	const warmupCount = 3
	const measuredN = 30
	selfPID := os.Getpid()

	var allReports []engineBenchReport

	for _, eng := range engines {
		configureParityEngine(t, eng)
		if rem := waitZeroDescendantProcs(selfPID, 3*time.Second); rem != 0 {
			t.Fatalf("unexpected residual descendant procs before %s bench: %d", eng.name, rem)
		}

		ctx := session.WithTestOrigin(context.Background(), "bench.test", handler)
		rep := engineBenchReport{
			Engine:       eng.name,
			BinaryPath:   eng.execPath,
			WarmupCycles: warmupCount,
			MeasuredRuns: measuredN,
			Stats:        make(map[string]benchSummaryStats),
			RawSamples:   make(map[string][]float64),
		}

		// 1. Lifecycle bench: Open, Goto(rtl-arabic), active tree RSS/PSS, Close.
		var openSamples, closeSamples, activeRSS, activePSS []float64
		for i := -warmupCount; i < measuredN; i++ {
			tOpen := time.Now()
			sess, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
				Mode:        nabdbrowse.ModeReadOnly,
				ProfileMode: nabdbrowse.ProfileEphemeral,
			})
			if err != nil {
				t.Fatalf("[%s] Open iter %d: %v", eng.name, i, err)
			}
			openMS := float64(time.Since(tOpen).Microseconds()) / 1000.0
			if _, err := sess.Goto(ctx, "http://bench.test/bench-rtl.html"); err != nil {
				_ = sess.Close()
				t.Fatalf("[%s] Goto iter %d: %v", eng.name, i, err)
			}
			rss, pss, _, _ := sumTreeUsage(collectDescendantProcs(selfPID))

			tClose := time.Now()
			if err := sess.Close(); err != nil {
				t.Fatalf("[%s] Close iter %d: %v", eng.name, i, err)
			}
			if rem := waitZeroDescendantProcs(selfPID, 5*time.Second); rem != 0 {
				t.Fatalf("[%s] %d leaked processes after Close iter %d", eng.name, rem, i)
			}
			closeMS := float64(time.Since(tClose).Microseconds()) / 1000.0

			if i == -warmupCount {
				rep.FirstOpenMS = math.Round(openMS*1000) / 1000
			}
			if i >= 0 {
				openSamples = append(openSamples, openMS)
				closeSamples = append(closeSamples, closeMS)
				activeRSS = append(activeRSS, rss)
				activePSS = append(activePSS, pss)
			}
		}
		rep.RawSamples["open_ms"] = openSamples
		rep.RawSamples["close_ms"] = closeSamples
		rep.RawSamples["active_rss_mib"] = activeRSS
		rep.RawSamples["active_pss_mib"] = activePSS

		// 2. Warm in-session operations (N=30 after 3 warmup iterations each).
		sess, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
			Mode:        nabdbrowse.ModeInteractiveApproval,
			ProfileMode: nabdbrowse.ProfileEphemeral,
		})
		if err != nil {
			t.Fatalf("[%s] warm session Open: %v", eng.name, err)
		}

		_, _, startCPUMS, _ := sumTreeUsage(collectDescendantProcs(selfPID))

		measureInSess := func(metric string, fn func() error) {
			var samples []float64
			for i := -warmupCount; i < measuredN; i++ {
				t0 := time.Now()
				if err := fn(); err != nil {
					_ = sess.Close()
					t.Fatalf("[%s] %s iter %d: %v", eng.name, metric, i, err)
				}
				ms := float64(time.Since(t0).Microseconds()) / 1000.0
				if i >= 0 {
					samples = append(samples, ms)
				}
			}
			rep.RawSamples[metric] = samples
		}

		measureInSess("nav_rtl_ms", func() error {
			_, err := sess.Goto(ctx, "http://bench.test/bench-rtl.html")
			return err
		})
		measureInSess("snapshot_rtl_ms", func() error {
			_, err := sess.Snapshot(ctx)
			return err
		})
		measureInSess("nav_huge_ms", func() error {
			_, err := sess.Goto(ctx, "http://bench.test/bench-huge.html")
			return err
		})
		measureInSess("snapshot_huge_ms", func() error {
			_, err := sess.Snapshot(ctx)
			return err
		})
		measureInSess("extract_md_huge_ms", func() error {
			_, err := sess.ExtractWithOptions(ctx, nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatMarkdown})
			return err
		})
		hRSS, hPSS, endCPUMS, hProcs := sumTreeUsage(collectDescendantProcs(selfPID))
		rep.HeavyRSSMiB = math.Round(hRSS*1000) / 1000
		rep.HeavyPSSMiB = math.Round(hPSS*1000) / 1000
		rep.HeavyProcCnt = hProcs
		rep.WorkloadCPUMS = math.Round((endCPUMS-startCPUMS)*1000) / 1000

		if _, err := sess.Goto(ctx, "http://bench.test/bench-interact.html"); err != nil {
			_ = sess.Close()
			t.Fatal(err)
		}
		iterCounter := 0
		measureInSess("interact_fill_click_ms", func() error {
			iterCounter++
			sn, err := sess.Snapshot(ctx)
			if err != nil {
				return err
			}
			inp, ok := findParityNode(sn.Nodes, "textbox", "المدخل")
			if !ok {
				return fmt.Errorf("missing textbox in %+v", sn.Nodes)
			}
			if _, ok := findParityNode(sn.Nodes, "button", "تحديث"); !ok {
				return fmt.Errorf("missing button in %+v", sn.Nodes)
			}
			if _, err := sess.Fill(ctx, sn.Ref(inp.Ref), fmt.Sprintf("تجربة-%d", iterCounter)); err != nil {
				return err
			}
			sn2, err := sess.Snapshot(ctx)
			if err != nil {
				return err
			}
			btn2, ok := findParityNode(sn2.Nodes, "button", "تحديث")
			if !ok {
				return fmt.Errorf("missing button after fill")
			}
			_, err = sess.Click(ctx, sn2.Ref(btn2.Ref))
			return err
		})

		if err := sess.Close(); err != nil {
			t.Fatalf("[%s] warm session Close: %v", eng.name, err)
		}
		if rem := waitZeroDescendantProcs(selfPID, 5*time.Second); rem != 0 {
			t.Fatalf("[%s] %d leaked processes after warm session", eng.name, rem)
		}

		for metric, vals := range rep.RawSamples {
			rep.Stats[metric] = summarizeValues(vals)
		}

		// 3. Concurrency sweep: 1, 2, 4, 8 simultaneous live sessions.
		for _, conc := range []int{1, 2, 4, 8} {
			var wg sync.WaitGroup
			var peakReady sync.WaitGroup
			peakReady.Add(conc)
			releaseCh := make(chan struct{})

			sessDurs := make([]float64, conc)
			var mu sync.Mutex
			failures := 0

			tStart := time.Now()
			for idx := 0; idx < conc; idx++ {
				wg.Add(1)
				go func(worker int) {
					defer wg.Done()
					t0 := time.Now()
					s, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
						Mode:        nabdbrowse.ModeReadOnly,
						ProfileMode: nabdbrowse.ProfileEphemeral,
					})
					if err != nil {
						mu.Lock()
						failures++
						mu.Unlock()
						peakReady.Done()
						return
					}
					if _, err := s.Goto(ctx, "http://bench.test/bench-rtl.html"); err != nil {
						mu.Lock()
						failures++
						mu.Unlock()
					} else if _, err := s.Snapshot(ctx); err != nil {
						mu.Lock()
						failures++
						mu.Unlock()
					}
					sessDurs[worker] = float64(time.Since(t0).Microseconds()) / 1000.0
					peakReady.Done()
					<-releaseCh
					if err := s.Close(); err != nil {
						mu.Lock()
						failures++
						mu.Unlock()
					}
				}(idx)
			}

			peakReady.Wait()
			pRSS, pPSS, _, pProcs := sumTreeUsage(collectDescendantProcs(selfPID))
			close(releaseCh)
			wg.Wait()
			totalWallMS := float64(time.Since(tStart).Microseconds()) / 1000.0
			leaks := waitZeroDescendantProcs(selfPID, 5*time.Second)

			ds := summarizeValues(sessDurs)
			rep.Concurrency = append(rep.Concurrency, concurrencyBenchRow{
				Concurrency:    conc,
				TotalWallMS:    math.Round(totalWallMS*1000) / 1000,
				SessionP50MS:   ds.P50,
				SessionMaxMS:   ds.Max,
				PeakTreeRSSMiB: math.Round(pRSS*1000) / 1000,
				PeakTreePSSMiB: math.Round(pPSS*1000) / 1000,
				PeakProcCount:  pProcs,
				Failures:       failures,
				LeakedPIDs:     leaks,
			})
			if failures > 0 || leaks > 0 {
				t.Errorf("[%s] concurrency=%d had failures=%d leaks=%d", eng.name, conc, failures, leaks)
			}
		}

		allReports = append(allReports, rep)
	}

	// Write raw JSON, CSV, and Markdown summary under docs/migration/bench/.
	benchDir := filepath.Join(root, "docs", "migration", "bench")
	if err := os.MkdirAll(benchDir, 0o755); err != nil {
		t.Fatal(err)
	}

	rawJSON, err := json.MarshalIndent(map[string]any{
		"generated_at_utc": time.Now().UTC().Format(time.RFC3339),
		"os":               runtime.GOOS + "/" + runtime.GOARCH,
		"go_version":       runtime.Version(),
		"reports":          allReports,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(benchDir, "raw-samples.json"), rawJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	var csvBuf strings.Builder
	cw := csv.NewWriter(&csvBuf)
	_ = cw.Write([]string{"engine", "metric", "iteration", "value", "unit"})
	unitOf := func(m string) string {
		if strings.HasSuffix(m, "_mib") {
			return "MiB"
		}
		return "ms"
	}
	for _, r := range allReports {
		metrics := make([]string, 0, len(r.RawSamples))
		for m := range r.RawSamples {
			metrics = append(metrics, m)
		}
		slices.Sort(metrics)
		for _, m := range metrics {
			u := unitOf(m)
			for i, v := range r.RawSamples[m] {
				_ = cw.Write([]string{r.Engine, m, strconv.Itoa(i), fmt.Sprintf("%.3f", v), u})
			}
		}
	}
	cw.Flush()
	if err := os.WriteFile(filepath.Join(benchDir, "samples.csv"), []byte(csvBuf.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	summaryMD := buildBenchSummaryMarkdown(allReports)
	if err := os.WriteFile(filepath.Join(benchDir, "summary.md"), []byte(summaryMD), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Log("\n" + summaryMD)
}

func buildBenchSummaryMarkdown(reports []engineBenchReport) string {
	var b strings.Builder
	b.WriteString("# Engine Benchmarks: Chromium vs Lightpanda (Phase G)\n\n")
	fmt.Fprintf(&b, "- **Generated (UTC):** %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "- **Host:** `%s/%s` (%s), `N=%d` measured runs after `%d` warmup runs per metric\n",
		runtime.GOOS, runtime.GOARCH, runtime.Version(), reports[0].MeasuredRuns, reports[0].WarmupCycles)
	b.WriteString("- **Methodology:** Executed on the identical WSL2 host against deterministic local `session.WithTestOrigin` fixtures (`rtl-arabic.html`, `huge-page.html`, interactive RTL form). Process startup (`open_ms`) creates a fresh browser subprocess + Linux `unshare -Urn` namespace + local proxy + WS handshake on every sample after initial OS binary warm-up (`first_open_ms` also recorded separately). Tree RSS/PSS & CPU ticks are summed across `/proc/<pid>/{status,smaps_rollup,stat}` descendants.\n")
	b.WriteString("- **Raw Data:** [raw-samples.json](raw-samples.json) | [samples.csv](samples.csv) | Runner: [`scripts/bench.sh`](../../scripts/bench.sh)\n\n")

	if len(reports) == 2 {
		c := reports[0]
		l := reports[1]
		if c.Engine != "chromium" {
			c, l = l, c
		}
		b.WriteString("## 1. Per-Operation Latency & Memory (`N = 30`, Min / P50 / P95 / Max)\n\n")
		b.WriteString("| Metric | Chromium (`131.0.6778.85`) | Lightpanda (`1.0.6`) | Ratio (`Chromium / Lightpanda`) |\n")
		b.WriteString("|---|---|---|---|\n")

		orderedMetrics := []struct {
			key   string
			label string
			unit  string
		}{
			{"open_ms", "Session Open (subprocess + netns + CDP)", "ms"},
			{"close_ms", "Session Close + cleanup (0 PIDs)", "ms"},
			{"nav_rtl_ms", "Goto (`rtl-arabic.html`)", "ms"},
			{"nav_huge_ms", "Goto (`huge-page.html`)", "ms"},
			{"snapshot_rtl_ms", "Snapshot (`rtl-arabic.html`)", "ms"},
			{"snapshot_huge_ms", "Snapshot (`huge-page.html`)", "ms"},
			{"extract_md_huge_ms", "Extract Markdown (`huge-page.html`)", "ms"},
			{"interact_fill_click_ms", "Interaction (`Snapshot`+`Fill`+`Click`)", "ms"},
			{"active_rss_mib", "Active Process Tree RSS (`rtl-arabic`)", "MiB"},
			{"active_pss_mib", "Active Process Tree PSS (`rtl-arabic`)", "MiB"},
		}
		fmtStats := func(s benchSummaryStats, unit string) string {
			return fmt.Sprintf("p50=%.2f%s (p95=%.2f, min=%.2f, max=%.2f, N=%d)", s.P50, unit, s.P95, s.Min, s.Max, s.Count)
		}
		for _, m := range orderedMetrics {
			cs := c.Stats[m.key]
			ls := l.Stats[m.key]
			ratioStr := "n/a"
			if ls.P50 > 0 {
				ratioStr = fmt.Sprintf("**%.2fx**", cs.P50/ls.P50)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", m.label, fmtStats(cs, m.unit), fmtStats(ls, m.unit), ratioStr)
		}
		fmt.Fprintf(&b, "| First-launch `Open` (`i=-3` cold-cache) | %.2fms | %.2fms | **%.2fx** |\n", c.FirstOpenMS, l.FirstOpenMS, c.FirstOpenMS/l.FirstOpenMS)
		fmt.Fprintf(&b, "| Heavy page (`huge-page`) tree RSS / PSS | %.2f MiB / %.2f MiB (%d procs) | %.2f MiB / %.2f MiB (%d procs) | **%.2fx RSS / %.2fx PSS** |\n",
			c.HeavyRSSMiB, c.HeavyPSSMiB, c.HeavyProcCnt, l.HeavyRSSMiB, l.HeavyPSSMiB, l.HeavyProcCnt, c.HeavyRSSMiB/l.HeavyRSSMiB, c.HeavyPSSMiB/l.HeavyPSSMiB)
		fmt.Fprintf(&b, "| In-session 6-workload cumulative CPU time | %.0f ms | %.0f ms | **%.2fx** |\n\n",
			c.WorkloadCPUMS, l.WorkloadCPUMS, c.WorkloadCPUMS/math.Max(l.WorkloadCPUMS, 1))
	}

	b.WriteString("## 2. Concurrency Scaling (`1 / 2 / 4 / 8` Simultaneous Sessions)\n\n")
	b.WriteString("| Engine | Concurrency | Total Wall (ms) | Per-Session P50 (ms) | Per-Session Max (ms) | Peak Tree RSS (MiB) | Peak Tree PSS (MiB) | Peak Procs | Failures | Leaked PIDs |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range reports {
		for _, row := range r.Concurrency {
			fmt.Fprintf(&b, "| %s | %d | %.2f | %.2f | %.2f | %.2f | %.2f | %d | %d | %d |\n",
				r.Engine, row.Concurrency, row.TotalWallMS, row.SessionP50MS, row.SessionMaxMS,
				row.PeakTreeRSSMiB, row.PeakTreePSSMiB, row.PeakProcCount, row.Failures, row.LeakedPIDs)
		}
	}
	return b.String()
}
