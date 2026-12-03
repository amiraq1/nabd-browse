# Engine Benchmarks: Chromium vs Lightpanda (Phase G)

- **Generated (UTC):** 2026-12-03T12:48:36Z
- **Host:** `linux/amd64` (go1.27.0), `N=30` measured runs after `3` warmup runs per metric
- **Methodology:** Executed on the identical WSL2 host against deterministic local `session.WithTestOrigin` fixtures (`rtl-arabic.html`, `huge-page.html`, interactive RTL form). Process startup (`open_ms`) creates a fresh browser subprocess + Linux `unshare -Urn` namespace + local proxy + WS handshake on every sample after initial OS binary warm-up (`first_open_ms` also recorded separately). Tree RSS/PSS & CPU ticks are summed across `/proc/<pid>/{status,smaps_rollup,stat}` descendants.
- **Raw Data:** [raw-samples.json](raw-samples.json) | [samples.csv](samples.csv) | Runner: [`scripts/bench.sh`](../../scripts/bench.sh)

## 1. Per-Operation Latency & Memory (`N = 30`, Min / P50 / P95 / Max)

| Metric | Chromium (`131.0.6778.85`) | Lightpanda (`1.0.6`) | Ratio (`Chromium / Lightpanda`) |
|---|---|---|---|
| Session Open (subprocess + netns + CDP) | p50=6050.07ms (p95=6838.22, min=5833.06, max=7030.90, N=30) | p50=1111.85ms (p95=1198.36, min=1035.79, max=1225.37, N=30) | **5.44x** |
| Session Close + cleanup (0 PIDs) | p50=57.22ms (p95=75.15, min=40.37, max=94.73, N=30) | p50=4.58ms (p95=6.52, min=3.35, max=7.71, N=30) | **12.48x** |
| Goto (`rtl-arabic.html`) | p50=19.30ms (p95=42.31, min=16.27, max=47.11, N=30) | p50=5.52ms (p95=6.24, min=4.45, max=6.43, N=30) | **3.49x** |
| Goto (`huge-page.html`) | p50=57.98ms (p95=84.58, min=41.66, max=86.40, N=30) | p50=7.98ms (p95=8.99, min=6.58, max=11.73, N=30) | **7.26x** |
| Snapshot (`rtl-arabic.html`) | p50=18.65ms (p95=23.40, min=12.70, max=24.30, N=30) | p50=2.61ms (p95=3.94, min=1.97, max=4.51, N=30) | **7.15x** |
| Snapshot (`huge-page.html`) | p50=82.58ms (p95=147.40, min=69.05, max=171.42, N=30) | p50=14.98ms (p95=28.44, min=12.39, max=29.46, N=30) | **5.51x** |
| Extract Markdown (`huge-page.html`) | p50=86.73ms (p95=123.02, min=75.92, max=134.87, N=30) | p50=19.23ms (p95=21.52, min=17.23, max=21.90, N=30) | **4.51x** |
| Interaction (`Snapshot`+`Fill`+`Click`) | p50=438.28ms (p95=451.74, min=430.09, max=463.10, N=30) | p50=426.80ms (p95=433.88, min=420.68, max=437.24, N=30) | **1.03x** |
| Active Process Tree RSS (`rtl-arabic`) | p50=451.96MiB (p95=456.13, min=450.27, max=456.72, N=30) | p50=31.00MiB (p95=31.11, min=30.75, max=31.11, N=30) | **14.58x** |
| Active Process Tree PSS (`rtl-arabic`) | p50=200.74MiB (p95=202.90, min=200.12, max=204.81, N=30) | p50=22.88MiB (p95=22.98, min=22.62, max=23.02, N=30) | **8.77x** |
| First-launch `Open` (`i=-3` cold-cache) | 13420.89ms | 1372.60ms | **9.78x** |
| Heavy page (`huge-page`) tree RSS / PSS | 791.36 MiB / 534.40 MiB (10 procs) | 34.51 MiB / 26.39 MiB (3 procs) | **22.93x RSS / 20.25x PSS** |
| In-session 6-workload cumulative CPU time | 9960 ms | 840 ms | **11.86x** |

## 2. Concurrency Scaling (`1 / 2 / 4 / 8` Simultaneous Sessions)

| Engine | Concurrency | Total Wall (ms) | Per-Session P50 (ms) | Per-Session Max (ms) | Peak Tree RSS (MiB) | Peak Tree PSS (MiB) | Peak Procs | Failures | Leaked PIDs |
|---|---|---|---|---|---|---|---|---|---|
| chromium | 1 | 6477.51 | 6425.86 | 6425.86 | 461.74 | 206.62 | 10 | 0 | 0 |
| chromium | 2 | 6709.62 | 6617.95 | 6618.39 | 917.88 | 279.25 | 20 | 0 | 0 |
| chromium | 4 | 7310.57 | 7193.22 | 7193.27 | 1837.19 | 416.43 | 40 | 0 | 0 |
| chromium | 8 | 10248.61 | 10024.23 | 10026.34 | 3689.77 | 690.62 | 80 | 0 | 0 |
| lightpanda | 1 | 1152.45 | 1148.26 | 1148.26 | 31.59 | 23.48 | 3 | 0 | 0 |
| lightpanda | 2 | 1191.97 | 1183.07 | 1183.60 | 62.91 | 30.59 | 6 | 0 | 0 |
| lightpanda | 4 | 1245.63 | 1235.43 | 1235.67 | 125.82 | 43.08 | 12 | 0 | 0 |
| lightpanda | 8 | 1300.27 | 1283.87 | 1284.73 | 250.69 | 67.16 | 24 | 0 | 0 |
