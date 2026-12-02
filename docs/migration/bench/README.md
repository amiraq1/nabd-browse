# Benchmarks

## Conditions

| Item | Value |
|---|---|
| Host | Linux 4.19.0-gvisor (gVisor sandbox), Ubuntu 24.04.5 userland |
| CPU | Intel(R) Xeon(R) E-2388G @ 3.20GHz, 2 vCPU |
| RAM | 4096 MB |
| Go | go1.27.4 linux/amd64 |
| Engine | Lightpanda 1.0.6, `lightpanda serve`, telemetry disabled |
| N | 30 samples per metric, 2 warm-up runs discarded |
| Date | 2026-12-02 |

## Reproduce

```bash
export PATH="$HOME/tools/go/bin:$PATH"
export NABD_LIGHTPANDA=/path/to/lightpanda
export LIGHTPANDA_DISABLE_TELEMETRY=true
go test ./internal/cdp/ -run '^TestLightpandaColdStartSamples$' -count=1 -v
go test ./internal/cdp/ -run '^TestLightpandaMemorySample$' -count=1 -v
go test ./internal/cdp/ -run '^$' -bench 'BenchmarkLightpandaColdStart' -benchtime 30x -count 1
```

## Results (Lightpanda only)

| Metric | Value |
|---|---|
| Cold start (spawn → CDP ready) | min 19.7 ms · p50 20.9 ms · p95 28.3 ms · max 35.6 ms · mean 22.9 ms |
| Memory after navigating the Arabic fixture | VmRSS 89 472 kB |
| VmHWM / PSS | UNKNOWN — gVisor exposes neither (`VmHWM: 0`, no `smaps_rollup`) |

Raw output: `docs/migration/evidence/G/02-lightpanda-bench.txt` and
`docs/migration/evidence/G/03-lightpanda-coldstart-percentiles.txt`.

## Not measured, and why

| Metric | Status | Reason |
|---|---|---|
| Chromium cold start / navigation / snapshot | BLOCKED | no Chromium binary or runtime libraries in this sandbox |
| Warm start, navigation, snapshot, AX extraction, interaction latency | BLOCKED | require a session-level run; S4 currently blocks network actions for Lightpanda |
| CPU time | BLOCKED | not collected in this environment |
| Concurrency 1/2/4/8 sessions | BLOCKED | would need the session path |
| Cleanup cost | measured indirectly | 100 open/close cycles leave 0 processes/listeners/temp dirs (`evidence/G/01`) |

No number in this file is a vendor claim; every one comes from the commands
above.
