# Lightpanda Migration Status

**Current Phase:** Phase G Complete → Entering **Phase H (Gate Evaluation G1–G6, Docs, CI, & Final Report)**  
**Branch:** `feat/lightpanda-engine`  
**Default Engine:** Chromium (`engine.DefaultKind = KindChromium`, unchanged until Phase H G1–G6 are all `PASS`)

## Phase Checklist
- [x] **Phase A — Preflight, baseline, audit** (Commit `d566f4a`)
- [x] **Phase B — Engine abstraction (no behavior change)** (Commit `13de730`)
- [x] **Phase C — Lightpanda adapter** (Commit `7de8b55`)
- [x] **Phase D — CDP compatibility & integration** (Commit `ad4a906`)
- [x] **Phase E — Security gates (S1–S8)** (Commit `b55acfc`)
- [x] **Phase F — Functional parity & Arabic/i18n** (Commit `202e82d`)
- [x] **Phase G — Benchmarks & platform matrix** (Complete)
- [ ] **Phase H — Decision, documentation, CI** (Next)

## Blocking Gates (Evaluated in Phase H)
| Gate | Description | Status | Notes / Evidence |
|---|---|---|---|
| G1 | Contract (Public Go API & MCP goldens unchanged / additive) | PASS (pending final Phase H snapshot) | 0-line `go doc -all .` diff vs Phase A (`phase-f/02`), all 12 MCP tools & error contracts match Phase A goldens verbatim across both Chromium & Lightpanda (`phase-f/01`). |
| G2 | Security (S1–S7 PASS w/ negative controls, S8 documented) | PASS | Full S1–S7 verified `-race` (`phase-e/01`, `03`, `04`, `16`), 12 failing negative controls (`phase-e/06..15`, `17`, `19`), S8 documented (`DEC-016`), ZWNJ-obfuscated keyword + sensitive screenshot approval parity PASS (`phase-f/01`). |
| G3 | Capabilities (`Required=Yes` rows PASS on Lightpanda) | FAIL / CONDITIONAL (`Persistent profile=FAIL`) | All ephemeral capabilities + Arabic/RTL/i18n (`windows-1256`, tashkeel, ZWNJ/ZWJ, bidi) PASS (`phase-f/01`); **`Persistent profile` is `FAIL` (Lightpanda 1.0.6 lacks `--user-data-dir`; fail-closed `UNSUPPORTED_ENGINE_CAPABILITY`)**; `Screenshot` is `PARTIAL`. Evaluate `CONDITIONAL GO` (opt-in ephemeral `linux/amd64`, Chromium kept default) in Phase H. |
| G4 | Stability (>=100 cycles & >=10 crashes, 0 orphans/leaks, `-race` clean) | PASS | 100/100 live cycles `-race` (`phase-c/07`), 10/10 `SIGKILL` crash recoveries (`phase-e/16`), plus Phase G concurrency sweeps (1/2/4/8 simultaneous sessions, `0` failures, `0` leaked PIDs in `phase-g/01`). |
| G5 | Platform (Declared supported platforms evidenced) | CONDITIONAL (`linux/amd64 PASS`, `arm64`/Termux `BLOCKED`, Windows LP `BLOCKED`) | `linux/amd64` Lightpanda & CFT PASS (`phase-g/01`); `windows/amd64` compile/unit 12/12 PASS (`phase-g/03`) with LP runtime `BLOCKED` (no Windows binary / Linux-only `netns`); `linux/arm64` & Termux/PRoot `BLOCKED` (`docs/migration/platform-matrix.md`). |
| G6 | Rollback (Chromium full suite passes; 1-commit / env-var revert) | PASS (pending final Phase H re-run) | `chrome-headless-shell` 131 PASS **10/10** `TestLiveE2E` (`phase-d/08`), Chromium Phase F parity/Arabic PASS (`phase-f/01`), Chromium Phase G benchmarks PASS (`phase-g/01`), default remains Chromium (`DefaultKind = KindChromium`). |

## Key Phase G Outcomes & Evidence
- **Reproducible Benchmarks (`scripts/bench.sh`, `test/bench_lightpanda_test.go`, `docs/migration/bench/`):**
  - `docs/migration/evidence/phase-g/01-bench.txt` (`EXIT_CODE=0`, `340.715s`, `N=30` measured runs after `3` warmup runs per metric on `linux/amd64`, `chrome-headless-shell 131.0.6778.85` vs `lightpanda 1.0.6`):
    - **Session Open:** Chromium `p50=6050.07ms` vs Lightpanda `p50=1111.85ms` (**5.44x faster**; first-launch `13420.89ms` vs `1372.60ms` = **9.78x**).
    - **Close + 0-PID Cleanup:** Chromium `p50=57.22ms` vs Lightpanda `p50=4.58ms` (**12.48x faster**).
    - **Goto / Snapshot / Extract (`huge-page.html`):** Goto `57.98ms` vs `7.98ms` (**7.26x**), Snapshot `82.58ms` vs `14.98ms` (**5.51x**), Markdown Extract `86.73ms` vs `19.23ms` (**4.51x**).
    - **Memory RSS / PSS (`rtl-arabic`):** Chromium `451.96 MiB` RSS / `200.74 MiB` PSS vs Lightpanda `31.00 MiB` RSS / `22.88 MiB` PSS (**14.58x less RSS / 8.77x less PSS**); `huge-page`: `791.36 MiB` vs `34.51 MiB` RSS (**22.93x less**).
    - **6-Workload CPU Time:** Chromium `9960 ms` vs Lightpanda `840 ms` (**11.86x less**).
    - **Concurrency `8` sessions:** Chromium `10,248.61ms` wall / `3,689.77 MiB` RSS (`80` procs) vs Lightpanda `1,300.27ms` wall (**7.88x faster**) / `250.69 MiB` RSS (**14.7x less**, `24` procs), `0` failures, `0` leaked PIDs.
  - Raw datasets & summary: `docs/migration/bench/raw-samples.json`, `docs/migration/bench/samples.csv`, `docs/migration/bench/summary.md`.
- **Platform Matrix & Cross-Checks:** `docs/migration/platform-matrix.md`, `phase-g/02-phase-g-linux-check.txt` (`EXIT_CODE=0`, `go vet ./...`, `GOOS=windows go vet ./...`, `-race -short ./...` 12/12 pkgs), `phase-g/03-windows-unit.txt` (`EXIT_CODE=0`, Windows `12/12` pkgs).

## Next Step
Execute **Phase H — Final Gate Evaluation, Docs, CI, Report & Branch Push**: inspect existing repo docs, formally evaluate G1–G6 (recommend **CONDITIONAL GO** keeping `DefaultKind = KindChromium` until persistent profiles & non-linux/arm64 support exist, with production-capable opt-in `NABD_BROWSER_ENGINE=lightpanda` on `linux/amd64` ephemeral mode), update `docs/design.md` + operational/troubleshooting/migration docs + `.github/workflows/ci.yml` (checksum-verified cached Lightpanda CI job & non-blocking benchmark workflow), write `docs/migration/lightpanda-report.md`, run the complete final verification suite (`scripts/evidence.sh phase-h ...`), commit Phase H, and push a new feature branch (without overwriting PR #2).
