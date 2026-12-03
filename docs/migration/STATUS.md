# Lightpanda Migration Status

**Current Phase:** **ALL PHASES COMPLETE (Phase H Verified — `CONDITIONAL GO`)**  
**Branch:** `feat/lightpanda-engine`  
**Default Engine:** Chromium (`engine.DefaultKind = KindChromium`, unchanged per G3 `Persistent profile = FAIL` and G5 `arm64/Termux = BLOCKED`)

## Phase Checklist
- [x] **Phase A — Preflight, baseline, audit** (Commit `d566f4a`)
- [x] **Phase B — Engine abstraction (no behavior change)** (Commit `13de730`)
- [x] **Phase C — Lightpanda adapter** (Commit `7de8b55`)
- [x] **Phase D — CDP compatibility & integration** (Commit `ad4a906`)
- [x] **Phase E — Security gates (S1–S8)** (Commit `b55acfc`)
- [x] **Phase F — Functional parity & Arabic/i18n** (Commit `202e82d`)
- [x] **Phase G — Benchmarks & platform matrix** (Commit `aa88efa`)
- [x] **Phase H — Decision, documentation, CI, final report** (Complete)

## Final Gate Evaluation (Phase H)
| Gate | Description | Final Status | Notes / Evidence |
|---|---|---|---|
| G1 | Contract (Public Go API & MCP goldens unchanged / additive) | **PASS** | 0-line `go doc -all .` diff vs Phase A, Layer-4 intact (`phase-h/01`), all 12 MCP tools & error contracts match Phase A goldens verbatim across both Chromium & Lightpanda (`phase-f/01`, `phase-h/03`, `04`). |
| G2 | Security (S1–S7 PASS w/ negative controls, S8 documented) | **PASS** | S1–S7 PASS `-race` (`phase-e/01`, `03`, `04`, `16`, `phase-h/03`); **12 failing negative controls** (`EXIT_CODE=1` in `phase-e/06..15`, `17`, `19`); dead-proxy `status=0` fail-closed fix (`DEC-015`) & S8 boundaries (`DEC-016`) verified. |
| G3 | Capabilities (`Required=Yes` rows PASS on Lightpanda) | **FAIL (`Persistent profile`) / Ephemeral PASS** | All required ephemeral capabilities + Arabic/RTL/i18n/`windows-1256` PASS (`phase-f/01`, `phase-h/03`); **`Persistent profile` is `FAIL`** (fail-closed `UNSUPPORTED_ENGINE_CAPABILITY`); `Network events` & `Screenshot` (`Evaluate`) are `PARTIAL`. Keeps `DefaultKind = KindChromium`. |
| G4 | Stability (`>=100` cycles & `>=10` crashes, `0` orphans/leaks, `-race` clean) | **PASS** | `100/100` live cycles (`phase-c/07`, `phase-h/03`), `10/10` consecutive `SIGKILL` crash recoveries + `ctx` cancel (`phase-e/16`), plus `1/2/4/8` concurrent session sweeps with `0` failures & `0` leaked PIDs (`phase-g/01`). |
| G5 | Platform (Declared supported platforms evidenced) | **CONDITIONAL** | `linux/amd64` Lightpanda & CFT PASS (`phase-h/01`, `03`, `04`); `windows/amd64` compile/unit 12/12 PASS (`phase-h/05`) with LP runtime `BLOCKED`; `linux/arm64` & Termux/`proot-distro` `BLOCKED` (`docs/migration/platform-matrix.md`). |
| G6 | Rollback (Chromium full suite passes; 1-commit / env-var revert) | **PASS** | Chromium stays `DefaultKind = KindChromium`; instant toggle via `NABD_BROWSER_ENGINE=chromium` or `unset`; CFT 131 passes `TestLiveE2E` **10/10** + Chromium parity in `phase-h/04` and 3/3 consecutive `-count=3` runs (`phase-h/02` transient `MetaRefresh` overlap honestly logged in `DEC-017`). |

## Final Report & Operational Artifacts
- **Migration Report:** [`docs/migration/lightpanda-report.md`](lightpanda-report.md)
- **Operations / Install / Rollback:** [`docs/lightpanda-operations.md`](../lightpanda-operations.md)
- **Updated Architecture & Skill:** [`docs/design.md`](../design.md), [`skills/nabd-browse/SKILL.md`](../../skills/nabd-browse/SKILL.md)
- **CI Workflow:** [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) (`test`, `live-e2e-linux`, checksum-verified `live-lightpanda-linux`, manual `benchmark-linux`)
- **Phase H Evidence (`docs/migration/evidence/phase-h/`):** `01-ci-test-job-and-api.txt` (`EXIT_CODE=0`), `02-live-chromium-rollback.txt` (`EXIT_CODE=1`, logged `DEC-017`), `03-live-lightpanda-gate.txt` (`EXIT_CODE=0`), `04-live-chromium-rollback-recheck.txt` (`EXIT_CODE=0`), `05-windows-unit.txt` (`EXIT_CODE=0`).
