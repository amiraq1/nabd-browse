# Lightpanda Migration Status

**Current Phase:** Phase F Complete → Entering **Phase G (Reproducible Benchmarks & Platform Matrix)**  
**Branch:** `feat/lightpanda-engine`  
**Default Engine:** Chromium (`engine.DefaultKind = KindChromium`, unchanged until Phase H G1–G6 are all `PASS`)

## Phase Checklist
- [x] **Phase A — Preflight, baseline, audit** (Commit `d566f4a`)
- [x] **Phase B — Engine abstraction (no behavior change)** (Commit `13de730`)
- [x] **Phase C — Lightpanda adapter** (Commit `7de8b55`)
- [x] **Phase D — CDP compatibility & integration** (Commit `ad4a906`)
- [x] **Phase E — Security gates (S1–S8)** (Commit `b55acfc`)
- [x] **Phase F — Functional parity & Arabic/i18n** (Complete)
- [ ] **Phase G — Benchmarks & platform matrix** (Next)
- [ ] **Phase H — Decision, documentation, CI**

## Blocking Gates (Evaluated in Phase H)
| Gate | Description | Status | Notes / Evidence |
|---|---|---|---|
| G1 | Contract (Public Go API & MCP goldens unchanged / additive) | PASS (pending final Phase H snapshot) | 0-line `go doc -all .` diff vs Phase A (`phase-f/02`), all 12 MCP tools & error contracts match Phase A goldens verbatim across both Chromium & Lightpanda (`phase-f/01`). |
| G2 | Security (S1–S7 PASS w/ negative controls, S8 documented) | PASS | Full S1–S7 verified `-race` (`phase-e/01`, `03`, `04`, `16`), 12 failing negative controls (`phase-e/06..15`, `17`, `19`), S8 documented (`DEC-016`), ZWNJ-obfuscated keyword + sensitive screenshot approval parity PASS (`phase-f/01`). |
| G3 | Capabilities (`Required=Yes` rows PASS on Lightpanda) | PARTIAL (Persistent=FAIL) | Functional & Arabic/RTL/i18n (`Unicode/Arabic/RTL`, `windows-1256`, delayed DOM/fetch/`pushState`, interactions) now `PASS` (`phase-f/01`); **`Persistent profile` stays `FAIL` (fail-closed `UNSUPPORTED_ENGINE_CAPABILITY`)**; `Screenshot` is `PARTIAL` (`1920x1080` valid PNG). |
| G4 | Stability (>=100 cycles & >=10 crashes, 0 orphans/leaks, `-race` clean) | PASS (preliminary) | 100/100 live cycles PASS `-race` (`phase-c/07`) + 10/10 `SIGKILL` crash recoveries + `ctx` cancel (`phase-e/16`); Phase G multi-session concurrency stress & benchmarks next. |
| G5 | Platform (Declared supported platforms evidenced) | PARTIAL | `linux/amd64` Lightpanda & CFT PASS (`phase-f/01`, `02`); `windows/amd64` 12/12 packages PASS (`phase-f/03`); `arm64`/Termux/PRoot platform matrix documented cleanly in Phase G (`BLOCKED` if no hardware). |
| G6 | Rollback (Chromium full suite passes; 1-commit / env-var revert) | PASS (preliminary) | `chrome-headless-shell` 131 PASS **10/10** `TestLiveE2E` (`phase-d/08`), Chromium Phase F parity & Arabic suite PASS (`phase-f/01`), unit/vet/Windows checks PASS (`phase-f/02`, `03`). |

## Key Phase F Outcomes & Evidence
- **Parametrized API, MCP, & Deep Arabic/i18n Matrix (`test/parity_and_arabic_test.go`, `docs/migration/parity-matrix.md`):**
  - `docs/migration/evidence/phase-f/01-parity-and-arabic.txt` (`EXIT_CODE=0`, `-race`, `53.294s`, `0` skips):
    - `TestParityPublicGoAPI`: Chromium `13.75s` vs Lightpanda `4.58s` — delayed `setTimeout` + `fetch`, SPA `history.pushState`, `InteractiveOnly`, `Extract(text|markdown)`, `Fill`/`FillForm` partial failure, `Select`, `PressKey(Enter)`, `Scroll` (page + `listbox` ref), `Screenshot` (Chromium `21,211`B `800x600` vs Lightpanda `24,748`B `1920x1080`), Iframe AX (`nodes=3`, `hasIframeNode=true`, `hasChildBtn=false`), single-use `HumanControl` approve + `APPROVAL_STALE`, and `UNKNOWN_OUTCOME` recovery.
    - `TestParityMCPContractsBothEngines`: Chromium `11.39s` vs Lightpanda `3.55s` — all 12 MCP tools over stdio matching `mcp/testdata/{tools_list,contract_shapes}.golden.json` verbatim.
    - `TestParityArabicAndI18nMatrix`: Chromium `16.32s` vs Lightpanda `2.60s` — RTL, tashkeel, mixed RTL/LTR numbers, Arabic-Indic numerals, ZWNJ/ZWJ, bidi control stripping (`NameSanitized=true`), ZWNJ-obfuscated sensitive keyword `APPROVAL_REQUIRED`, ZWJ emoji, `NameMaxRunes=256`, `Fill` + `Input.insertText` read-back, `PressKey(Enter)`, `charset=windows-1256` exact Arabic decoding, and multi-byte UTF-8 `SnapshotMaxBytes=3200` truncation.
  - `docs/migration/evidence/phase-f/02-phase-f-unit-vet-api.txt` (`EXIT_CODE=0`): `go vet ./...`, `GOOS=windows go vet ./...`, Layer-4 intact, `0`-line public API diff vs Phase A, clean release binary, 11/11 non-live packages `-race`, and CI build tags PASS.
  - `docs/migration/evidence/phase-f/03-windows-unit.txt` (`EXIT_CODE=0`): All 12 packages PASS on `windows/amd64`.

## Next Step
Execute **Phase G — Reproducible Benchmarks & Platform Matrix**: build committed reproducible benchmark harness (`scripts/bench.sh` + Go bench runner saving raw JSON/CSV samples + summary markdown under `docs/migration/bench/`) measuring cold/warm start, navigation, snapshot, extract, interactions, RSS/PSS memory, CPU, concurrency (1/2/4/8), and cleanup for `chrome-headless-shell` `131.0.6778.85` vs `lightpanda` `1.0.6` (`N >= 30`), and write `docs/migration/platform-matrix.md`.
