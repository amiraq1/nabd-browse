# Lightpanda Migration Status

**Current Phase:** Phase E Complete → Entering **Phase F (Functional Parity & Arabic/i18n)**  
**Branch:** `feat/lightpanda-engine`  
**Default Engine:** Chromium (`engine.DefaultKind = KindChromium`, unchanged until Phase H G1–G6 are all `PASS`)

## Phase Checklist
- [x] **Phase A — Preflight, baseline, audit** (Commit `d566f4a`)
- [x] **Phase B — Engine abstraction (no behavior change)** (Commit `13de730`)
- [x] **Phase C — Lightpanda adapter** (Commit `7de8b55`)
- [x] **Phase D — CDP compatibility & integration** (Commit `ad4a906`)
- [x] **Phase E — Security gates (S1–S8)** (Complete)
- [ ] **Phase F — Functional parity & Arabic/i18n** (Next)
- [ ] **Phase G — Benchmarks & platform matrix**
- [ ] **Phase H — Decision, documentation, CI**

## Blocking Gates (Evaluated in Phase H)
| Gate | Description | Status | Notes / Evidence |
|---|---|---|---|
| G1 | Contract (Public Go API & MCP goldens unchanged / additive) | PARTIAL | 0-line `go doc -all .` diff vs Phase A, MCP contract goldens PASS (`phase-e/18`), live MCP Lightpanda PASS (`phase-d/05`). Final Phase F API + MCP parity sweep pending. |
| G2 | Security (S1–S7 PASS w/ negative controls, S8 documented) | PASS | Full S1–S7 verified `-race` (`phase-e/01`, `03`, `04`, `16`), 12 failing negative controls (`EXIT_CODE=1` in `phase-e/06..15`, `17`, `19`), S8 isolated process/kernel boundaries documented in `DEC-016`, dead-proxy `status=0` fail-closed fix verified (`DEC-015`). |
| G3 | Capabilities (`Required=Yes` rows PASS on Lightpanda) | PARTIAL | S1–S7 security & isolation rows updated to `PASS` (`capability-matrix.md`); **`Persistent profile` stays `FAIL` (fail-closed `UNSUPPORTED_ENGINE_CAPABILITY`)**, `Screenshot` stays `PARTIAL`, full functional parity + Arabic/RTL matrix moves to Phase F. |
| G4 | Stability (>=100 cycles & >=10 crashes, 0 orphans/leaks, `-race` clean) | PASS (preliminary) | 100/100 live cycles PASS `-race` (`phase-c/07`) + **10/10 consecutive `SIGKILL` crash recoveries + `ctx` cancellation** with 0 orphan processes/temp dirs (`phase-e/16`); Phase G benchmark concurrency sweeps remain. |
| G5 | Platform (Declared supported platforms evidenced) | PARTIAL | `linux/amd64` Lightpanda & CFT PASS (`phase-e/03`, `04`, `16`, `phase-d/08`); `windows/amd64` all 12 packages PASS (`phase-e/20`); `arm64`/Termux/PRoot platform matrix documented in Phase G (`BLOCKED` if no hardware). |
| G6 | Rollback (Chromium full suite passes; 1-commit / env-var revert) | PASS (preliminary) | `chrome-headless-shell` 131 PASS **10/10** `TestLiveE2E` (`phase-d/08`) + unit/vet/Windows checks PASS (`phase-e/18`, `20`); re-verified cleanly in Phase H. |

## Key Phase E Outcomes & Evidence
- **Dead-Proxy Fail-Closed Fix (`DEC-015`):** Enabled `Network.enable` in `internal/engine/lightpanda.go` (`lightpandaProcess.NewPage`) and added `checkLightpandaDocumentNetworkFailure` so `Network.responseReceived` (`Type: "Document"`, `status == 0`) or `Network.loadingFailed` returns `*cdp.NavError` rather than letting `Page.loadEventFired` succeed over an empty document when the proxy drops mid-session.
- **S1–S7 Verified (`EXIT_CODE=0`) + S8 Documented (`DEC-016`):**
  - `phase-e/01-proxy-s2-s4.txt`: Proxy S2 SSRF (decimal/octal/hex/IPv6/DNS-rebinding/pinning) + S4 407 auth/header-stripping/upstream-`407->502`/`CONNECT` guard (`-race`).
  - `phase-e/03-lp-e2e-recheck.txt`: Live Lightpanda E2E & MCP re-check after `lightpanda.go` fix (`-race`).
  - `phase-e/04-session-s3-drop.txt`: Live `/proc/<pid>` verification under `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` & `LIGHTPANDA_DISABLE_TELEMETRY=false` poisoning + mid-session proxy kill fail-closed.
  - `phase-e/16-lp-security-s1-s7.txt`: Live S1 (8 egress vectors + `/proc/<pid>/net/*` idle/active checks), S2 (25 SSRF vectors), S3 (prober/flag/dev-bypass/poisoning), S4 (secret hygiene across `cmdline`/`environ`/logs/`Doctor`/MCP), S5 (`0700`/`0600` unix sock, `--cdp-max-connections 1` `503`, `127.0.0.1`-only & disabled `/metrics`), S6 (cross-session cookie/`localStorage` isolation, persistent fail-closed, 10x `SIGKILL` recovery, `ctx` cancel), S7 (HMAC audit + tamper/redaction, single-use `APPROVAL_STALE`, 3x `UNKNOWN_OUTCOME`).
  - `phase-e/06..15`, `17`, `19`: 12 failing Negative Controls (`EXIT_CODE=1`) proving each S1–S7 check catches intentional leaks/bypasses/replays.
  - `phase-e/18-phase-e-unit-vet-api.txt` & `phase-e/20-windows-unit.txt`: `go vet ./...`, `GOOS=windows go vet ./...`, Layer-4 intact, 0-line API diff, `-race` unit suite, CI tags, and Windows 12/12 packages PASS.

## Next Step
Execute **Phase F — Functional Parity & Comprehensive Arabic/i18n Matrix**: run parametrized `[chromium, lightpanda]` contract parity tests via both `nabdbrowse` Go API and MCP stdio (comparing against Phase A goldens), test delayed DOM/`fetch`/SPA mutations, iframes, approvals, `HumanControl`, `UNKNOWN_OUTCOME`, and the deep Arabic/RTL/bidi/tashkeel/Arabic-Indic/ZWJ-ZWNJ/Bidi-override/emoji/`windows-1256`/truncation matrix; fix bugs or classify differences in `docs/migration/parity-matrix.md`.
