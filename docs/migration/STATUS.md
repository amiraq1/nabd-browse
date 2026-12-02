# Lightpanda Migration Status

**Current Phase:** Phase B Complete → Entering **Phase C (Lightpanda Adapter)**  
**Branch:** `feat/lightpanda-engine`  
**Default Engine:** Chromium (`engine.DefaultKind = KindChromium`, unchanged until Phase H G1–G6 are all `PASS`)

## Phase Checklist
- [x] **Phase A — Preflight, baseline, audit** (Commit `d566f4a`)
- [x] **Phase B — Engine abstraction (no behavior change)** (Complete)
- [ ] **Phase C — Lightpanda adapter** (Next)
- [ ] **Phase D — CDP compatibility & integration**
- [ ] **Phase E — Security gates (S1–S8)**
- [ ] **Phase F — Functional parity & Arabic/i18n**
- [ ] **Phase G — Benchmarks & platform matrix**
- [ ] **Phase H — Decision, documentation, CI**

## Blocking Gates (Evaluated in Phase H)
| Gate | Description | Status | Notes / Evidence |
|---|---|---|---|
| G1 | Contract (Public Go API & MCP goldens unchanged / additive) | UNKNOWN | Verified 0-line `go doc -all .` diff & MCP goldens PASS in Phase B (`phase-b/05`) |
| G2 | Security (S1–S7 PASS w/ negative controls, S8 documented) | UNKNOWN | Starts in Phase E |
| G3 | Capabilities (`Required=Yes` rows PASS on Lightpanda) | UNKNOWN | Matrix initialized in `capability-matrix.md` |
| G4 | Stability (>=100 cycles & >=10 crashes, 0 orphans/leaks, `-race` clean) | UNKNOWN | Starts in Phase C/G |
| G5 | Platform (Declared supported platforms evidenced) | UNKNOWN | `linux/amd64` + `windows/amd64` unit/MCP PASS (`phase-b/05`, `07`, `09`) |
| G6 | Rollback (Chromium full suite passes; 1-commit / env-var revert) | UNKNOWN | 9/10 `TestLiveE2E` PASS; pre-existing `-32000` race in `TestLiveE2E` logged (`DEC-006`) for Phase D fix |

## Key Phase B Outcomes & Evidence
- **Engine Layer (`internal/engine/`):** Added `Kind` (`chromium|lightpanda|auto`), `Engine`, `Process`, `Page`, `Capabilities`, `ResourceStats`, typed errors (`ConfigError`, `UnsupportedError`, `UnavailableError`, `CrashedError`, `ToSafetyError`), `ResolveConfig` (strict `api > env > config > default` precedence, unknown rejection, symlink-safe XDG/`NABD_CONFIG` JSON), `Select` (`auto` startup-only fallback + structured `SelectionDiagnostic` & `slog.Warn`), `ChromiumAdapter`, and `LightpandaStub`.
- **Wiring (`internal/session/`, `internal/agent/`):** Integrated `engine.Select` and `engineProcessAdapter` preserving fail-closed egress-first semantics (`TestOpenWithControlDevBypassEgressDisabledInDefaultBuild` PASS).
- **Evidence (Phase B):**
  - `docs/migration/evidence/phase-b/05-unit-vet-api-diff.txt` (`EXIT_CODE=0`): `go vet ./...`, `GOOS=windows go vet ./...`, Layer-4 import boundary check PASS, 0-line `go doc -all .` diff vs Phase A, release binary clean, all 11 non-live packages `-race` PASS, CI tag tests PASS.
  - `docs/migration/evidence/phase-b/07-windows-unit.txt` (`EXIT_CODE=0`): all 12 packages PASS on `windows/amd64`.
  - `docs/migration/evidence/phase-b/08-cft-live-e2e-standalone.txt` (`EXIT_CODE=1`): 9/10 CFT `TestLiveE2E` subtests PASS; pre-existing `InjectionDefenseUntrustedData` `-32000 Not attached to an active page` documented in `DEC-006`.
  - `docs/migration/evidence/phase-b/09-mcp-live-chromium.txt` (`EXIT_CODE=0`): all 12 MCP tools verified live on CFT `131.0.6778.85`.

## Next Step
Implement **Phase C — Lightpanda adapter**:
- Discovery/validation (`NABD_LIGHTPANDA` -> config -> `PATH`), ELF/arch/exec checks returning typed `*UnavailableError`.
- Flag/env isolation: derive flags cleanly from Lightpanda `1.0.6` `--help`, bind loopback (`127.0.0.1:<port>` or verified `--unix-socket` where appropriate), `--disable-metrics`, strict allowlisted child env (`LIGHTPANDA_DISABLE_TELEMETRY=true` forced, `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` both cases stripped), per-instance temp `HOME`/`XDG_*` removed on shutdown, zero credentials in argv/logs/MCP/errors (resolve 407 vs loopback credential relay).
- Stdlib RFC 6455 WebSocket CDP client (TCP + Unix socket) implementing CDP transport, readiness polling w/ redacted stderr tail, process-group/`Pdeathsig` supervision, single `Wait` goroutine closing `Done` w/ `ErrCrashed`, idempotent graceful `SIGTERM -> wait -> SIGKILL` `Stop`, and process-tree RSS/PSS `Stats`.
- Unit tests + build/env-gated real Lightpanda integration tests (`100` consecutive start -> CDP round-trip -> stop cycles with 0 leaked processes, ports, or temp dirs).
