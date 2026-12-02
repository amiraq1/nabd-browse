# Lightpanda Migration Status

**Current Phase:** Phase C Complete → Entering **Phase D (CDP Compatibility & Integration)**  
**Branch:** `feat/lightpanda-engine`  
**Default Engine:** Chromium (`engine.DefaultKind = KindChromium`, unchanged until Phase H G1–G6 are all `PASS`)

## Phase Checklist
- [x] **Phase A — Preflight, baseline, audit** (Commit `d566f4a`)
- [x] **Phase B — Engine abstraction (no behavior change)** (Commit `13de730`)
- [x] **Phase C — Lightpanda adapter** (Complete)
- [ ] **Phase D — CDP compatibility & integration** (Next)
- [ ] **Phase E — Security gates (S1–S8)**
- [ ] **Phase F — Functional parity & Arabic/i18n**
- [ ] **Phase G — Benchmarks & platform matrix**
- [ ] **Phase H — Decision, documentation, CI**

## Blocking Gates (Evaluated in Phase H)
| Gate | Description | Status | Notes / Evidence |
|---|---|---|---|
| G1 | Contract (Public Go API & MCP goldens unchanged / additive) | UNKNOWN | Verified intact across Phase C (`phase-c/07`) |
| G2 | Security (S1–S7 PASS w/ negative controls, S8 documented) | UNKNOWN | Starts in Phase E (arg/env/407 prerequisites built in Phase C) |
| G3 | Capabilities (`Required=Yes` rows PASS on Lightpanda) | UNKNOWN | CDP handshake, target lifecycle, RSS/PSS stats, graceful/crash stop proven (`phase-c/07`); DOM/AX/actions/egress integrate in Phase D |
| G4 | Stability (>=100 cycles & >=10 crashes, 0 orphans/leaks, `-race` clean) | PARTIAL | 100/100 live Lightpanda cycles + crash detection PASS `-race` (`phase-c/07`); >=10-crash session stress test runs in Phase D/G |
| G5 | Platform (Declared supported platforms evidenced) | UNKNOWN | `linux/amd64` Lightpanda 100 cycles + `windows/amd64` unit tests PASS (`phase-c/06`, `07`) |
| G6 | Rollback (Chromium full suite passes; 1-commit / env-var revert) | UNKNOWN | Chromium unit/MCP intact; Phase D will resolve pre-existing `TestLiveE2E` `-32000` race (`DEC-006`) |

## Key Phase C Outcomes & Evidence
- **CDP WebSocket Transport (`internal/cdp/ws.go`, `internal/cdp/conn.go`):** Generalized `cdp.Conn` over `frameTransport`; added stdlib RFC 6455 client supporting TCP (`ws://127.0.0.1:<port>/`) and Unix sockets (`unix://<path>` / `ws+unix://`), fragmented frames, Ping/Pong, size limits, and loopback-only restriction (`ws_test.go`).
- **Lightpanda Discovery & Adapter (`internal/engine/lightpanda*.go`, `proc_*.go`, `stats_*.go`):**
  - Pre-launch ELF arch (`debug/elf`) + `PT_INTERP` dynamic linker validation (`ErrUnavailable`).
  - Allowlisted child env (`LIGHTPANDA_DISABLE_TELEMETRY=true` forced, `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` stripped, isolated `HOME`/`XDG_*`/`TMPDIR` cleaned on shutdown).
  - Allowlisted extra CLI flags (`allowedLPExtraFlags`), `--disable-metrics`, `--cdp-max-connections 1`, `--http-proxy http://<loopback>` without credentials, secret redaction (`RedactSecrets`).
  - Locked-OS-thread `PR_SET_PDEATHSIG` + process-group `SIGTERM -> SIGKILL` idempotent `Stop(ctx)` and fast `ErrCrashed` on `Done()`.
- **407 Auth & Netns Support:** Empirically verified Lightpanda 1.0.6 407 `Fetch.authRequired`, `--unix-socket` `GET /`, and `--cdp-max-connections 1` (`phase-c/03`); stripped upstream `407` in `internal/proxy/proxy.go`, added opt-in `AllowEmptyProxyAuthOrigin` in `internal/safety/fetch_guard.go`, and added `--http-proxy` rewriting in `internal/egress/netns_linux.go`.
- **Evidence (Phase C):**
  - `docs/migration/evidence/phase-c/03-lp-407-and-ws-facts.txt` (`EXIT_CODE=0`): Unix socket WS `GET /`, `--cdp-max-connections 1` (`503` on 2nd client), 407 `Fetch.authRequired` + `127.0.0.1` loopback proxy enforcement.
  - `docs/migration/evidence/phase-c/06-windows-unit.txt` (`EXIT_CODE=0`): All 12 packages PASS on `windows/amd64`.
  - `docs/migration/evidence/phase-c/07-unit-and-lp-100cycles.txt` (`EXIT_CODE=0`): `go vet`, Layer-4 check, all `-short -race` unit tests, AND `TestLightpandaLive100CyclesNoLeaks` (100/100 cycles in 23.01s, 0 leaked processes/temp dirs) + `TestLightpandaLiveCrashDetectionEnvPoisoningAndConnLimit` (`-race`) PASS.

## Next Step
Implement **Phase D — CDP compatibility & integration**:
- Connect-time capability probing & cache (`Probe` per engine+version) + typed `ErrUnsupported` surfacing through Go API & additive MCP error fields without fabricating success.
- Wire `LightpandaEgressProber` + `netns` Unix-socket CDP launch cleanly in `internal/session/session.go` (`AllowEmptyProxyAuthOrigin: true` for Lightpanda, update `cmd/nbrowse/daemon_unix.go` orphan detection cleanly).
- Explicitly handle real Lightpanda 1.0.6 CDP differences: `Page.getNavigationHistory` empty `title` fallback / document `<title>` read, `Page.navigate` `LoaderID`/`frameNavigated` correlation (fixing `DEC-006` too cleanly without masking!), `DOM.describeNode` vs `-32601` `DOM.getAttributes`, `Accessibility.getFullAXTree` semantic equivalence, `Input.*`, `WaitDOMQuiet`, `Fetch`, `Network.webSocketCreated` warning/defense-in-depth, CORS/redirects, `UNKNOWN_OUTCOME` on crash/timeout after mutation dispatch.
