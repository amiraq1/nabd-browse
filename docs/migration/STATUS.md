# Lightpanda Migration Status

**Current Phase:** Phase A Complete → Entering **Phase B (Engine Abstraction)**  
**Branch:** `feat/lightpanda-engine`  
**Default Engine:** Chromium (`unchanged` until Phase H G1–G6 are all `PASS`)

## Phase Checklist
- [x] **Phase A — Preflight, baseline, audit** (Complete)
- [ ] **Phase B — Engine abstraction (no behavior change)** (Next)
- [ ] **Phase C — Lightpanda adapter**
- [ ] **Phase D — CDP compatibility & integration**
- [ ] **Phase E — Security gates (S1–S8)**
- [ ] **Phase F — Functional parity & Arabic/i18n**
- [ ] **Phase G — Benchmarks & platform matrix**
- [ ] **Phase H — Decision, documentation, CI**

## Blocking Gates (Evaluated in Phase H)
| Gate | Description | Status | Notes / Evidence |
|---|---|---|---|
| G1 | Contract (Public Go API & MCP goldens unchanged / additive) | UNKNOWN | Goldens & `go doc` baseline captured (`phase-a/11`, `12`, `16`) |
| G2 | Security (S1–S7 PASS w/ negative controls, S8 documented) | UNKNOWN | Starts in Phase E |
| G3 | Capabilities (`Required=Yes` rows PASS on Lightpanda) | UNKNOWN | Matrix initialized in `capability-matrix.md` |
| G4 | Stability (>=100 cycles & >=10 crashes, 0 orphans/leaks, `-race` clean) | UNKNOWN | Starts in Phase C/G |
| G5 | Platform (Declared supported platforms evidenced) | UNKNOWN | `linux/amd64` + `windows/amd64` baseline only |
| G6 | Rollback (Chromium full suite passes; 1-commit / env-var revert) | UNKNOWN | Chromium CFT baseline passes (`phase-a/06`, `16`, `17`) |

## Key Phase A Findings / Open Items
1. **Lightpanda 1.0.6 (`linux/amd64`) vs. Brief Hints:** Uses space-separated hyphenated flags (`--http-proxy <URL>`, `--unix-socket <PATH>`, `--disable-metrics`), defaults `--load-resources` to `none` in `serve`, implements `Page.captureScreenshot` (needs Phase D/F evaluation), returned `-32601` for `Browser.close` and `DOM.getAttributes`, returned empty `title` in `Page.getNavigationHistory`, and yielded 0 `Network.webSocketCreated` events in the spike (`phase-a/04`, `09`).
2. **Proxy Credential Hygiene Risk (S4):** Lightpanda `--http-proxy` accepts userinfo in argv (`http://user:pass@host:port`) and `--proxy-bearer-token <TOKEN>` in argv. Phase C/E must resolve 407 `Fetch.authRequired` or use a credential-injecting loopback listener so credentials never enter `/proc/<pid>/cmdline`.
3. **Host Tooling Limits:** `strace`, `nft`, `iptables` are absent in WSL2 Ubuntu 24.04 (`01-env-audit.txt`); `linux/arm64` / Termux / PRoot hosts are unavailable locally (will be audited honestly in Phase G).

## Evidence Index (Phase A)
- `docs/migration/evidence/phase-a/01-env-audit.txt` (EXIT_CODE=0)
- `docs/migration/evidence/phase-a/02-git-baseline.txt` (EXIT_CODE=0)
- `docs/migration/evidence/phase-a/03-go-build-vet-short.txt` (EXIT_CODE=1; desktop Chrome 158 `MEMORY_LIMIT`)
- `docs/migration/evidence/phase-a/04-lightpanda-help.txt` (EXIT_CODE=0; `1.0.6` pinned SHA-256)
- `docs/migration/evidence/phase-a/05-chromium-full-baseline.txt` (EXIT_CODE=1; desktop Chrome 158 baseline failures documented)
- `docs/migration/evidence/phase-a/06-cft-live-e2e-baseline.txt` (EXIT_CODE=0; `chrome-headless-shell 131.0.6778.85` 10/10 PASS)
- `docs/migration/evidence/phase-a/08-chromium-cdp-runtime-trace-2.txt` (812 live CDP frames cataloged)
- `docs/migration/evidence/phase-a/09-lightpanda-spike-probe.txt` (EXIT_CODE=1; 11 PASS / 2 WARN / 2 FAIL TCP, 0/0/3 Unix)
- `docs/migration/evidence/phase-a/11-mcp-contract-goldens.txt` (EXIT_CODE=0; goldens & `./mcp` PASS `-race`)
- `docs/migration/evidence/phase-a/12-public-api-godoc.txt` (EXIT_CODE=0; public `nabdbrowse` `go doc`)
- `docs/migration/evidence/phase-a/16-mcp-live-chromium-baseline.txt` (EXIT_CODE=0; all 12 MCP tools verified live on CFT 131)
- `docs/migration/evidence/phase-a/17-windows-baseline.txt` (EXIT_CODE=0; all 11 packages PASS on `windows/amd64`)

## Next Step
Implement **Phase B — Engine abstraction (no behavior change)**:
- Define `Engine` / `Process` / `EngineKind` / `EngineConfig` / `Capabilities` / typed errors and factory (`NABD_BROWSER_ENGINE`, `NABD_LIGHTPANDA`, `NABD_CHROME`) with precedence `explicit API option > env > config file > default` (default stays `chromium`), strict validation, `auto` startup-only fallback + structured diagnostics.
- Move existing Chromium launch behind the Chromium adapter cleanly while keeping public API (`go doc`), MCP goldens, and live CFT behavior identical.
