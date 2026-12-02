# Lightpanda Migration Status

**Current Phase:** Phase D Complete → Entering **Phase E (Security Gates S1–S8)**  
**Branch:** `feat/lightpanda-engine`  
**Default Engine:** Chromium (`engine.DefaultKind = KindChromium`, unchanged until Phase H G1–G6 are all `PASS`)

## Phase Checklist
- [x] **Phase A — Preflight, baseline, audit** (Commit `d566f4a`)
- [x] **Phase B — Engine abstraction (no behavior change)** (Commit `13de730`)
- [x] **Phase C — Lightpanda adapter** (Commit `7de8b55`)
- [x] **Phase D — CDP compatibility & integration** (Complete)
- [ ] **Phase E — Security gates (S1–S8)** (Next)
- [ ] **Phase F — Functional parity & Arabic/i18n**
- [ ] **Phase G — Benchmarks & platform matrix**
- [ ] **Phase H — Decision, documentation, CI**

## Blocking Gates (Evaluated in Phase H)
| Gate | Description | Status | Notes / Evidence |
|---|---|---|---|
| G1 | Contract (Public Go API & MCP goldens unchanged / additive) | PARTIAL | 0-line `go doc -all .` diff vs Phase A, MCP contract goldens PASS, and live MCP Lightpanda `browser_start` / `browser_select` / `browser_close` / `SSRF_BLOCKED` / `UNSUPPORTED_ENGINE_CAPABILITY` PASS (`phase-d/04`, `phase-d/05`). Final Phase F parity pending. |
| G2 | Security (S1–S7 PASS w/ negative controls, S8 documented) | UNKNOWN | Canary egress, SSRF/redirects, password redaction, approval gate, and `UNKNOWN_OUTCOME` PASS in `phase-d/05`; dedicated S1–S8 suite with failing negative controls runs in Phase E. |
| G3 | Capabilities (`Required=Yes` rows PASS on Lightpanda) | PARTIAL | Core CDP/DOM/AX/actions/Fetch/navigation/resources PASS (`phase-d/03`, `05`); **`Persistent profile` is `FAIL` (fail-closed `UNSUPPORTED_ENGINE_CAPABILITY`)**, `Session isolation` & `No unintended egress` move to Phase E, `Unicode/Arabic` full matrix moves to Phase F. |
| G4 | Stability (>=100 cycles & >=10 crashes, 0 orphans/leaks, `-race` clean) | PARTIAL | 100/100 live Lightpanda cycles + crash detection PASS `-race` (`phase-c/07`); >=10-crash session stress test runs in Phase E/G. |
| G5 | Platform (Declared supported platforms evidenced) | PARTIAL | `linux/amd64` Lightpanda & CFT PASS (`phase-d/05`, `08`); `windows/amd64` 12/12 packages PASS (`phase-d/07`); `arm64`/Termux/PRoot platform matrix documented in Phase G (`BLOCKED` if no hardware). |
| G6 | Rollback (Chromium full suite passes; 1-commit / env-var revert) | PASS (preliminary) | `chrome-headless-shell` 131 now passes **10/10** `TestLiveE2E` (`phase-d/08`, resolving `DEC-006`) + all unit/MCP/Windows checks PASS (`phase-d/04`, `07`); re-verify final snapshot in Phase H. |

## Key Phase D Outcomes & Evidence
- **CDP Navigation & `netns` Fixes:**
  - `NavWaiter` (`internal/cdp/page.go`) + `UnreachableURL` matching fixed `DEC-006` (`TestLiveE2E/InjectionDefenseUntrustedData` and `RedirectToPrivateBlocked` now 10/10 PASS on CFT 131).
  - Fixed `isInheritedPipeFD(3) && isInheritedPipeFD(4)` in `internal/egress/netns_linux.go` before `net.Listen()`, unblocking non-pipe engines (`Lightpanda --unix-socket`, `curl`) under Linux `netns` bridge (`TestNetnsProxyBridgeWithoutPipeFDs`).
- **Compatibility Layer:** Per-adapter `CapabilityCache` (`internal/engine/probe.go`), `LightpandaCanaryProber` (`internal/engine/prober.go`), `NormalizeCDPError` (`-32601` -> `UNSUPPORTED_ENGINE_CAPABILITY`), `PageInfo` `document.title` fallback (`!HasNavigationTitle`), `Received HTTP code 403` libcurl -> `SSRF_BLOCKED`, `ProfilePersistent` fail-closed denial, `Doctor` Lightpanda reporting, and `daemon_unix.go` orphan detection.
- **Evidence (Phase D):**
  - `docs/migration/evidence/phase-d/03-lp-ws-egress-and-fragment-probe.txt` (`EXIT_CODE=0`): Live CDP probe (`RTCPeerConnection=undefined`, empty history title, `#fragment` `loadEventFired`, `obscured` hit-test, `wsCanaryDirectHits=0`, shaped Arabic RTL PNG screenshot).
  - `docs/migration/evidence/phase-d/04-unit-vet-api-diff.txt` (`EXIT_CODE=0`): `go vet ./...`, `GOOS=windows go vet ./...`, Layer-4 intact, 0-line `go doc -all .` diff vs Phase A, clean release build, all 11 non-live packages `-race`, `TestNetnsProxyBridgeWithoutPipeFDs`, `TestMCPContractGoldens`, and Phase D unit tests PASS.
  - `docs/migration/evidence/phase-d/05-lp-live-e2e.txt` (`EXIT_CODE=0`): `TestLiveLightpandaE2E` (5/5) + `TestLiveLightpandaMCPSelectAndUnknownOutcome` PASS `-race` in `22.615s` with `0` skips.
  - `docs/migration/evidence/phase-d/07-windows-unit.txt` (`EXIT_CODE=0`): All 12 packages PASS on `windows/amd64`.
  - `docs/migration/evidence/phase-d/08-cft-live-e2e.txt` (`EXIT_CODE=0`): **10/10** `TestLiveE2E` PASS `-race` on `chrome-headless-shell 131.0.6778.85` in `26.087s`.

## Next Step
Execute **Phase E — Security Gates (S1–S8)** with failing negative controls for every security check (`S1` idle/active process socket & telemetry observation + canary leaks, `S2` SSRF decimal/octal/IPv6/DNS-rebinding/redirects/schemes, `S3` fail-closed proxy & `NO_PROXY`/`ALL_PROXY`/`HTTP(S)_PROXY` poisoning, `S4` 407 auth/upstream-407/CONNECT/credential hygiene, `S5` Unix `0600`/loopback CDP/`max-conns`/no metrics, `S6` cross-session isolation/ephemeral cleanup/crash cleanup, `S7` audit HMAC/redaction/approval/`UNKNOWN_OUTCOME`, `S8` honest isolation boundaries).
