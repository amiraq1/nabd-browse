# Nabd Browse — Lightpanda Engine Migration Report (Phase H)

**Date (UTC):** 2026-12-03  
**Branch:** `feat/lightpanda-engine`  
**Verdict:** **CONDITIONAL GO** (Production-capable opt-in on `linux/amd64` for `ephemeral` sessions; **Default engine stays `KindChromium`**)  
**Target Binary:** `lightpanda-x86_64-linux` **`v1.0.6`** (`sha256: a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`, invoked strictly as an external `serve` subprocess)  
**Baseline Comparator:** `chrome-headless-shell` **`131.0.6778.85`** (`sha256: 64887dbeca3bc2230fa0ec57d20b0a4f2eb9ce039a432a3814270588a3ebc562`)

---

## 1. Executive Decision & Default-Engine Policy
- **Decision:** **`CONDITIONAL GO`** — `lightpanda` `v1.0.6` is promoted to a first-class, explicitly selectable engine (`NABD_BROWSER_ENGINE=lightpanda`, or `auto` after Chromium) behind `internal/engine` for **ephemeral sessions on `linux/amd64`**.
- **Default Engine Stays Unchanged (`KindChromium`):** Per the gated policy ("default engine stays unchanged until every blocking gate in Phase H is PASS"), **`engine.DefaultKind` remains `KindChromium`** because:
  1. **Gate G3 (`Persistent profile`, `Required=Yes`) is `FAIL`:** Lightpanda `1.0.6` lacks `--user-data-dir` / persistent storage. Both `nabdbrowse.Open(ProfilePersistent)` and MCP `browser_start(profile="persistent")` intentionally fail closed with `POLICY_DENIED / UNSUPPORTED_ENGINE_CAPABILITY` (`0` spawned processes).
  2. **Gate G5 (Non-`linux/amd64` Platforms) is `BLOCKED` / `PARTIAL`:** `windows/amd64` has no Lightpanda binary and lacks `unshare -Urn`, while `linux/arm64` and Android `Termux`/`proot-distro` hardware were unavailable to test in this environment (`docs/migration/platform-matrix.md`).
- **Path to Future Default Flip:** When upstream Lightpanda provides isolated persistent profiles (`--user-data-dir`) AND `linux/arm64` verification completes cleanly, changing `const DefaultKind Kind = KindChromium` to `KindLightpanda` in [`internal/engine/engine.go`](../../internal/engine/engine.go) is a standalone, trivially revertible **1-line commit**.

---

## 2. Gate Evaluation (G1–G6)

| Gate | Requirement | Verdict | Evidence & Rationale |
|---|---|---|---|
| **G1** Contract | Public Go API & MCP tool contracts unchanged / strictly additive; Layer-4 boundaries intact | **PASS** | `0`-line diff on `go doc -all .` vs Phase A (`phase-h/01-ci-test-job-and-api.txt`); Layer-4 check (`! go list ... \| grep internal/cdp\|internal/session`) passes; `tools/list` & all 12 MCP tools/errors match Phase A goldens verbatim across both Chromium & Lightpanda (`phase-f/01-parity-and-arabic.txt`, `phase-h/03`, `04`). |
| **G2** Security | S1–S7 pass with `-race` + failing negative controls; S8 architectural boundaries documented | **PASS** | All S1–S7 live & unit suites pass `-race` (`phase-e/01`, `03`, `04`, `16`, `phase-h/03`); **12 failing negative controls (`EXIT_CODE=1`)** verify leak/bypass detection (`phase-e/06..15`, `17`, `19`); dead-proxy `status=0` fail-closed fix (`DEC-015`) & S8 boundaries (`DEC-016`) implemented and documented. |
| **G3** Capabilities | All `Required=Yes` rows in capability matrix pass on Lightpanda | **FAIL (Persistent profile) / CONDITIONAL (Ephemeral PASS)** | Ephemeral CDP/navigation/DOM/AX/actions/`FetchGuard`/proxy-auth/security/Arabic/`windows-1256` all **PASS** (`docs/migration/capability-matrix.md`, `phase-f/01`, `phase-h/03`). **`Persistent profile` is `FAIL`** (fail-closed `UNSUPPORTED_ENGINE_CAPABILITY`). `Network events` is `PARTIAL` (`Network.webSocketCreated` unemitted though WS egress blocked). `Screenshot` (`Evaluate`) is `PARTIAL` (`1920x1080` valid PNG, minimal styling chrome). |
| **G4** Stability | `>=100` open/close cycles & `>=10` crashes, `0` leaked processes/sockets/FDs, `-race` clean | **PASS** | `100/100` live Lightpanda cycles (`phase-c/07`, `phase-h/03`: `7.14s` `-race`), `10/10` consecutive `SIGKILL` crash recoveries + `ctx` cancel with `0` orphan PIDs/sockets (`phase-e/16`), plus `1/2/4/8` concurrent session stress sweeps (`0` failures, `0` leaked PIDs in `phase-g/01`). |
| **G5** Platform | Declared supported platforms verified empirically | **CONDITIONAL** | `linux/amd64` (Ubuntu 24.04.5 WSL2) **PASS** (`phase-h/01`, `03`, `04`); `windows/amd64` compile/unit **12/12 PASS** (`phase-h/05`) with Lightpanda runtime `BLOCKED` (Linux-only `netns` + no Windows LP binary); `linux/arm64` and Termux/`proot-distro` **BLOCKED** (no hardware). |
| **G6** Rollback | Chromium full suite passes; 1-commit / env-var revert verified | **PASS** | Chromium remains default (`DefaultKind = KindChromium`); `unset NABD_BROWSER_ENGINE` or `NABD_BROWSER_ENGINE=chromium` reverts immediately. Chromium passes `phase-h/04` (`10/10` `TestLiveE2E`, `58.619s`) and `3/3` `-count=3` runs (`1` earlier transient `MetaRefresh -> HugePage` abort race recorded honestly in `phase-h/02` and `DEC-017`). |

---

## 3. Architecture & Engineering Changes Delivered
- **Engine Abstraction (`internal/engine/`):** `Engine`, `Process`, `Page`, `Registry`, `CapabilityCache` (per-adapter mutex map, zero global mutable state), `LightpandaAdapter`, `ChromiumAdapter`, `LightpandaCanaryProber`, `NormalizeCDPError`, `BuildLightpandaEnv` allowlist, strict CLI flag allowlist (`allowedLPExtraFlags`), and Linux `/proc` process-tree RSS/PSS tracking (`stats_linux.go`).
- **Custom RFC 6455 WebSocket + Netns Cross-Namespace CDP (`internal/cdp/ws.go`, `internal/egress/netns_linux.go`):**
  - Stdlib-only RFC 6455 WebSocket transport (`GET /`, zero `"sessionId": ""` leaks, zero third-party deps).
  - Fixed `isInheritedPipeFD(3) && isInheritedPipeFD(4)` pre-listen detection (`DEC-012`) so non-pipe `--unix-socket` engines traverse `unshare -Urn` namespaces cleanly without FD collisions.
- **Navigation Correlation & Fail-Closed Fixes (`DEC-011`, `DEC-015`):**
  - `NavWaiter` correlates `Page.frameNavigated(frameId, loaderId)` + `UnreachableURL` (`SetExpectedURL`) with `Page.loadEventFired`, resolving pre-existing Chromium `DEC-006` (`10/10` CFT E2E pass).
  - `lightpandaProcess.NewPage` enables `Network.enable` and checks `Network.loadingFailed` / document `status == 0` (`checkLightpandaDocumentNetworkFailure`) so proxy failure mid-session fails closed cleanly with `*cdp.NavError`.
- **Proxy Auth & Secret Hygiene (`DEC-008`, `internal/proxy/proxy.go`, `internal/safety/fetch_guard.go`):**
  - Upstream `407 -> 502` rewrite + `Proxy-Authorization` / `Proxy-Connection` stripping + scoped `AllowEmptyProxyAuthOrigin` (strictly for verified loopback proxy sessions on Lightpanda) keep credentials completely absent from argv, env, logs, and MCP outputs.

---

## 4. Security Verification (S1–S8 & Negative Controls)

| Gate | Positive Verification (`EXIT_CODE=0`) | Negative Control (`EXIT_CODE=1`) |
|---|---|---|
| **S1** Telemetry & Unintended Egress | `phase-e/16`: 8 egress vectors (`fetch`, `XHR`, `img`, `script`, `link`, `form`, `EventSource`, `WS`, `302`) = `0` hits; `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` clean idle & active; `LIGHTPANDA_DISABLE_TELEMETRY=true` forced vs poisoned env | `phase-e/06-neg-ctrl-s1-egress.txt` (unconfined fetch/WS hits canary), `phase-e/07-neg-ctrl-s1-telemetry-env.txt` (`LIGHTPANDA_DISABLE_TELEMETRY=false` caught) |
| **S2** SSRF / Rebinding / Redirects | `phase-e/01`, `phase-e/16`: 25 SSRF vectors (decimal, octal, hex, IPv6, DNS rebinding, IP pinning, redirects, non-HTTP schemes) blocked with `0` hits | `phase-e/08`, `phase-e/09`, `phase-e/19` (`testloopback` allow / unconfined loopback caught) |
| **S3** Fail-Closed Proxy & Env Poisoning | `phase-e/04`, `phase-e/16`: `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` poisoning stripped cleanly; invalid proxy rejected; mid-session proxy kill fails closed (`NavError`); `DevBypassEgress` rejected in default build | `phase-e/10-neg-ctrl-s3-prober-no-netns.txt`, `phase-e/11-neg-ctrl-s3-proxy-keepalive.txt` |
| **S4** 407 Auth & Credential Hygiene | `phase-e/01`, `phase-e/16`: Wrong/missing 407 rejected; upstream headers stripped; `407 -> 502` rewrite; `secret_ref` absent from argv, env, `Doctor`, MCP, and `audit.log` | `phase-e/12-neg-ctrl-s4-proxy-auth-leak.txt`, `phase-e/13-neg-ctrl-s4-secret-leak.txt` |
| **S5** CDP Surface & Metrics Disabled | `phase-e/16`: `0700` dir / `0600` unix socket; `--cdp-max-connections 1` returns HTTP `503` to 2nd client; TCP mode strictly `127.0.0.1` + `--disable-metrics` verified | `phase-e/14-neg-ctrl-s5-wildcard-listen.txt` (`0.0.0.0` listener check catches wildcard bind) |
| **S6** Isolation & Crash Cleanup | `phase-e/16`: Concurrent/sequential cookie & `localStorage` isolation; `ProfilePersistent` spawns `0` procs; `10/10` `SIGKILL` crash recoveries + `ctx` cancel clean up all PIDs & sockets | `phase-e/15-neg-ctrl-s6-shared-proc-leak.txt` (shared storage leak caught) |
| **S7** Audit, Redaction & Outcomes | `phase-e/16`, `phase-f/01`: HMAC chain tamper detected; password values redacted (`""`, `redacted: true`); single-use approval replay rejected (`APPROVAL_STALE`); ZWNJ-obfuscated keyword still blocked; all 3 `UNKNOWN_OUTCOME` triggers lock mutations safely | `phase-e/17-neg-ctrl-s7-approval-replay.txt` (catches `APPROVAL_STALE` enforcement) |
| **S8** Isolation Architecture Honesty | `DEC-016` & [`docs/lightpanda-operations.md`](../lightpanda-operations.md): explicitly documents absence of Chromium renderer `seccomp-bpf` sandbox; Lightpanda confinement relies completely on outer Linux `unshare -Urn` + UID drop + proxy + `FetchGuard`. | Policy requirement — non-`netns` platforms stay fail-closed. |

---

## 5. Benchmarks (`chrome-headless-shell 131.0.6778.85` vs `lightpanda 1.0.6`)
Measured identically on `linux/amd64` (Ubuntu 24.04.5 WSL2, Go `1.27.0`, `N = 30` after `3` warmup runs; raw CSV/JSON under [`docs/migration/bench/`](bench/summary.md), evidence [`phase-g/01-bench.txt`](evidence/phase-g/01-bench.txt)):

| Metric (`N=30`) | Chromium (`131.0.6778.85`) | Lightpanda (`1.0.6`) | Improvement |
|---|---|---|---|
| Session `Open` (subprocess + `netns` + CDP) | `p50=6050.07ms` (`p95=6838.22ms`) | `p50=1111.85ms` (`p95=1198.36ms`) | **5.44x faster** (first-launch **9.78x**) |
| Session `Close` + 0-PID cleanup | `p50=57.22ms` (`p95=75.15ms`) | `p50=4.58ms` (`p95=6.52ms`) | **12.48x faster** |
| `Goto` (`huge-page.html`) | `p50=57.98ms` | `p50=7.98ms` | **7.26x faster** |
| `Snapshot` (`huge-page.html`) | `p50=82.58ms` | `p50=14.98ms` | **5.51x faster** |
| `Extract` Markdown (`huge-page.html`) | `p50=86.73ms` | `p50=19.23ms` | **4.51x faster** |
| Tree RSS / PSS (`rtl-arabic.html`) | `451.96 MiB` RSS / `200.74 MiB` PSS | `31.00 MiB` RSS / `22.88 MiB` PSS | **14.58x less RSS / 8.77x less PSS** |
| Tree RSS / PSS (`huge-page.html`) | `791.36 MiB` / `534.40 MiB` (`10` procs) | `34.51 MiB` / `26.39 MiB` (`3` procs) | **22.93x less RSS / 20.25x less PSS** |
| In-session 6-workload CPU time | `9,960 ms` | `840 ms` | **11.86x less CPU** |
| Concurrency `8` simultaneous sessions | `10,248.61 ms` wall, `3,689.77 MiB` RSS (`80` procs) | `1,300.27 ms` wall, `250.69 MiB` RSS (`24` procs) | **7.88x faster**, **14.71x less RSS**, `0` leaks |

---

## 6. Parity, Arabic / i18n, & Final Verification Checks
- **Functional & Arabic/i18n Matrix ([`docs/migration/parity-matrix.md`](parity-matrix.md)):** Full parity verified on both engines (`phase-f/01-parity-and-arabic.txt`) across delayed async `fetch`, SPA `history.pushState`, iframe AX (`Iframe` placeholder node, main-frame-scoped identically on both), `InteractiveOnly`, `Extract(text|markdown)`, `Fill`/`FillForm` partial failures, `Select`, `PressKey(Enter)`, `Scroll` (page + Tier-4 `listbox`), `Screenshot` (`24,748`B `1920x1080` valid PNG vs `21,211`B `800x600`), tashkeel diacritics, mixed bidi, Arabic-Indic numerals, ZWNJ/ZWJ preservation, bidi stripping (`NameSanitized=true`), `NameMaxRunes=256`, `Input.insertText` Arabic read-back, `charset=windows-1256` exact Arabic decoding, and multi-byte UTF-8 `SnapshotMaxBytes` truncation.
- **Final Phase H Verification Artifacts (all executed after final code/CI edits):**
  - `docs/migration/evidence/phase-h/01-ci-test-job-and-api.txt`: `EXIT_CODE=0` (`go vet ./...`, `GOOS=windows go vet ./...`, release binary clean, zero external CDP deps, Layer-4 boundary intact, `0`-line public API diff, CI `-short` suite, CI build tags PASS).
  - `docs/migration/evidence/phase-h/02-live-chromium-rollback.txt`: `EXIT_CODE=1` (1/5 transient Chromium `MetaRefresh -> HugePage` `UNKNOWN_OUTCOME` at `1.11s`, preserved honestly per `DEC-017`).
  - `docs/migration/evidence/phase-h/03-live-lightpanda-gate.txt`: `EXIT_CODE=0` (SHA-256 verified, `internal/engine`, `internal/session`, `internal/proxy`, `TestLiveLightpanda*`, `TestSecurityS1..S7`, `TestParity*/lightpanda` all PASS `-race`, `0` skips).
  - `docs/migration/evidence/phase-h/04-live-chromium-rollback-recheck.txt`: `EXIT_CODE=0` (`TestLiveE2E` **10/10 PASS** + Chromium `TestParity*/chromium` all PASS `-race`, `0` skips; corroborates 3/3 consecutive `-count=3` passes).
  - `docs/migration/evidence/phase-h/05-windows-unit.txt`: `EXIT_CODE=0` (`windows/amd64` 12/12 packages PASS).
