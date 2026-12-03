# Migration Decisions Log

## DEC-001 (Phase A): Evidence Runner & Environment Handling
- **Decision:** `scripts/evidence.sh` logs command, cwd, UTC timestamp, `GO_VERSION`, `UNAME`, git SHA + dirty flag, stdout/stderr (`set -o pipefail`), and `EXIT_CODE`. On WSL DrvFs/9p (`/mnt/c`), git status checks pass `-c core.autocrlf=true -c core.filemode=false` so Windows CRLF checkouts are not falsely flagged dirty by Linux `git`.
- **Rationale:** Ensures accurate clean/dirty reporting across Windows + WSL2 workflows without touching working tree line endings.

## DEC-002 (Phase A): Pinned Lightpanda Binary & Provenance
- **Decision:** Pin `lightpanda-x86_64-linux` release **`1.0.6`** (published 2026-11-27) in gitignored `.nabd-browse/cache/lightpanda/1.0.6/lightpanda-x86_64-linux`.
- **Provenance:** Downloaded from `https://github.com/lightpanda-io/browser/releases/download/1.0.6/lightpanda-x86_64-linux`; verified `sha256: a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467` against the GitHub Release asset digest (`04-lightpanda-help.txt`).
- **License Policy:** Lightpanda is AGPL-3.0. `nabd-browse` invokes it strictly as an external, unmodified subprocess (`serve` mode only); no linking, vendoring, or repo-committed binary.

## DEC-003 (Phase A): Chromium Baseline Binary Calibration
- **Observation:** `/usr/bin/google-chrome` (`Google Chrome 158.0.8127.88`) failed desktop baseline checks (`03`, `05`: 1024 MiB `MEMORY_LIMIT`, `MetaRefreshToPrivateBlocked`, and idle Google network calls). By contrast, CI-pinned `chrome-headless-shell` `131.0.6778.85` (`sha256: 64887dbeca3bc2230fa0ec57d20b0a4f2eb9ce039a432a3814270588a3ebc562`) passed 10/10 `TestLiveE2E` subtests (`06`) and all 12 MCP tools live (`16`).
- **Decision:** Record both honestly; use `chrome-headless-shell` `131.0.6778.85` (matching `.github/workflows/ci.yml`) as the clean baseline comparator, and track `TestChromeProberUnderUnshareMatchesRealIsolation` (desktop Chrome UID 0 check under raw `unshare -Urn`) without altering existing assertions.

## DEC-004 (Phase A): MCP Golden Normalization Scope
- **Decision:** Added `mcp/golden_test.go` + `mcp/testdata/{tools_list,contract_shapes}.golden.json` from unchanged Phase A code. Normalized non-deterministic `approval_id` and both `details.expires_at` / `details.summary.expires_at` timestamps with `<APPROVAL_ID>` / `<EXPIRES_AT>` placeholders; kept schema and wire keys verbatim.

## DEC-005 (Phase A): Socket Observation Without `strace`/`nft`/`iptables`
- **Reality:** WSL2 `Ubuntu 24.04.5 LTS` lacks `strace`, `nft`, and `iptables`, while `unshare -Urn`, `ss`, and `/proc/net/tcp{,6}` are available (`01-env-audit.txt`).
- **Decision:** Phase E S1 process-level socket telemetry will use `/proc/<pid>/net/tcp{,6}` + `ss` inside unprivileged `netns` (no fallback to weak assertions).

## DEC-006 (Phase B): Pre-existing `Page.navigate` / `loadEventFired` Correlation Race on Form Submit
- **Observation:** In `phase-b/08-cft-live-e2e-standalone.txt`, `TestLiveE2E` passed 9/10 subtests on `chrome-headless-shell` 131.0.6778.85, failing once at `InjectionDefenseUntrustedData` (`live_e2e_test.go:496`: `Page.getNavigationHistory: -32000 Not attached to an active page`). The identical failure had already occurred on unmodified Phase A code in `phase-a/08-chromium-cdp-runtime-trace-2.txt:25`.
- **Root Cause:** `SensitiveActionApprovalGate` immediately before `InjectionDefenseUntrustedData` submits `POST /account/delete`. `cdp/page.go:98` matches any `Page.loadEventFired` with the same `SessionID` without correlating `LoaderID` (`Page.frameNavigated`), and `agent/actions.go:486` discards `PageInfo` errors (`_`), allowing `Goto("injection-defense.html")` to return on the prior submit's load event mid-swap.
- **Decision:** Keep `cdp/page.go` and `agent/actions.go` untouched in Phase B to strictly preserve existing Chromium behavior ("no behavior change"), and fix navigation event/loader correlation properly in Phase D (`Preserve event ordering and request correlation`) without retries or sleeps.

## DEC-007 (Phase B): Zero Public API Diff Strategy (`internal/engine`)
- **Decision:** Implemented `Engine`, `Process`, `Capabilities`, `ResolvedConfig`, `SelectionDiagnostic`, `Registry`, `ChromiumAdapter`, and `LightpandaStub` in `internal/engine`, keeping `package nabdbrowse` (`browse.go`) unchanged (`0`-line diff vs Phase A `go doc -all .`).
- **Egress-First Ordering Preserved:** Config resolution validates unknown engine names fail-closed immediately (`INVALID_ENGINE_CONFIG`), while explicit/default Chromium defers `ProbeBinary` until after `egress.Check` so missing-binary calls under `!nbrowse_dev_bypass` preserve `EGRESS_UNENFORCED` (`TestOpenWithControlDevBypassEgressDisabledInDefaultBuild`). `auto` resolves available binaries before creating engine-specific egress probers.

## DEC-008 (Phase C): Proxy Auth & Credential Hygiene (`Fetch.authRequired` Over 407)
- **Empirical Finding (`phase-c/03-lp-407-and-ws-facts.txt`):** Passing `--http-proxy http://127.0.0.1:<port>` (WITHOUT inline credentials) to `lightpanda 1.0.6` triggers CDP `Fetch.authRequired` on `407 Proxy Authentication Required`, accepts `Fetch.continueWithAuth` (`ProvideCredentials`), routes both synthetic hosts (`probe.example`) and loopback `127.0.0.1` traffic strictly through the proxy (`canaryDirectHits=0`), and leaves zero credentials in `/proc/<pid>/cmdline`, child env, or logs.
- **Residual Security Detail:** Unlike Chromium, Lightpanda 1.0.6 sets `authChallenge.origin = ""` alongside `source = "Proxy"`.
- **Mitigation Implemented:**
  1. `internal/proxy/proxy.go` now rejects/converts any upstream origin `407 Proxy Authentication Required` response into `502 Bad Gateway` so an arbitrary remote HTTP origin cannot spoof a proxy auth challenge.
  2. `internal/safety/fetch_guard.go` adds opt-in `AllowEmptyProxyAuthOrigin` (false by default for Chromium; enabled strictly for Lightpanda sessions only after verifying `TrustedProxyAddr` itself is loopback).

## DEC-009 (Phase C): Unix Domain Socket + Netns Cross-Namespace CDP Transport
- **Empirical Finding (`phase-c/03-lp-407-and-ws-facts.txt`):** `lightpanda serve --unix-socket <abs_path>` (mode `0600`) accepts RFC 6455 WebSocket connections on `GET /` (spike's prior 404 was due to passing the socket path as HTTP `RequestURI`) and enforces `--cdp-max-connections 1` (2nd client gets HTTP `503`). Browser-level CDP calls MUST omit `"sessionId"` (`json:"sessionId,omitempty"`): sending `"sessionId": ""` causes Lightpanda to reject with `-32001 Unknown sessionId`.
- **Decision:** Prefer `--unix-socket <shortTempDir>/cdp.sock` on POSIX (required to traverse Linux `unshare -Urn` network namespaces cleanly with zero exposed TCP listener) and `--host 127.0.0.1 --port <freePort>` (with bind-race retry) on non-Unix or `PreferTCP=true`. Updated `internal/egress/netns_linux.go` to also rewrite Lightpanda's two-token `--http-proxy <URL>`.

## DEC-010 (Phase C): Allowlisted Child Env & `PR_SET_PDEATHSIG` Thread Semantics
- **Decision:** Replaced blocklists with strict allowlists: `BuildLightpandaEnv` constructs a minimal allowlisted environment (`PATH`, `LANG`, `LC_ALL`, `TZ`), strips all `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` (both cases) and secrets, isolates per-instance `HOME`/`XDG_*`/`TMPDIR` under `0700` `nb-lp-*`, and forces `LIGHTPANDA_DISABLE_TELEMETRY=true`. `allowedLPExtraFlags` rejects Chromium flags and unsafe options fail closed.
- **Supervision:** Pinned `cmd.Start()` and `cmd.Wait()` onto the same `runtime.LockOSThread()` goroutine on Linux so `PR_SET_PDEATHSIG=SIGKILL` cannot spuriously kill the child if Go migrates goroutines between OS threads.

## DEC-011 (Phase D): Navigation Correlation Fix (`DEC-006`) & `UnreachableURL` Guard
- **Decision:** Implemented `NavWaiter` (`internal/cdp/page.go`) correlating `Page.frameNavigated` (`frameId` + `loaderId`) with `Page.loadEventFired` (draining buffered `frameNavigated` events inside `loadCh` case to prevent select-ordering races), scoped `chrome-error://` commit matching strictly to `LoaderID` OR matching `UnreachableURL` (`SetExpectedURL`), and wired `lightpandaPage.Navigate` to reuse the same `NavWaiter`.
- **Evidence (`phase-d/08-cft-live-e2e.txt`):** `TestLiveE2E` (`chrome-headless-shell 131.0.6778.85`) moved from 9/10 to **10/10 PASS** (`InjectionDefenseUntrustedData` and `RedirectToPrivateBlocked` both PASS `-race`), with zero retries or sleeps added.

## DEC-012 (Phase D): Linux `netns` Bridge FD 3/4 Pipe Detection Fix
- **Root Cause Diagnosed Live:** `internal/egress/netns_linux.go` checked `fdIsOpen(3) && fdIsOpen(4)` *after* `net.Listen` inside `runNetnsWrapper()`. For Chromium (`--remote-debugging-pipe`), FDs 3 and 4 already held inherited CDP pipes; for non-pipe engines (Lightpanda `--unix-socket` or `curl`), Go's netpoll/listener allocated low FDs 3/4, which `runNetnsWrapper()` mistook for CDP pipes, passed down via `ExtraFiles`, and closed via `f3.Close()/f4.Close()`, immediately breaking `ln.Accept()` with `accept4: bad file descriptor`.
- **Decision:** Replaced `fdIsOpen` with `isInheritedPipeFD` (requiring `(F_GETFD & FD_CLOEXEC) == 0` AND `S_ISFIFO`), captured *before* `bringUpLoopback()` and `net.Listen()`, and added regression test `TestNetnsProxyBridgeWithoutPipeFDs` (`phase-d/04-unit-vet-api-diff.txt`).

## DEC-013 (Phase D): Runtime Capability Probing, Error Mapping, & Fallbacks
- **Per-Adapter Capability Cache (`internal/engine/probe.go`):** Added mutex-guarded per-adapter `CapabilityCache` keyed by `(engine, version, transport)` with zero mutable package globals; populated during `Launch`/`Probe` (`HasScreenshot`, `HasNavigationTitle`, `HasFragmentNavigation`, `HasDOMGetAttributes`, `HasPersistentProfile`, `HasUserDataDir`, `HasWebRTCCanary`).
- **Measured Gaps & Explicit Handling:**
  - `Page.getNavigationHistory` returns empty `title` on Lightpanda 1.0.6: `agent/driver.go:PageInfo` reads `document.title` via `Runtime.evaluate` *only* when `!caps.HasNavigationTitle`.
  - Unsupported CDP `-32601` methods normalize via `NormalizeCDPError` into typed `*engine.UnsupportedError` -> `POLICY_DENIED / UNSUPPORTED_ENGINE_CAPABILITY` (`engine`, `method`, `detail`, `remediation`).
  - Lightpanda 1.0.6 lacks `--user-data-dir` / persistent profiles: both `session.Open` (`ProfilePersistent`) and MCP `browser_start(profile=persistent)` fail closed cleanly (`UNSUPPORTED_ENGINE_CAPABILITY`).
  - Lightpanda 1.0.6 has `RTCPeerConnection == undefined`: added `LightpandaCanaryProber` (`internal/engine/prober.go`) probing TCP canary via `Page.navigate` under `unshare -Urn`; `HasWebRTCCanary=false` recorded honestly in capabilities & `Doctor`.
  - `Page.captureScreenshot` unexpectedly works on Lightpanda 1.0.6 (`25,610`B shaped Arabic RTL PNG, respects sensitive-page `APPROVAL_REQUIRED`); classified as `PARTIAL` due to minimal non-Chromium control styling rather than fabricating a stub or rejecting working PNGs.
  - Updated `cmd/nbrowse/daemon_unix.go` `matchesManagedEngineCmdline` so orphan reaper matches Lightpanda `serve --disable-metrics --unix-socket <profileDir>/lp-cdp.sock` processes without touching Chromium semantics.

## DEC-014 (Phase D): Honest `UNKNOWN_OUTCOME` & Sensitive Keyword Behavior
- **Observation (`phase-d/05-lp-live-e2e.txt`):** On Lightpanda 1.0.6, sync XHR during `onmousedown` blocks `Input.dispatchMouseEvent` deterministically; short deadline triggers `OutcomeLedger` `UNKNOWN_OUTCOME` lock (allowing read-only `Snapshot`, blocking further mutations until out-of-band `ResolveUnknownOutcome`), and Arabic confirmation keyword `تأكيد` properly enforces `APPROVAL_REQUIRED`.

## DEC-015 (Phase E): Dead-Proxy `status=0` Fail-Closed Fix (`lightpanda.go`)
- **Security Gap Caught Live (`phase-e/02-session-s3-drop.txt`):** When the local proxy died mid-session (`s.proxy.Close()`), Lightpanda 1.0.6 emitted `Page.navigate` with `ErrorText == ""` and fired `Page.loadEventFired` over an empty document (`title: ""`, `body: ""`), while `Network.responseReceived` reported `type: "Document"`, `response.status: 0` (meaning `Goto` could falsely report navigation success).
- **Decision:** Enabled `Network.enable` in `lightpandaProcess.NewPage` and added `checkLightpandaDocumentNetworkFailure` in `internal/engine/lightpanda.go` so any HTTP(S) `Document` `Network.loadingFailed` or `Network.responseReceived` with `status == 0` fails closed with `*cdp.NavError`.

## DEC-016 (Phase E / S8): Honest Isolation Differences & Fail-Closed Confinement Boundary
- **Architecture Comparison (Chromium vs Lightpanda 1.0.6):**
  - **Chromium:** Multi-process architecture providing an internal userland renderer sandbox (`seccomp-bpf` + namespaces when `!NoSandbox`), Site Isolation, AND Nabd's outer Linux `unshare -Urn` + loopback-bridged authenticating SSRF proxy + `FetchGuard`.
  - **Lightpanda:** Single Zig process **without** Chromium's internal `seccomp-bpf` / renderer sandbox or `--user-data-dir` persistence. Built-in Lightpanda flags (`--block-private-networks`, `--block-cidrs`) are defense-in-depth at best and NEVER trusted as primary security boundaries.
- **Load-Bearing Confinement for Lightpanda:**
  1. Outer Linux `unshare -Urn --kill-child` network namespace + Stage 2 UID drop + in-namespace TCP->Unix bridge (`0700`/`0600`).
  2. Strict allowlisted child environment (`LIGHTPANDA_DISABLE_TELEMETRY=true` forced, all case variants of `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` stripped, isolated `0700` `HOME`/`XDG_*`/`TMPDIR` removed on shutdown/crash).
  3. Authenticating local SSRF/DNS-pinning proxy (`407 -> Fetch.authRequired`, upstream `407 -> 502`, zero credentials in argv/env) + `FetchGuard` + strict argv flag allowlist (`--insecure-disable-tls-host-verification` permanently unreachable).
- **Non-Negotiable Platform Policy:** On any OS/environment lacking verified `unshare -Urn` egress confinement (including Windows, Termux without root/userns, or restricted containers), Lightpanda production sessions MUST remain blocked (`POLICY_DENIED / EGRESS_UNENFORCED`) unless explicitly built with `-tags nbrowse_dev_bypass` and `DevBypassEgress=true`. Never ship Lightpanda as default or unrestricted outside `netns`.

## DEC-017 (Phase H): `CONDITIONAL GO` Verdict, Keep Default = Chromium, & Chromium `MetaRefresh -> Goto` Observation
- **Gate Evaluation Outcome:** Gates **G1**, **G2**, **G4**, and **G6** are `PASS`, while **G3** (`Persistent profile`, `Required=Yes`) is `FAIL` (fail-closed `POLICY_DENIED / UNSUPPORTED_ENGINE_CAPABILITY` because Lightpanda `1.0.6` lacks `--user-data-dir`) and **G5** is `CONDITIONAL` (`linux/amd64` PASS, `windows/amd64` compile/unit PASS + Lightpanda runtime BLOCKED, `linux/arm64` & Termux/PRoot `BLOCKED` without hardware).
- **Decision (`CONDITIONAL GO`):** Ship Lightpanda `1.0.6` (`sha256:a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`) as a production-capable, explicitly selectable browser engine (`NABD_BROWSER_ENGINE=lightpanda` or `auto`) on `linux/amd64` for `ephemeral` sessions, while **keeping `engine.DefaultKind = KindChromium` unchanged**. Flipping the default remains a single, trivially revertible 1-line commit once upstream Lightpanda adds `--user-data-dir` (turning G3 green) and `linux/arm64` CI is verified (turning G5 green).
- **Honest Chromium Rollback Observation (`phase-h/02` vs `phase-h/04`):** During final Phase H checks on `chrome-headless-shell` `131.0.6778.85`, 1 out of 5 runs (`phase-h/02-live-chromium-rollback.txt`) hit a transient `UNKNOWN_OUTCOME` (`1.11s`) at `TestLiveE2E/HugePageTruncationInteractiveAndMarkdown` immediately following `MetaRefreshToPrivateBlocked`'s fixed `350ms` sleep (consistent with Chrome's scheduled `<meta http-equiv="refresh">` error navigation overlapping the next `Page.navigate`). Immediately repeating `TestLiveE2E` (`-count=3` and `phase-h/04-live-chromium-rollback-recheck.txt`) passed 4/4 runs cleanly (`10/10` subtests); the existing test was kept untouched per Truth Contract §1.5 and both `phase-h/02` and `phase-h/04` are retained in evidence.




