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


