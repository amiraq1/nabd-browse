# Repository Reality vs. Migration Brief Expectations

**Captured:** Phase A (2026-12-02)
**Branch:** `feat/lightpanda-engine`
**Base commit:** `4b37a84` (`spike(lightpanda): add stdlib-only CDP, proxy 407, and AX/DOM probe`)

## 1. Environment Reality

### Host & WSL2 Linux Environment
Evidence: [`01-env-audit.txt`](evidence/phase-a/01-env-audit.txt)
- **Windows Host:** `go1.27.3 windows/amd64` (used for cross-platform `go test` / `go vet`; platform lacks Unix daemon, `/dev/tty`, `netns`, and pipe CDP launch).
- **Linux Runtime (WSL2 `Ubuntu-24.04`):** `Ubuntu 24.04.5 LTS`, kernel `6.18.58.1-microsoft-standard-WSL2 x86_64`, `glibc 2.39`, 12 vCPUs, 3.7 GiB RAM + 1.0 GiB swap, `go1.27.0 linux/amd64`.
- **Containment / Diagnostics Tools:**
  - `unshare` (`/usr/bin/unshare`): **Available** and functional (`unshare -Urn --kill-child -- true` exits 0; kernel `NetnsSupported() == true`).
  - `ss` (`/usr/bin/ss`): **Available**.
  - `strace`, `nft`, `iptables`: **MISSING** on this WSL2 image (network socket observation must use `/proc/net/tcp`, `/proc/net/tcp6`, `ss`, or Go `netns`/canary/proxy telemetry unless installed).
  - Termux / PRoot: **Not Termux / Not PRoot** (`wsl=yes`).

### Browser Binaries Found / Pinned
- **System Chromium:** `/usr/bin/google-chrome` (`Google Chrome 158.0.8127.88`).
  - *Baseline observation ([`03-go-build-vet-short.txt`](evidence/phase-a/03-go-build-vet-short.txt), [`05-chromium-full-baseline.txt`](evidence/phase-a/05-chromium-full-baseline.txt)):* Full desktop Chrome 158 fails `TestLiveE2E` intermittently under the 1024 MiB `MEMORY_LIMIT` or `MetaRefreshToPrivateBlocked` (`UNKNOWN_OUTCOME`), fails `TestChromeProberUnderUnshareMatchesRealIsolation` (because that test invokes raw `unshare -Urn --` without `NetnsPrefix`'s Stage-2 UID unmapping, triggering Chrome's root check), and contacts `accounts.google.com`, `clients2.google.com`, `www.google.com`, `www.gstatic.com` during `TestIdleEngineBackgroundTraffic` (SKIP).
- **CI-Pinned Chromium:** `chrome-headless-shell` `131.0.6778.85` (matches `.github/workflows/ci.yml`), cached in gitignored `.nabd-browse/cache/chrome-headless-shell/131.0.6778.85/chrome-headless-shell-linux64/chrome-headless-shell` (`sha256: 64887dbeca3bc2230fa0ec57d20b0a4f2eb9ce039a432a3814270588a3ebc562`).
  - *Baseline observation ([`06-cft-live-e2e-baseline.txt`](evidence/phase-a/06-cft-live-e2e-baseline.txt)):* All 10 `TestLiveE2E` subtests **PASS** in 18.39s with `-race`.
- **Pinned Lightpanda:** `lightpanda-x86_64-linux` release **`1.0.6`** (published 2026-11-27), downloaded from `https://github.com/lightpanda-io/browser/releases/download/1.0.6/lightpanda-x86_64-linux` into gitignored `.nabd-browse/cache/lightpanda/1.0.6/lightpanda-x86_64-linux`.
  - **Published & Verified SHA-256:** `a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467` (matches GitHub Release asset digest).
  - **Dynamic libs (`ldd`):** Only `linux-vdso.so.1`, `libm.so.6`, `libc.so.6`, `/lib64/ld-linux-x86-64.so.2`.

## 2. Repository Structure vs. Brief Expectations

| Brief Expectation | Actual Repo Reality | Impact / Adaptation |
|---|---|---|
| `docs/design.md` | Present (679 lines, Arabic v0.2 design spec). Also `docs/spike-report.md` and `docs/spike-artifacts/`. | Preserved as-is; migration docs live under `docs/migration/`. |
| `browse.go` | Present (`package nabdbrowse`), 972 lines + `export_test.go`, `browse_external_test.go`, `browse_bypass_{on,off}_test.go`. Enforces strict Layer-4 isolation (`TestPublicAPIExposesNoInternalTypes`, `TestLayer4RootDoesNotImportCDPSessionOrChromedp`). | New public options (`Engine`, `LightpandaPath`, etc.) must not expose internal types. |
| `internal/cdp/` | Present (`conn.go`, `launch.go`, `launch_unix.go`, `launch_other.go`, `page.go`, tests). Custom stdlib NUL-framed pipe JSON-RPC client; no `chromedp`/`go-rod`. | Reuse `internal/cdp` concepts/events; add WebSocket transport + engine abstraction cleanly without importing external CDP libs (CI forbids `chromedp`/`go-rod`). |
| `internal/agent/` | Present (`driver.go`, `actions.go`, `snapshot.go`, `extract_md.go`, `refs.go`, `ledger.go`, `redact.go`, `session_facade.go`, `stability.go`). Already abstracts CDP behind `browserClient` and `OpenManaged`/`Doctor`. | Wire engine selection & capability diagnostics cleanly into `SessionConfig`/`Doctor`. |
| `internal/session/` | Present (`session.go`, `options.go`, `monitor.go`, `memory*.go`). Already defines `session.Engine`, `session.Page`, `session.Launcher`. | Evolve/unify engine abstraction cleanly while keeping existing session guarantees intact. |
| `internal/proxy/` | Present (`proxy.go`, `policy.go`, `loopback_{on,off}.go`, `sockperm_{unix,other}.go`). Supports both `127.0.0.1:0` TCP and `0600` Unix domain socket (`UnixSocketPath`) + HTTP Basic `Proxy-Authorization`. | Reuse existing SSRF/DNS-pinning proxy verbatim. |
| `internal/egress/` | Present (`egress.go`, `prober.go`, `netns_linux.go`, `bypass_{on,off}.go`). `netns_linux.go` uses `unshare -Urn --kill-child -- <exe> __netns_exec__` + Unix-socket TCP bridge (`127.0.0.1:<bridgePort>`). | `netns_linux.go` currently rewrites ONLY `--proxy-server=...` for Chromium and relies on `ChromeProber` (WebRTC STUN + `cdp.Launch`). Must generalize for Lightpanda `--http-proxy <URL>` and Lightpanda egress probing. |
| `internal/safety/` | Present (`classifier.go`, `approval.go`, `fetch_guard.go`, `errors.go`, `mode.go`, `arabic_forms.go`). Imports `internal/cdp` for `cdp.Event`. | Keep `safety` engine-agnostic; map capability errors cleanly without fabricating success. |
| `internal/audit/` | Present (`audit.go`, `keys.go`, `verify.go`, `lock_*.go`). HMAC-SHA256 chained JSONL audit log. | Keep audit schema unchanged. |
| `cmd/nbrowse/` | Present (`main.go`, `daemon.go`, `daemon_unix.go`, `daemon_other.go`, `ipc.go`, `peercred_*.go`). | `daemon_unix.go:matchesManagedEngineCmdline` assumes `--remote-debugging-pipe` + `--user-data-dir=`; update for Lightpanda orphan reaping. |
| `mcp/` | Present (`server.go`, `tools.go`, `mcp_test.go`). 12 MVP tools over stdio JSON-RPC 2.0. | Added `mcp/golden_test.go` + `mcp/testdata/` in Phase A; schemas stay unchanged. |
| `spike/lightpanda/` | Present (`main.go`, `ws.go`, `cdp.go`, `servers.go`, `tests.go`, `proc_*.go`). Standalone stdlib WS+CDP probe module. | Treated as unverified hints; already revealed key 1.0.6 discrepancies (see §3). |
| `.github/workflows/ci.yml` | Present. Checks `go vet`, release tag absence (`nbrowse_testloopback`, `nbrowse_dev_bypass`), Layer-4 import boundaries, `-race` unit tests, Windows `go vet`, and `TestLiveE2E` on `chrome-headless-shell` 131.0.6778.85. | Must keep all CI invariants passing and add Lightpanda CI job in Phase H. |

## 3. Verified Lightpanda 1.0.6 Facts vs. Section 4 Hints

From [`04-lightpanda-help.txt`](evidence/phase-a/04-lightpanda-help.txt) and [`09-lightpanda-spike-probe.txt`](evidence/phase-a/09-lightpanda-spike-probe.txt):
1. **CLI Flag Syntax:** Flags are hyphenated and space-separated (`--http-proxy <URL>`, `--host <HOST>`, `--port <INT>`, `--unix-socket <PATH>`, `--log-level <LEVEL>`). Passing `--http-proxy=<URL>` causes fatal exit (`unknown argument`).
2. **Unix Domain Socket Support:** `serve --unix-socket <ABS_PATH>` is supported (`mode 0600`). `/json/version` returns `ws+unix://<sock>:/`; the spike's `ws.go` failed with HTTP 404 only because `url.Parse` put the socket path into `RequestURI()` instead of `/`.
3. **Prometheus `/metrics` Endpoint:** Exposed by default in `serve` mode unless `--disable-metrics` is passed. Production launches MUST pass `--disable-metrics`.
4. **Resource Loading Defaults:** In `serve` mode, `--load-resources` defaults to `none` (unlike `mcp`/`agent` which default to `stylesheet`). Behavior on CSS visibility checks, `beacon`, `iframe`, `image`, `worker` must be carefully tested in Phase D/F!
5. **Screenshots:** Contrary to Section 4 hints ("pixel screenshots are not expected"), Lightpanda 1.0.6 implements `Page.captureScreenshot` and returned a 21,657-byte valid PNG in the spike (also has `--render-font <PATH>`). Needs full verification on Arabic/RTL/obscured fixtures before relying on it or declaring limits.
6. **CDP Divergences Already Observed:**
   - `Page.getNavigationHistory` returned `title: ""` (empty string) even when HTML had `<title>`.
   - `Browser.close` returned `-32601 'Browser.close' wasn't found` (`Target.closeTarget` succeeded).
   - `DOM.getAttributes` returned `-32601` (though `DOM.describeNode` succeeded and returned attributes).
   - `Network.webSocketCreated` yielded `0` events in the spike even when page JS executed `new WebSocket(...)`.
7. **Proxy Auth Flag:** `--http-proxy` accepts `username:password` inline (which would leak in `/proc/<pid>/cmdline`!) and `--proxy-bearer-token <TOKEN>` also uses argv. We must verify in Phase C/D/E whether `Fetch.authRequired` (407) works in Lightpanda 1.0.6 or whether a loopback credential-injecting listener / non-argv alternative is required.
8. **License:** Lightpanda is AGPL-3.0; running as a separate unmodified external subprocess avoids linking/embedding.
