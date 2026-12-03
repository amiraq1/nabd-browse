# Dependency Map, Chromium Assumptions, and CDP Inventory

**Captured:** Phase A (2026-12-02)

## 1. End-to-End Dependency Map

```text
Layer 4: Public Go API (browse.go) / CLI + Unix Daemon (cmd/nbrowse/) / MCP stdio (mcp/)
            │
            ▼
Layer 3: Agent Runtime (internal/agent/: session_facade.go, actions.go, snapshot.go, extract_md.go, driver.go)
            │   ├── Safety Gate & Classifier (internal/safety/: classifier.go, approval.go)
            │   └── Audit Log (internal/audit/: audit.go, keys.go, verify.go)
            ▼
Layer 2: Session Lifecycle (internal/session/: session.go, options.go, monitor.go, memory_linux.go)
            │   ├── Layer-2 CDP Policy Guard (internal/safety/fetch_guard.go)
            │   ├── Local SSRF/DNS-Pinning Proxy (internal/proxy/: proxy.go, policy.go)
            │   └── OS Egress Confinement & Canary (internal/egress/: egress.go, prober.go, netns_linux.go)
            ▼
Layer 1b: CDP Transport & Process Launcher (internal/cdp/: conn.go, launch.go, launch_unix.go, page.go)
            │
            ▼
Layer 1a: Supervised Browser Process (chrome-headless-shell / google-chrome / [target: lightpanda])
```

**Enforced Layer Boundaries (verified in CI & tests):**
- Root `.go` (`nabdbrowse`) and `mcp/` MUST NOT import `internal/cdp`, `internal/session`, `chromedp`, or `go-rod`.
- `internal/safety` MUST NOT import `internal/agent` or `internal/session` (uses `safety.CDPConn` interface, importing `internal/cdp` only for `cdp.Event`).
- Root `go.mod` uses Go stdlib only (`go 1.27`).

## 2. Chromium-Specific Assumptions (Verified `file:line`)

| Location | Assumption | Impact for Engine Abstraction / Lightpanda |
|---|---|---|
| `internal/cdp/launch.go:19-21`, `196-205` | Pipe-only launch (`ErrUnsupportedPlatform` on non-Unix); no WebSocket endpoint/port/unix-socket discovery. | Lightpanda `serve` speaks CDP over WebSocket (TCP `127.0.0.1:<port>` or `--unix-socket <path>`), not `--remote-debugging-pipe`. |
| `internal/cdp/launch.go:57-89`, `120-147` | Hardcoded Chromium CLI flags (`--headless=new`, `--user-data-dir=`, `--remote-debugging-pipe`, `--proxy-server=`, `--proxy-bypass-list=<-loopback>`, `--disable-quic`, `--force-webrtc-*`, `BackgroundTrafficFlags`, trailing `about:blank`). | Lightpanda rejects unknown flags (`unknown argument`) and uses space-separated flags (`--http-proxy <URL>`, `--host`, `--port`, `--unix-socket`). |
| `internal/cdp/launch.go:151-165` | `FindEngine()` only looks for `NABD_CHROME` and Chromium names/Termux path. | Must support `NABD_BROWSER_ENGINE` (`lightpanda\|chromium\|auto`), `NABD_LIGHTPANDA`, `NABD_CHROME`. |
| `internal/cdp/launch.go:246-247` | `cmd.Env` is nil (inherits full parent environment); no allowlist, does not strip `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY`, does not set `LIGHTPANDA_DISABLE_TELEMETRY=true`, no temp `HOME`/`XDG_*`. | Critical for Lightpanda (libcurl honors proxy env vars; telemetry must be forced off on every invocation). |
| `internal/cdp/launch.go:296` | Startup readiness checks `Browser.getVersion` only. | Must verify readiness with engine-appropriate CDP round-trip + early-exit redacted stderr tail. |
| `internal/cdp/launch.go:344-357` | `Close()` sends `Browser.close` then `killPG` (`SIGKILL` without `SIGTERM`). | Lightpanda 1.0.6 returns `-32601` on `Browser.close`; shutdown must close targets, send `SIGTERM`, wait, then `SIGKILL`. |
| `internal/cdp/conn.go:1-5`, `123-142`, `274` | NUL-byte (`\x00`) framing over `os.Pipe` fd 3/4 only. | Need stdlib RFC 6455 WebSocket transport (over TCP and Unix socket) behind the same `Conn` / CDP transport interface. |
| `internal/cdp/page.go:89` | Treats `FrameID != "" && LoaderID == ""` from `Page.navigate` as same-document fragment navigation (skips waiting for `Page.loadEventFired`). | Must verify Lightpanda's `Page.navigate` return fields and lifecycle events for fragment & regular navigations. |
| `internal/egress/prober.go:19-103` | `ChromeProber` embeds `cdp.Options` directly and relies on `RTCPeerConnection` WebRTC STUN JS (`probeUDPJS`) to test UDP egress. | Lightpanda does not use `cdp.Options` Chromium flags and may lack `RTCPeerConnection`; egress prober must become engine-aware and fail-closed on unsupported UDP mechanisms unless UDP capability is verified/proven impossible or tested natively. |
| `internal/egress/netns_linux.go:131-145`, `207-209` | `netns` bridge rewrites only `--proxy-server=http://...` in `childArgs` and assumes Chromium UID 0 rejection (Stage-2 `CLONE_NEWUSER`). | Must also rewrite Lightpanda's `--http-proxy <URL>` (two-arg form) or let the adapter consume a pre-bound bridge endpoint inside `netns`. |
| `internal/session/options.go:64-77`, `109-112` | `session.Options` embeds `cdp.Options` and defaults `EgressProber` to `egress.ChromeProber`. | Replace with clean `Engine` adapter / factory abstraction. |
| `internal/session/session.go:249-277`, `374-388`, `424` | `Session.Open` couples `netns` bridge, proxy auth (`"nabd"`), and `cdp.Options` together. | Keep proxy & `netns` enforcement cleanly parameterized per engine adapter. |
| `internal/agent/session_facade.go:189-263` | `Doctor()` checks only `cdp.FindEngine()`, `PipeSupported`, and `egress.ChromeProber`. | Must reflect selected/available engine, transport, and platform support honestly. |
| `internal/agent/driver.go:104-120` | `PageInfo()` relies exclusively on `Page.getNavigationHistory` for `URL` and `Title`. | Lightpanda 1.0.6 returned empty `title` in `Page.getNavigationHistory`; sensitivity checks (`PageTitle`) and `Snapshot.Title` need a verified title source. |
| `internal/agent/driver.go:493-501` | `Screenshot()` unconditionally calls `Page.captureScreenshot`. | Needs capability probe/typed error fallback if unsupported on an engine or configuration. |
| `internal/agent/actions.go:450` | Matches Chromium error text `ERR_TUNNEL_CONNECTION_FAILED` / `ERR_BLOCKED_BY_CLIENT` to map `SSRF_BLOCKED`. | Must preserve `ProxyBlockSeq` fallback and map Lightpanda libcurl/CDP navigation errors accurately. |
| `internal/safety/fetch_guard.go:68-71`, `425-451` | Relies on `Fetch.enable(handleAuthRequests: true)` and `Network.webSocketCreated` observation. | Lightpanda spike showed `wsCreatedEvents=0` and didn't reach 407 test yet due to `--http-proxy=` flag syntax; must test both in Phase C/D. |
| `cmd/nbrowse/daemon_unix.go:170-193` | `matchesManagedEngineCmdline` detects orphaned engine PIDs strictly by `--remote-debugging-pipe` and `--user-data-dir=`. | Must also recognize supervised Lightpanda processes cleanly (e.g., per-instance temp dir/marker or command pattern) without false positives. |

## 3. CDP Methods & Events Inventory

### A. Static Production Inventory (`internal/{cdp,agent,safety,session}`)

| CDP Method / Event | Direction | Source `file:line` | Purpose |
|---|---|---|---|
| `Browser.getVersion` | C→B | `internal/cdp/launch.go:296` | Startup readiness probe |
| `Browser.close` | C→B | `internal/cdp/launch.go:344` | Graceful shutdown |
| `Target.createTarget` | C→B | `internal/cdp/page.go:43` | Create initial `about:blank` page |
| `Target.attachToTarget` | C→B | `internal/cdp/page.go:49` | Flattened session attachment (`flatten: true`) |
| `Target.closeTarget` | C→B | `internal/cdp/page.go:51,58` | Cleanup failed target setup |
| `Page.enable` | C→B | `internal/cdp/page.go:56` | Enable page lifecycle events |
| `Page.navigate` | C→B | `internal/cdp/page.go:81` | Navigate to URL |
| `Page.loadEventFired` | B→C | `internal/cdp/page.go:74` | Wait for page load completion |
| `Page.getNavigationHistory` | C→B | `internal/agent/driver.go:112` | Read current `url` and `title` |
| `Page.captureScreenshot` | C→B | `internal/agent/driver.go:497` | Capture PNG screenshot |
| `Accessibility.enable` | C→B | `internal/agent/driver.go:123` | Enable AX domain |
| `Accessibility.getFullAXTree` | C→B | `internal/agent/driver.go:127` | Read semantic AX tree with `backendDOMNodeId` |
| `DOM.describeNode` | C→B | `internal/agent/driver.go:143` | Inspect tag & attributes (`type`, `autocomplete`, `action`, `formaction`, `href`) |
| `DOM.resolveNode` | C→B | `internal/agent/driver.go:168` | Resolve `backendNodeId` to `objectId` |
| `DOM.scrollIntoViewIfNeeded` | C→B | `internal/agent/driver.go:186,472` | Scroll node into view before interaction |
| `DOM.getContentQuads` | C→B | `internal/agent/driver.go:192,478` | Check visible box & compute center `(x, y)` |
| `DOM.focus` | C→B | `internal/agent/driver.go:342,441` | Focus node before `Input.insertText` / `PressKey` |
| `Runtime.evaluate` | C→B | `internal/cdp/page.go:122`, `internal/agent/driver.go:527` | Egress probe JS (`ProbeUDP`) & `WaitDOMQuiet` (`MutationObserver`) |
| `Runtime.callFunctionOn` | C→B | `internal/agent/driver.go:282,386,424` | Interactability gate, input clear/focus check, `<select>` selection |
| `Runtime.releaseObject` | C→B | `internal/agent/driver.go:174` | Release resolved `objectId` |
| `Input.dispatchMouseEvent` | C→B | `internal/agent/driver.go:333,484` | Mouse move/press/release & `mouseWheel` scroll |
| `Input.insertText` | C→B | `internal/agent/driver.go:404` | Deterministic text input (without passing secret in JS) |
| `Input.dispatchKeyEvent` | C→B | `internal/agent/driver.go:446` | `keyDown` / `keyUp` |
| `Fetch.enable` | C→B | `internal/safety/fetch_guard.go:149` | Request & proxy auth interception (`handleAuthRequests: true`) |
| `Fetch.requestPaused` | B→C | `internal/safety/fetch_guard.go:139` | Inspect URL/method/redirect before dispatch |
| `Fetch.continueRequest` | C→B | `internal/safety/fetch_guard.go:275` | Allow paused request |
| `Fetch.failRequest` | C→B | `internal/safety/fetch_guard.go:269` | Block paused request (`BlockedByClient`) |
| `Fetch.authRequired` | B→C | `internal/safety/fetch_guard.go:140` | Handle proxy `407` Basic challenge |
| `Fetch.continueWithAuth` | C→B | `internal/safety/fetch_guard.go:351,368` | Provide scoped credentials or `CancelAuth` |
| `Network.enable` | C→B | `internal/safety/fetch_guard.go:156` | Enable WebSocket monitoring |
| `Network.webSocketCreated` | B→C | `internal/safety/fetch_guard.go:141` | Observe WebSocket creation attempts |

### B. Runtime Trace Inventory (`chrome-headless-shell 131.0.6778.85` via `cdp_tee`)

Evidence: [`08-chromium-cdp-runtime-trace-2.txt`](evidence/phase-a/08-chromium-cdp-runtime-trace-2.txt) (812 total JSON-RPC frames across `internal/cdp` integration tests + `TestLiveE2E`):

- **Commands Sent (Client → Browser, 24 distinct methods):**
  `DOM.describeNode` (81), `Page.getNavigationHistory` (41), `Page.navigate` (17), `Runtime.callFunctionOn` (14), `Accessibility.enable` (13), `Accessibility.getFullAXTree` (13), `Fetch.continueRequest` (12), `DOM.getContentQuads` (10), `DOM.resolveNode` (10), `DOM.scrollIntoViewIfNeeded` (10), `Runtime.releaseObject` (10), `Runtime.evaluate` (9), `Page.enable` (8), `Target.attachToTarget` (8), `Target.createTarget` (8), `Browser.getVersion` (6), `Browser.close` (5), `DOM.focus` (4), `Input.insertText` (4), `Input.dispatchMouseEvent` (3), `Fetch.failRequest` (2), `Fetch.continueWithAuth` (1), `Fetch.enable` (1), `Network.enable` (1).
- **Events Received (Browser → Client, 22 distinct methods):**
  `Page.frameStoppedLoading` (24), `Page.frameStartedLoading` (23), `Page.frameNavigated` (19), `Page.domContentEventFired` (16), `Page.loadEventFired` (16), `Fetch.requestPaused` (14), `Network.requestWillBeSent` (14), `Network.policyUpdated` (13), `Network.requestWillBeSentExtraInfo` (12), `Network.responseReceivedExtraInfo` (12), `Network.loadingFinished` (11), `Network.responseReceived` (11), `Network.dataReceived` (10), `Accessibility.loadComplete` (8), `Target.attachedToTarget` (8), `Target.detachedFromTarget` (7), `Page.frameClearedScheduledNavigation` (3), `Page.frameRequestedNavigation` (3), `Page.frameScheduledNavigation` (3), `Network.loadingFailed` (2), `Fetch.authRequired` (1), `Page.navigatedWithinDocument` (1).
- **Delta vs. Static Inventory:** `Input.dispatchKeyEvent`, `Page.captureScreenshot`, `Target.closeTarget`, and `Network.webSocketCreated` exist in production code (`driver.go`, `page.go`, `fetch_guard.go`) but were not triggered by `TestLiveE2E` alone; they will be explicitly covered in Phase D/F parity suites.
