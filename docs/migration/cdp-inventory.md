# CDP inventory

Every CDP method/event the production code actually uses, derived by static
search over `internal/agent`, `internal/safety`, `internal/cdp`,
`internal/session`, `browse.go` and `mcp/`.

The counts are occurrences of the string literal in those packages, so they are
a routing map, not a call counter.

| Method / event | Occurrences | Where it matters |
|---|---|---|
| `Fetch.requestPaused` (event) | 11 | `safety.FetchGuard` — enforcement window, redirect revalidation |
| `Fetch.failRequest` | 8 | FetchGuard block path |
| `Runtime.callFunctionOn` | 6 | interactability, focus/clear, select |
| `Fetch.enable` | 5 | FetchGuard start (with `handleAuthRequests`) |
| `Network.enable` | 5 | FetchGuard start |
| `Fetch.continueWithAuth` | 5 | proxy auth challenge handling |
| `Fetch.authRequired` (event) | 5 | proxy auth challenge handling |
| `DOM.getContentQuads` | 5 | visible-box / click-point checks |
| `Input.dispatchMouseEvent` | 4 | click, scroll |
| `Fetch.continueRequest` | 4 | FetchGuard allow path |
| `DOM.resolveNode` | 4 | object handle for JS checks |
| `Runtime.releaseObject` | 3 | object handle cleanup |
| `Input.insertText` | 3 | `fill` (deterministic text insertion) |
| `Target.closeTarget` | 2 | page teardown |
| `Runtime.evaluate` | 2 | DOM-quiet observer (fixed script only) |
| `Network.webSocketCreated` (event) | 2 | WebSocket observation |
| `DOM.scrollIntoViewIfNeeded` | 2 | scroll + interactability |
| `DOM.focus` | 2 | fill / key press |
| `Target.createTarget` | 1 | `NewPage` |
| `Target.attachToTarget` (flatten) | 1 | `NewPage` |
| `Page.enable` | 1 | `NewPage` |
| `Page.navigate` | 1 | navigation |
| `Page.loadEventFired` (event) | 1 | navigation completion |
| `Page.getNavigationHistory` | 1 | URL/title after navigation |
| `Page.captureScreenshot` | 1 | `screenshot` |
| `Input.dispatchKeyEvent` | 1 | `press_key` |
| `DOM.describeNode` | 1 | node attributes → fingerprint / form action |
| `Accessibility.enable` | 1 | snapshot |
| `Accessibility.getFullAXTree` | 1 | snapshot / extract |
| `Browser.getVersion` | readiness | launch gate |
| `Browser.close` | shutdown | graceful engine shutdown |

`DOM.getAttributes` is used by the **spike only**, not by production code; it is
in the probe list because the pinned binary reports it missing, which is worth
recording rather than discovering later.

## Probed support on Lightpanda 1.0.6

`internal/engine.Probe` runs each of these with minimal parameters and records
the outcome. Measured values (from `evidence/A/05` help surface and the
real-process tests):

| Method | Lightpanda 1.0.6 | Evidence |
|---|---|---|
| `Browser.getVersion` | supported | `evidence/C/01` |
| `Target.createTarget` / `attachToTarget` / `Page.enable` | supported | `evidence/C/01` |
| `Page.navigate` + `Page.loadEventFired` | supported | `evidence/C/01` |
| `Page.getNavigationHistory` | supported, **title empty** | `evidence/C/01` |
| `Accessibility.enable` / `getFullAXTree` | supported, `backendDOMNodeId` present | `evidence/C/01` |
| `Page.captureScreenshot` | supported (real PNG) | `evidence/C/01` |
| `Runtime.evaluate` / `callFunctionOn` | supported | spike report, `evidence/C/01` |
| `Input.insertText` / `dispatchMouseEvent` / `dispatchKeyEvent` | supported | `docs/spike-report.md` |
| `Fetch.enable` / `requestPaused` / `failRequest` / `continueRequest` | supported | `docs/spike-report.md` |
| `Network.enable` | supported | `evidence/D/02` |
| `Network.webSocketCreated` | **not emitted** | `docs/spike-report.md` |
| `DOM.describeNode` | supported (attributes included) | `docs/spike-report.md` |
| `DOM.getAttributes` | **-32601 not found** | `docs/spike-report.md` |
| `Browser.close` | **-32601 not found** → SIGTERM then SIGKILL | `evidence/C/01`, spike report |
