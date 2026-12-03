# Capability matrix

Statuses are evidence-based. `PASS` = a command was run here with exit 0 and an
assertion that fails if the behaviour is broken. `PARTIAL` = works within an
explicit recorded limit. `FAIL` = evidenced failure. `UNKNOWN` = not tested.
`BLOCKED` = cannot be tested in this environment (reason given).

Chromium's column is the **unchanged baseline**: no Chromium binary was
available in this sandbox, so its entries point at the repository's own test
suite (which was green before and after the change) rather than at a live run.
That distinction is deliberate — see the note under the table.

| Capability | Required | Chromium | Lightpanda 1.0.6 | Evidence | Notes |
|---|---|---|---|---|---|
| CDP connect / handshake / version | Yes | PASS (suite) | PASS | `evidence/C/01-lightpanda-integration.txt` | WS `Upgrade` handshake validated, `Sec-WebSocket-Accept` checked |
| Target management + flattened sessions | Yes | PASS (suite) | PASS | `evidence/C/01` | `Target.createTarget`, `attachToTarget(flatten)`, `Page.enable` |
| Navigation + lifecycle events | Yes | PASS (suite) | PARTIAL | `evidence/C/01`, `evidence/D/02`, `evidence/S4/02` | `Page.loadEventFired` fires; **`Page.navigate` returns success on a proxy 407/connection failure** — corrected at the agent layer by proxy-decision correlation; typed outcome model not implemented |
| JS evaluation | Yes | PASS (suite) | PASS | `evidence/C/01`, spike report | `Runtime.evaluate` incl. `awaitPromise` |
| DOM node describe / attributes | Yes | PASS (suite) | PARTIAL | spike report | `DOM.describeNode` exposes attributes; `DOM.getAttributes` is `-32601` |
| Accessibility tree | Yes | PASS (suite) | PASS | `evidence/C/01` | Arabic names present, `backendDOMNodeId` on every node |
| Click | Yes | PASS (suite) | PASS | spike report | full interactability chain resolved |
| Form fill + select | Yes | PASS (suite) | PASS | spike report | `Input.insertText` round-trip verified with Arabic text |
| Keyboard | Yes | PASS (suite) | PASS | spike report | `Input.dispatchKeyEvent` |
| Scroll | Yes | PASS (suite) | PASS | spike report | wheel event accepted |
| Mutation observation | Yes | PASS (suite) | PASS | spike report | `MutationObserver` + `awaitPromise` settled |
| Network events | Yes | PASS (suite) | PARTIAL | `evidence/D/02`, spike report | `Network.enable` ok; `Network.webSocketCreated` never emitted |
| Request interception | Yes | PASS (suite) | PASS | spike report | `Fetch.requestPaused` → continue/fail |
| Proxy enforcement (routing) | Yes | PASS (suite) | PASS | `evidence/E/02-lightpanda-egress.txt` | dead proxy ⇒ navigation fails, canary gets 0 hits (fail-closed) |
| Proxy authentication | Yes | PASS (suite) | **PASS (Tier H) / PARTIAL (Tier P)** | `evidence/S4/01`, `evidence/S4/02`, `evidence/S4/04` | C2 (network namespace, no credential) authenticates HTTP and CONNECT/HTTPS; C1 (CDP challenge) authenticates HTTP only — CONNECT gets no `Fetch.authRequired` |
| WebSocket egress control | Yes | PASS (suite) | PARTIAL | `evidence/S4/04`, `evidence/CDP/01` | enforcement rests on proxy CONNECT through the namespace bridge; `Network.webSocketCreated` is never emitted (measured), so no engine-side observation exists |
| Session isolation (contexts/cookies/storage) | Yes | PASS (suite) | PARTIAL | `evidence/S1/03` | namespace isolates loopback and direct egress (measured); concurrent multi-session isolation not tested |
| Persistent profile | No | PASS (suite) | PARTIAL | `evidence/A/05-lightpanda-help-serve.txt` | `--cookie` / `--cookie-jar` exist; no `--user-data-dir` equivalent |
| Graceful / forced shutdown, crash detection | Yes | PASS (suite) | PARTIAL | `evidence/C/01`, `evidence/G/01` | no `Browser.close`; SIGTERM → SIGKILL; `ErrEngineCrashed` on exit |
| Resource monitoring | Yes | PASS (suite) | PARTIAL | `evidence/G/02-lightpanda-bench.txt` | `VmRSS` readable; `VmHWM`/PSS unavailable under gVisor |
| No unintended egress incl. telemetry | Yes | PASS (suite) | PARTIAL | `evidence/S1/03`, `evidence/E/02` | with a namespace the unproxied engine cannot reach a host canary (IPv4); IPv6/DNS/WebSocket leakage not exercised; no packet capture available |
| Unicode / Arabic / RTL fidelity | Yes | PASS (suite) | PARTIAL | `evidence/C/01` | Arabic AX names intact; **navigation title is empty** |
| Screenshot | Yes | PASS (suite) | PASS | `evidence/C/01` | real PNG header; contradicts the "no rendering" hint |
| CDP listener exposure | Yes | PASS (suite) | PASS | `evidence/C/01` | `--host 127.0.0.1 --port 0`, `--cdp-max-connections 1`, `--disable-metrics` |

## Why the Chromium column is not a live run

`chrome-headless-shell` is not installed in this sandbox and could not be
downloaded (no Chromium runtime libraries were installed either). The Chromium
column therefore means "the repository's existing Chromium test suite passes
unchanged", which is what G1/G6 require. Calling it a live PASS would be a soft
claim, so it is not claimed. `test/live_e2e_test.go` skips without
`NABD_CHROME`, and CI runs it on a pinned build.

## Round 3 delta (2026-12-03)

| Capability | Was | Now | Evidence |
|---|---|---|---|
| Probe semantics | ack = supported | `EffectVerified` required; empty ack downgraded; unknown ⇒ `ErrUnsupported` | `evidence/WPD/01` |
| Capability pinning | version string only | exact `<version>/<sha256>`; different build must re-probe | `evidence/WPD/01` |
| Capability golden | none | `internal/cdp/testdata/lightpanda-1.0.6-capabilities.json`, regenerated from the binary and diffed | `evidence/WPD/02` |
| `Page.navigate` false success | neutralised at the agent layer by proxy correlation | typed outcome; missing document ⇒ `ambiguous` ⇒ `UNKNOWN_OUTCOME` | `evidence/WPB/01`, `evidence/WPB/02` |
| Proxy 407 relay | unverified | origin `Proxy-Authenticate` stripped; proxy's own kept | `evidence/WPA/02` |
