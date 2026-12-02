# Lightpanda engine migration — final report

Date: 2026-12-02 · Branch: `feat/lightpanda-engine`
Pinned engine: **Lightpanda 1.0.6** (`lightpanda-x86_64-linux`, 76 649 800 bytes,
sha256 `a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`).

## Verdict

**CONDITIONAL GO for opt-in use; NO-GO for the default flip.**

Lightpanda now launches under supervision, serves CDP, navigates, exposes an
accessibility tree with Arabic content, fills forms and produces real PNG
screenshots, and it starts and stops 100 times with zero leftover processes,
listeners or temp directories. It is **not** ready to be the default:

- **S4 (blocking):** it cannot authenticate to Nabd's proxy without placing the
  credential in its command line.
- **Capability gaps:** `DOM.getAttributes` and `Browser.close` return `-32601`,
  `Network.webSocketCreated` is never emitted, and `Page.navigate` reports
  success on network failure.
- **Security gates S2/S3/S7 could not be executed here**: `unshare -n` is denied
  in this sandbox, so there is no OS-level egress confinement to test against.

The default engine is therefore unchanged, and reverting is one environment
variable (`NABD_BROWSER_ENGINE` unset or `chromium`).

## What changed

```
internal/engine/                  new: engine kinds, selection, diagnostics, capability probe
internal/cdp/ws.go                new: RFC 6455 client + NUL-stream projection
internal/cdp/lightpanda.go        new: discovery/validation, argv, env allowlist, readiness
internal/cdp/lightpanda_unix.go   new: supervision (process group, Pdeathsig, SIGTERM→SIGKILL)
internal/cdp/launch.go            engine field, Endpoint/Product, ErrEngineCrashed mapping
internal/cdp/launch_unix.go       terminateProcessGroup
internal/proxy/proxy.go           records proxy_auth_required decisions (closes a false-success path)
internal/session/session.go       launches through internal/engine, records EngineInfo
internal/session/options.go       EngineInfo type
internal/egress/prober.go         canary probe uses the same engine as a real session
scripts/evidence.sh               evidence runner
scripts/lightpanda-cycles.sh      100-cycle stability harness
docs/migration/**                 this evidence pack
internal/cdp/*_test.go            argv/env/validation/framing/crash + real-process tests
internal/engine/engine_test.go    selection and error-mapping tests
```

`browse.go`, `mcp/` and every public contract are byte-identical. `go.mod` is
unchanged (no new dependency).

## Capability matrix (summary)

Full table with evidence: [capability-matrix.md](capability-matrix.md).

| Capability | Lightpanda | Evidence |
|---|---|---|
| CDP connect/version, targets, flattened sessions | PASS | `evidence/C/01` |
| Accessibility tree (Arabic, `backendDOMNodeId`) | PASS | `evidence/C/01` |
| Screenshot (real PNG) | PASS | `evidence/C/01` |
| Navigation + lifecycle events | PARTIAL (no failure reporting) | `evidence/C/01`, `evidence/D/02` |
| JS eval, click, fill, select, key, scroll, mutation | PASS | `docs/spike-report.md` |
| Request interception (`Fetch.*`) | PASS | `docs/spike-report.md` |
| Proxy routing, fail-closed | PASS | `evidence/E/02` |
| **Proxy authentication** | **FAIL** | `evidence/D/02` |
| `DOM.getAttributes`, `Browser.close` | FAIL (`-32601`) | spike report, `evidence/C/01` |
| `Network.webSocketCreated` | FAIL (not emitted) | spike report |
| Session isolation, WebSocket egress control | UNKNOWN | not tested |

## Security gates

| Gate | Result | Evidence / reason |
|---|---|---|
| S1 direct egress + telemetry | PARTIAL | `evidence/E/02`: with telemetry forced off by the launcher and the parent set to `false`, the engine's only TCP peers were loopback. No packet capture is available, so "no telemetry anywhere" is not claimed. |
| S2 destination policy / SSRF | BLOCKED | the existing policy is exercised by the unchanged Chromium suite; the Lightpanda path needs netns confinement, and `unshare -n` is denied here |
| S3 fail-closed proxy | PASS | `evidence/E/02`: dead proxy ⇒ navigation fails, canary receives **0** connections; poisoned `NO_PROXY`/`ALL_PROXY` cannot reach the child (allowlist env) |
| S4 proxy auth + credential hygiene | **FAIL** | `evidence/D/02`: origin never reached without credentials, but the engine has no credential channel outside argv; credentials are absent from argv/logs by construction, which is exactly why it cannot authenticate |
| S5 CDP endpoint hygiene | PASS (partial) | listener is `127.0.0.1:<ephemeral>`, `--cdp-max-connections 1`, `--disable-metrics`; listener enumeration under gVisor is limited to socket peers |
| S6 isolation + cleanup | PARTIAL | `evidence/G/01`: 100 cycles, 0 processes / 0 listeners / 0 temp dirs; cross-session cookie isolation not tested (needs a session-level run) |
| S7 audit / approval / UNKNOWN_OUTCOME | BLOCKED | requires S2–S4 to pass first; audit schema is unchanged by this work |
| S8 isolation honesty | documented | see `decisions.md` D-5: process supervision only, no sandbox claim |

Negative controls: the auth-rejection record has an explicit positive control
(`internal/proxy/auth_decision_test.go`: an authorized request must **not** be
recorded as a rejection); the binary validation tests fail on non-ELF,
non-executable and wrong-architecture inputs.

## Functional parity and i18n

Verified through CDP at the adapter level against local fixtures only
(`evidence/C/01`):

- navigation of `testdata/pages/rtl-arabic.html` with `Page.loadEventFired`;
- `Accessibility.getFullAXTree`: Arabic node names present, `backendDOMNodeId` on
  every node, no invalid UTF-8;
- `Page.captureScreenshot`: 8-byte PNG signature, 21 657 bytes in the spike run;
- Arabic + English `Input.insertText` round-trip with exact read-back and
  `<select>` change events (spike report);
- **diff found:** navigation `title` is empty on Lightpanda — classified
  *blocking for snapshot fidelity*, not accepted.

Not covered: the full action suite through the public API/MCP, because that
needs the session path that S4 blocks.

## Benchmarks

N = 30, 2 warm-ups discarded, Intel Xeon E-2388G (2 vCPU), gVisor kernel.
Cold start: **min 19.7 ms, p50 20.9 ms, p95 28.3 ms, max 35.6 ms**.
Memory after navigation: **VmRSS 89 472 kB**. Chromium comparison: BLOCKED
(no binary available). Details: [bench/README.md](bench/README.md).

## Platform matrix

| Platform | Result |
|---|---|
| Linux amd64 | tested (this host) |
| Linux arm64 | BLOCKED — no arm64 host in this environment |
| Android/Termux arm64 (native) | BLOCKED — not available; architecture is unverified |
| proot-distro Ubuntu arm64 | BLOCKED — not available |

## Reproduce each PASS

```bash
export PATH="$HOME/tools/go/bin:$PATH"
# A: baseline
go build ./... && go vet ./... && go test ./... -count=1
go test -race ./... -count=1 -short
# C: adapter
NABD_LIGHTPANDA=/path/to/lightpanda go test ./internal/cdp/ -run 'TestLightpanda' -count=1 -v
# E: fail-closed + socket observation
NABD_LIGHTPANDA=/path/to/lightpanda go test ./internal/cdp/ -run 'TestLightpandaDeadProxyFailsClosed|TestLightpandaSocketsStayOnLoopback' -count=1 -v
# D: proxy auth behaviour
NABD_LIGHTPANDA=/path/to/lightpanda go test ./internal/cdp/ -run 'TestLightpandaAgainstAuthenticatedProxy' -count=1 -v
# G: stability
NABD_LIGHTPANDA=/path/to/lightpanda scripts/lightpanda-cycles.sh 100
```

## Risks and blockers

1. **AGPL-3.0.** Lightpanda is used as a separate, unmodified process: no
   vendoring, no linking, no committed binary. The distribution implications are
   the maintainer's call; nothing here embeds engine code.
2. **Telemetry.** Forced off through the child environment allowlist; a future
   engine build with a new outbound channel could not be detected by socket
   inspection alone in this sandbox.
3. **No sandbox.** No OS-level isolation is claimed for Lightpanda; only process
   supervision (own process group, `Pdeathsig`, non-root).
4. **CDP exposure.** Loopback-only with a single allowed connection; the port is
   kernel-assigned and reported by the engine.
5. **Proxy authentication** — the one finding that must be fixed before any
   production consideration.

## Recommended next action

Implement a credential-free engine→proxy channel (per-session loopback
capability outside argv, or a netns-internal tokenless listener where the
namespace is the boundary), then re-run S1–S7 on a host with working
`unshare -n`, and add the missing CDP mappings (`Browser.close` fallback,
navigation-failure detection, `webSocketCreated` absence handling). Keep
Chromium as the default until G2 and G3 pass.
