# feat(engine): add opt-in Lightpanda 1.0.6 engine with C2 netns isolation and security evidence pack

**Branch:** `feat/lightpanda-engine` → **Base:** `main`
**Default engine:** **unchanged (chromium)**. Lightpanda is opt-in and explicit:
`NABD_BROWSER_ENGINE=lightpanda`.
`TestResolveAutoPrefersChromiumUntilFlip` asserts the default (`evidence/W0/14-08-default-engine.txt`).

**Platform scope:** **linux/amd64 only.** C2 (unprivileged user+network
namespace) is **PASS on linux/amd64**. `linux/arm64`, Termux and `iptables` are
explicitly **BLOCKED/UNKNOWN** — no runtime was available to execute them, so
they are not claimed.

**Pinned engine:** Lightpanda **1.0.6**, official `lightpanda-x86_64-linux`
release asset, **SHA-256**
`a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`
(re-verified this round; `evidence/PLATFORM/01-01-artifact-provenance.txt`,
`evidence/WPD/02-02-capability-golden.txt`).

**Licence boundary:** Lightpanda is **AGPL-3.0**. It is executed as a **separate,
unmodified out-of-process binary**; no Lightpanda code is linked into or vendored
into this repository (`docs/migration/licensing.md`).

## Summary

1. **C1 challenge allowance withdrawn** (security). Lightpanda 1.0.6 pauses
   `INT-…1` and challenges proxy auth for `INT-…2`
   (`evidence/WPA/03-03-challenge-not-bindable.txt`), so no credential can be
   bound to a request the guard tracked. `FetchGuard` now requires a matching
   loopback origin, caps answers per request (3) and per session (16), refuses
   credentials for destinations its own policy denied, and the proxy is proven to
   strip an origin's `Proxy-Authenticate` (`evidence/WPA/02`). **C1 is
   unavailable on this engine; C2 is the supported egress mode.**
2. **Typed navigation outcome.** `internal/navoutcome` derives `transport`,
   `document`, `http_status` (with `has_http_status=false`, because the engine
   exposes no main-document status), `proxy_verdict`, `final_url` and `ambiguous`
   from the navigate error, the session's sequence-numbered proxy decisions and the
   observed document. `Goto` returns `UNKNOWN_OUTCOME` instead of a false success.
3. **S2/S3/S6 under C2** (verified subsets): meta-refresh, JS and decimal-IPv4
   redirects to loopback are denied with **zero canary hits** and a positive
   allowed-redirect control; proxy death yields an ambiguous (non-success) outcome
   with a bounded teardown; 10 C2 cycles + 10 injected SIGKILLs leave no
   RUN_ID-marked process, socket or directory (`evidence/WPC/*`).
4. **Effect-based capabilities.** `Probe` marks support only with an observed
   effect, never calls side-effecting methods live, and treats unknown
   capabilities as `ErrUnsupported`. A golden keyed by version+SHA-256 is
   regenerated from the binary and diffed (`evidence/WPD/*`).

## Verdicts (identical to `docs/migration/MANIFEST.md`)

| Claim | Status |
|---|---|
| C2 netns egress (HTTP+HTTPS via in-namespace bridge) | **PASS on linux/amd64** (`evidence/S4/12-04-netns-bridge-c2.txt`) |
| C1 credential mode | **WITHDRAWN / fail-closed** (`evidence/WPA/04-04-c1-fail-closed.txt`) |
| WP2/WP-B typed outcome | **PARTIAL**; `has_http_status=false`; 404/500/204 cells **UNKNOWN** (`evidence/WPB/01`, `evidence/WPB/02`) |
| S2 redirect-to-private | **PASS** for meta/JS/decimal IPv4; WS/fetch/XHR/… matrix **UNKNOWN** (`evidence/WPC/01`) |
| S3 fail-closed proxy | **PASS** for proxy death; slow-response/CONNECT-variant/bridge-kill **UNKNOWN** (`evidence/WPC/02`) |
| S6 lifecycle | **PARTIAL** — 10 cycles + 10 SIGKILLs clean; 100-cycle C2 N, parent-death, 8 concurrent sessions **UNKNOWN/BLOCKED** (`evidence/WPC/03`) |
| WP4 capability probe | **PASS** (`evidence/WPD/01`, `evidence/WPD/02`) |
| S1 direct egress | PASS (IPv4, namespace) (`evidence/S1/08-02-direct-egress-netns.txt`) |
| linux/arm64 | **BLOCKED** — no qemu/binfmt here |
| Termux | **BLOCKED** — `/data/data/com.termux` absent |
| `iptables` / namespace counters (nft/conntrack/ss) | **BLOCKED** — `iptables` absent; userns `nft` unproven |
| Chromium behavioural baseline | **BLOCKED** — no Chromium binary; repository suite only |

## Reproducible verification commands

```sh
export PATH="$HOME/tools/go/bin:$PATH"
export NABD_LIGHTPANDA=/path/to/pinned/lightpanda   # 1.0.6, SHA-256 a9bff4c0…a467
export LIGHTPANDA_DISABLE_TELEMETRY=true

go build ./...                                        # exit 0
go vet ./...                                          # exit 0
test -z "$(gofmt -l .)" && echo gofmt-clean           # exit 0
env -u NABD_LIGHTPANDA go test ./... -count=1          # exit 0 (zero-browser baseline)
go test ./internal/engine/ -run TestResolveAutoPrefersChromiumUntilFlip -count=1 -v
go test -race ./... -count=1 -timeout 280s              # exit 0
scripts/netns-harness.sh all                           # exit 0
go test ./internal/safety/ -run 'TestFetchGuardChallengePredicateMatrix' -count=1 -v
go test ./internal/proxy/  -run 'TestProxyStripsOriginProxyAuthenticate' -count=1 -v
go test ./internal/cdp/    -run 'TestLightpandaOutcomeMatrixC2' -count=1 -v
go test ./internal/cdp/    -run 'TestLightpandaS2RedirectToPrivateDenied' -count=1 -v
go test ./internal/cdp/    -run 'TestLightpandaS3ProxyDeathFailsClosed' -count=1 -v
go test ./internal/cdp/    -run 'TestLightpandaS6CyclesAndCrashCleanup' -count=1 -v
go test ./internal/cdp/    -run 'TestLightpandaCapabilityGolden' -count=1 -v
```

## Compatibility

- `browse.go` and `mcp/` are untouched; the full suite and its tests are green.
- `GotoResult` changes are **additive** (`transport`, `document`, `http_status`,
  `has_http_status`, `proxy_verdict`), omitted when empty.
- Behaviour change worth a release note: a `goto` whose transport reports success
  but which loads no document now returns `UNKNOWN_OUTCOME`.
- Deliberate, documented capability regression: Lightpanda without unprivileged
  namespaces can no longer authenticate to the proxy (C1 withdrawn).

## Evidence

`docs/migration/MANIFEST.md` maps every claim to a status, evidence file,
command, binary build and commit, and lists the cells that stay UNKNOWN/BLOCKED.
Gate results: build, vet, gofmt, zero-browser suite, `-race` with the pinned
binary, netns harness and the default-engine test — all exit 0.

## Not proven (do not merge as "complete")

- 404/500/204 `http_status` cells: this engine exposes no main-document status.
- DNS/TLS/timeout/reset/refused fault-injecting matrix on the real engine.
- WebSocket and the remaining S2 egress matrix (fetch/XHR/EventSource/sendBeacon/…).
- S6 100-cycle C2 state N, parent-death, 8 concurrent sessions.
- linux/arm64, Termux, `iptables`/nft namespace counters, Chromium baseline:
  **BLOCKED** on this host (reasons above).
