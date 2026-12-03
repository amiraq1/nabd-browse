# PR draft — Lightpanda security closure, round 3

**Branch:** `feat/lightpanda-engine` (not pushed; no PR opened)
**Base:** `main`
**Default engine:** unchanged (chromium)

## Summary

Closes the round-3 audit items on the opt-in Lightpanda engine:

1. **C1 challenge allowance withdrawn** (security). Lightpanda 1.0.6 pauses one
   requestId and challenges for another, so no credential can be bound to a
   request the guard tracked. `FetchGuard` now requires a matching loopback
   origin, caps answers per request (3) and per session (16), and refuses
   credentials for destinations its own policy denied. C1 is therefore
   unavailable on this engine; C2 (namespaces) is the supported egress mode.
   Chromium is unaffected (it reports an origin).
2. **Typed navigation outcome.** New `internal/navoutcome` derives
   `transport`/`document`/`http_status`/`proxy_verdict` from the navigate error,
   the session's sequence-numbered proxy decisions and the observed document.
   `Goto` now returns `UNKNOWN_OUTCOME` instead of a false success; `GotoResult`
   gains additive fields only.
3. **S2/S3/S6 evidence under C2.** Redirect-to-private denial (meta, JS, decimal
   IPv4) with zero canary hits; proxy death yields an ambiguous outcome with a
   bounded teardown; 10 C2 cycles + 10 injected SIGKILLs with RUN_ID accounting.
4. **Effect-based capabilities.** `Probe` marks support only with an observed
   effect, never calls side-effecting methods live, and treats unknown
   capabilities as `ErrUnsupported`. A golden table keyed by version+SHA-256 is
   regenerated from the binary and diffed.

## Compatibility

- `browse.go` and `mcp/` are untouched.
- `GotoResult` changes are additive (`transport`, `document`, `http_status`,
  `has_http_status`, `proxy_verdict`), omitted when empty.
- One behaviour change worth a release note: a `goto` whose transport reports
  success but which loads no document now returns `UNKNOWN_OUTCOME`.
- One capability regression, deliberate and documented: Lightpanda without
  unprivileged namespaces can no longer authenticate to the proxy.

## Evidence

`docs/migration/MANIFEST.md` (claim → status → file → command → binary → commit).
Gates: build, vet, gofmt, zero-browser suite, `-race` with the pinned binary,
netns harness, default-engine test — all green.

## Not proven (do not merge as "complete")

- 404/500/204 `http_status` cells: the engine exposes no main-document status.
- DNS/TLS/timeout/reset/refused fault matrix on the real engine.
- WebSocket and the rest of the S2 egress matrix.
- S6 100-cycle C2 state N, parent-death, 8 concurrent sessions.
- linux/arm64 and Termux (no runtime here).
