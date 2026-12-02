# Decisions

Each entry records a choice, the alternative rejected, and the residual risk.

## D-1 — Selection is environment-driven; the public Go API is untouched

`NABD_BROWSER_ENGINE=chromium|lightpanda|auto`, `NABD_CHROME`,
`NABD_LIGHTPANDA`. Precedence: explicit API option → env → default. Because
adding an exported option would change the public API that G1 freezes, the
explicit API path is not exposed in this phase; env is the explicit selector and
is validated (unknown values are rejected with `ErrUnknownEngine`).

**Rejected:** adding `Options.Engine` to `browse.go` now. **Risk:** one engine
per process, not per session. Documented in `lightpanda-report.md`.

## D-2 — WebSocket is projected onto the existing NUL-terminated stream

`internal/cdp.Conn` is unchanged; `wsStream` turns each WebSocket message into
`message + NUL` on read and each `frame + NUL` into one text message on write.
JSON can never contain NUL, so the projection is lossless.

**Rejected:** a second CDP client for WebSocket (duplicated correlation,
timeout and flow-control logic). **Risk:** a second, small framing layer to
maintain; covered by `TestWSStreamFraming`.

## D-3 — Flags are derived from the pinned binary, with space-separated values

`lightpanda serve --host 127.0.0.1 --port 0 --cdp-max-connections 1
--cdp-max-message-size 67108864 --disable-metrics --log-format logfmt
--log-level warn [--http-proxy http://127.0.0.1:PORT]`.

The binary rejects `--flag=value` (`unknown argument`). Values use the space
form exclusively and `--port 0` makes the kernel choose the port, which the
engine prints on stderr — no check-then-use race.

**Rejected:** hardcoding `--proxy-server` (Chromium-only; the binary rejects it),
guessing a port. **Risk:** a future release may change flag spelling; startup
fails loudly with `ENGINE_ENDPOINT_TIMEOUT` plus stderr, never silently.

## D-4 — Proxy authentication is NOT solved for Lightpanda (blocking)

Nabd's proxy requires HTTP Basic `Proxy-Authorization`. Lightpanda accepts
credentials only inside the proxy URL (`--http-proxy http://user:pass@…`) or via
`--http-header`, both of which put the secret in the process command line and
therefore in `/proc/<pid>/cmdline`. S4 forbids that, so the adapter passes a
credential-free proxy URL, and the proxy rejects every request.

Measured: the guarded origin is never reached, and the engine renders
"proxy authentication required" while `Page.navigate` reports success
(`evidence/D/02`). The false success is closed by recording the rejection in
`internal/proxy` as a denied `Decision` with reason `proxy_auth_required`, which
the existing agent `goto` path already maps to `SSRF_BLOCKED`.

**Rejected:** inline credentials in argv; an auth-less proxy listener. Both
weaken an existing security guarantee.
**Required fix:** a per-session, loopback-only capability the engine can carry
without argv (e.g. a short-lived random secret delivered over an inherited file
descriptor or a netns-internal tokenless listener where the namespace is the
boundary). **Risk until then:** Lightpanda cannot perform a network action
inside a guarded session; it stays non-default.

## D-5 — No sandbox claim for Lightpanda

Lightpanda has no Chromium-style sandbox and no seccomp/namespace profile that
this work could verify. The adapter runs it non-root in its own process group
with `Pdeathsig` on Linux, and keeps `--no-sandbox` (a Chromium flag) out of its
argv entirely. S8 therefore records: process-level supervision only, no OS-level
isolation claimed.

## D-6 — Telemetry is forced off in the child environment only

`LIGHTPANDA_DISABLE_TELEMETRY=true` is set by the launcher on every invocation,
and the child environment is built from an allowlist (`PATH`, `TMPDIR`, `HOME`,
`XDG_*`, `LC_ALL`) so `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and
their lowercase forms cannot leak in. A parent that sets the variable to
`false` cannot win: the allowlist emits exactly one `LIGHTPANDA_DISABLE_TELEMETRY=true`.

**Residual risk:** the binary is a third-party process; a future version that
telephones home through a channel this sandbox cannot observe would not be
caught by socket inspection of loopback-only traffic. No packet capture tool is
available here, so "no telemetry" is PARTIAL, not PASS.

## D-7 — Capability probing is implemented but not on the default startup path

`internal/engine.Probe` measures the production CDP surface and caches per
engine+product. It is not invoked on every Chromium session because doing so
would add calls to a hot startup path that G1 freezes. It is available to
`Doctor`-style checks and to integration tests.

**Risk:** the matrix is refreshed by tests, not automatically.

## D-8 — Failed evidence files are kept

`evidence/D/01` and `evidence/E/01` are earlier runs whose assertions were
wrong (the first expected `Page.navigate` to error; the second had a build
error from a helper in the wrong package). They stay in the pack so the history
is auditable.

## D-9 — No new third-party dependency

WebSocket, ELF validation, socket inspection and percentiles use the standard
library only. `go.mod` is unchanged.
