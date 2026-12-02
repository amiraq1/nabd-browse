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

## D-4 — Proxy authentication: SUPERSEDED by D-10/D-11

The original entry recorded that Lightpanda had no credential channel other
than argv. That was reproduced and then refined:

- the engine **does** answer a proxy challenge for plain HTTP through
  `Fetch.authRequired` → `Fetch.continueWithAuth` (no argv credential), so the
  adapter is usable for HTTP with the shipping `FetchGuard`;
- for **CONNECT/HTTPS** it raises **no challenge at all** (measured: zero
  `Fetch.authRequired`, navigation ends `CouldntConnect`), so the CDP channel
  cannot authenticate TLS traffic.

Evidence: `evidence/S4/01-01-cdp-auth-http.txt`,
`evidence/S4/02-02-cdp-auth-connect-gap.txt`.

**Rejected:** argv credentials (`--http-proxy user:pass@…`,
`--proxy-bearer-token`), `--http-header`, environment variables, config files.
All expose the secret to the same UID through `/proc/<pid>/{cmdline,environ}`
(measured: `/proc` is mounted without `hidepid`).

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
is auditable. `evidence/W0/04-04-test-race.txt` is the first race run of this
closure work: it failed because the new test's challenge collector appended to a
slice without a lock. The collector was fixed and every assertion rerun;
`evidence/W0/05-05-full-race-with-engine.txt` is the passing run that counts.

## D-9 — No new third-party dependency

WebSocket, ELF validation, socket inspection and percentiles use the standard
library only. `go.mod` is unchanged.

## D-10 — Accepted design: credential-less engine in a user+network namespace (C2)

`unshare -Urn` is available on this platform, so the engine runs with loopback
only. CDP is exposed on a **filesystem Unix socket** (`--unix-socket`), because a
loopback TCP listener inside the namespace is unreachable from the parent. A
bridge inside the namespace listens on `127.0.0.1:<port>` and forwards to Nabd's
proxy over a `0600` Unix socket in a `0700` directory. The proxy runs without a
token in this mode: **the namespace boundary is the authentication**.

Measured: HTTP and HTTPS/CONNECT both work through the bridge; an unproxied
engine in the namespace cannot reach a host canary; private destinations are
still refused by policy (`evidence/S4/04`, `evidence/S1/03`).

**Rejected:** making the production proxy tokenless in all modes (that would
weaken the Chromium path, which does support CONNECT challenges).
**Residual risk:** a same-UID process can use the session's proxy socket until it
closes; such a process can already read the session's memory on a host without
`/proc` `hidepid`, so this is not a new capability.

## D-11 — An origin-less proxy challenge is accepted, with narrow conditions

Lightpanda 1.0.6 sends `authChallenge{source: "Proxy", scheme: "basic",
origin: ""}`. `FetchGuard` originally required a non-empty origin and therefore
cancelled a legitimate challenge (origin reached 0 times). It now accepts an
empty origin **only** when a trusted loopback proxy address and a token are
configured; `source=Server`, non-Basic schemes and any mismatching origin are
still cancelled, and an origin-less challenge without a trusted proxy is
cancelled (`TestFetchGuardOriginlessChallengeRequiresTrustedProxy`).

**Residual risk:** on this engine the challenge cannot be bound to the proxy by
origin. The blast radius stays small: the engine has exactly one proxy, it is
loopback-validated, the credential is only ever sent to it, and the proxy strips
`Proxy-Authorization` before forwarding (asserted in the C1 test).

## D-12 — Bounded proxy-auth retries and a proxy verdict marker

A wrong credential used to produce an unbounded challenge loop. `FetchGuard` now
answers at most three times per request, then `CancelAuth` (fail closed). Proxy
error responses carry `X-Nabd-Verdict: blocked|upstream_unavailable` plus a body
marker (`internal/proxy`), so a proxy-generated page is identifiable; decision
correlation remains authoritative because engines may hide headers.

## D-13 — Namespace fd passthrough is explicit, not speculative

The namespace wrapper used to treat fds 3/4 as Chromium CDP pipes whenever they
were open, and closed them. On this platform fd 4 was the Go runtime's epoll fd,
so the wrapper died with `netpoll failed` and the engine was orphaned — the
bridge never served a connection. Passthrough is now gated on
`NABD_NETNS_CDP_PIPE_FDS=1`, which only the Chromium pipe launcher sets.
