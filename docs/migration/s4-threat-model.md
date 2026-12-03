# S4 threat model — proxy credentials and the egress policy

Status: threat model written before choosing a channel (WP1.1). Measurements
below were taken on the pinned Lightpanda 1.0.6 binary in this environment
(`Linux 4.19.0-gvisor`, Ubuntu 24.04 userland, non-root uid 79993069).

## 1. Assets

| Asset | Why it matters |
|---|---|
| Proxy credential (per-session random token) | Grants use of Nabd's SSRF-filtering proxy. Leakage is a capability leak, not just a secret leak. |
| Integrity of the egress policy | If the engine can bypass the proxy, every SSRF and private-address guarantee is void. |
| Authenticity of navigation results | A proxy-generated error page must never be reported as destination content (WP2). |

## 2. Adversaries

| ID | Adversary | Capability assumed |
|---|---|---|
| A1 | Hostile page content | Runs script in the engine, controls an origin server. |
| A2 | Compromised engine process | Arbitrary code inside the engine's own process/namespace. |
| A3 | Other local processes | Same UID and other UIDs on the host. |
| A4 | Readers of logs/CI/diagnostics | Read log files, CI output, MCP responses, crash artifacts. |
| A5 | Hostile origin servers | Receive whatever the proxy forwards; answer with 401/407 and redirects. |

## 3. Platform matrix

| Platform | /proc visibility (measured) | ptrace | Core dumps | Notes |
|---|---|---|---|---|
| Multi-user Linux host (this VM) | `/proc` mounted **without** `hidepid`; `cmdline` and `environ` are readable by the same UID and by root (`grep ' /proc ' /proc/mounts`) | `yama/ptrace_scope=1` (descendants only) | `core_pattern=0`, `ulimit -c 0` → no core files | argv/environ are *not* private against the same UID. |
| Container (same kernel settings) | Same as host | Same | Same | Container adds no /proc protection by itself. |
| Termux / proot single-user | Not measurable here (no device): **UNKNOWN** | **UNKNOWN** | **UNKNOWN** | Single-user phone: same-UID exposure is the whole app sandbox. |

Consequence: any design that puts the credential in argv, environ, a URL, a
config file or a log line fails against A3 on this host, regardless of how
short-lived the secret is. The accepted channels must therefore keep the secret
out of every process-visible surface, or eliminate the secret entirely.

## 4. Channels evaluated

### C1 — CDP-native challenge/response (`Fetch.authRequired` → `Fetch.continueWithAuth`)

Only the non-secret proxy address (`http://127.0.0.1:PORT`) is on the command
line; the credential travels as one CDP message when the proxy challenges.

Measured on 1.0.6 (`evidence/S4/01-01-cdp-auth-http.txt`):

| Property | Result |
|---|---|
| Challenge emitted for plain HTTP through an authenticated proxy | YES — `source=Proxy`, `scheme=basic`, `authChallenge.origin=""` (empty) |
| `Fetch.continueWithAuth{ProvideCredentials}` accepted | YES — origin reached, document is the fixture |
| Credential in argv | NO (measured: `/proc/<pid>/cmdline` contains only `--http-proxy http://127.0.0.1:PORT`) |
| Credential in environ | NO (`/proc/<pid>/environ` checked; the launcher's allowlist never carries it) |
| Proxy-Authorization forwarded to the origin | NO |
| Wrong credential | Fails closed: 0 origin hits, proxy records `proxy_auth_required`; retries now bounded to 3 then `CancelAuth` |
| **CONNECT / HTTPS** | **NO** — zero challenges; the engine fails with `CouldntConnect` (`evidence/S4/02-02-cdp-auth-connect-gap.txt`) |

C1 therefore satisfies S4 for HTTP only. HTTPS cannot be authenticated on the
engine side, so a page served over TLS cannot be reached through the guarded
proxy with C1 alone. This is the measured reason C1 is insufficient.

Note (behavioural): 1.0.6 omits `authChallenge.origin`; the shipping
`FetchGuard` now accepts an origin-less challenge **only** when a trusted
loopback proxy and a token are configured, and still rejects
`source=Server`, non-Basic schemes, and any mismatching origin.

### C2 — Credential-less engine inside a network namespace (accepted design)

The engine runs in an unprivileged user+network namespace (`unshare -Urn`,
available here; plain `unshare -n` is denied). A bridge inside the namespace
listens on `127.0.0.1:<port>` and forwards to Nabd's proxy over a filesystem
Unix socket (`0600` inside a `0700` directory). CDP is served on a filesystem
Unix socket too, because a loopback TCP listener inside the namespace is not
reachable from the parent.

The namespace boundary replaces authentication, so **no secret exists anywhere
in the engine, its argv, its environ, its logs or its CDP traffic**.

Measured (`evidence/S4/04-04-netns-bridge-c2.txt`):

| Property | Result |
|---|---|
| Engine starts under `unshare -Urn` with `--unix-socket` CDP | YES (`ws+unix://…` endpoint) |
| HTTP through the bridge to the guarded origin | YES (origin hit, title `fixture`) |
| HTTPS/CONNECT through the bridge | YES — CONNECT reaches the proxy and is evaluated by policy (`resolve failed` for the synthetic host) |
| Proxy credential in the engine at all | NONE (tokenless socket; no token to leak) |
| Unproxied engine inside the namespace reaches a host canary (IPv4) | NO (`evidence/S1/03-02-direct-egress-netns.txt`) |
| Loopback is isolated between namespaces | YES (measured separately: a namespace child cannot reach a host loopback listener) |
| Proxy policy still blocks private destinations | YES (`127.0.0.1` and `10.0.0.0/8` recorded as denied) |

Residual risks (documented, not hidden):

- A3 with the **same UID** can connect to the proxy's Unix socket during the
  session. The socket is `0600` in a `0700` directory, so this is limited to the
  session's own UID, which can already read the process's memory and therefore
  steal a token in the C1 design. On a multi-user host, other UIDs are excluded
  by file permissions.
- A2 (compromised engine) can talk to the proxy and to nothing else; it cannot
  reach any destination the proxy refuses, and it holds no credential.
- Namespace isolation depends on the kernel honouring unprivileged user
  namespaces; where that is unavailable, C2 is unavailable (no silent fallback).

### C3 — Per-session short-lived credential on a restricted listener

Not needed: C2 removes the secret. Kept on record as the fallback if a future
platform cannot use namespaces. Its residual risk would be the same as C2 plus
a secret that must be delivered through a non-argv channel.

## 5. Rejected channels

| Channel | Why rejected |
|---|---|
| `--http-proxy http://user:pass@host` | Credential in argv → visible in `/proc/<pid>/cmdline` to the same UID (measured). |
| `--proxy-bearer-token TOKEN` | Same: argv. |
| `--http-header "Proxy-Authorization: …"` | Same: argv, and it would be sent to origins if the proxy did not strip it. |
| Environment variable | Not secret storage: `/proc/<pid>/environ` is readable by the same UID; also inherited by children. |
| Config file / cookie jar | Persisted secret, readable at rest; violates "revoked at session close". |
| Inherited fd / stdin | The pinned 1.0.6 binary documents no such input (`serve --help`, `fetch --help`); never guessed. |

## 6. Redaction requirements (both channels)

- `Fetch.continueWithAuth` payloads and `Proxy-Authorization` headers must never
  be logged. The session audit test asserts the token does not appear in audit
  entries; `TestLightpandaProxyAuthNoSecretInDiagnostics` asserts it does not
  appear in engine stderr or proxy decisions.
- Proxy decisions record host/port/reason only (`internal/proxy` has no field
  for credentials).
- Core dumps are disabled on this platform (`core_pattern=0`), which removes one
  crash-artifact path; this is recorded as an environmental fact, not a design
  guarantee.

## 7. Verdict

- **C2 is the accepted design** where unprivileged user+network namespaces
  exist (Tier H). It removes the secret and enforces egress at the namespace
  boundary.
- **C1 remains the design for HTTP-only deployments** and for engines that
  support CONNECT challenges (Chromium), where it is strictly better than
  tokenless because the credential is still required.
- Platforms without namespaces fall back to C1, which **cannot** authenticate
  HTTPS on Lightpanda → S4 is then **not PASS** for HTTPS on that platform.

## Round 3 — the C1 origin-less acceptance predicate (WP-A)

### Exact predicate (shipping configuration)

`FetchGuard` supplies the proxy credential only when **all** hold:

1. a proxy token **and** a trusted loopback proxy address are configured;
2. `authChallenge.source == "Proxy"` — case-sensitive; missing, lowercase,
   `"Server"` or any other value is rejected;
3. `authChallenge.scheme` is `Basic` (case-insensitive);
4. `authChallenge.origin` is **present** and equals the configured proxy
   authority: an IP literal (`127.0.0.1`/`::1` only, IPv4-mapped normalised) and
   the configured port; a hostname such as `localhost` is rejected because it is
   not an IP literal;
5. if the challenged `requestId` was tracked from `Fetch.requestPaused`, that
   request did not fail the guard's own destination policy;
6. per-request answers ≤ 3 and per-session answers ≤ 16; over the cap →
   `CancelAuth` (fail closed).

Everything else receives `CancelAuth` plus a typed violation that contains no
credential material. `DangerousAllowOriginlessAuth` exists solely so a test can
demonstrate the difference; shipping code never sets it
(`TestFetchGuardOriginlessAllowedOnlyWhenExplicitlyOptedIn`).

### Why the v2 allowance is gone (measured, not assumed)

On Lightpanda 1.0.6 the challenge is issued for a **different** requestId than
the paused request:

```
event trace: [paused:INT-0000000001 auth:INT-0000000002]
```

`evidence/WPA/03-03-challenge-not-bindable.txt`. With such a mismatch, property 5
cannot be enforced at all, and there is no origin to bind either. The allowance
therefore rested on an assumption the engine cannot satisfy, so it was withdrawn
instead of being documented as a residual risk.

Consequence: C1 credential mode is not available on this engine. The supported
egress mode is C2 (unprivileged user+network namespace, loopback-only engine,
tokenless proxy over a 0600 Unix socket in a 0700 directory). The namespace
boundary is the authentication.

### Hostile-407 relay

Two independent defences are proven:

* the proxy never relays an origin's `Proxy-Authenticate`
  (`TestProxyStripsOriginProxyAuthenticate`, negative control: the upstream really
  sets it, and the same header is visible on a direct request);
* the guard refuses a challenge that does not name the configured proxy, and
  refuses an origin-less challenge outright.

Known residual: `TestOriginHandler` (a test-only fixture path) serves the handler
directly, so its response headers are not sanitised. It is never used for a real
destination and never carries `AuthToken`.
