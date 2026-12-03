# Lightpanda security-gate closure (follow-up brief v2)

> **Round 3 (2026-12-03) — read this first.** The v2 origin-less challenge
> allowance (D-11) is **withdrawn**. Measured on the pinned 1.0.6 build, the
> engine pauses request `INT-…1` and challenges proxy auth for `INT-…2`, so a
> credential cannot be bound to a request the guard tracked. `FetchGuard` now
> fails closed; **C1 credential mode is unavailable on this engine and C2
> (unprivileged user+network namespace) is required** for any network access.
> Chromium is unaffected. This invalidates the v2 claims "C1 HTTP works" and
> "origin-less challenge accepted with narrow conditions" in the sections below;
> round-3 evidence lives in `evidence/WPA..WPD` and `MANIFEST.md`.

Branch: `feat/lightpanda-engine`. Baseline commit verified: `03f7da9` (exists,
contained only in this branch, clean tree at WP0).
Engine: Lightpanda **1.0.6**, byte-identical to the official
`lightpanda-x86_64-linux` asset
(`a9bff4c0…a467`; `evidence/PLATFORM/01-01-artifact-provenance.txt`).
Default engine: **unchanged (chromium)**.

Every PASS below has an evidence file under `docs/migration/evidence/`. Anything
that could not be executed is recorded as UNKNOWN or BLOCKED — never PASS.

## 1. WP0 — the claimed state, reproduced

| Check | Result | Evidence |
|---|---|---|
| Branch/commit present, tree clean | PASS | `git log`/`git branch --contains 03f7da9` in this session |
| `go build ./...` | PASS (exit 0) | `evidence/W0/01-01-build.txt` |
| `go vet ./...` | PASS (exit 0) | `evidence/W0/02-02-vet.txt` |
| `go test ./...` | PASS (all packages) | `evidence/W0/03-03-test.txt` |
| `go test ./... -race` with the real engine | PASS | `evidence/W0/05-05-full-race-with-engine.txt` |
| Pinned binary version | 1.0.6 | console + `evidence/PLATFORM/01` |

The previously claimed S4 blocker reproduced in a more precise form: the engine
*can* answer a proxy challenge for HTTP (so the "no channel at all" statement
was too strong), but it **cannot** answer one for CONNECT.

## 2. WP1 — S4, secure proxy authentication

Threat model: `docs/migration/s4-threat-model.md`. Channels evaluated in order:

**C1 — CDP-native challenge/response.** Implemented already by
`internal/safety/fetch_guard.go`; verified against the real binary.

- HTTP: PASS. Challenge `source=Proxy, scheme=basic, origin=""`, credential
  answered over CDP, origin reached, title `fixture`, no credential in
  `/proc/<pid>/cmdline` or `environ`, `Proxy-Authorization` never forwarded to
  the origin (`evidence/S4/01`).
- Wrong credential: PASS (fail closed). 0 origin hits, proxy records
  `proxy_auth_required`; retries are now bounded to 3 then `CancelAuth`
  (`evidence/S4/03`).
- **CONNECT/HTTPS: FAIL (measured limitation).** Zero `Fetch.authRequired`
  events; navigation ends `CouldntConnect`
  (`evidence/S4/02-02-cdp-auth-connect-gap.txt`).

**C2 — credential-less engine in a network namespace (accepted).** The engine
runs under `unshare -Urn`; CDP over a filesystem Unix socket; an in-namespace
bridge forwards to Nabd's proxy over a `0600` Unix socket in a `0700` directory.
No secret exists in the engine at all.

- HTTP through the bridge: PASS (origin hit, correct document).
- HTTPS/CONNECT through the bridge: PASS (CONNECT reaches the proxy and is
  evaluated by policy; `evidence/S4/04`).
- Unproxied engine in the namespace cannot reach a host canary: PASS
  (`evidence/S1/03`).
- Proxy policy still denies `127.0.0.1` and `10.0.0.0/8`: PASS (decisions
  recorded in `evidence/S4/04`).

Two defects were found and fixed while doing this, both with regression tests:

1. **Proxy auth challenge rejected.** 1.0.6 omits `authChallenge.origin`;
   `FetchGuard` required a non-empty origin and cancelled the credential.
   Now an origin-less challenge is accepted only with a trusted loopback proxy
   and a token; `source=Server`, non-Basic schemes and mismatching origins are
   still cancelled (`TestFetchGuardOriginlessChallengeRequiresTrustedProxy`).
2. **Namespace bridge crashed the wrapper.** The wrapper treated fds 3/4 as
   Chromium CDP pipes unconditionally and closed them, which closed the Go
   runtime's epoll fd (`netpoll failed`) and orphaned the engine. fd passthrough
   is now gated on `NABD_NETNS_CDP_PIPE_FDS=1`, set only by the Chromium pipe
   launcher. Without this, the netns bridge was dead and the engine ran
   unsupervised.

**Gate S4 verdict:** PASS on linux/amd64 **via C2** (namespace boundary, no
credential). C1 alone is PASS for HTTP and FAIL for HTTPS. Platforms without
unprivileged user+network namespaces keep the blocker **for HTTPS**.

## 3. WP2 — navigation correctness

- The agent already converts a proxy-recorded denial after navigation into
  `SSRF_BLOCKED` (`internal/agent/actions.go`), which is what neutralises
  Lightpanda's false success on 407 (measured: `Page.navigate` returns nil while
  the engine renders "proxy authentication required").
- Added additive, non-breaking evidence: proxy-generated responses now carry
  `X-Nabd-Verdict: blocked|upstream_unavailable` and a body marker
  (`internal/proxy`). Details remain advisory because engines can hide headers
  from the renderer; decision correlation stays authoritative.
- **Not done:** the full HTTP/HTTPS matrix (DNS failure, reset mid-body, TLS,
  timeout, redirect chain, 204/205, downloads, subresource failure) on both
  engines. The typed `command_accepted/transport/document/http_status` model and
  per-navigation proxy events are **NOT implemented**; navigation results are
  therefore still `PARTIAL`. This is the largest remaining functional gap.

## 4. WP3 — isolation harness and S1–S7

`scripts/netns-harness.sh probe|s4|s1|all` runs everything through
`scripts/evidence.sh`. Prerequisites measured in this VM
(`evidence/S1/02-01-prereq-probe.txt`): `unshare -Urn` OK, `unshare -n` denied
(gVisor), `ip` and `nft` present, `iptables`/`socat` absent, kernel
`4.19.0-gvisor`.

| Gate | Result | Evidence |
|---|---|---|
| S1 direct egress (IPv4) from unproxied engine in ns | **PASS** (0 canary hits; positive control proves the canary is live) | `evidence/S1/03` |
| S2 destination policy (private/loopback via bridge) | PARTIAL — verified for `127.0.0.1`, `10.0.0.0/8`; redirect chains and WebSocket matrix not run | `evidence/S4/04` |
| S3 fail-closed proxying | PARTIAL — auth failure fails closed with bounded retries; mid-session proxy shutdown not exercised | `evidence/S4/03` |
| S4 proxy auth / credential hygiene | PASS (C2) / PASS-HTTP-only (C1) | `evidence/S4/01..04` |
| S5 CDP endpoint / process hygiene | PASS — Unix socket `0600` in `0700`, loopback-only, supervised SIGTERM→SIGKILL | `evidence/S4/04`, `evidence/CDP/01` |
| S6 session isolation | PARTIAL — namespace isolates loopback (measured with a namespace child) and egress; concurrent multi-session isolation not tested | `evidence/S1/03` |
| S7 audit/approval/UNKNOWN_OUTCOME | PASS — existing suite unchanged and green | `evidence/W0/05` |

What the harness deliberately does not claim: a passing S1 does not prove the
absence of alternate paths. No DNS-leak assertion or nft-counter evidence was
collected (no `iptables`, and `nft` inside a user namespace was not exercised);
those stay PARTIAL.

## 5. WP4 — CDP correctness (effect table)

| Command | Ack | Observable effect | Status | Evidence |
|---|---|---|---|---|
| `DOM.getAttributes` | `-32601` | none; attributes readable via `Runtime.evaluate` (`data-x` → `"1"`) | UNSUPPORTED, alternative validated | `evidence/CDP/01` |
| `Browser.close` | `-32601` | process exits after supervised `Close` (PID reaped) | UNSUPPORTED, supervision validated | `evidence/CDP/01` |
| `Network.webSocketCreated` | network enabled OK | **event never emitted**; egress control must not rely on it | NOT OBSERVABLE | `evidence/CDP/01` |
| `Page.navigate` proxy failure | result without `errorText` | page shows proxy error while navigation reports success → corrected by proxy-decision correlation | PARTIAL (see WP2) | `evidence/S4/02`, `evidence/D/02` |
| `Page.captureScreenshot` | OK | real PNG bytes | PASS | `evidence/C/01` |

The capability probe still reports support from the CDP reply; it was **not**
rewritten to be effect-based, so every probe consumer must treat `DOM.getAttributes`,
`Browser.close` and WebSocket events as unsupported regardless of the ack. This
remains an open item for the probe itself.

## 6. WP5 — platforms

| Platform | Binary | Runtime test | Lifecycle | Functional | Egress security | Verdict |
|---|---|---|---|---|---|---|
| linux/amd64 | official 1.0.6, checksum matches upstream | yes | PASS | PASS | PASS (ns) | **ELIGIBLE-WITH-LIMITS (Tier H)** |
| linux/arm64 | official aarch64 asset pinned (`26e0042a…a890`), ELF `AARCH64` | **no** (no qemu/binfmt) | — | — | — | **UNKNOWN** |
| Android/Termux arm64 | not obtainable here | no (`/data/data/com.termux` absent) | — | — | — | **UNKNOWN / BLOCKED** |

## 7. WP6 — regression

`go test ./...` and `go test ./... -race` (with `NABD_LIGHTPANDA` set) are green
across all 12 packages, including `mcp` goldens, agent, session, safety, proxy,
egress and `test/` (`evidence/W0/03`, `evidence/W0/05`). Chromium code paths are
unchanged; the only shared-code changes are the origin-less challenge rule, the
bounded auth retry, the namespace fd gating, the `--http-proxy` rewrite and the
verdict header — each additive and covered by tests.

## 8. WP7 — licensing

`docs/migration/licensing.md`: AGPL-3.0 confirmed at tag 1.0.6; Nabd spawns an
unmodified separate process and ships no binary; distribution practices and open
questions for counsel listed. No legal conclusion drawn.

## 9. Eligibility and verdict

| Platform | Tier P (proxy enforcement + S4-passing channel) | Tier H (Tier P + namespace isolation) |
|---|---|---|
| linux/amd64 | **ELIGIBLE-WITH-LIMITS** — C1 authenticates HTTP only; HTTPS needs C2 | **ELIGIBLE-WITH-LIMITS** — measured S4, S1, policy; WP2 matrix and effect-based probes still open |
| linux/arm64 | UNKNOWN | UNKNOWN |
| Termux arm64 | UNKNOWN | UNKNOWN |

Gate verdicts:

| Gate | Verdict |
|---|---|
| S4 credential hygiene | **PASS via C2** (linux/amd64); retained blocker for HTTPS under C1-only |
| Network isolation (namespace-level) | **PASS for measured paths** (S1 IPv4, loopback isolation); S2/S3/S6 PARTIAL |
| Navigation false success | **PARTIAL** — proxy denials corrected; transport matrix and typed outcome model not implemented |
| No security/functional regression | **PASS** |
| Effect-based CDP support | **PARTIAL** — effects measured and documented; probe itself unchanged |
| Production eligibility (linux/amd64) | **ELIGIBLE-WITH-LIMITS, Tier H only** |
| Overall decision | **CONDITIONAL GO** for opt-in use with namespaces; **NO-GO** for making Lightpanda the default |

The default engine stays chromium. Promoting Lightpanda requires WP2's matrix and
typed navigation outcome, plus an effect-based capability probe.

## 10. Reproduction

```bash
export PATH="$HOME/tools/go/bin:$PATH"
export NABD_LIGHTPANDA="$HOME/.cache/nabd-lightpanda/lightpanda"   # pinned 1.0.6

go build ./... && go vet ./... && go test ./... -count=1
go test ./... -race -count=1

scripts/netns-harness.sh probe
scripts/netns-harness.sh s4      # C1 HTTP, CONNECT gap, wrong token, C2 bridge
scripts/netns-harness.sh s1      # direct egress from an unproxied engine in the ns
scripts/evidence.sh CDP 01-effect-table -- go test ./internal/cdp/ -run TestLightpandaCDPEffects -count=1 -v
```

## 11. Remaining blockers and risks

1. **WP2 navigation outcome model** — no typed transport/document/http_status
   result; a proxy 502 page is still a "completed" navigation. This blocks any
   claim of production-grade navigation correctness.
2. **CONNECT gap in C1** — any deployment without unprivileged namespaces cannot
   authenticate HTTPS on this engine (documented, not hidden).
3. **arm64/Termux** — artifact pinned, runtime never exercised.
4. **Same-UID adversary** — cannot be excluded on a host without `hidepid`;
   C2 removes the secret but same-UID processes can still use the session's
   proxy socket until it closes.
5. **S2/S3/S6 completeness** — redirect chains, WebSocket egress, mid-session
   proxy shutdown and concurrent sessions are untested.
6. **Capability probe** — still ack-based; effect-based probing is specified and
   evidenced but not wired into the probe.

Next action: implement WP2 (typed navigation outcomes + per-navigation proxy
events), then re-run the matrix on both engines and make the probe effect-based.
