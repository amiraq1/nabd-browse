# Migration status

Updated: 2026-12-03 (security closure round 3)
Branch: `feat/lightpanda-engine`
Default engine: **chromium (unchanged)** — Lightpanda is opt-in via
`NABD_BROWSER_ENGINE=lightpanda`. Asserted by
`TestResolveAutoPrefersChromiumUntilFlip` (`evidence/W0/14-08-default-engine.txt`).
Full report: `lightpanda-security-closure.md`. Claim-to-evidence index:
`MANIFEST.md`.

## Headline finding (read this first)

**The v2 origin-less challenge allowance is withdrawn.** Lightpanda 1.0.6 pauses
request `INT-0000000001` and then challenges proxy auth for
`INT-0000000002` (`evidence/WPA/03-03-challenge-not-bindable.txt`). A credential
therefore cannot be bound to a request the guard itself tracked, which the v2
design assumed was possible. `FetchGuard` now fails closed: an origin-less
challenge is cancelled, per-session credential answers are capped, and a denied
destination never receives credentials. Consequence: **C1 (credential) mode no
longer works on this engine, so Lightpanda requires C2 (user+network namespace)
on Linux for any network access.** Chromium is unaffected.

## Gate table

| Gate | Result | Reason |
|---|---|---|
| G1 Contract: public API + MCP goldens unchanged | **PASS** | `browse.go`, `mcp/` untouched; full suite green (`evidence/W0/13-07-test-nobrowser-final.txt`, `evidence/W0/15-09-race-final.txt`) |
| G2 Security S1–S8 | **PASS on linux/amd64 (Tier H)** | S2/S3/S6 measured under C2 (`evidence/WPC/*`); S4 solved by the namespace design plus the withdrawn allowance; residual same-UID risk documented |
| G3 Capabilities | **PARTIAL → improved** | effect-verified probe + build-pinned table (`evidence/WPD/*`); `DOM.getAttributes`, `Browser.close`, `Network.webSocketCreated` unsupported and treated as such |
| G4 Stability ≥100 cycles | **PASS** | `evidence/G/01-stability-100-cycles.txt` (earlier round); this round adds 10 C2 cycles + 10 SIGKILLs (`evidence/WPC/03`) |
| G5 Platform coverage | **PARTIAL** | linux/amd64 measured; linux/arm64 and Termux never executed (no qemu/binfmt, no Termux rootfs) |
| G6 Rollback: Chromium path | **PASS** | suite and `-race` green; Chromium remains the default |
| G7 Navigation correctness (WP2/WP-B) | **PARTIAL** | typed `transport`/`document`/`http_status`/`proxy_verdict` implemented and wired; upstream HTTP status is not exposed by this engine, so 404/500/204 cells stay UNKNOWN |
| G8 Effect-based CDP support | **PASS (this engine)** | pinned by version+SHA-256, unknown ⇒ `ErrUnsupported` (`evidence/WPD/*`) |

## Security gates (S1–S7)

| Gate | Status | Evidence |
|---|---|---|
| S1 direct egress | PASS (IPv4, namespace) | `evidence/S1/08-02-direct-egress-netns.txt` |
| S2 destination policy | **PASS (linux/amd64)**; redirect/egress matrix partial | `evidence/WPC/01-01-s2-redirect-private.txt`; cells not run are UNKNOWN in the manifest |
| S3 fail-closed proxying | **PARTIAL** | proxy death yields an ambiguous outcome, not a typed transport class (`evidence/WPC/02`) |
| S4 proxy auth / credentials | PASS via C2; **C1 withdrawn** | `evidence/WPA/01..04`, `evidence/S4/12-04-netns-bridge-c2.txt` |
| S5 CDP endpoint / process hygiene | PASS | `evidence/S4/12`, `evidence/WPD/02` |
| S6 session isolation | **PARTIAL** | 10 cycles + 10 crashes clean; 100-cycle C2 state N not run this round (`evidence/WPC/03`) |
| S7 audit / approval / UNKNOWN_OUTCOME | PASS | `evidence/W0/13`, ambiguous navigations return `UNKNOWN_OUTCOME` |

## Blockers for production use of Lightpanda

1. **C2 is mandatory.** Without unprivileged user+network namespaces this engine
   has no working authenticated egress (C1 withdrawn). Platforms without
   `unshare -Urn` are NOT-ELIGIBLE for Lightpanda.
2. **Upstream HTTP status is not observable.** `Page.navigate` exposes neither
   the main-document status nor `Network.responseReceived`; 404/500/204 are
   therefore UNKNOWN cells, not PASS (`evidence/WPB/02`).
3. **Platforms.** linux/arm64 and Termux are UNKNOWN: no runtime available here.
4. **S6 100-cycle C2 target** not reached this round (10 cycles + 10 crashes).

## How to resume

1. Read this file, `lightpanda-security-closure.md`, `MANIFEST.md` and `decisions.md`.
2. `export PATH="$HOME/tools/go/bin:$PATH"` (Go 1.27.4 under `$HOME/tools/go`).
3. Install the pinned Lightpanda 1.0.6 outside the repository and verify
   `a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`.
4. Run `scripts/netns-harness.sh all`, then `go test ./... -race` with
   `NABD_LIGHTPANDA` set.
