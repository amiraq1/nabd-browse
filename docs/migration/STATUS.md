# Migration status

Updated: 2026-12-02 (security-gate closure)
Branch: `feat/lightpanda-engine`
Default engine: **chromium (unchanged)** — Lightpanda is opt-in via
`NABD_BROWSER_ENGINE=lightpanda`.
Full report: `lightpanda-security-closure.md`.

## Gate table

| Gate | Result | Reason |
|---|---|---|
| G1 Contract: public API + MCP goldens unchanged | **PASS** | `browse.go`, `mcp/` and their tests unchanged; full suite and goldens green (`evidence/W0/05`) |
| G2 Security S1–S8 | **PASS on linux/amd64 (Tier H)** | S4 solved by the namespace design (no credential in the engine); S1 measured; S2/S3/S6 PARTIAL; see `s4-threat-model.md` |
| G3 Capabilities | **PARTIAL** | `DOM.getAttributes`, `Browser.close` unsupported (effects documented), `Network.webSocketCreated` never emitted, `Page.navigate` false success neutralised at the agent layer only |
| G4 Stability ≥100 cycles | **PASS** | `evidence/G/01-stability-100-cycles.txt` |
| G5 Platform coverage | **PARTIAL** | linux/amd64 measured; linux/arm64 and Termux artifacts pinned but never executed |
| G6 Rollback: Chromium path | **PASS** | `go test ./...` and `-race` green; Chromium remains the default |
| G7 Navigation correctness (WP2) | **PARTIAL** | proxy denials become `SSRF_BLOCKED`; typed transport/document/http_status outcomes are not implemented |
| G8 Effect-based CDP support | **PARTIAL** | effect table recorded; the probe is still ack-based |

## Security gates (S1–S7)

| Gate | Status | Evidence |
|---|---|---|
| S1 direct egress | PASS (IPv4, namespace) | `evidence/S1/03-02-direct-egress-netns.txt` |
| S2 destination policy | PARTIAL | `evidence/S4/04-04-netns-bridge-c2.txt` |
| S3 fail-closed proxying | PARTIAL | `evidence/S4/03-03-cdp-auth-wrong-token.txt` |
| S4 proxy auth / credentials | PASS via C2; C1 HTTP-only | `evidence/S4/01..04` |
| S5 CDP endpoint / process hygiene | PASS | `evidence/S4/04`, `evidence/CDP/01` |
| S6 session isolation | PARTIAL | `evidence/S1/03` |
| S7 audit / approval / UNKNOWN_OUTCOME | PASS | `evidence/W0/05` |

## Blockers for production use of Lightpanda

1. **Navigation outcome model (WP2).** A proxy 502/403 page is still a
   "completed" navigation; there is no typed `transport`/`http_status` result.
2. **CONNECT gap in the CDP challenge channel.** Without unprivileged user+
   network namespaces, HTTPS cannot be authenticated on this engine. On such
   platforms S4 stays a blocker for HTTPS.
3. **Platforms.** linux/arm64 and Termux are UNKNOWN: no runtime available here
   (no qemu/binfmt, no Termux rootfs), so the pinned artifact is not evidence of
   working support.
4. **Capability probe.** Still reports support from the CDP acknowledgement; the
   effect-based probe is specified and measured but not wired in.

## How to resume

1. Read this file, `lightpanda-security-closure.md` and `decisions.md`.
2. `export PATH="$HOME/tools/go/bin:$PATH"` (Go 1.27.4 under `$HOME/tools/go`).
3. Install the pinned Lightpanda 1.0.6 outside the repository and verify
   `a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`.
4. Run `scripts/netns-harness.sh all`, then `go test ./... -race` with
   `NABD_LIGHTPANDA` set.
