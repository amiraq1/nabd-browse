# Migration status

Updated: 2026-12-02
Branch: `feat/lightpanda-engine`
Default engine: **chromium (unchanged)** — Lightpanda is opt-in via
`NABD_BROWSER_ENGINE=lightpanda`.

## Phase table

| Phase | Status | Evidence |
|---|---|---|
| A — Preflight, baseline, audit | PASS | `evidence/A/01-env-record.txt`, `01-baseline-build.txt`, `01-baseline-vet.txt`, `02-baseline-test.txt`, `03-baseline-test-race.txt`, `04..06-lightpanda-help-*.txt` |
| B — Engine abstraction (no behaviour change) | PASS | `go test ./...` green; `internal/engine` unit tests; `mcp/`, `browse.go` untouched |
| C — Lightpanda adapter | PASS (adapter), PARTIAL (session mode) | `evidence/C/01-lightpanda-integration.txt`, `evidence/G/01-stability-100-cycles.txt` |
| D — CDP compatibility and integration | PARTIAL | `evidence/C/01`, `evidence/D/02-proxy-auth-behavior.txt` |
| E — Security gates | FAIL on S4 (blocking); S1/S3 PASS; S2/S5/S6 partial; S7 BLOCKED | `evidence/E/02-lightpanda-egress.txt`, `evidence/D/02` |
| F — Functional parity + i18n | PARTIAL | `evidence/C/01` (AX Arabic, screenshot, navigation) |
| G — Performance and platform | PARTIAL | `evidence/G/02-lightpanda-bench.txt`, `03-lightpanda-coldstart-percentiles.txt` |
| H — Decision, docs, CI | PASS (decision recorded, default NOT flipped) | this file, `lightpanda-report.md` |

## Gate table

| Gate | Result | Reason |
|---|---|---|
| G1 Contract: public API + MCP goldens unchanged | **PASS** | `browse.go`, `mcp/` and all their tests are byte-identical; only `internal/*` changed |
| G2 Security: S1–S7 PASS, S8 documented | **FAIL** | S4 fails: the engine cannot consume the authenticated proxy without putting the credential in argv |
| G3 Capabilities: every Required row PASS | **FAIL** | `DOM.getAttributes` (-32601), `Browser.close` (-32601), `Network.webSocketCreated` events missing, `Page.navigate` does not report proxy failures |
| G4 Stability: ≥100 cycles, no leaks | **PASS** | `evidence/G/01-stability-100-cycles.txt`: N=100, `processes=0 listeners=0 tempdirs=0` |
| G5 Platform: every declared platform has evidence | **PARTIAL** | linux/amd64 only here; arm64, Termux, proot-distro were not available |
| G6 Rollback: Chromium path passes the full suite | **PASS** | `go test ./...` and `-race` green; Chromium is still the default |

## Blockers for production use of Lightpanda

1. **S4 — proxy authentication (blocking).** `internal/proxy` requires HTTP
   Basic `Proxy-Authorization`. Lightpanda's only credential channel is the
   proxy URL or `--http-proxy` inline userinfo, i.e. the process command line
   (`/proc/<pid>/cmdline`), which S4 forbids. Verified: without a credential the
   origin is never reached (`evidence/D/02`), so Lightpanda fails closed but is
   unusable through the guarded proxy.
2. **OS-level egress confinement cannot be exercised here.** `unshare -n` is
   denied in this sandbox (gVisor), so the netns Unix-socket proxy bridge and
   the S2/S3 suite that depends on it are BLOCKED. The existing Chromium egress
   checks are unchanged and still fail closed.
3. **CDP surface gaps** listed above; each needs an explicit mapping before a
   session can rely on it (see `cdp-inventory.md`).

## Next step

Design a credential-free channel for the engine→proxy hop (the sanctioned
option in the brief: a per-session loopback listener whose authorization is a
short-lived secret delivered outside argv, or a netns-internal tokenless
listener where the namespace itself is the boundary), then re-run S1–S7 on a
host where `unshare -n` works. Until then the default stays Chromium.

## How to resume

1. Read this file and `decisions.md`.
2. `export PATH="$HOME/tools/go/bin:$PATH"` (Go 1.27.4 is installed under
   `$HOME/tools/go`; it is not part of the repository).
3. Re-fetch the pinned Lightpanda release into a gitignored cache and verify
   its SHA-256 (recorded in `lightpanda-report.md`).
4. Continue from the gate table.
