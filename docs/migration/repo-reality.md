# Repository reality vs. the migration brief

The brief listed expected paths and behaviours. This file records every
deviation found in the actual checkout, so later phases are not built on
assumptions.

## Paths

| Brief expected | Actual | Note |
|---|---|---|
| `docs/design.md` | present (679 lines, Arabic) | §4.1 defines Layer 1 as a fixed `chrome-headless-shell`; §5 fixes `--remote-debugging-pipe` |
| `browse.go` | present (972 lines) | public Go API; `Options.ExecPath` / `NoSandbox` / `ExtraArgs` are Chromium-shaped |
| `internal/{cdp,agent,session,proxy,egress,safety}/` | all present | as expected |
| `cmd/nbrowse/` | present | CLI + daemon over a unix socket |
| `mcp/` | present (`server.go`, `tools.go`, 12 tools) | tool schemas are hand-built maps |
| `spike/lightpanda/` | present, separate Go module, stdlib only | usable as hints; its proxy test used an invalid flag form (see below) |
| `.github/workflows/ci.yml` | present | Chromium-only live E2E job |

## Facts that changed the plan

1. **The CDP transport is `--remote-debugging-pipe` only.** `internal/cdp.Conn`
   speaks a NUL-terminated JSON stream over two file descriptors (3/4).
   Lightpanda has no pipe mode; it serves CDP over WebSocket (`lightpanda
   serve`). The adapter therefore projects a WebSocket onto the same
   NUL-terminated byte stream, so `Conn` and every caller stay unchanged.
2. **The engine interface already exists.** `internal/session.Engine` and
   `session.Launcher` were already an abstraction seam; the Chromium launch
   code did not need to move to be selectable. `internal/engine` was added for
   selection, diagnostics and capability probing only.
3. **`cdp.FindEngine` reads `NABD_CHROME` only.** `NABD_BROWSER_ENGINE` and
   `NABD_LIGHTPANDA` are new names, chosen to match the brief.
4. **The egress prober is Chromium-specific by construction**
   (`egress.ChromeProber` launches `cdp.Launch` with `ProbeNoProxy`). It now
   launches through `internal/engine`, so the canary test exercises whichever
   engine a session would use.
5. **The proxy records policy decisions but not auth rejections.** That gap let
   a proxy-error page be reported as a successful navigation once the engine
   stopped surfacing 407 as a navigation error. Fixed at the source
   (`internal/proxy` now records `proxy_auth_required`), which the existing
   agent `goto` path already converts into `SSRF_BLOCKED`.
6. **The spike's proxy test was wrong.** `spike/lightpanda` passed
   `--http-proxy=<url>`; the pinned binary rejects `--flag=value` form and
   requires `--http-proxy <url>`. The two failures in
   `docs/spike-report.md`'s proxy section are a spike bug, not an engine
   limitation. Verified directly against the binary
   (`evidence/A/05-lightpanda-help-serve.txt` and the manual probe recorded in
   `lightpanda-report.md`).
7. **The spike's `--spawn` mode counted `PASS=11 WARN=2 FAIL=2`**; re-running it
   unchanged reproduces those numbers. The WARN/FAIL items were re-verified
   individually rather than trusted.
8. **No `go` toolchain in the image.** Go 1.27.4 was installed outside the
   workspace (`$HOME/tools/go`); nothing toolchain-shaped is committed.

## Pre-existing behaviour deliberately preserved

- No `eval` action, no `expand`, no MCP schema change, no new error codes.
- `go test ./...` was green before any edit; it is green after.
- `browse.go`, `mcp/`, `critical safety` logic and all existing tests are
  unmodified except the proxy decision record described above.
