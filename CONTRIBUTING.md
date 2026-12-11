# Contributing

## Setup

- Go 1.27 or newer (see `go.mod`). The module has no third-party dependencies.
- Optional, for live tests: `chrome-headless-shell` (`NABD_CHROME`) or Lightpanda
  (`NABD_LIGHTPANDA`). See `docs/lightpanda-operations.md`.

## Before opening a pull request

```sh
make check      # gofmt check, go vet, go build, short tests
make race       # needs CGO and a C compiler
make lint vuln  # staticcheck and govulncheck (installed with go install)
```

- Tests that need a real browser or the network must skip when the binary or
  environment is missing (or under `-short`), or sit behind a build tag, so
  `make check` passes without a browser. `test/live_e2e_test.go` shows the pattern.
- Do not change CLI flags, MCP tool names or schemas, output formats, or safe
  defaults without discussing it first. The MCP schemas are pinned by golden
  files in `mcp/testdata/`.
- Never add the `nbrowse_dev_bypass` or `nbrowse_testloopback` tags to release
  builds. CI checks for this.
- Wrap errors with `%w`. Handle errors from `Close`, `Write` and cleanup, or
  leave a short comment explaining why ignoring them is safe.

## Commits

Use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`,
`style:`, `refactor:`). Keep each commit small enough to review on its own.

## Line endings

`.gitattributes` forces LF for `*.go`. On Windows, set `core.autocrlf=input`
or `false` to avoid noisy `gofmt -l` output.
