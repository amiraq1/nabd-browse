# Nabd Browse

A guarded headless-browser tool for AI agents, written in Go with no third-party
dependencies. It drives `chrome-headless-shell` (default) or Lightpanda over the
Chrome DevTools Protocol and exposes the browser as a CLI (`nbrowse`), an MCP
stdio server, and a Go API.

Page content is returned as sanitized JSON accessibility snapshots marked
`untrusted_data: true`. Actions use explicit numeric refs tied to a
`snapshot_id`. State-changing actions need out-of-band human approval, and
all browser traffic passes through an SSRF-guarding proxy.

Design notes: [docs/design.md](docs/design.md). Security policy:
[SECURITY.md](SECURITY.md).

## Build

```sh
go build -o nbrowse ./cmd/nbrowse
```

Requires Go 1.27 or newer.

## Engines

| Variable | Purpose |
|---|---|
| `NABD_CHROME` | Path to `chrome-headless-shell` or another Chromium-family binary. |
| `NABD_LIGHTPANDA` | Path to the Lightpanda binary. |
| `NABD_BROWSER_ENGINE` | Engine selection. |
| `NABD_CONFIG` | Path to an optional JSON config file. |

See [docs/lightpanda-operations.md](docs/lightpanda-operations.md) for Lightpanda.
Check host readiness with `nbrowse doctor`.

## CLI

```sh
nbrowse start --mode interactive-approval --profile ephemeral   # Linux/Unix only
nbrowse goto     --session "$SID" https://example.com
nbrowse snapshot --session "$SID" --format json
nbrowse click    --session "$SID" --snapshot snap_0001 6
nbrowse close    --session "$SID"
nbrowse audit verify
```

Other subcommands: `extract`, `fill`, `fill-form`, `select`, `press`, `scroll`,
`screenshot`, `approve`, `reject`, `resolve-unknown`, `skill`, `mcp`. Pass secrets
to `fill` through `--stdin`, `--fd` or `--secret-ref`, never on the command line.
The full agent-facing guide is in
[skills/nabd-browse/SKILL.md](skills/nabd-browse/SKILL.md) (also printed by
`nbrowse skill`).

## MCP

`nbrowse mcp` serves MCP over stdio with 12 tools: `browser_start`,
`browser_close`, `browser_goto`, `browser_snapshot`, `browser_extract`,
`browser_click`, `browser_fill`, `browser_fill_form`, `browser_select`,
`browser_press`, `browser_scroll`, `browser_screenshot`. There is no approve,
eval, or HTTP transport tool.

### Persistent profile directory

`browser_start`'s `user_data_dir` is accepted only with `profile: persistent`, and only
when it lies inside the profile base directory (symlinks are resolved first, and the
directory is created through `os.Root`). Relative values are taken relative to that base.
The base is `$NBROWSE_PROFILE_BASE`, else `$XDG_STATE_HOME/nbrowse/profiles`, else
`~/.local/state/nbrowse/profiles`. Anything else is rejected with `PROFILE_DIR_NOT_ALLOWED`.
The CLI `nbrowse start --user-data-dir` is run by the human operator and is not restricted.
## Modes

`interactive-approval` (default for MCP), `read-only`, and `custom`. Custom
policies can only tighten decisions.

## Development

```sh
make check   # gofmt check, vet, build, short tests
make race    # needs CGO
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Licensed under the [MIT License](LICENSE).
