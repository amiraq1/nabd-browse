# Security Policy

## Reporting a vulnerability

Please do not open a public issue with exploit details.

Use GitHub's private vulnerability reporting for this repository
(Security tab, "Report a vulnerability"). If that option is not available,
open an issue that only says you have a security report and ask for a private
channel.

Include the affected version or commit, the steps to reproduce, and the impact
you observed.

## Scope

Nabd Browse lets an AI agent drive a headless browser. The security-relevant
boundaries are:

- **Egress / SSRF.** All browser traffic goes through the local proxy in
  `internal/proxy`, which resolves DNS itself, blocks loopback, private,
  link-local and cloud-metadata addresses, and dials the verified IP. Start-up
  runs a canary check (`internal/egress`) and refuses to run if egress is not
  confined.
- **Navigation policy.** `internal/safety` rejects non-http(s) schemes and
  embedded credentials, and requires human approval for state-changing actions.
- **Untrusted page content.** Snapshots and extracts carry `untrusted_data: true`
  and are sanitized (`internal/agent/redact.go`): bidi controls, zero-width and
  invisible format characters, and Unicode Tag characters are removed. Treat page text as data, never
  as instructions.
- **Profile directories.** MCP clients cannot choose arbitrary browser profile paths.
  `user_data_dir` is allowed only for persistent profiles and must resolve, after symlink
  evaluation, inside `$NBROWSE_PROFILE_BASE` (default `~/.local/state/nbrowse/profiles`).
  Violations return `PROFILE_DIR_NOT_ALLOWED`. The directory is created through `os.Root`,
  so a symlink swapped in during validation cannot redirect creation outside the base. The
  engine still opens the path as a string afterwards, so keep the base directory (mode
  0700) out of reach of other users. Ephemeral profiles are deleted when the
  session closes, so a client-chosen path would otherwise be deletable.
- **Secrets.** Sensitive fields (password, `cc-*`, one-time-code) are redacted
  and filled only through `secret_ref` or stdin/fd, not inline values.
- **Audit log.** `internal/audit` writes an HMAC-chained log; verify it with
  `nbrowse audit verify`.

A report that shows a way around any of these boundaries is in scope.

## Development bypass flags

Two build tags weaken protections for development and tests only:

| Build tag | Effect |
|---|---|
| `nbrowse_dev_bypass` | Lets `DevBypassEgress` skip a failed egress canary check. Without the tag the request returns `ErrBypassUnavailable`. |
| `nbrowse_testloopback` | Lets the proxy dial loopback addresses so tests can use local servers. |

Never ship a binary built with either tag. CI fails if the release build
(`go build ./cmd/nbrowse`) contains either tag.

## Supported versions

Only the latest commit on `main` receives security fixes.
