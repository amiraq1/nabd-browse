# Troubleshooting — engine error codes

Typed engine failures are `*cdp.EngineError`. They never contain credentials:
only binary paths, architecture names and bounded engine stderr.

| Code | Meaning | Action |
|---|---|---|
| `ENGINE_NOT_FOUND` | binary missing, is a directory, or not in PATH | set `NABD_LIGHTPANDA=/abs/path/to/lightpanda` |
| `ENGINE_NOT_EXECUTABLE` | no execute permission or unreadable | `chmod 0755` the binary |
| `ENGINE_WRONG_BINARY` | not an ELF file (e.g. the HTML error page of a failed download) | re-download the release asset |
| `ENGINE_WRONG_ARCH` | ELF machine does not match the host CPU | download `x86_64-linux` or `aarch64-linux` to match |
| `ENGINE_INTERPRETER_MISSING` | dynamic ELF interpreter absent | install glibc (Debian/Ubuntu); Termux/proot is UNKNOWN |
| `ENGINE_INVALID_PROXY_ADDR` | proxy address not a loopback `host:port` | pass the session proxy's `127.0.0.1:PORT` |
| `ENGINE_FORBIDDEN_FLAG` | `ExtraArgs` tried to override a security flag | remove it; these flags are owned by the launcher |
| `ENGINE_START_FAILED` | `exec` failed | check the binary runs by hand with telemetry disabled |
| `ENGINE_ENDPOINT_TIMEOUT` | no `address=127.0.0.1:PORT` line within the start timeout | the flag spelling may have changed; compare with `lightpanda serve --help` |
| `ENGINE_START_TIMEOUT` | listener came up but no CDP round-trip | check stderr in the error message; raise the start timeout |

Other engine-selection errors:

| Error | Meaning |
|---|---|
| `engine.ErrUnknownEngine` | `NABD_BROWSER_ENGINE` value is not `chromium`, `lightpanda` or `auto` |
| `engine.ErrEngineUnavailable` | an explicitly requested engine is missing; there is no fallback |
| `*engine.UnsupportedError` | the selected engine returned CDP `-32601` for a required method |

Runtime differences that are not errors but change behaviour:

- **Proxy authentication (Lightpanda).** Two modes exist. Without a network
  namespace the engine answers the proxy challenge over CDP for **plain HTTP
  only**; HTTPS/CONNECT raises no challenge and fails closed. With a namespace
  (the default when `unshare -Urn` works) there is no credential at all and both
  schemes work through the in-namespace bridge. See `decisions.md` D-4/D-10.
- **Namespace bridge never connects.** In this sandbox the old wrapper closed
  fds 3/4 unconditionally and crashed (`netpoll failed`), leaving the engine
  unsupervised. Passthrough now requires `NABD_NETNS_CDP_PIPE_FDS=1`
  (`decisions.md` D-13). If a session looks isolated but no request reaches the
  proxy, check that the engine's `--http-proxy` port matches the bridge port.
- **`--unix-socket` cannot be combined** with `--host`, `--port` or
  `--advertise-host` (fatal `invalid argument`). The adapter uses it alone in
  namespace mode.
- **Empty navigation title.** `Page.getNavigationHistory` returns `title: ""`
  on Lightpanda 1.0.6, so snapshot titles are empty.
- **Silent navigation failures.** `Page.navigate` reports success when the
  underlying fetch fails; never trust it alone — the proxy decision record is
  the authoritative signal.
- **Shutdown.** `Browser.close` is not implemented; the adapter sends SIGTERM to
  the process group and SIGKILL after 2 s.
