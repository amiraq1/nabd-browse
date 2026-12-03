# Lightpanda Operations, Configuration & Rollback Guide

## 1. Supported Release & Checksum Verification
- **Pinned Binary:** Lightpanda `v1.0.6` (`lightpanda-x86_64-linux`, AGPL-3.0 unmodified external subprocess invoked exclusively in `serve` mode — never vendored or linked into Go packages)
- **Verified SHA-256 Digest:**
  `a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`
- **Cache Location (gitignored):**
  `.nabd-browse/cache/lightpanda/1.0.6/lightpanda-x86_64-linux`

Example installation & verification on `linux/amd64`:
```bash
mkdir -p .nabd-browse/cache/lightpanda/1.0.6
curl -fsSL "https://github.com/lightpanda-io/browser/releases/download/1.0.6/lightpanda-x86_64-linux" \
  -o .nabd-browse/cache/lightpanda/1.0.6/lightpanda-x86_64-linux
echo "a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467  .nabd-browse/cache/lightpanda/1.0.6/lightpanda-x86_64-linux" | sha256sum -c -
chmod +x .nabd-browse/cache/lightpanda/1.0.6/lightpanda-x86_64-linux
```

Verify readiness without opening a session:
```bash
NABD_BROWSER_ENGINE=lightpanda \
NABD_LIGHTPANDA="$PWD/.nabd-browse/cache/lightpanda/1.0.6/lightpanda-x86_64-linux" \
nbrowse doctor
```
Expected fields on a healthy host: `"engine": "lightpanda"`, `"transport": "ws-unix"`, `"egress_enforced": true`, `"production_ready": true`.

## 2. Engine Selection & Precedence
Engine selection obeys strict validated precedence:
**Explicit API option (`engine.Config`) > Environment variables > Config file > Default (`chromium`)**

| Variable / Key | Values / Format | Purpose |
|---|---|---|
| `NABD_BROWSER_ENGINE` | `chromium` \| `lightpanda` \| `auto` | Selects engine (`default`: `chromium`). Unknown values fail closed (`INVALID_ENGINE_CONFIG`). Explicit engines never silently fall back; `auto` checks default first (`chromium`) then fallback only at startup before creating session state, emitting structured diagnostics. |
| `NABD_LIGHTPANDA` | Absolute path | Path to verified Lightpanda executable (falls back to `PATH` lookup if unset). |
| `NABD_CHROME` | Absolute path | Path to pinned `chrome-headless-shell` executable. |
| `NABD_CONFIG` | Path (JSON) | Optional config file overriding XDG `nbrowse/config.json`. Keys: `{"engine": "...", "lightpanda_path": "...", "chrome_path": "..."}`. |

## 3. Security Architecture & Guarantees (Lightpanda vs Chromium)
- **Architectural Difference (S8):** Lightpanda runs as a single Zig binary without Chromium's internal `seccomp-bpf` renderer sandbox or `--user-data-dir` isolation.
- **Load-Bearing Confinement:** Every production Lightpanda session MUST pass `LightpandaCanaryProber` inside Linux `unshare -Urn --kill-child` + Stage 2 UID drop before starting:
  - CDP binds to an isolated `0600` Unix domain socket (`lp-cdp.sock`) inside a `0700` temp directory (`--cdp-max-connections 1`, metrics disabled `--disable-metrics`), bridged across the `netns` namespace cleanly with zero exposed TCP wildcard sockets (`docs/migration/decisions.md` DEC-009, DEC-012).
  - Child environment uses strict allowlist (`BuildLightpandaEnv`), stripping all case variants of `HTTP(S)_PROXY`/`ALL_PROXY`/`NO_PROXY` and forcing `LIGHTPANDA_DISABLE_TELEMETRY=true` (`DEC-010`).
  - `--http-proxy http://127.0.0.1:<port>` authenticates via CDP `Fetch.authRequired` (`AllowEmptyProxyAuthOrigin` scoped strictly to verified loopback `TrustedProxyAddr` + proxy rewrites upstream origin `407` -> `502`), keeping credentials completely out of argv/env/logs/MCP (`DEC-008`).
  - Dead-proxy `Network.responseReceived` (`status == 0`) / `Network.loadingFailed` on document requests fails closed with `*cdp.NavError` (`DEC-015`).
  - Non-`netns` environments (Windows, containers blocking user namespaces, Termux without root/`userns`) fail closed with `POLICY_DENIED / EGRESS_UNENFORCED` unless built explicitly with `-tags nbrowse_dev_bypass` + `DevBypassEgress: true` for local development.

## 4. Troubleshooting
- **`POLICY_DENIED (UNSUPPORTED_ENGINE_CAPABILITY)` on `profile=persistent`:** Expected behavior. Lightpanda 1.0.6 has no `--user-data-dir`; use ephemeral sessions on Lightpanda or select Chromium (`NABD_BROWSER_ENGINE=chromium`) when persistent storage is required.
- **`POLICY_DENIED (EGRESS_UNENFORCED)` on Ubuntu 24.04+:** Check `sysctl kernel.apparmor_restrict_unprivileged_userns`. Test `unshare -Urn --kill-child -- true`. In CI runners/hosts restricting unprivileged `userns`, configure an AppArmor profile for `nbrowse`/`unshare` or enable unprivileged `userns` per host policy.
- **No child iframe nodes in `Snapshot`:** Main-frame accessibility trees in both Chromium (`131`) and Lightpanda (`1.0.6`) preserve the `Iframe` placeholder node without cross-frame flattening (`docs/migration/parity-matrix.md`).
- **`Scroll` with element `ref` returns `STALE_REF: live element fingerprint changed`:** Both Chromium and Lightpanda only capture full DOM tag metadata at snapshot time for Tier-4 interactive elements (e.g., `listbox`, `textbox`, `button`). Scroll the whole page (`snap.Page()`) or target a Tier-4 interactive control inside the scroll region.

## 5. Rollback & Safe Switching
Because **Chromium remains `engine.DefaultKind = KindChromium`**:
1. **Zero-code runtime rollback:** `unset NABD_BROWSER_ENGINE` or set `NABD_BROWSER_ENGINE=chromium` in environment or `$NABD_CONFIG`. All public Go APIs, MCP contracts, and `ProfilePersistent` semantics remain 100% intact.
2. **Future default flip (once G3 persistent profiles & G5 arm64 platforms pass):** Changing `const DefaultKind Kind = KindChromium` to `KindLightpanda` in `internal/engine/engine.go` is a standalone 1-line commit, trivially revertible via `git revert`.
