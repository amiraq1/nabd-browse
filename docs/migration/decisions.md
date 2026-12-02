# Migration Decisions Log

## DEC-001 (Phase A): Evidence Runner & Environment Handling
- **Decision:** `scripts/evidence.sh` logs command, cwd, UTC timestamp, `GO_VERSION`, `UNAME`, git SHA + dirty flag, stdout/stderr (`set -o pipefail`), and `EXIT_CODE`. On WSL DrvFs/9p (`/mnt/c`), git status checks pass `-c core.autocrlf=true -c core.filemode=false` so Windows CRLF checkouts are not falsely flagged dirty by Linux `git`.
- **Rationale:** Ensures accurate clean/dirty reporting across Windows + WSL2 workflows without touching working tree line endings.

## DEC-002 (Phase A): Pinned Lightpanda Binary & Provenance
- **Decision:** Pin `lightpanda-x86_64-linux` release **`1.0.6`** (published 2026-11-27) in gitignored `.nabd-browse/cache/lightpanda/1.0.6/lightpanda-x86_64-linux`.
- **Provenance:** Downloaded from `https://github.com/lightpanda-io/browser/releases/download/1.0.6/lightpanda-x86_64-linux`; verified `sha256: a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467` against the GitHub Release asset digest (`04-lightpanda-help.txt`).
- **License Policy:** Lightpanda is AGPL-3.0. `nabd-browse` invokes it strictly as an external, unmodified subprocess (`serve` mode only); no linking, vendoring, or repo-committed binary.

## DEC-003 (Phase A): Chromium Baseline Binary Calibration
- **Observation:** `/usr/bin/google-chrome` (`Google Chrome 158.0.8127.88`) failed desktop baseline checks (`03`, `05`: 1024 MiB `MEMORY_LIMIT`, `MetaRefreshToPrivateBlocked`, and idle Google network calls). By contrast, CI-pinned `chrome-headless-shell` `131.0.6778.85` (`sha256: 64887dbeca3bc2230fa0ec57d20b0a4f2eb9ce039a432a3814270588a3ebc562`) passed 10/10 `TestLiveE2E` subtests (`06`) and all 12 MCP tools live (`16`).
- **Decision:** Record both honestly; use `chrome-headless-shell` `131.0.6778.85` (matching `.github/workflows/ci.yml`) as the clean baseline comparator, and track `TestChromeProberUnderUnshareMatchesRealIsolation` (desktop Chrome UID 0 check under raw `unshare -Urn`) without altering existing assertions.

## DEC-004 (Phase A): MCP Golden Normalization Scope
- **Decision:** Added `mcp/golden_test.go` + `mcp/testdata/{tools_list,contract_shapes}.golden.json` from unchanged Phase A code. Normalized non-deterministic `approval_id` and both `details.expires_at` / `details.summary.expires_at` timestamps with `<APPROVAL_ID>` / `<EXPIRES_AT>` placeholders; kept schema and wire keys verbatim.

## DEC-005 (Phase A): Socket Observation Without `strace`/`nft`/`iptables`
- **Reality:** WSL2 `Ubuntu 24.04.5 LTS` lacks `strace`, `nft`, and `iptables`, while `unshare -Urn`, `ss`, and `/proc/net/tcp{,6}` are available (`01-env-audit.txt`).
- **Decision:** Phase E S1 process-level socket telemetry will use `/proc/<pid>/net/tcp{,6}` + `ss` inside unprivileged `netns` (no fallback to weak assertions).
