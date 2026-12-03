# Platform Support Matrix (Phase G)

**Updated:** Phase G (2026-12-03)  
**Truth Policy (§1.3):** Only platforms actually tested in this workspace receive `PASS`; unavailable hardware/OS environments remain explicitly `BLOCKED` or `UNKNOWN` (never extrapolated).

| Platform | Compile / Unit (`go vet` + `go test`) | Chromium Runtime | Lightpanda Runtime | Egress Confinement (`netns`) | Production Readiness & Notes |
|---|---|---|---|---|---|
| `linux/amd64` (Ubuntu 24.04.5 LTS, GLIBC 2.39, WSL2 kernel `6.18.58.1`) | **PASS** (`-race` 11/11 pkg `phase-f/02`) | **PASS** (`10/10` `TestLiveE2E` `phase-d/08`, Phase F parity `phase-f/01`) | **PASS** (100 cycles `phase-c/07`, S1–S7 `phase-e/16`, Phase F parity `phase-f/01`) | **PASS** (`unshare -Urn` + UID drop + authenticating proxy) | **Verified.** Supports both `chromium` (`131.0.6778.85`) and opt-in `lightpanda` (`1.0.6`, ephemeral mode). |
| `windows/amd64` (`go1.27.3 windows/amd64`) | **PASS** (`GOOS=windows go vet` + 12/12 pkgs `phase-f/03-windows-unit.txt`) | **UNKNOWN** (not run with Windows Chrome binary) | **BLOCKED** (no official Lightpanda Windows native binary; relies on Linux `netns`) | Fail-closed (`EGRESS_UNENFORCED` on non-Linux unless `-tags nbrowse_dev_bypass`) | Unit compilation & cross-platform tests verified; production Lightpanda target is Linux-only. |
| `linux/arm64` (Debian 12+ / Ubuntu 22.04+ arm64) | **BLOCKED** | **BLOCKED** | **BLOCKED** | **BLOCKED** | No `arm64` Linux host or QEMU `userns` testbed available in this workspace. Cross-compile / arm64 Lightpanda binary unverified here. |
| `Android Termux` (bionic) & `proot-distro` | **BLOCKED** (`termux_bin=no`, `proot=no` in `phase-a/01-env-audit.txt`) | **BLOCKED** | **BLOCKED** | Unenforced without root/`userns` (`EGRESS_UNENFORCED`) | Production fail-closed without kernel `unshare -Urn`. Even if Lightpanda executes under glibc `proot-distro`, unprivileged environments cannot enforce `netns` isolation without `-tags nbrowse_dev_bypass` + `DevBypassEgress=true` (local dev only). |
| Linux containers with `CLONE_NEWUSER` / `unshare` disabled | Unit **PASS** (`-short`) | Fail-closed (`EGRESS_UNENFORCED`) | Fail-closed (`EGRESS_UNENFORCED`) | **BLOCKED** (by container security policy) | Matches CI Ubuntu runner constraints cleanly via `egress.NetnsSupported()` probes; production execution requires permitting `unshare -Urn` (AppArmor/seccomp profile) or running on host VM. |

## Rollback & Safe Fallback Behavior Across Platforms
- Default engine remains **Chromium** (`engine.DefaultKind = KindChromium`) across all platforms.
- Explicit `NABD_BROWSER_ENGINE=lightpanda` never falls back silently to Chromium; on unsupported OSes or missing binary, it returns a typed error (`UNAVAILABLE` / `EGRESS_UNENFORCED`).
- On `linux/amd64`, disabling Lightpanda requires zero code changes (`unset NABD_BROWSER_ENGINE` or `NABD_BROWSER_ENGINE=chromium`), and reverting all changes cleanly is isolated behind `engine.DefaultKind` and adapter boundaries (`docs/migration/decisions.md`).
