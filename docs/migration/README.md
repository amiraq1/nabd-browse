# Lightpanda engine migration — evidence pack

This directory holds the evidence, decisions and status of the work that adds
Lightpanda as an explicitly selectable browser engine next to Chromium.

## Reading order

| File | Purpose |
|---|---|
| [STATUS.md](STATUS.md) | Current phase, gate table, blockers, next step |
| [repo-reality.md](repo-reality.md) | What the repository actually contains vs. what the brief expected |
| [decisions.md](decisions.md) | Every assumption and trade-off, with the alternative rejected |
| [cdp-inventory.md](cdp-inventory.md) | CDP methods/events the production code really uses |
| [capability-matrix.md](capability-matrix.md) | Capability × engine, each row with an evidence path |
| [capability-matrix.json](capability-matrix.json) | Machine-readable form of the same matrix |
| [troubleshooting.md](troubleshooting.md) | Engine error codes and what to do |
| [lightpanda-report.md](lightpanda-report.md) | Final report and verdict |
| [bench/](bench/) | Raw benchmark output and the reproduction command |
| `evidence/<PHASE>/<NN>-<slug>.txt` | Raw command output for every claim |

## The evidence runner

Every verification in this migration goes through `scripts/evidence.sh`:

```bash
scripts/evidence.sh <phase> <slug> -- <command...>
```

It writes `docs/migration/evidence/<phase>/<NN>-<slug>.txt` containing the exact
command, working directory, UTC time, git SHA plus dirty flag, `go version`,
`uname -a`, the full combined stdout+stderr of the command and `EXIT_CODE=<n>`,
and it exits with the command's own status (pipefail semantics).

Rules this pack follows:

- Nothing is called PASS unless a command was run here with exit 0 **and** an
  assertion that would fail if the behaviour were broken.
- A skipped test is never PASS. A check that could not run here is BLOCKED with
  the exact reason (see `STATUS.md`).
- Failed intermediate runs are kept, not deleted: `D/01` and `E/01` are earlier
  versions of tests that were themselves wrong and were fixed.
- No existing test, assertion, canary or CI check was weakened to obtain green.

## Reproducing

```bash
export PATH="$HOME/tools/go/bin:$PATH"
go build ./... && go vet ./... && go test ./...

# engine-dependent evidence (needs the pinned binary, never committed)
export NABD_LIGHTPANDA=/path/to/lightpanda
export LIGHTPANDA_DISABLE_TELEMETRY=true
go test ./internal/cdp/ -run 'TestLightpanda' -count=1 -v
scripts/lightpanda-cycles.sh 100
```
