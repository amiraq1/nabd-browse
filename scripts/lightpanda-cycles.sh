#!/usr/bin/env bash
# Stability evidence for migration gate G4: N open/close cycles of the real
# Lightpanda process with zero leftover processes, listeners or temp dirs.
#
#   scripts/lightpanda-cycles.sh [N]      (default 100)
#
# Each cycle is one LaunchLightpanda -> Browser.getVersion -> Close, driven by
# TestLightpandaRestartCycles (10 cycles per run, repeated N/10 times).
set -u -o pipefail

N=${1:-100}
per_run=10
runs=$((N / per_run))
if [ "$((runs * per_run))" -ne "$N" ]; then
  echo "N must be a multiple of $per_run" >&2
  exit 64
fi

exe=${NABD_LIGHTPANDA:-}
if [ -z "$exe" ] || [ ! -x "$exe" ]; then
  echo "NABD_LIGHTPANDA must point at the pinned lightpanda binary" >&2
  exit 64
fi
export NABD_LIGHTPANDA="$exe"
export LIGHTPANDA_DISABLE_TELEMETRY=true

# Count only processes whose command line is exactly our engine binary plus
# "serve". Matching on the bare word would also match this script's own name.
leftovers() {
  local procs ports dirs
  procs=$(pgrep -f "^${exe} serve" 2>/dev/null | wc -l)
  ports=$(ss -ltnp 2>/dev/null | grep -c "$(basename "$exe")" || true)
  dirs=$(find "${TMPDIR:-/tmp}" -maxdepth 1 -name 'nabd-lightpanda-*' 2>/dev/null | wc -l)
  echo "processes=${procs:-0} listeners=${ports:-0} tempdirs=${dirs:-0}"
}

echo "cycles=$N runs=$runs per_run=$per_run binary=$exe"
echo "before: $(leftovers)"

status=0
for i in $(seq 1 "$runs"); do
  echo "--- run $i/$runs ---"
  if ! go test ./internal/cdp/ -run '^TestLightpandaRestartCycles$' -count=1 -v; then
    status=1
    break
  fi
done

# Give the kernel a moment to release closed listeners before counting.
sleep 1
after=$(leftovers)
echo "after: $after"
case "$after" in
  "processes=0 listeners=0 tempdirs=0") echo "CLEANUP: CLEAN" ;;
  *) echo "CLEANUP: LEFTOVERS"; status=1 ;;
esac
exit "$status"
