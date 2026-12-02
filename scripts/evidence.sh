#!/usr/bin/env bash
# Evidence runner for the Lightpanda engine migration (see docs/migration/README.md).
#
#   scripts/evidence.sh <phase> <slug> -- <command...>
#
# Writes docs/migration/evidence/<phase>/<NN>-<slug>.txt containing the exact
# command, cwd, UTC timestamp, git SHA + dirty flag, go version, uname, the full
# stdout+stderr of the command and EXIT_CODE=<n>. Exits with the command's own
# status (pipefail semantics), so a caller can rely on `set -e`.
set -u -o pipefail

if [ "$#" -lt 4 ] || [ "$3" != "--" ]; then
  echo "usage: $0 <phase> <slug> -- <command...>" >&2
  exit 64
fi

phase=$1
slug=$2
shift 3

if ! [[ "$phase" =~ ^[A-Za-z0-9_-]+$ ]]; then
  echo "evidence: invalid phase '$phase'" >&2
  exit 64
fi
if ! [[ "$slug" =~ ^[A-Za-z0-9_.-]+$ ]]; then
  echo "evidence: invalid slug '$slug'" >&2
  exit 64
fi

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
outdir="$repo_root/docs/migration/evidence/$phase"
mkdir -p "$outdir"

# Next sequence number within the phase, so evidence files sort in run order.
n=1
for f in "$outdir"/*.txt; do
  [ -e "$f" ] || continue
  base=$(basename "$f")
  cur=${base%%-*}
  [[ "$cur" =~ ^[0-9]+$ ]] || continue
  cur=$((10#$cur))
  [ "$cur" -ge "$n" ] && n=$((cur + 1))
done
out="$outdir/$(printf '%02d' "$n")-$slug.txt"

sha=$(git -C "$repo_root" rev-parse --short HEAD 2>/dev/null || echo unknown)
dirty=clean
if [ -n "$(git -C "$repo_root" status --porcelain 2>/dev/null)" ]; then
  dirty=dirty
fi
goversion=$( (go version 2>/dev/null) || echo "go: not found")
uname_s=$(uname -a 2>/dev/null || echo unknown)

{
  echo "# evidence: $phase/$slug"
  echo "COMMAND: $(printf '%q ' "$@")"
  echo "CWD: $(pwd)"
  echo "UTC: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "GIT_SHA: $sha ($dirty)"
  echo "GO: $goversion"
  echo "UNAME: $uname_s"
  echo "----- begin output -----"
} >"$out"

set +e
"$@" >>"$out" 2>&1
code=$?
set -e

echo "----- end output -----" >>"$out"
echo "EXIT_CODE=$code" >>"$out"

tail -n 30 "$out"
echo "evidence: $out (EXIT_CODE=$code)"
exit "$code"
