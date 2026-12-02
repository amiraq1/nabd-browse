#!/usr/bin/env bash
set -u -o pipefail

usage() {
  echo "usage: $0 <phase> <slug> -- <command...>" >&2
  exit 2
}

if [ "$#" -lt 4 ]; then
  usage
fi

phase="$1"
slug="$2"
shift 2

if [ "$1" != "--" ]; then
  usage
fi
shift

if [ "$#" -lt 1 ]; then
  usage
fi

case "$phase" in
  *[!A-Za-z0-9_.-]*|"")
    echo "evidence.sh: invalid phase '$phase'" >&2
    exit 2
    ;;
esac

case "$slug" in
  *[!A-Za-z0-9_.-]*|"")
    echo "evidence.sh: invalid slug '$slug'" >&2
    exit 2
    ;;
esac

# Ensure standard Go install location is on PATH in non-login Linux/WSL shells.
if ! command -v go >/dev/null 2>&1 && [ -x /usr/local/go/bin/go ]; then
  export PATH="/usr/local/go/bin:$PATH"
fi

cwd="$(pwd)"
utc_time="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
uname_info="$(uname -a 2>&1 || true)"
go_ver="$(go version 2>&1 || echo "go: not found")"

git_flags=()
if fs_type="$(stat -f -c %T . 2>/dev/null)" && [ "$fs_type" = "9p" -o "$fs_type" = "v9fs" ]; then
  git_flags=(-c core.autocrlf=true -c core.filemode=false)
elif grep -qi microsoft /proc/version 2>/dev/null && [[ "$cwd" == /mnt/* ]]; then
  git_flags=(-c core.autocrlf=true -c core.filemode=false)
fi

git_sha="$(git "${git_flags[@]}" rev-parse HEAD 2>/dev/null || echo "unknown")"
git_dirty="unknown"
if git "${git_flags[@]}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if [ -n "$(git "${git_flags[@]}" status --porcelain 2>/dev/null)" ]; then
    git_dirty="dirty"
  else
    git_dirty="clean"
  fi
fi

out_dir="docs/migration/evidence/$phase"
mkdir -p "$out_dir"

max_n=0
shopt -s nullglob
for f in "$out_dir"/[0-9]*-*.txt; do
  base="$(basename "$f")"
  num="${base%%-*}"
  if [[ "$num" =~ ^[0-9]+$ ]]; then
    val=$((10#$num))
    if [ "$val" -gt "$max_n" ]; then
      max_n="$val"
    fi
  fi
done
shopt -u nullglob

next_n=$((max_n + 1))
printf -v nn "%02d" "$next_n"
out_file="$out_dir/${nn}-${slug}.txt"

cmd_escaped=""
for arg in "$@"; do
  printf -v q "%q" "$arg"
  cmd_escaped="${cmd_escaped}${cmd_escaped:+ }$q"
done

{
  printf 'COMMAND: %s\n' "$cmd_escaped"
  printf 'CWD: %s\n' "$cwd"
  printf 'UTC_TIME: %s\n' "$utc_time"
  printf 'GIT_SHA: %s (%s)\n' "$git_sha" "$git_dirty"
  printf 'GO_VERSION: %s\n' "$go_ver"
  printf 'UNAME: %s\n' "$uname_info"
  printf '=== OUTPUT ===\n'
} > "$out_file"

"$@" 2>&1 | tee -a "$out_file"
rc="${PIPESTATUS[0]}"

printf '\n=== END ===\nEXIT_CODE=%d\n' "$rc" | tee -a "$out_file" >/dev/null
printf 'EVIDENCE_FILE=%s\nEXIT_CODE=%d\n' "$out_file" "$rc"
exit "$rc"
