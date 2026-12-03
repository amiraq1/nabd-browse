#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/local/go/bin:${PATH}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

export NABD_RUN_BENCHMARKS=1

if [[ -z "${NABD_LIGHTPANDA:-}" ]]; then
  CACHED_LP="${REPO_ROOT}/.nabd-browse/cache/lightpanda/1.0.6/lightpanda-x86_64-linux"
  if [[ -x "${CACHED_LP}" ]]; then
    export NABD_LIGHTPANDA="${CACHED_LP}"
  fi
fi

if [[ -z "${NABD_CHROME:-}" ]]; then
  CACHED_CFT="${REPO_ROOT}/.nabd-browse/cache/chrome-headless-shell/131.0.6778.85/chrome-headless-shell-linux64/chrome-headless-shell"
  if [[ -x "${CACHED_CFT}" ]]; then
    export NABD_CHROME="${CACHED_CFT}"
  fi
fi

echo "Benchmark configuration:"
echo "  OS:         $(uname -srm)"
echo "  Go:         $(go version)"
echo "  Chromium:   ${NABD_CHROME:-auto}"
echo "  Lightpanda: ${NABD_LIGHTPANDA:-auto}"

exec go test -v -count=1 -timeout=15m ./test -run '^TestBenchmarkLightpandaVsChromium$'
