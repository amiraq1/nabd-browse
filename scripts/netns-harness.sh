#!/usr/bin/env bash
# Network-isolation harness for the Lightpanda migration (WP3).
#
#   scripts/netns-harness.sh probe     report namespace/prerequisite support
#   scripts/netns-harness.sh s4        S4: proxy auth over the netns bridge (HTTP+HTTPS)
#   scripts/netns-harness.sh s1        S1/S6: direct egress from an unproxied engine in the ns
#   scripts/netns-harness.sh all       probe + s4 + s1
#
# Every run goes through scripts/evidence.sh, so the exact command, exit code,
# environment and raw output are stored under docs/migration/evidence/.
#
# Prerequisites: NABD_LIGHTPANDA must point at the pinned binary.
# The harness never contacts a real external host: canaries are local sockets
# and the origin is a synthetic hostname served by the proxy fixture.
set -u -o pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root" || exit 1

if [ -z "${NABD_LIGHTPANDA:-}" ]; then
  echo "netns-harness: NABD_LIGHTPANDA is not set" >&2
  exit 64
fi

ev() {
  local phase=$1 slug=$2
  shift 2
  if [ "${1:-}" = "--" ]; then shift; fi
  scripts/evidence.sh "$phase" "$slug" -- "$@"
}

probe() {
  echo "unshare -Urn:"; (unshare -Urn true && echo OK) 2>&1
  echo "unshare -n (root netns):"; (unshare -n true && echo OK) 2>&1
  echo "ip:"; command -v ip || echo MISSING
  echo "nft:"; command -v nft || echo MISSING
  echo "iptables:"; command -v iptables || echo MISSING
  echo "sysctls:"
  for k in kernel.unprivileged_userns_clone kernel.apparmor_restrict_unprivileged_userns user.max_user_namespaces; do
    printf '  %s = %s\n' "$k" "$(cat "/proc/sys/${k//./\/}" 2>/dev/null || echo unavailable)"
  done
  echo "kernel: $(uname -r)"
}

case "${1:-all}" in
  probe)
    ev S1 01-prereq-probe -- bash -c "$(declare -f probe); probe"
    ;;
  s4)
    ev S4 01-cdp-auth-http -- go test ./internal/cdp/ -run 'TestLightpandaProxyAuthHTTP' -count=1 -v
    ev S4 02-cdp-auth-connect-gap -- go test ./internal/cdp/ -run 'TestLightpandaProxyAuthConnect' -count=1 -v
    ev S4 03-cdp-auth-wrong-token -- go test ./internal/cdp/ -run 'TestLightpandaProxyAuthWrongToken' -count=1 -v
    ev S4 04-netns-bridge-c2 -- go test ./internal/cdp/ -run 'TestLightpandaNetnsC2' -count=1 -v
    ;;
  s1)
    ev S1 02-direct-egress-netns -- go test ./internal/cdp/ -run 'TestLightpandaNetnsDirectEgress' -count=1 -v
    ;;
  all)
    "$0" probe || true
    "$0" s4 || true
    "$0" s1 || true
    ;;
  *)
    echo "usage: $0 [probe|s4|s1|all]" >&2
    exit 64
    ;;
esac
