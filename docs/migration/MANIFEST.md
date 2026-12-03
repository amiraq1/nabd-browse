# Evidence manifest — round 3 (linux/amd64)

Every claimed PASS below has a row. A claim without a row is UNKNOWN.
Binary for every real-process row: Lightpanda **1.0.6**,
`sha256 a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`
(re-verified this round after re-downloading the official asset; `scripts/evidence.sh`
records the git SHA and dirty flag in each file).

Commit column: `A`=541a49d, `B`=7db09d2, `C`=0819d79, `D`=004d2bc, `docs`=the commit
that adds this file.

## Work-package claims

| # | Claim | Status | Evidence | Command | Commit |
|---|---|---|---|---|---|
| A1 | Guard accepts only source=Proxy + Basic + configured loopback origin; 14 challenge variants rejected, positive controls accepted | PASS | `evidence/WPA/01-01-guard-predicate-matrix.txt` | `go test ./internal/safety/ -run 'TestFetchGuardChallengePredicateMatrix\|TestFetchGuardOriginlessAllowedOnlyWhenExplicitlyOptedIn\|TestFetchGuardDeniedDestinationGetsNoCredential\|TestFetchGuardSessionAuthCap\|TestFetchGuardViolationsCarryNoCredential\|TestFetchGuardAuthRequiredTrustedProxyOnly\|TestFetchGuardAuthRetryBounded' -count=1 -v` (real binary not involved: fake CDP) | A |
| A2 | Proxy strips an origin's `Proxy-Authenticate`; its own 407 keeps it | PASS | `evidence/WPA/02-02-hostile-407-relay.txt` | `go test ./internal/proxy/ -run 'TestProxyStripsOriginProxyAuthenticate\|TestProxyOwnChallengeCarriesHeader' -count=1 -v` | A |
| A3 | Pinned engine challenges with a requestId that was never paused | PASS (measurement) | `evidence/WPA/03-03-challenge-not-bindable.txt` | `go test ./internal/cdp/ -run TestLightpandaChallengeIsNotBindableToAPausedRequest -count=1 -v` (real binary) | A |
| A4 | C1 on this engine fails closed: 0 origin hits, credential never on the wire, argv/environ clean | PASS (negative) | `evidence/WPA/04-04-c1-fail-closed.txt` | `go test ./internal/cdp/ -run TestLightpandaProxyAuthHTTP -count=1 -v` (real binary) | A |
| B1 | Typed outcome model: 3 success cells, 10 failure cells, ambiguity never success | PASS | `evidence/WPB/01-01-outcome-model.txt` | `go test ./internal/navoutcome/ -count=1 -v` | B |
| B2 | Real-engine outcome matrix under C2: 200 Arabic, 404, 500, empty, redirect, SSRF denial, 204 status limitation | PASS with 1 UNKNOWN cell | `evidence/WPB/02-02-outcome-matrix-c2-http.txt` | `go test ./internal/cdp/ -run TestLightpandaOutcomeMatrixC2 -count=1 -v` (real binary, netns) | B |
| C1 | S2: meta-refresh, JS and decimal-IPv4 redirects to loopback denied, 0 canary hits, allowed redirect control works | PASS | `evidence/WPC/01-01-s2-redirect-private.txt` | `go test ./internal/cdp/ -run TestLightpandaS2RedirectToPrivateDenied -count=1 -v` (real binary, netns) | C |
| C2 | S3: proxy killed mid-session → next navigation is ambiguous/not success, socket removed, teardown bounded | PASS (detection) | `evidence/WPC/02-02-s3-proxy-death.txt` | `go test ./internal/cdp/ -run TestLightpandaS3ProxyDeathFailsClosed -count=1 -v` (real binary, netns) | C |
| C3 | S6: 10 C2 cycles + 10 SIGKILLs, crash reported, CDP fails fast, 0 RUN_ID processes/dirs, proxies unlink sockets | PASS for N=10 | `evidence/WPC/03-03-s6-cycles-crash.txt` | `go test ./internal/cdp/ -run TestLightpandaS6CyclesAndCrashCleanup -count=1 -v -timeout 280s` (real binary, netns) | C |
| D1 | Unknown / ack-only / unverified capability is unsupported; pin requires exact version+SHA | PASS | `evidence/WPD/01-01-pinned-fail-closed.txt` | `go test ./internal/engine/ -run 'TestSupportedStrictFailsClosed\|TestPinnedForRequiresExactBuild' -count=1 -v` | D |
| D2 | Capability golden regenerated from the real binary matches the committed table | PASS | `evidence/WPD/02-02-capability-golden.txt` | `go test ./internal/cdp/ -run TestLightpandaCapabilityGolden -count=1 -v` (real binary) | D |

## Repository gates

| # | Claim | Status | Evidence | Command |
|---|---|---|---|---|
| G1 | `go build ./...` exit 0 | PASS | `evidence/W0/06-01-build.txt` | `go build ./...` |
| G2 | `go vet ./...` exit 0 | PASS | `evidence/W0/11-05-vet-final.txt` | `go vet ./...` |
| G3 | gofmt clean over the tree | PASS | `evidence/W0/12-06-gofmt-final.txt` | `gofmt -l .` (empty) |
| G4 | Zero-browser suite green (`NABD_LIGHTPANDA` unset) | PASS | `evidence/W0/13-07-test-nobrowser-final.txt` | `env -u NABD_LIGHTPANDA go test ./... -count=1` |
| G5 | Race suite green with the pinned binary | PASS | `evidence/W0/15-09-race-final.txt` | `go test -race ./... -count=1 -timeout 280s` |
| G6 | Chromium stays the default engine | PASS | `evidence/W0/14-08-default-engine.txt` | `go test ./internal/engine/ -run TestResolveAutoPrefersChromiumUntilFlip -count=1 -v` |
| G7 | Netns harness (probe + C1/C2/direct egress) exit 0 | PASS | `evidence/S4/12-04-netns-bridge-c2.txt`, `evidence/S1/08-02-direct-egress-netns.txt`, `evidence/S1/07-01-prereq-probe.txt` | `scripts/netns-harness.sh all` |

## UNKNOWN / BLOCKED (not counted as PASS)

| Claim | Status | Why |
|---|---|---|
| 404/500/204 typed `http_status` cells | UNKNOWN | Engine exposes no main-document status; the matrix asserts `has_http_status=false` rather than guessing (`evidence/WPB/02`) |
| DNS / TLS / timeout / reset / refused / proxy-auth-rejected cells on the real engine | UNKNOWN | Need a fault-injecting upstream and an allowed destination; not implemented this round. The classifications are unit-tested (B1) |
| S2 WebSocket, fetch/XHR/EventSource/sendBeacon/img/form/ping egress matrix | UNKNOWN | `Network.webSocketCreated` is never emitted on this engine; only meta/JS/decimal redirects were exercised (C1) |
| S2 DNS-rebinding with a controllable resolver | UNKNOWN | No controllable resolver fixture in this environment |
| S3 variants (kill during slow response, during CONNECT tunnel, bridge kill, socket unlink, proxy restart) | UNKNOWN | Only proxy death between navigations was run (C2) |
| S6 100-cycle C2 state N, parent-death cases, 8 concurrent sessions, `-race` under C2 | UNKNOWN / BLOCKED | N=10 this round; parent-death cannot be asserted from inside the dying process here |
| linux/arm64 | BLOCKED | No qemu-aarch64/binfmt on this host |
| Termux | BLOCKED | `/data/data/com.termux` absent |
| Chromium behavioural baseline | BLOCKED | No Chromium binary in this sandbox; suite-only |
| Namespace counters (nft/conntrack/ss) for S2/S3 | BLOCKED | `iptables` absent; `nft` inside a userns unproven here |
