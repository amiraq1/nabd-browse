# Licensing and distribution facts (WP7)

Facts only. This document draws no legal conclusions; open questions are listed
for review by a lawyer.

## 1. The license, as reported

- Lightpanda is distributed under the **GNU Affero General Public License,
  version 3.0 (AGPL-3.0)**.
- Source of the claim: the `LICENSE` file at the pinned release tag —
  <https://raw.githubusercontent.com/lightpanda-io/browser/1.0.6/LICENSE>
  (first lines: "GNU AFFERO GENERAL PUBLIC LICENSE / Version 3, 19 November
  2007"), and the repository metadata (`spdx_id: AGPL-3.0`).

## 2. How Nabd talks to Lightpanda

- Nabd **spawns the Lightpanda executable as a separate process** and speaks
  CDP to it over a loopback WebSocket or a filesystem Unix socket
  (`internal/cdp/lightpanda.go`, `lightpanda_unix.go`).
- No Lightpanda source code is vendored, copied, linked, modified, or compiled
  into Nabd. Lightpanda is not a Go dependency (`go.mod` is unchanged).
- The binary is resolved at runtime from `$NABD_LIGHTPANDA` or `PATH`; the
  repository contains no binary and `.gitignore`/docs keep the pinned download
  outside the tree (`$HOME/.cache/nabd-lightpanda/lightpanda`).

## 3. Whether Nabd bundles or distributes the binary today

- **No.** The repository ships source only. CI fetches the pinned release at
  test time into a cache, which is not part of any artifact Nabd publishes.
- Nabd's own builds (`go build ./...`) contain no Lightpanda code. The engine is
  an optional external program selected by `NABD_BROWSER_ENGINE=lightpanda`.

## 4. What distribution would trigger (facts about AGPL-3.0 as published)

- AGPL-3.0 §4–§6 apply to conveying the covered work: recipients must receive
  the license text and the corresponding source, and modified versions must be
  marked and licensed as a whole.
- AGPL-3.0 §13 adds a network-interaction obligation: users interacting with a
  modified version over a network must be offered its corresponding source.
- Distributing an **unmodified** upstream binary together with its license text
  and a pointer to the upstream source is the ordinary case covered by §4–§6;
  the obligations attach to whoever conveys it.
- The AGPL's "aggregate" clause (§5) is the provision usually discussed when one
  program merely runs another as a separate process; it is a legal question (see
  §6 below), not something this document decides.

## 5. Recommended practice (engineering, not legal advice)

1. Do not vendor, link or embed Lightpanda; keep the separate-process, CDP-only
   integration that exists today.
2. Pin the release and record the checksum. The binary used in this work is
   byte-identical to the official `lightpanda-x86_64-linux` asset of 1.0.6:
   `a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`
   (`evidence/PLATFORM/01-01-artifact-provenance.txt`). The aarch64 asset of the
   same tag is `26e0042a52f493d8cc1b04faef42aea9b46bef9ccfcc86170098bd330c19a890`.
3. Have the **user** install it (`NABD_LIGHTPANDA=/path/to/lightpanda`), so the
   user obtains the binary from upstream and receives upstream's license.
4. If a distribution ever ships the binary, include the AGPL text, a NOTICE
   naming the version and upstream URL, and the corresponding source offer;
   document any local patches (Nabd makes none).
5. Never modify the binary. If a patch is ever required, treat the result as a
   modified work and review §5 and §13 obligations first.

## 6. Open questions for legal review

- Does Nabd's separate-process, CDP-only control of Lightpanda constitute a
  single "combined work" under AGPL-3.0 §5, or an aggregate of independent
  programs?
- If Nabd is offered as a hosted service that starts Lightpanda on the user's
  behalf, does §13 attach to Nabd itself, to the deployment operator, or to
  neither?
- What notice is sufficient for a container image that installs Lightpanda from
  upstream at build time versus one that copies a binary?
- Do the answers differ for the Termux/Android distribution channel?

No conclusion is drawn here; the answers belong to counsel.
