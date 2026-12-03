# Functional Parity & Arabic / i18n Matrix (Phase F)

**Updated:** Phase F (2026-12-03)  
**Comparators:** Chromium (`chrome-headless-shell 131.0.6778.85`) vs Lightpanda (`1.0.6`, `sha256:a9bff4c0b8498433cd16d8165a5e5b47181e5690d4c8e1f011d601f1f2e8a467`)  
**Primary Evidence:** `docs/migration/evidence/phase-f/01-parity-and-arabic.txt` (`EXIT_CODE=0`, `-race`, `0` skips)

## 1. Public Go API (`nabdbrowse`) & Runtime Semantics Parity

| Operation / Scenario | Chromium Result | Lightpanda Result | Classification | Empirical Notes |
|---|---|---|---|---|
| `OpenWithControl` (ephemeral, `netns`) | PASS (13.75s suite) | PASS (4.58s suite) | Parity (`fixed` in C–E) | Identical public API (`0`-line `go doc -all .` diff vs Phase A). |
| `Goto` + delayed `setTimeout` + async `fetch` | PASS | PASS | Parity | `NavWaiter` + `waitDOMQuiet` cleanly settle updated `<h1>` and injected button. |
| SPA `history.pushState` URL & DOM update | PASS | PASS | Parity | Post-click `Snapshot().URL` ends in `/delayed-spa/step2` with injected step-2 control. |
| `Snapshot()` & `Snapshot(InteractiveOnly)` | PASS | PASS | Parity | Interactive-only strips headings/text, increments `FilteredCount`, keeps usable `Ref` handles. |
| `Extract(text)` & `Extract(markdown)` | PASS | PASS | Parity | Identical structured JSON items and Markdown output (`UntrustedData: true`). |
| `Fill` & `FillForm` (incl. `PartialFailure`) | PASS | PASS | Parity | Disabled field returns `NOT_INTERACTABLE` alongside `PartialFailure: true` and 2-item per-field `Results`. |
| `Select` (`combobox`) | PASS | PASS | Parity | Selects Arabic option `"الرياض"` and triggers `onchange` DOM state (`city:riyadh`). |
| `PressKey` (`"Enter"`) | PASS | PASS | Parity | Fires `onkeydown` (`event.key === "Enter"`) on buttons and Arabic text inputs. |
| `Scroll` (`Page` and `listbox` element `Ref`) | PASS | PASS | Parity (accepted baseline nuance) | Both engines succeed on `snap.Page()` and Tier-4 element refs (`role="listbox"`). Passive non-Tier-4 `<div>` elements are not DOM-described at snapshot time (`snapshot.go:245`), so `resolveAndVerifyLive` fails identically on both engines with `STALE_REF` (unchanged baseline behavior). |
| `Screenshot` | PASS (`21,211`B, `800x600`) | PARTIAL (`24,748`B, `1920x1080`) | Accepted difference (`PARTIAL`) | Valid PNG (`\x89PNG\r\n\x1a\n` + IHDR) returned with `UntrustedData: true` and sensitive-page approval gate; minimal default styling chrome vs Chromium viewport. |
| Iframes (`<iframe src="/iframe-child">`) | `nodes=3`, `hasIframeNode=true`, `hasChildBtn=false` | `nodes=3`, `hasIframeNode=true`, `hasChildBtn=false` | Parity | Both engines preserve the `Iframe` placeholder node cleanly while main-frame AX snapshots omit cross-frame child trees identically. |
| Out-of-band `HumanControl` (`Approve` / replay `APPROVAL_STALE`) | PASS | PASS | Parity | Sensitive click issues `APPROVAL_REQUIRED`, single-use `Approve` succeeds, replay fails with `APPROVAL_STALE`. |
| `UNKNOWN_OUTCOME` lock & recovery | PASS | PASS | Parity | Sync-XHR `onmousedown` deadline exceeding click `ctx` locks mutations (`UNKNOWN_OUTCOME`), permits read-only `Snapshot`, and unlocks cleanly via `HumanControl.ResolveUnknownOutcome`. |

## 2. MCP Stdio Contract Parity (12 Tools vs Phase A Goldens)

All 12 MCP tools (`initialize`, `tools/list`, `browser_start`, `browser_goto`, `browser_snapshot` full & `interactive_only`, `browser_extract` `text` & `markdown`, `browser_fill` `value` & `secret_ref`, `browser_fill_form`, `browser_select`, `browser_press`, `browser_scroll` page & ref, `browser_click` normal & approval & `APPROVAL_STALE`, `browser_screenshot` with sensitive-page approval, `browser_close`) ran live over stdio pipes (`TestParityMCPContractsBothEngines`):
- **Chromium:** PASS (`11.39s`) — exact key-set match on every output & error envelope vs `mcp/testdata/{tools_list,contract_shapes}.golden.json`.
- **Lightpanda:** PASS (`3.55s`) — exact key-set match on every output & error envelope vs `mcp/testdata/{tools_list,contract_shapes}.golden.json`.

## 3. Deep Arabic / RTL & i18n Matrix

Verified identically on both engines (`TestParityArabicAndI18nMatrix` — Chromium `16.32s`, Lightpanda `2.60s`):

| Case | Chromium | Lightpanda | Verified Invariant |
|---|---|---|---|
| `dir="rtl"` + `lang="ar"` title & content | PASS | PASS | Valid UTF-8 across `Goto.Title`, `Snapshot`, `Extract(markdown)`. |
| Tashkeel diacritics (`مَرْحَبًا بِكُمْ فِى النِّظَامِ`) | PASS | PASS | Harakat (`U+064B..U+0652`) preserved verbatim in Snapshot and Markdown. |
| Mixed bidi (`ORD-9042`, `1,250.75 USD`) | PASS | PASS | Mixed Arabic/Latin/LTR numbers preserved cleanly without reordering corruption. |
| Arabic-Indic numerals (`١٢٣٤٥٦٧٨٩٠`) | PASS | PASS | Preserved intact without ASCII coercion. |
| ZWNJ (`U+200C`) & ZWJ (`U+200D`) | PASS | PASS | `می‌خواهم` and `والوصل‍النصي` preserved verbatim in node names and Markdown. |
| Bidi override stripping (`U+202A..U+202E`, `U+2066..U+2069`, `U+061C`) | PASS | PASS | All override/isolate runes stripped from Snapshot & Extract; `NameSanitized=true` set. |
| ZWNJ-obfuscated sensitive keyword (`تأك‌يد الدفع`) | PASS | PASS | Classifier normalizes `unicode.Cf` before matching and enforces `APPROVAL_REQUIRED`. |
| ZWJ emoji family (`👨‍👩‍👧‍👦`), `🚀`, combining (`café`) | PASS | PASS | Multi-codepoint ZWJ clusters and NFD/NFC marks preserved as valid UTF-8. |
| `NameMaxRunes` (`256`) on multi-byte Arabic+emoji | PASS | PASS | `NameTruncated=true`, exact `RuneCountInString == 256`, `utf8.ValidString == true`. |
| `Fill` / `Input.insertText` Arabic read-back & `Enter` | PASS | PASS | `textbox.Value` and reflected DOM `<p>` equal `"الشَّرِكَةُ العَرَبِيَّةُ — ٤٢ شارع النيل 🚀"`; `Enter` handler fires cleanly. |
| Legacy `Content-Type: text/html; charset=windows-1256` | PASS (`"مرحبا بكم في مصر"`) | PASS (`"مرحبا بكم في مصر"`) | Both engines natively decode CP1256 HTTP bodies into valid UTF-8 Arabic text. |
| Multi-byte UTF-8 `SnapshotMaxBytes=3200` truncation | PASS (`22` nodes, `220` omitted, `3079`B) | PASS (`22` nodes, `220` omitted, `3061`B) | Bounded `<= 3200`B, `StatusCode="SNAPSHOT_TRUNCATED"`, zero split UTF-8 sequences. |
