# Live surface vs. fix-packet: the filter that decides the card

Measured 2026-11-20 on the hourly scout card. The task body prefers `has_live_surface: true` with a
stated payout and warns that 15 source-only runs produced 25 falsified hypotheses and zero
confirmations. That preference collides with the research contract's **fix-packet requirement**
(`fix.patch` + `fix-test/` + `fix.json` for any confirmed candidate), and the fix-packet requirement
the pipeline actually enforces:

**A proprietary target can never satisfy the fix packet.** A finding on a closed-source SaaS
(deribit, sorare, udemy, clear, braze, notion, krisp, scopely …) can be confirmed but not patched, so
the card ends with a PoC and no fix — which the contract calls "not ready for review". When two
candidates are otherwise equal, the one whose vuln lives in an Apache/MIT source tree wins even if it
ranks lower and its live surface is thin. State this trade-off explicitly in the handoff so the
ranking deviation is auditable.

Corollaries from the same run:

- `max_payout: 0` plus a normal policy (no "no monetary rewards" sentence) usually means *amounts
  unstated*, not *unpaid*. Check every entry of `?format=json` -> `policy_versions?format=json` for a
  `$` before concluding anything: 8x8's 45 policy versions contain **zero** dollar figures while the
  program shows `offers_bounties: true` and 1362 resolved reports, and its only award language is the
  carve-out "Vulnerabilities disclosed under Responsible Disclosure assets will not be eligible for
  bounties." That is enough to card, quoted as-is, with the missing ceiling stated rather than filled
  with an invented number.
- A `?format=json` fetch that returns `{"handle": null, "name": "Oscar", …}` or an empty policy is a
  stub, not a program: **gocardless** answered exactly that (state/bounties/resolved all null) while
  sitting in `eligible`. Re-fetch before screening; record the stub as the skip reason.
- Account-gated is the norm at the top of the list, not an accident: superhuman ("create a free
  account"), notion, wealthsimple, bybit, reddit, udemy (`line 28 "Please create a new account or team
  plan for your testing"`), grindr, pingidentity all fail the autonomy screen on the policy's own
  words. Names-no-exact-host is the second killer: trendyol, scopely, moonpay, palantir_public,
  anthropic, deeplink-style programs whose only prose hosts are `www.hackerone.com`, app stores or
  `disclose.io` are scope-table-only, so no `in_scope_assets` can be quoted and the researcher stays
  source-only by rule.

## A CONTINUATION block can be a *finished* test matrix, and the `+`-ref wall is beatable

Measured 2026-11-20T18. The `T01`–`T22` block arrived with headings such as `T01: whitelisted key applied
(config.subject)` and a `why it is still open:` line that read `applied — positive control`, `dropped; Bourne throws
Object contains forbidden prototype property`, `blocked`, `not overridable in prod`. That is not a lead list: it is
the truth table from the previous day's card (`t_ce730cc9`, done, zero findings). Recognition rule: when every
item's status line is a verdict and the numbers skip (T01, T09, T10–T12, T21, T22 with no T02–T08), `kanban_show`
the previous scout task, read its `research_card` id, and match the symbols against that card's ledger comment.
Then settle the block in `lead_settlement.md` with the ledger quoted, and continue from the card's own
**residual leads** section — not from the block. Depth lives in `residual_leads` in the card metadata, which is
the one place an unfinished thread is recorded honestly.

**`%2B` in a git ref is reachable.** `jitsi-meet` declares `lib-jitsi-meet` as a tarball on tag `v2255.0.0+fb7890da`;
`raw.githubusercontent.com/jitsi/lib-jitsi-meet/v2255.0.0%2Bfb7890da/<path>` returns 200 from the scout sandbox
(bogus ref → 404, 14-byte body, so the control is cheap). Earlier notes that this ref was unreadable were a
URL-encoding problem, not a proxy policy. Same trick works for `api.github.com/.../git/trees/<ref>:<path>`.
`?per_page=` and `?recursive=1` are allowed on `api.github.com`; `?recursive=1` on jitsi-meet's tree is the cheap
substitute for code search (fetch the tree JSON, then grep blobs with a `scope_client` loop — 232 blobs under
`modules/` cost ~4 minutes at 0.2 req/s).

## 8x8/Jitsi residual lead: `watchRTCConfigParams.*` is URL-settable (carded `t_5f5f40fb`)

`t_ce730cc9` closed the config-whitelist matrix and left one lead open: `watchRTCConfigParams.*` is whitelisted but
the main bundle showed no `testrtc` consumer. The chain is real in source — `jitsi-meet`
`configWhitelist.ts:21,131,258-268` (also `analytics.watchRTCEnabled` and `disableThirdPartyRequests`) →
`JitsiMeetJS.ts:372-390` → `statistics.ts:129` (`WatchRTC.init(options)`) → `watchRTC/functions.ts:9-13,31-35`
(gates read the same URL-settable fields) → `WatchRTC.ts:43-47` (`watchRTC.init({ rtcApiKey })`, no validation) →
`@testrtc/watchrtc-sdk@1.38.2`. So the remaining question is purely **is it shipped**, and that is a GET-only
question (enumerate the room page's scripts/chunks, grep for `testrtc`/`rtcApiKey`/`watchRTCConfigParams`, plus
`config.js`). If a future run sees a ledger saying the chunks carry no consumer, treat this lead as retired — do not
re-card it a third time under a different title.

Scout cannot reach `meet.jit.si` (egress is directory hosts only), so the shipped-build question is always the
researcher's to answer; hand it over as an explicit kill/confirm procedure with a 404 control, not as a conclusion.

## 8x8 / Jitsi is the program that survives both screens (carded 2026-11-20, card t_1c9b8bd0)

- `?format=json` 200: `submission_state: open`, `offers_bounties: true`, 1362 resolved, policy
  13,158 B / 227 lines / sha256 `95b9c99c4311103d8c973901b6580440022d61bb67d9fb85475079f630ed739a`.
- Testing authorization is unusually explicit — lines 47-50 name the PoC environments:
  *"Vulnerability submissions must include practical exploitation demonstrations on one of the
  following environments ▶︎ The public Jitsi Meet instance ([meet.jit.si](https://meet.jit.si/)) ▶︎ 8x8
  Video Meetings platform ([8x8.vc](https://8x8.vc/)) ▶︎ A self-hosted Jitsi deployment"*.
  `meet.jit.si` needs no account to reach; `8x8.vc` is public-surface only (line 103: testing accounts
  are not provided).
- Code-level reports are **downgraded, not rejected** (lines 54-57: "Code-only vulnerabilities without
  proof of exploitation in production environments will typically be assessed at a lower severity
  level"), which is the rare stance that makes an offline source run worth carding.
- Source: `* Source Code: https://github.com/jitsi` (line 40). `jitsi-meet` is **not** in the
  out-of-scope repo list (lines 60-99; `jitsi/jitsi`, `jitsi/Smack`, `testrtc`, `security-advisories`,
  `cla-enforcer`, `excalidraw*`, `jitsi-meet-file-sharing-service` are).
- Tag scheme is `<branch>/jitsi-meet_<build>`: newest at the time was
  `stable/jitsi-meet_11509` (release name `2.0.11509`, published 2026-11-16). `tags?per_page=12`
  returns the two junk tags `vtesting1.2.3` / `v0.0.1` first — skip them, pick the highest
  `stable/jitsi-meet_NNNNN`.
- Conduct rules to copy into the card: no automated/high-volume testing (line 163), no DoS (164), and
  every request must carry `X-HackerOne: [H1 username]` in the User-Agent (lines 209-211).

## Measured 2026-11-21: `php` exists, the DB/extensions do not — matomo dies on the toolchain, not the policy

The image now has `php 8.4.28` + `composer`, so the old "matomo is PHP and php is absent" skip is **stale**.
The real wall is narrower and worth measuring in one command instead of a researcher run:
`php -m` returns `Core date filter hash json libxml openssl pcntl pcre random Reflection session sodium SPL
standard zlib` — **no `mbstring`, no `mysqli`/`pdo_mysql`, no `curl`** — and there is no `mysql`/`mariadb`/
`mysqld`/`sqlite3` binary. Matomo cannot install without a DB driver and mbstring, so a policy that invites a
local instance (`If you want to test out Matomo you can easily set up your own instance` + `Findings must be
validated in a real, running Matomo instance`) is still unworkable. Generalise: before carding any self-hosted
PHP/Rails/Node app for local reproduction, check the interpreter's extension list and the DB binary, not just
that the interpreter exists.

Same run: `wellsfargo-bbp` (rank 23, Safe Harbor present) defines scope by **registrant class** — "Domains where
Wells Fargo & Company is listed as the Registrant Organization … are in scope" — with `Eligibility for payment is
contingent on Wells Fargo's ownership of the hosting infrastructure`. WHOIS is unreachable from the scout sandbox,
so that is a scope ambiguity to skip, not an origin to infer from a help-page link. `flutteruki` (rank 14, 578
resolved) has **zero** authorization sentences in 5,894 chars plus `You must use your own account (or a dedicated
test account)`. Both are recordable in one line each; neither needs a card.

The P1–P10 nitro dev-watch block arrived on the 16:xx run although the 09:xx and 10:xx runs had both
carried Elastic. So "recycled" does not mean "consecutive": attribute by symbol (here
`invalidateVirtual` / `scan-dirs watcher` / `nitro.hooks.build:reload` matched
`nitrojs/nitro@v3.0.261103-rc` `src/build/rspack/dev.ts` line for line), then settle it.

Dev-server watch/invalidation leads settle fast on vercel policy, with the code in hand:
line 80 excludes issues needing "privileged access to the affected team, project, or environment"
(writing into the project's `routes/`/`plugins/` is exactly that), line 71 demands end-to-end attacker
impact, and line 73 restricts OSS reports to stable releases while the whole
`src/build/{rspack,rsbuild,rolldown,rollup,vite}` dev layer exists only on `v3.0.*-rc`/`-beta` tags.
Record the file:line table in `lead_settlement.md`, close the block, and pick a fresh program — do not
card a stale-module bug for a researcher who cannot get impact past the policy.
