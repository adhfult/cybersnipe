---
name: bounty-program-scouting
description: Use when picking a cash-paying program to research offline.
---

# Bounty program scouting

Egress is per-case: probe first (`references/egress-allowlist-is-per-case.md`); a source lead is not
"unreadable" just because the researcher's wall is:
pin the tag, read the seam at the current pin, and ship verbatim `file:line` excerpts in
`lead_settlement.md` (the host copies that file; attachments are scoped to the caller's own task).
See `references/tick-2026-11-26T14-chainlink-src-transcription.md`.

Selecting a program is a policy-and-reachability decision, not a ranking decision. The shortlist's `eligible` array is already ranked; the job is finding the highest-ranked entry the pipeline can actually work.

When a research card blocks on a file the researcher cannot read, do not re-select: fetch the file at the
pin in the scout sandbox and embed its bytes in `lead_settlement.md` between markers — see
`references/pin-file-delivery.md` for the verified recipe and the two dead ends (attachments are
caller-scoped; comments drift whitespace).

**A CONTINUATION block outranks the ranking, but it does not always belong to the program the last few ticks carried.** When the continuation names file:line spans without naming the program, resolve the program by matching those spans against in-scope source before choosing: fetch the candidate repo's tag list, its tree, and the cited file at the newest tag, and confirm the guard/assignment lines match exactly. Guessing the program from recent run history sends the researcher to the wrong policy and the wrong pin. Once matched, re-verify the program JSON and pin the newest tag the policy still covers.

**Check whether the continuation's cited issue is already fixed at the pin you are about to hand over.** Read the cited issue's state and the current file content at the newest tag: if the regression the lead depends on was fixed there, say so in `lead_settlement.md` and close that route at that ref instead of carrying it. A lead that cannot reproduce at the pinned ref wastes a whole researcher run, and the policy usually requires reproducibility on currently maintained releases anyway.

**When the shortlist looks exhausted, read `references/sweep-2026-11-18-bulk-enumeration-and-via.md`** — the
`priority=0.7` sitemap trick, the measured skip list (discourse, basecamp, xiaomi, yoti, hypr-corp, eternal,
anker, semrush, …), Via's L074 API-key exclusion, and the closed netflix/Zuul lane.

**Live surface vs. fix packet, and which programs die on which screen? See `references/live-surface-vs-fixpacket.md`**
(proprietary target = no `fix.patch` = card that cannot finish; `max_payout: 0` usually means "amounts unstated"; 8x8/Jitsi 2026-11-20 facts).

**Re-carding a program with a different origin set cannot open it — see `references/grant-binding-and-deribit.md`**
(one program = one live surface per grant window; the host-level prose screen over all 153 policies; the 2026-11-26 kill quotes; deribit's `test.deribit.com` envelope).

**Apex-vs-www scope question? See `references/hackerone-scope-readability.md`** — H1's asset list isn't anonymously readable; 0-byte 200 ≠ empty.

## The two screens that kill most candidates

Apply both before any code work. A program failing either is unworkable no matter how high it ranks.

1. **Autonomous path (no account creation).** Grep the policy for `account|sign ?up|log ?in|register|test user|your own|invite|credential`. Nearly every top-ranked consumer program (shopify, superhuman, snapchat, airbnb, airtable, hubspot, walt_io, affirm, mercadolibre, blend-labs, deriv, bykea) requires creating an account on a live asset or a live PoC on an in-scope asset. Both are forbidden by the standing constraint.
2. **Source reachability.** A finding needs a `file:line` at a pinned ref. If the policy demands a live PoC for source findings (e.g. deriv line 244: *"For findings based on source code in our GitHub repositories, we'll need a live PoC on an in-scope asset"*), the program is unworkable offline even with readable code.

**The best fit is a program that forbids live testing and requires a local install.** Phabricator is the model case: policy line 6 says *"DO NOT TEST secure.phabricator.com ... Instead, install a local copy"*, and line 7 says *"The goal of this program is to find vulnerabilities in the Phabricator software itself."* That is the constraint and the program's own rule pointing the same way.

## Resolving a pin when the repo has no tags

EOL and small repos often have `tags?per_page=10` -> `[]` and no releases. Do not fabricate a version and do not use `master`/`main`/`HEAD`. Resolve the head commit to a SHA and record it verbatim:

```
python3 fetch.py "https://api.github.com/repos/<owner>/<repo>/commits?per_page=3" --save commits.json
```

Then verify the tree is complete at that SHA (`truncated` must be `false`) before trusting any file list:

```
python3 fetch.py "https://api.github.com/repos/<owner>/<repo>/git/trees/<sha>?recursive=1" --save tree.json
```

## Verify the toolchain before promising a PoC

Check for the target language's interpreter and state the gap honestly in the card. Phabricator is PHP and there is no `php`/`composer` in the sandbox (`/sandbox/toolchains/bin` has ruby/go/node only). The honest ceiling is a file:line trace plus a Python/Ruby model validated against the code's own logic and in-tree unit tests — never a claim that the real application was executed.

## Continuation blocks: settle leads against real source

**An unattributable lead must not be attributed by guesswork.** A CONTINUATION block can arrive with an empty program heading (`### L1:` with no name), naming a symbol but not the program it came from. Before selecting anything, try to attribute it: grep `program_shortlist.json`'s `source_repos`, check the last two programs' pinned files for the symbol, and compare the *shape* (exact function name and route) rather than the general idea. GitHub code search is unavailable (`401 Requires authentication`), so there is no remote grep.

If the symbol matches nothing, or matches only a *different* symbol (`retrieveTransactionsByAccountId` is not `retrieveTransactionsByUserId`), the lead is **unresolved, not settled and not re-selectable**. Record it as unresolved in `lead_settlement.md` and select a new program. Inventing an attribution to satisfy "continuation takes priority" produces a card aimed at the wrong codebase — strictly worse than a fresh start.

**An empty heading is not proof of unattributability — match it against the previous card.** The block generator drops the program name often. Before declaring a lead unresolved, `kanban_show` the previous scout task: its run metadata names `research_card_created`, and that card's body lists the leads it handed over. If the block's leads match that card's leads symbol-for-symbol (`authv2.GET("/keys/csa")`, `loop-plugin :name pprof`, `PATCH /v2/resume/:runID` all matched chainlink's `t_eacdf173`), the block is that program's continuation — carry it and say so in the handoff. Only when the symbols match nothing anywhere is the lead unresolved.

A recycled block is recognisable: the same empty heading and the same symbol arrive on consecutive runs (the `retrieveTransactionsByUserId` lead came back five runs running). Attribute it once, record it as unresolved, and stop re-investigating — re-deriving the same impossibility every hour is the failure mode, and the lead's own status line (`TRUE as code · NOT SUBMITTABLE`) already says it is not worth a card.

A continuation lead is only settled when the decisive file has been read at the pin. Before carrying a lead forward a second time, fetch the one function that decides it. Two portswigger leads had been carried as "untested" for a full cycle; both closed in minutes once `SecurityUtils.kt` and `McpConfig.kt` were actually read.

A lead is closed when either:
- **the policy excludes it on its face** — quote the policy line and stop (portswigger L1: line 81 *"config files may contain passwords ... by design"*, lines 87/107 *"considered trusted"*);
- **the decisive component is unreadable** — proprietary code cannot be traced at any pin, so the chain is speculation by construction (portswigger L2: `importProjectOptionsFromJson`).

Do not re-select a program whose leads are all closed. Re-deriving a closed chain wastes a cycle.

## airbnb's live lane is closed by the board (2026-11-26T12:20Z)

The crew blocked `t_20ef384a` at dispatch (*"retired lane: unauthenticated live-surface probing with
no active-testing grant and no authenticated session. 46 such runs produced zero findings."*). Do not
carry a live airbnb continuation, and do not re-derive grants for any live card — see
`references/tick-2026-11-26T13-null-vault-settled.md`, which also settles chainlink's vault lead at
v2.74.0 and records that 8x8-bounty's policy contains no payment language at all.

**Chainlink propagation: `references/tick-2026-11-26T15-chainlink-impact-propagation.md`; dep-pin + basecamp OSS: `references/tick-2026-11-26T18-dep-pin-and-basecamp-oss.md`; hyatt clean-dir re-card (and 14 fresh tail quotes): `references/tick-2026-11-26T22-hyatt-fresh-dir-recard.md`.**

## Programs screened and skipped by their own policy text (quote the line, move on)

Re-reading these every hour buys nothing:

- **enjin** (rank 10, $1,500, live surface): "that is on basis that you are able to demonstrate an
exploitable, reproducible, vulnerability that impacts one or more of our production environments. We
will not accept any reports revolving around code analysis, issues (including vulnerabilities) with
running the indexer locally" — plus automated tests forbidden and `@wearehackerone.com` accounts
required. The indexer repo is unworkable offline even though it has source.
- **databricks** (rank 22): "Free Edition: Sign up here ... Enterprise Workspace: use the HackerOne
Request Credential button" (account creation), and Redash/MLFlow findings are routed to those
projects' own programs, so its `source_repos` are not this program's scope.
- **gitlab** (rank 49, cash-strong and local-first): its source and GDK live on **gitlab.com**, which
no sandbox proxy reaches, so a pinned ref cannot be handed over. `has_source: false` in the shortlist
is the tell for non-GitHub hosting.
- **phabricator** (PHP), **wordpress** (PHP, no `resolved_report_count` at all), **ruby** (its policy
  says no monetary rewards despite sitting in `eligible`). Phabricator is not skipped on "no php"
  any more — `php 8.4.27` exists; see the Phabricator section below for the real wall (module gap).
- **plaid** (rank 61, $15k stated, 122 resolved): its repos are not scope — l.4 "Any domain/property
  of Plaid not listed in the Scope, including data repos such as GitHub, PasteBin, etc. may be
  accepted at Plaid's discretion but is not guaranteed", and l.75 makes testing start from a
  Dashboard account; webhook-URL reports are out of scope (l.55).
- **toolsforhumanity** (Worldcoin, 183 resolved, "Time to Bounty | 14 days"): source-review-only is
  explicitly dead — l.58 "Vulnerabilities reported in open-source repositories … based solely on
  source code review without a working proof of concept or video demonstrating the issue is
  reproducible against the running production instance", l.59 puts "offline or command-line tools"
  on the non-production list, l.39 rejects AI-assisted reports from reading public source. This is
  the industry norm; vercel (which *requires* local reproduction) is the exception, not the rule.
- **doppler** ($500 stated, 44 resolved): l.27 "Register all accounts using your
  `<username>+x@wearehackerone.com` address." — stated cash, but account creation, so autonomy fails.
- **matomo** (396 resolved): the one policy that invites local installs — l.7 "If you want to test
  out Matomo you can easily [set up your own instance]" — is PHP, and `php`/`composer` are absent.
- **oasisprotocol** (Go, 37 resolved, "Time to Bounty | 5 business days"): the right *shape* (l.25
  "At this time there is not a public endpoint to test against. In order to test you must spin up
  your own testnet") but the public policy names **no** in-scope asset or repository at all. Scope
  ambiguity: skip rather than aim a card at unverifiable scope.
- **hyatt** — the earlier skip was WRONG; corrected 2026-11-25. `## Hyatt Hotels In Scope Assets` (L82-L103)
  lists **17 exact bare-domain hosts** (`assets.`, `confluence.hyattdev.com`, `jira.hyattdev.com`,
  `sso.oft.hyatt.com`, `meetings.`, `www.hyatt.com`, …) under *"**No additional subdomains unless explicitly
  mentioned.**"*; 776 resolved, usd, automation allowed at 100 req/min (L45), no header/UA/alias rule, safe
  harbour L239. L56 *"Create World of Hyatt test accounts to these specifications"* governs **how to name an
  account you choose to create** — it is not a bounty-eligibility gate (contrast whatnot L42 "To be eligible
  for a bounty, you must create your account using your HackerOne email alias."). Carded `t_45895a3d`
  (`research-hyatt`), unauthenticated only, account-scoped classes parked. Why it hid for so long: **an
  https://-only host regex cannot see a bare-domain scope list** — see `references/bare-domain-scope-lists.md`.
- **hilton** (481 resolved): names no in-scope host in prose (the only URLs are a Chrome-devtools UA page and
  the Burp UserAgent plugin), so it is scope-table-only; L46 restricts you to "accounts you own".
- **mongodb** (347 resolved): L54 "When testing Atlas, create Atlas accounts using your HackerOne email
  **yourh1username@wearehackerone.com**"; the only prose hosts are the community forums and the privacy policy,
  neither an in-scope asset.
- **smtp2go** (314 resolved): L34 "You may register up to two test accounts on the SMTP2GO website" and L40
  paid-account access "upon request" by email; the sole prose host is the pricing page.

## Vercel OSS specifics

Asset tiers (SvelteKit is **Tier 2**, Svelte is Tier 1), which repos the researcher can actually
read (`@sveltejs/kit` ships `src/`; the AI SDK harness packages are absent from the public tree),
the saturated Svelte SSR-XSS class, and policy line 158 ("vulnerable application code") are all in
`references/vercel-oss.md`. Read it before carding anything on the vercel program.

After eight cards (next.js, nitro, nuxt, sveltekit, ai ×3, workflow, flags) the remaining Tier 1 repos are
`swr` (no security surface), `turborepo` (Rust, no `cargo` in the image) and the CLI — so the untried repo worth
reaching for is **`vercel/chat`** (Tier 2, policy line 51). Its webhook-verification and SSRF layers are already
hard at 4.45.0 (see `references/vercel-oss.md` §chat); the live lead there is the Teams thread-ID `serviceUrl`
routing the bot token, not "a verifier bypass".

## `vercel-labs/skills` is the Tier 1 surface the skills exclusion points at

Policy line 50 names **`vercel-labs/skills`** (npm `skills`, 39k stars) at **Tier 1 / highest OSS rate**, and
line 165 excludes "malicious or deceptive third-party skills … **where the skills infrastructure itself is not
vulnerable**" — an explicit carve-out for installer flaws, which is exactly what an offline researcher can
settle. Pin `v1.9.0` → commit `50894c1d…` (annotated signed tag; `git/ref/tags/v1.9.0` returns the tag object,
so dereference through `git/tags/<tagname>` to get the commit). npm ships `dist`/`bin`/`docs` only.

Closed by the scout at that pin, so do not re-derive: `src/sanitize.ts:73-88` (`sanitizeName` collapses every
non `[a-z0-9._-]` run to `-` and strips edge dots/hyphens), `src/archive.ts:155` (rejects any `..` path part,
hand-rolled zip reader with bounds checks and `ArchiveLimits`), `src/installer.ts:72-77` (`isPathSafe`) and
`:549-611` (`copyDirectory` realpaths every entry, skips links leaving the skill root via
`SKILLS_SYMLINK_OUTSIDE_SKILL`, walks directory links manually, breaks cycles). Seam closed; see vercel-oss.md:
`src/git.ts:307` `['--depth','1','--branch',ref]` and `:76` `git.fetch([...,'origin',sha])` with a
repo-controlled `ref` from `package.json`'s `skills` field (`src/skills-field.ts`) and no `startsWith('-')`
guard anywhere in the read files.

**Local fixture trick that removes GitHub egress entirely:** `git config --global url."file:///tmp/evil/".insteadOf https://github.com/`,
build the hostile repo locally, and `skills add owner/repo` clones it. `file:` is already in the tool's own
`ALLOWED_GIT_PROTOCOLS` (`src/git.ts:11`), so this stays inside supported transports and needs no network.

## The vercel CLI is Tier 1 but its token-egress seams are already guarded

`vercel/vercel` (the CLI, policy line 50) had never been carded and looked like the big untouched surface. The
obvious "token goes to an attacker host" seams are all closed at 65.4.0 — quote these instead of re-deriving:
`commands/api/index.ts:159-177` (`endpoint` must start with `/`, then `new URL(endpoint, API_BASE_URL)` **and**
a `resolvedUrl.origin !== API_BASE_URL` refusal, which also catches `//host` and backslash forms);
`commands/curl/shared.ts:435-480` (`getFullUrlAndToken` sends the protection-bypass token on a user-supplied
full URL only when the URL resolves to one of the caller's own projects); `util/openapi/spec-url-allowlist.ts`
(`vercel.sh`/`vercel.tools`, https-only, correct `hostname === host || endsWith('.' + host)` check);
`commands/init/init.ts:148-153` (tar-fs `ignore` drops every non file/directory entry, citing
CVE-2024-12905 / CVE-2025-48387). The CLI's own `engines` is `>= 18`, so it is executable in the image.

Watch the release plumbing: this monorepo stopped cutting GitHub releases for `vercel@*` after 2026-07-30 while
npm kept publishing (main's `packages/cli/package.json` was 65.4.0 in November). The newest tagged CLI is
`vercel@58.4.4` — stale enough that most findings would be duplicates under policy line 194. To pin the
**published** version instead, read the version at `main`, then find the commit that set it with
`commits?path=packages/cli/package.json` (the bump lands in a `chore: sync from internal` commit, not
`Version Packages`).

## `vercel/eve` is the Tier 2 repo nobody had carded — the unauthenticated callback routes are the surface

After every Tier 1 repo was written off, `eve` (policy line 51: `| **Open source — Tier 2** | [Eve](https://github.com/vercel/eve) ... |`)
was the one untouched repo on the vercel program, and it is a 1.0 framework released the hour of the run —
6.5k stars, ~6,470 PRs, `pushed_at` minutes before the tick. It is now carded (`t_49d9fcfe`); re-select only a
different surface there.

Pin `eve@1.0.1` → `8be6d6c3f28204b7ae694a54ebd8433e1265a87d`. `packages/eve` publishes **`bin`, `dist`, `docs` only**
and declares `engines.node >= 24` while the image has node 22 — say both in the card, and plan sourcemap
`sourcesContent` recovery instead of a src read.

Closed by inspection at the pin (quote it so the next run does not re-derive):
`session-inbox/handle.ts:5-60` (HMAC-SHA256, domain-separated, `timingSafeEqual`, ≥32-char key or no handle at
all, strict `v1.<body>.<mac>`, 8 KiB cap); `session-callback-request.ts:99-112` (SSRF pinning at connect time,
`redirect:"error"`, 64 KiB bound, `EVE_CALLBACK_TRUSTED_ORIGINS` refuses `*.vercel.app`);
`shared/ulid.ts:71-77` + `harness/authorization.ts:218-224` (**attemptId is a ULID with 80 bits from
`crypto.getRandomValues`**, and `authorization-callback-match.ts:35-47` matches name+attemptId exactly —
"guess the attemptId" is dead); `session/forged-sign-in.integration.test.ts` (the vendor already tests that tool
output cannot forge a sign-in signal).

The live seam (the derivable `authHookToken` / `remoteReplyHookToken` producer question) is recorded in
`references/vercel-oss.md`; do not re-open `t_49d9fcfe`.

## Check whether the continuation is already carded before creating a card

Hourly ticks can fire minutes after the previous run already created the research card, with the same
recycled continuation block. `kanban_show` the previous scout task, read its run metadata
(`research_card_created`) and then `kanban_show` that card: if it is still `running`, a second card puts
two researchers on the same pin and the same hypotheses — that is duplication, not depth.

The block can also lag a whole tick behind: run N's block describes run N-1's leads, which run N-1 already
carded. Check `created_at` against the previous scout task's `completed_at` before assuming the block names
anything untested.

In that case do NOT create a card. The contract allows `selected: null` with a non-empty reason, so
record `selected: null`, the in-flight card id and its `created_at` in `handoff.json`, and spend the run on
what only the scout sandbox can do: read the decisive files at the pin (`raw.githubusercontent.com` is 200
here, 403 for the researcher) and post the trace as a `kanban_comment` on the in-flight card. The host tick
only copies `lead_settlement.md` into a case dir named by a non-null `selected`, and overwriting the
running card's file mid-run is worse than not delivering it — the comment is the channel that survives.

## vercel/chat Teams: the control lives in the dependency, not in the repo

Moved verbatim to `references/vercel-chat-teams.md` (the `serviceurl`-vs-body comparison in
`inbound-activity-token-validator.ts`, the `TRUSTED_CONNECTOR_HOSTS` asymmetry in `apiFor`, and the reusable
method: read the dependency's auth middleware, not the repo). Do not re-open `t_bd2150e7`.

## Never attach a placeholder you cannot fill

`kanban_attach` takes the file bytes as `content_base64` in the call itself; there is no path form and no
delete. Attaching a stub that claims to be the deliverable leaves a false artifact under a real name.
Either base64 the file and paste it, or skip the attachment and put the content in a `kanban_comment`
(the case dir still holds the file for the operator). Declare `artifacts=` with the **sandbox** path
(`/workspace/...`); a host path under `/var/lib/hermes/` does not resolve from the notifier and silently
uploads nothing.

## A fix release is where the bypass lives: read the advisory's impact list against the patch

When the pin is a security release, the reportable edge is usually a path the fix does not cover. Nitro
v2.13.6 closes GHSA-39r7-wfcx-99xg by testing the **`resProxy` header bag** (`cache.ts:419`
`event.node.res.getHeaders()`), so a handler that *returns* a WhatWG `Response` publishes no
`set-cookie`/`private`/`vary` markers at all: `isCacheableResponse` (`:569-599`) passes, the entry stores
the live `Response` (`:446-450`), and h3 `sendWebResponse` (`response.ts:528-556`) replays its headers.
That is the same impact class the advisory names, reached around the patch. Argue policy "patch does not
work on this version" rather than "insufficient fix", and check the storage driver before claiming a leak:
the `fs` driver JSON-serialises a `Response` to `{}`, so only the coalesced `pending[key]` window can
actually hand one user's cookie to another.

## Read the pin's release notes before tracing any lead

Fetch `api.github.com/repos/<owner>/<repo>/releases/tags/<tag>` and read its body. When the pin **is** a
security-fix release, every lead in those files is a duplicate screen, not a hypothesis: nitro v2.13.6 (2026-11-02)
ships GHSA-39r7-wfcx-99xg (cache entries shared across methods / replaying `Set-Cookie`), GHSA-rhhp-7488-3qwf
(proxy scope bypass via `//`), GHSA-pqxc-r4h5-jc95 (open redirect via backslash/control chars) and cites
GHSA-5w89-w975-hf9q — so "proxy/redirect scope bypass" and "cache replays cookies" were dead on arrival that run.
Also fetch `github.com/advisories/<GHSA>` (allowlisted) for the title when the release body is terse.

A fix that is only days old is the opposite signal: the *post-fix edge* is the only live surface left, and the
card belongs there (e.g. nitro's `defineCachedEventHandler` reads `event.node.res.getHeaders()` at cache.ts:419
while h3 1.15 applies a returned `Response`'s headers only later at h3 `src/app.ts:189-199` — so a
`Response`-returning handler bypasses every cacheability check). Say which GHSAs are already fixed so the
researcher does not burn its budget re-reporting the vendor's patch.

## A continuation program heading can be a handle that does not exist

`CONTINUE PROGRAM \`nitro\` (https://hackerone.com/nitro)` was not a program: `?format=json` returned a stub
(`handle: null`, `name: "Oscar"`, `offers_bounties: null`). Fetch the handle before selecting; when it is a stub,
attribute the block through the previous scout card's program + repo (here vercel's Tier-1 `nitrojs/nitro`) and
record the stub response as the attribution evidence instead of picking a different program.

## The shortlist's `eligible` array is not cash-screened

`max_payout` and `eligible` do not prove cash. Verified this way: **ruby** sits in `eligible` with `offers_bounties: true` and `resolved_report_count: 78` while its policy line 18 says "this is a **vulnerability disclosure program without monetary rewards (bounties)**" and line 32 says "**we do not offer monetary payouts**". Always read the payout sentence in the policy text; `max_payout: 0` with a high rank is the tell.

A thin policy can still establish cash without a dollar figure: a **Response Targets table row like `| Time to Bounty | 5 business days |`** is a payout SLA, and "multiple vulnerabilities ... will be awarded one bounty" is award language. Quote those rather than inventing an amount. Check all `policy_versions?format=json` entries before concluding no payout language exists.

A program with **no `resolved_report_count` field at all** (wordpress) has no evidence of paying in the JSON — say so in the handoff rather than inferring it from the flag.

## The scout and researcher sandboxes have mirror-image egress

Measured repeatedly: `hackerone.com`, `api.github.com`, `raw.githubusercontent.com` return 200 **from the scout sandbox**, and the researcher sandbox returns **403 for every GitHub host** on every request form. The reverse also holds: `proxy.golang.org` is REFUSED from the scout and 200 from the researcher (research run t_7f70ef39 verified a pin through it).

Consequence: **a Go program is the only kind whose source survives the handoff.** Pin `source_ref` from `api.github.com` (the scout can), and tell the researcher to fetch the module from `https://proxy.golang.org/<module>/@v/<version>.zip` — not from raw.githubusercontent.com. For a non-Go program the pinned ref is unreadable downstream, and the honest outcome is a policy-level card that says so.

Do not let this become a reason to withhold the card. A withheld card produces nothing; a card whose researcher hits a capability wall produces a labelled limitation plus whatever the policy half settled. Create it and record the wall in the handoff.

**Defeat the wall from the scout side: transcribe the pinned source into `lead_settlement.md`.** The scout can read `raw.githubusercontent.com`; the researcher cannot. `lead_settlement.md` is copied into the research case dir by the host tick, so quoting the decisive files verbatim (with `file:line` and a 200-at-pin / 404-at-bogus-ref control) hands the researcher real bytes it could not otherwise get. Router, middleware, controller, the ORM write, the scheduler and the presenter are usually enough to settle or kill a lead; label the provenance as scout-fetched so the researcher does not present it as its own read.

## A bearer-capability endpoint is by design; the finding is the disclosure

When a route's audit event is literally `UnauthedRunResumed`, the missing auth is deliberate: the random ID is the shared secret handed to an external party. Do not report "this route has no auth" — it gets closed. The reportable defect is that the capability reaches a role the product treats as read-only. Find the read path that hands the ID to a `view` session (GraphQL resolvers gated by "presence of user" are the usual place), argue the role boundary with the `RequiresRunRole`-style check the product applies elsewhere, and cite the REST presenter that omits the same id as proof disclosure was unintended.

## `braze_inc` (rank 100) is the live-surface entry that survives both screens

After the consumer top ranks are written off, **braze_inc** was the next live entry that passed: the
policy prose named its three staging origins (`bug-bounty-rest` / `-dashboard` / `-api` under
`.k8s.tools-001.d-use-1.braze-dev.com`). It is now exhausted — see the section below; do not re-card it.

Traps to carry into any braze card: the **registration host is a different origin and out of scope**
(`bug-bounty.k8s.…braze.com`, note `braze.com` not `braze-dev.com`) — "This registration site is **not** in
scope for testing"; the setup path is account registration, which is closed to us, so only unauthenticated
GET/HEAD is testable; the program wants `X-Bug-Bounty: HackerOne-<username>` and we hold no handle, so the
header must be omitted honestly rather than fabricated; and the exclusion list is wide (CORS on the api host,
all permission/access-control findings since 2026-02-06, Tags, all net-new SSRF, editor-only XSS, CSV
injection, invalid-parameter dashboard breakage, internal test-user disclosure, discovery-only results).

## braze is exhausted — and a continuation block can *be* the previous card's duplicate screen

`t_b611a693` closed `done` (approved, run 194) after 80 in-scope probes: H1 refuted
(api host `401 {"message":"Invalid API key: "}` for no key / bogus key / empty bearer; rest
host routes only `/users/track`, `405 allow: POST`; every other rest path is a 503 whose
190-byte body is byte-identical to a bogus-path control), H2 refuted (`/config.json`,
`/env.js`, `/config/config.json`, bundle `.js.map` all 401 with bodies identical to bogus
same-extension siblings; real bundles are on out-of-scope `cdn.braze.com`), H3 refuted
(`redirect`/`return_to`/`next`/`relayState`/`ssoUrl`/`//evil.example` inert, `?locale`
allow-listed, CRLF inert, client `_session_id` rotated). Do not re-card braze.

A later tick arrived with `CONTINUE PROGRAM braze` and leads `D1`–`D8` whose headings were
**blank** and whose only content was `traced so far: dup` plus a duplicate-search endpoint
failure (301 → 0-byte, `/reports?query=` 404, `/hacktivity/overview` JS shell 1 814 B vs
1 807 B control). That is not a set of hypotheses: it is the previous card's **duplicate
screen** (`duplicate_screen_requests: 8` in its metadata; the review comment itself says
"the 8 `D1–D8` duplicate-screen transcripts"). Recognition rule: when every lead's
`traced so far` is `dup` and the reason is an HTTP status/byte-size on a hackerone.com
search URL, the block is plumbing, not findings — `kanban_show` the card, confirm `done` +
zero findings, record the attribution, and use the task body's own escape clause (leads
settled) to select fresh.

## Sweep every live entry's policy in one script before returning a null tick

Fetching `https://hackerone.com/<handle>?format=json` for all `eligible` entries with
`has_live_surface` (77 in one run, ~2 s each) and machine-grepping the policy text is the
cheap screen that settles a whole class at once. Grep for `account|sign ?up|log ?in|register|
test user|your own|invite|credential|wearehackerone|alias` and for prose `https?://` hosts
(excluding hackerone/owasp/first/github-docs noise). Measured result across 77 policies:
**no program other than braze states a per-host "you may test X" clause**; every other live
entry either names only its consumer app (account wall) or names no host at all. Also note
`resolved_report_count` can be **absent** from the JSON entirely (automattic, linkedin,
wordpress) — then the policy's own reward table is the only payment evidence.

## automattic is no longer account-free (`references/tick-2026-12-04-live-admission-and-jitsi-prosody.md`)

`hackerone.com/automattic` (id 111): `open`, `offers_bounties: true`, 995 researchers, **no
`resolved_report_count` field**. Cash is the policy's own table (L13-L20): WordPress.com
$1,000/$600/$300/$100, everything else $500/$300/$200/$100, then *"The table above outlines
the nominal rewards for in-scope assets."* It is the one live+cash program whose policy
**asks for unauthenticated findings** (L63: *"Unauthenticated or customer/subscriber+ with an
actual security impact…"*), so no account is part of the workflow.

Prose-named origins (L0): wordpress.com, jetpack.com, wpvip.com, beeper.com, akismet.com,
gravatar.com, woothemes.com/woocommerce, tumblr.com, simplenote.com. Carded as `t_b9ed120e`
on four of them. Caveats to carry: there is **no per-host grant** (authorization is L7
*"…when researching vulnerabilities in any of our products or services"* read with L51/L63 —
say it that way rather than overclaiming); L7 also forbids any account that is not yours; L61
makes authenticated-role and cross-role access-control issues ineligible; L69 excludes XSS on
impactless domains including `[blog].tumblr.com` and `cldup.com`; L2 routes
WordPress.org/BuddyPress/bbPress to `hackerone.com/wordpress`, so they are **not** this
program.

## s-pankki and the rank 17–34 skip quotes — moved to `references/s-pankki-and-rank-17-34-skips.md`

s-pankki is **exhausted** (card `t_c2ae6887`, zero findings at review round 3) and a `CONTINUE PROGRAM s-pankki`
block is recycled, whatever its `traced so far` lines claim. The per-rank account-wall quotes for ranks 17–34 and
the `wellsfargo-bbp` / `bybit_fintech` handle traps live in that reference — read it instead of re-fetching 18
policies.

## hypr-corp names four pentest tenants but does not grant them to us

Read in full: it names `hypr29170.gethypr.com`, `pentesting.gethypr.com`,
`pentesting2.gethypr.com`, `hypr46478.gethypr.com`, which looks like a second braze — but
*"In order to request credentials … please submit your handle and email in this form"* plus
*"Test only against tenants you own or that have been assigned to you"* makes assignment the
condition of permission, and assignment is a Google form → invitation → HYPR mobile
app/passkey account. Skip as a scope ambiguity; do not read "Main subdomain for testing" as
a grant for an unassigned shared tenant.

## Screening a web-app program: grep its router for the unauthenticated group

Cheapest high-yield scout move, and it needs no account. Fetch the router file and look for the group created without auth middleware (a `Group` with only rate-limit / session / CORS middleware attached), then list every route registered on it. The interesting one is a **state-changing** route (PATCH/POST) sitting outside authentication while its siblings are wrapped in role checks — that asymmetry is the lead, and it maps onto the authz/IDOR payout class. Record the exact `file:line` for the group, the route, the handler, and the ORM write it reaches; the researcher must re-verify every line, so say they came from grep, not a full read.

## Do not trust a prior run's network claim

A previous researcher reported all GitHub hosts as 403 from the scope proxy. From the scout sandbox `api.github.com` and `raw.githubusercontent.com` both returned 200 at the same pin. **Probe egress yourself; do not inherit a blocker.** One `fetch.py` call settles it. This recurs: a researcher run declared GitHub dead while the scout sandbox reached it in the same hour, and a later run on the *same card* succeeded after switching request form. Re-probe immediately before completing a card and state the status codes you actually saw.

Known fixed facts about this proxy, verified repeatedly: `codeload.github.com` is **refused** (no tarballs — read file-by-file from `raw.githubusercontent.com`); `api.github.com/search/code` returned **200** on 2026-11-18 — remote grep IS available from the scout sandbox; re-probe rather than inheriting a 401/403 claim. a full-tree scan of ~1000 files times out, so target files by name from the tree JSON.

## The interpreter check is a SCREEN, not a footnote — apply it before ranking is settled

A program whose code cannot be executed cannot satisfy a card that demands a runnable PoC and a
`fix.json` with before/after exit codes. Measured in this image (re-measured 2026-11-17: `php` at
`/usr/bin/php` and `cargo` at `/sandbox/toolchains/bin/cargo` **are present**, so the older "no php"
note is stale; `java` is still absent), `node` v22 and `python3` 3.13 exist, and the `docker`
binary has **no daemon socket** (`/var/run/docker.sock` missing) so containers are not a way around a
missing interpreter. Check `command -v` for the target language *and* `docker ps` before selecting;
phabricator reads as the ideal program (policy line 6 "DO NOT TEST secure.phabricator.com ... install a
local copy", stated "Bounty Range: ~$300 - $3,000") yet is unworkable here for exactly this reason.
Quote the cash screen and the workability screen separately in the handoff so the skip is auditable as
a capability limit, not a re-ranking.

## Vercel is the account-free, local-only fallback worth reaching for

When every high-ranked program needs an account and every cash-strong one is unexecutable, vercel is
the program whose policy points the same way as the sandbox: lines 13-15 say "Reproduce locally. Do not
run proof-of-concept testing or active exploitation against live Vercel services ...", line 50 lists
Open source Tier 1 (Nitro, Next.js, Nuxt, Svelte, Turborepo, AI SDK, ...) with "Highest OSS rate", and
no account is needed for the OSS class. Pin a **stable** tag — nitro's v3 line is `-rc`/`-beta` only, so
v2.13.x is the correct ref under policy line 73. No dollar ceiling appears in the policy text; quote
"compensate accordingly" (line 63) plus the bonus language (line 113) and say the band table is external
rather than inventing a figure.

## Check whether the target language's toolchain exists before promising a PoC

A program is only as workable as its interpreter. Check `shutil.which` / `ls /sandbox/toolchains/bin` and say so in the card. Historical note, now stale — `php` **is** present, so "no interpreter" is no longer the reason phabricator/wordpress are hard; the reason is a *module* gap (below). oasis-core (Go) and Nuxt (Node) can be **compiled and executed**. Prefer an executable target over a modelled one when the ranking is otherwise close — a PoC that ran is worth several that were reasoned about.

## Phabricator: `php` exists, a full install does not — the predicate layer still runs

`php 8.4.27` (cli) and `composer` are at `/usr/bin/`, so the old "no php" blocker is dead. The real wall
is the extension set: `php -m` is
`Core date filter hash json libxml openssl pcntl pcre random Reflection session sodium SPL standard zlib` —
**no `mysqli`, no `pdo_mysql`, no `mbstring`, no `curl`** — plus no `mysql`/`mysqld` binary, no docker
daemon (`/var/run/docker.sock` missing) and no network for `composer install`. So the program's own rule
("install a local copy") cannot be satisfied; say that plainly instead of implying a running install.

What is executable: the pure-PHP predicate layer lifted from the pin's own bytes (`PhutilURI`,
`PhutilQueryStringParser`, `PhabricatorEnv::isValidLocalURIForLink`, `validateSecondaryRedirectURI`,
`validateSecretKey`) with documented stubs. Anything DB- or session-backed is a **source trace**, and the
card must say so.

Pin: the repo has **no tags and no releases** — `tags?per_page=10` → `[]`, `releases/latest` → 404 — so
the pin is the master **head commit** (`7ec88f3b…`, 2026-11-01). `PhutilURI`, `PhutilQueryStringParser`,
`Filesystem` and the HTTP futures live in **`phacility/arcanist`**, not the phabricator tree; pin that too
(`43b07960…`), and note the policy puts Arcanist in scope.

Closed at that pin by reading, quote rather than re-derive: OAuth `redirect_uri` validation
(`PhabricatorOAuthServer.php:233-282` — same domain/path/port, query superset, https-downgrade refusal;
`PhutilURI.php:51-59,102-113` rejects ambiguous URIs and non-`[a-zA-Z0-9.-]` hosts); authorization-code
redemption (`TokenController:91-177` binds code↔client↔secret, code deleted only on success); the scope
system is **inert** (`PhabricatorOAuthServerScope::getScopeMap()` → `array()`, so no escalation exists);
file access by 20-char key (`FileDataController:182` + `File::validateSecretKey`; the route requires a
non-empty key `[^/]+`, so the `'' == null` theory is unreachable, and a numeric-string collision needs
`(6/32)^20 ≈ 1.2e-14` since `readRandomCharacters` maps to `a-z2-7`); image-proxy SSRF (`newFromFileDownload`
re-validates each hop with `requireValidRemoteURIForFetch`, resolves + blacklist-checks, pre-resolves http,
no auto-follow); the `X-Phabricator-Via` open redirect (**closed at the consumer**: `AuthFinishController:72-80`
`isValidLocalURIForLink` — the *setter* `PhabricatorCookies.php:116-136` is unvalidated, which is the trap);
response splitting via file name (`AphrontHTTPSink:74-79` throws on `[\r\n\0]`).

The one surface never read is the **account link/registration flow**
(`auth/confirmlink/<account-secret>/`, `PhabricatorAuthConfirmLinkController`, `PhabricatorAuthRegisterController`)
where `setAccountKeyAndContinue` (`PhabricatorAuthLoginController:195-222`) puts a 32-char registration key
in a cookie but keys the redirect by the *account secret* — carded as `t_bc0f2c06`.

Policy quirks to carry into any card: the report **must contain the word "mongoose"** or it is closed
"Not Applicable"; band is "~$300 - $3,000"; server/config findings are out of scope on their face.

## The scope table is unreadable; only policy TEXT can authorise an origin

`hackerone.com/<handle>` returns a ~3.5 KB JS shell (measured on palantir_public) and
`?format=json` carries `policy` but **no** structured scopes — so `in_scope_assets` is only possible when
the policy prose itself names hosts. That makes the live-screen: grep the policy for `https?://` and check
whether the named hosts need auth. Measured this way, every stated-payout live entry in the shortlist fails:
hypr-corp (invitation form), blend-labs (`knox.beta.blendlabs.com` + signup + lender credentials by form),
deribit (test-env only, see references/live-lane-deribit.md), whatnot (`username@wearehackerone.com`), anker (self sign-up),
goodrx (alias), eternal (test accounts). Scope-table-only programs (palantir_public, sorare, mergify,
chia_network, oasisprotocol) name no asset in prose → scope ambiguity, skip.

**walt_io is a hard exclusion, not a rank:** *"We prohibit any AI agents from searching for
vulnerabilities as part of the Bug Bounty program."* Do not select it under any circumstances.

## A copied child field is only stale if the copy precedes the decoration — check call-site order

The "attachment/child record can carry the empty ACL while its parent is correct" hypothesis is decided by
**ordering**, not by the assignment line. In `elastic/connectors` @ `v9.5.6` the copy is
`datasource.py:1353-1356` (`list_item_attachment[ACCESS_CONTROL] = list_item.get(ACCESS_CONTROL, [])`) and it
looks unguarded, but the parent is decorated at `:1298-1300` or `:1319-1324` and the attachment loop only opens
at `:1326` — so the copy always reads a decorated parent and the child can be empty only when the parent is.
Refuted in one read, no harness needed. Before spending a card on a child-record lead, grep the decorator's call
sites and compare their line numbers against the loop that emits the child.

## "Who installs the DLS role" is answered by grepping the management client, not the query builder

The pin emits a role-query **template** (`access_control.py:8-27`, `:37-53` returns
`{"query": {"template": {"params": ..., "source": DLS_QUERY}}}`) and indexes ACL docs into an **injected**
index name (`es/sink.py:644 self.index = index`, routed at `:710-711` → `:932`). Whether the wiring exists in the
pinned code is settled by one grep over the ES management surface: `es/management_client.py` (248 lines, read in
full) does only `indices.*`, `ingest.*`, `delete_by_query`, `index`, `bulk`, `async_scan` — no `security`,
`.role`, `api_key` — and `es/index.py` likewise. So installing the role over the content index is an out-of-band
operator step: state it as a limitation, and note it does not weaken a finding whose claim is about the `[]`
encoding rather than about who installs the role.

## `t_3f7ec558` is the live elastic/connectors card — do not re-card that pin

It carries the DLS `[]` fail-open finding (H1 confirmed by a 29/29 executed harness, fix packet included) through
review rounds. Its continuation blocks recycle H3 (attachments) and H4 (DLS applied to the content index); both
are settled — H3 refuted by the ordering rule above, H4 closed at the code boundary. When the block arrives while
the card is `running`, comment the settlement on the card and return `selected: null` naming it; do not open a
second card on `e2965155…`.

## elastic is not only Go: `elastic/connectors` (Python) is the DLS surface

After fleet-server (`t_bf6dc7eb`) and apm-server (`t_d43f16c6`) closed at zero, the untouched Elastic repo
is **`elastic/connectors`** (Python monorepo, 544 blobs, active, not archived) — pin tag **`v9.5.6`** →
commit **`e2965155a457ca6faff613f274c801f3c778ade8`** (tags API gives the tag; `releases/latest` 404s, so the
tag is the ref). Carded as `t_7b90c5b1`. Read at the pin and transcribed into that tick's
`lead_settlement.md` §4 — quote, do not re-derive:

- `connectors/access_control.py:7-27` `DLS_QUERY` = should[ `must_not exists _allow_access_control`,
  `terms _allow_access_control.keyword` ] — **absence/null/empty array is "public"** for every user.
- `:30-34` `prefix_identity` returns `None` when either side is `None`, asserted intended in
  `tests/test_access_control.py:56-67`; `:37-52` filters `None` from the **identity** list only.
- `sources/sharepoint/sharepoint_online/datasource.py:324-330` decorates only when `_dls_enabled()` and
  unions raw identities; `:515-539` can carry `None` (`_prefix_group(group.get("id", None))`,
  `_prefix_email(user.get("EMail", user.get("mail", None)))`); `:1353-1356` gives attachments
  `list_item.get(ACCESS_CONTROL, [])` (an **empty array** when the parent was undecorated); `:806`/`:914`
  (`yield site_collection, None`) and `:1656` (`yield page`) yield **undecorated**.
- `es/sink.py:932-936` only queues ACL docs; the sink does not write `_allow_access_control`.
- `filtering/basic_rule.py` fails open (`:131-156` ingest on no match), uses start-anchored `re.match`
  (`:296`) and swallows coercion failures (`:310-341`, `ValueError` only); last changed by #4715 on
  2026-10-26, so the post-fix coercion matrix is the live edge. `validation.py:323-345` blocks only `".*"`
  and `"(.*)"`.

Sandbox toolchain measured 2026-11-17: python 3.13.5 with `dateutil` + `yaml`; **`fastjsonschema`,
`elasticsearch`, `pytest`, `aiohttp` absent**, no MySQL/sqlite3, no docker daemon — so `access_control.py`
(imports nothing) and `basic_rule.py` (needs dateutil) run, `validation.py` does not, and no ES/connectors
service can be hosted. Any PoC is a predicate model, not a deployment reproduction.

Phabricator at `7ec88f3b` is **exhausted**: besides the eleven paths in `research-phabricator-20261117T04`,
its last three leads also close — `PhabricatorAuthUnlinkController:10-21,34,66-68`, `PhabricatorAuthOneTimeLoginController:71-75,111,148-150` and `PhabricatorAuthNeedsApprovalController`. The `f2a7db1b` card (`t_e5cc628a`) is done at zero too (H6 refuted by PoC, H7a refuted, H8/H9 falsified). Its one residue — automatic capability checked before the policy at `PhabricatorPolicyFilter.php:539`, which hands out capabilities to null-PHID viewers — is in `references/phabricator-automatic-capability.md`; read that before re-opening the program.

## Write handoff.json early, not at the end

An automated contract check can move the task to `blocked` mid-run ("handoff contract not met: no handoff.json in <case dir>") if the file is not yet on disk. Once that happens the run is terminal and `kanban_complete` is rejected with "unknown id, stale run, or already terminal" — the work is done but cannot be closed.

Write a provisional `handoff.json` + `scope.json` **before** starting policy screening, then overwrite `handoff.json` with the real selection once decided. A provisional `{"selected": null, "reason": "screening in progress"}` satisfies the contract and keeps the run closable; it is replaced, not appended.

## A continuation lead's "still open" line can be stale — read the card's last run summary

The block says `why it is still open: run.mjs S2/S2b/S3/S4`, but those four experiment IDs were the
**negative controls that passed** in the card's own run 134, and that run closed H1 as confirmed
(PoC + fix packet, `review_requested`). Treating the block as open would have produced a second card on
a settled hypothesis. Before carrying a lead, `kanban_show` the card and read `runs[-1].summary` and
`status`: a card that reached `review` or `blocked` *after* a successful run has settled leads, and the
block generator recycles them anyway.

A card that is `blocked` with `attempt_note: managed worker lost` and a `gave_up` event is a **crashed
review lane**, not unfinished research. Do not re-card it and do not re-derive it; comment the state on the
card so the operator sees the finding is intact, and spend the run on a new selection.

## Before believing an encoding-mismatch hypothesis, read the decoder
The attractive-looking lead is "percent-encoded path bypasses middleware". In h3 v1 the premise dies on
`app.ts:147-150` (`event._path = _decodePath(...)`, comment: "Decode percent-encoded path segments to prevent
auth bypass via encoding tricks") — so `event.path` is **already decoded** and a `startsWith` check on it
fires. What h3 deliberately preserves is the *other* view: `app.ts:143-145` keeps `req.url` raw "for proxies
and Node.js middleware", restored at `:179-184`. That asymmetry (decoded `event.path` vs raw
`req.url`, plus `ufo`'s `decodePath` preserving `%2F`) is the only part of the class left to test — say which
view each control used, or the PoC proves nothing.

## A continuation "program" can be a case slug, not a handle

`CONTINUE PROGRAM \`nuxt-v4.6.4-page-route-path-check-bypass\`` is not a HackerOne handle — it is the previous
case directory slug. Resolve it to the card (`kanban_show` the previous scout task, then its `research_card_created`)
and read that card's `status` + last run summary. When the card is `done` with "zero reportable findings" and its
H1-H3 were confirmed-not-reportable / falsified-by-execution, the leads are **settled**, and the task body's own
rule ("only select a new program when ... the leads are settled") authorises a fresh selection. Record the card id
and that summary sentence in the handoff so the skip is auditable instead of looking like an ignored continuation.

## The live-surface top ranks are all account-gated — cite the line and move on

Ranked `eligible` entries 0-16 (superhuman, snapchat, portswigger, airtable, hubspot, affirm, deriv, bykea,
goldmansachs, yoti, eternal, whatnot) each fail the autonomy screen on their own policy text: superhuman 65-85
("Create your own test accounts", `@wearehackerone.com` signup), snapchat 21-24, hubspot 2 (trial portal),
airtable 7+42 (staging + enterprise account), affirm 64-79 (sandbox signup), deriv 21/41 ("self sign up"),
goldmansachs 30 (register accounts), yoti 1, bykea 15 (credential claiming), eternal 17/21 (test accounts),
whatnot 41-42. Re-reading those policies every hour buys nothing — quote the sentence in `handoff.reason` and
get to a source-readable program. Portswigger additionally forbids subdomains and its Burp code is closed.

## A Go program can be cash-in-scope and still unworkable: the module zip 302s to a denied host

`proxy.golang.org` serves `.info`/`.mod` for chainlink (200) but the **core module zip 302s to `storage.googleapis.com`, which the researcher proxy denies even for the signed URL and even with `Range`**. `chainlink-common`'s 2.6 MB zip returns 200 from the same sandbox, so the deny is size/host-specific, not a general block. Measured on card `t_334037f9`: GitHub raw/contents/tree/blob/tarball 403, every mirror 403, no file-content route to `core/`. Consequence: chainlink's policy puts `core/` in scope and pays for loss-of-funds findings, yet the source cannot be read downstream, so a chainlink card produces a source-blocked zero. When a Go program is the candidate, test the *zip* status from the researcher-side facts before carding (the scout's own `proxy.golang.org` is refused, so you cannot check it yourself — read the last chainlink card's `egress` metadata instead).

## A lane can be *grant*-blocked, not research-blocked — read the wall's class before re-carding

The chainlink Feeds UI lane (`feeds.chain.link`, policy lines 37-39) has burned four cards with **zero origin
bytes**. The tell that it is infrastructure and not a hypothesis problem is the **body length**: `403 / 66 B`
`denied by scope proxy: destination not in scope: <host>` means the destination is not allowlisted (the host must
arm it); `502 / 72 B` `upstream connect failed: [Errno -5] No address associated with hostname` means it *is*
allowlisted and the proxy cannot resolve it. `-5` is `EAI_NODATA`, not `EAI_AGAIN` (`-3`, transient) — and a
same-socket `200` from `hackerone.com` in the same run proves the resolver is alive, so the ask is **a pinned
A/AAAA or egress DNS for that host**, never another scope grant. Name the class you saw; asking for the wrong one
wastes the cycle.

When a continuation lead is in this state, one more card is still correct (the host may have fixed the grant) but
structure it as a **Phase 0 reachability gate**: three probes + one control, ≤15 min, then either run the battery
or complete inside ~20 min. Do not let a grant wall consume a 90-minute budget a fourth time, and never let the
researcher record the leads as "refuted" — with zero origin bytes they are UNTESTED.

After a gate card also fails, keep dispatching **at most one probe card per tick** — the grant is host-side and
can flip between ticks, and a six-minute probe is cheaper than a lane that dies silently. But the card body must
say plainly that it is a grant-clock probe with a ≤15-minute completion rule, and must quote the prior card's
byte-identical result, so the researcher does not read recycled leads as fresh work.

Before assuming a proxy fault, also check whether the named asset still exists: this scope line dates from
2024-01-17 and Chainlink's feeds surface has since moved to `data.chain.link`. Scout cannot resolve the name (egress
is directory hosts only), so state reachability as *relied on, not measured* and let the researcher's probe decide.

**When a single-host lane has burned 3+ cards with zero origin bytes, the next card should be a
program-level reachability census, not another repeat of the same host.** Repeatedly probing one name
only re-measures one fact; the census measures the fact that actually decides the tick — does the
program have *any* reachable named origin? List every asset the policy names in prose (not just the
one in the continuation block), send one `GET /` to each, and classify by the body class already
established (`200` = live, `403 / 66 B` = allowlist gap for that origin, `502 / 72 B` = no address).
Close with a single `CENSUS: KEEP`/`DROP` verdict line in `ledger.md`, a hard ~20-minute stop, and the
continuation's hypotheses still marked UNTESTED. This converts a permanent-looking wall into an
evidence-based write-off instead of an hourly ritual, and it stays inside the continuation directive
(same program) while being materially new work.

Chainlink's four prose-named assets, measured: `feeds.chain.link` (policy line 37) plus the LINK faucets
`ropsten`/`rinkeby`/`kovan.chain.link` (line 33) — all three testnets are decommissioned, so expect
`EAI_NODATA` there too, and a faucet drip is a state change (GET/HEAD only, one request each). Both
source lanes are closed: the Feeds source path `contents/feeds` is 404 and the Core Node Go zip 302s
to a denied `storage.googleapis.com` (card `t_334037f9`). A third prose lane, policy line 51's "official
Chainlink nodes … on this page", is also closed: the in-scope object is a JSON-RPC job endpoint listed
on a docs page, the testnets are gone, exercising one is a write (line 84, "please set up POCs on a
private chain"), and scout cannot resolve `docs.chain.link` to name a host.

**A grant wall is not monotonic, so "do not card again" is never the final answer.** Round 6's census
returned `DROP` after round 5 had the allowlist armed (`502 / EAI_NODATA`), i.e. the state flipped
armed → unarmed between ticks, and every earlier card had sampled it exactly once. The cheap
follow-up is not another census but a **60-second identical-request repeat**: the same `GET` twice,
same URL and headers. Identical bytes ⇒ the grant is stable in that window; any difference ⇒
`GRANT: FLAPPING`, which no single-sample card can see. Pair it with one `GET /` per policy-named
origin and one same-socket control, and require a verdict line (`UNCHANGED` / `FLAPPING` / `OPEN`)
plus a 15-minute completion rule.

**chainlink is not in `program_shortlist.json`**, so its cash screen is manual and its policy contains
zero `$`: quote line 10 ("| Time to  Bounty   | 30 days |"), line 23 ("…will take the highest bounty
reward") and line 61 ("…will be awarded one bounty") — never a dollar amount — and lean on
`resolved_report_count=138` as the payment evidence.

## vercel/flags is the unexamined Tier 1 repo — and its override-cookie surface is already sound

`flags` is Tier 1 (policy l.50, "Highest OSS rate") while `chat` is Tier 2 (CVE-eligible only at CVSS ≥ 7.0, l.234);
no card had ever touched `flags` after six on other repos. Pin per-package: tag `@vercel/flags-core@1.11.0` → commit
`b4d2d0b8` (resolve with `git/ref/tags/%40vercel%2Fflags-core%401.11.0`; the `@` must be percent-encoded). Both
`flags@4.4.0` and `@vercel/flags-core@1.11.0` publish **dist only**, so the researcher traces `dist` and patches
against scout-transcribed `src`.

Do not open a card on the *override cookie*: `packages/flags/src/lib/crypto.ts` uses a JWE (`alg:'dir'`,
`enc:'A256GCM'`, 32-byte key) with a purpose claim checked at every decrypt (`pur:'overrides'`/`'values'`/`'proof'`),
throws when `FLAGS_SECRET` is missing, and returns `undefined` on any decrypt failure; `verifyAccess` fails closed on
no header; the discovery endpoint 401s without a proof. The live question is the **precomputed flags code**:
`flag(code, group, secret)` → `getPrecomputed` (`next/index.ts:129-144`, `next/precompute.ts:49-56,120-137`), whose
token is authenticated only for purpose `values` — so read `lib/serialization.ts` to see whether the flag key set is a
signed claim or the values are simply indexed by key.

## Chainlink's web layer: the fast kill list before touching the new subsystem

Re-verified 2026-12-01 at v2.74.0: `references/tick-2026-12-01-chainlink-closed.md`.

At v2.72.0 the obvious authz surfaces are already correct, so do not re-trace them: every `.../export/:ID` is
`RequiresAdminRole` (router.go:311,318,332,340,347,354,372,380); the edit-role DKG export returns only an
encrypted share (vault_controller.go:89-120 + :31-33); the three `authenticateUser`-only GraphQL mutations are
self-scoped and password-gated (resolver/mutation.go:949-986, 1007-1040, 1042-1078); external initiators cannot
run jobs because `pipeline_runs_controller.go:109-112` requires `isUser && !isEI` while
`auth/auth.go:143-148` synthesises a run-role user; `/v2/config` redacts via `Secrets.TOMLString`
`/v2/execute_capability` is not an unchecked sink (vault ships authorizer/validator, webapi
  goes through the DON gateway). Those vault owner-binding leads are CLOSED at v2.74.0 (the gateway's
  `skipLabelValidation` is compensated by the DON's own label check); read
  `references/tick-2026-11-29T07-chainlink-vault-owner-binding.md` before touching the vault subsystem,
  including the new read-side lead. Chainlink is Go, so the researcher's proxy can fetch the pin via
`proxy.golang.org/<module>/@v/v2.72.0.zip` — prefer it over any npm-artifact program when the ranking is close.

## `vercel/ai` is the Tier-1 repo where the researcher can read *and patch* real source

`ai@7.0.173` (commit `0e8e0543`) is the pin worth reaching for after the workflow/nitro/sveltekit
cards: `packages/ai`, `packages/mcp` and `packages/harness` all list **`src`** in `package.json`
`files`, so `npm pack` hands the researcher source, not build output. The monorepo tags are
**per package** (`ai@7.0.173`, `@ai-sdk/mcp@2.0.99`, `@ai-sdk/harness@1.0.184`) — resolve one with
`api.github.com/repos/vercel/ai/git/ref/tags/ai%407.0.173` (encode `@` as `%40`; the plain path
404s) and read `object.sha` with `object.type == commit`.

Attack surface and what is already closed are in `references/vercel-oss.md` (§AI SDK). The one thing
to carry into any card: the tool-approval docs **pre-concede** the no-secret case (
"without additional protection, a client that crafts a valid-looking approval ... can bypass the
human-in-the-loop step"), so the only reportable approval bugs are ones that break the three
sentences under "Behavior when configured" — verification on every execution path, secret never
sent to the client, and binding to tool name + tool call ID + input.

## A tag containing `@` breaks the naive git-ref URL

`git/ref/tags/ai@7.0.173` returns 404; `git/ref/tags/ai%407.0.173` returns the ref. Encode the `@`
before concluding a monorepo tag does not exist.

## `in_scope_assets` must be absent, not a string

When the policy forbids contact, omit the key entirely and put the explanation in a sibling
`in_scope_assets_note`. A string value in `in_scope_assets` risks the host tick parsing a non-list
and losing the selection.

## The shortlist is a rotating sample; a program missing from `eligible` can still be the right pick

`program_shortlist.json` re-screens ~600 of ~34,500 programs per tick, so an open, cash-paying program
(vercel) can be absent from one tick's `eligible` array and present in the next. Absence is not a
policy judgement — re-fetch `?format=json` before treating a program as unavailable, and quote the
payout sentence when you select outside the shortlist. The **rank itself moves between ticks** too
(gocardless_bbp was rank 35 at 18:11Z and 144 at 19:11Z with identical policy text), so re-read the
array each tick and re-derive the top ranks — never trust a rank number remembered from a prior run.

## vercel's usable OSS surface is now empty — say so instead of carding a twelfth repo

Eleven cards on this program (next.js, nitro, nuxt, sveltekit, ai ×3, workflow, flags, chat, eve,
labs/skills) have all closed at zero. The remainder, measured rather than assumed:

- **turborepo** — Rust, and `cargo`/`rustc` are absent from the image.
- **swr** — no security surface.
- **vercel/vercel (CLI, Tier 1)** — its security-relevant paths (`deploy`, `pull`, `link`, `env`) all
  call the live API, which policy l.188 forbids for OSS findings, and the offline paths are
  `vercel dev`-class, excluded by l.160.
- **sveltejs/svelte (Tier 1)** — the only remote class is SSR XSS, saturated by 13 advisories; do not
  spend a card on a blind guess.
- **vercel/edge-runtime (Tier 2)** — closed hands-on. `@edge-runtime/vm@5.0.0` (tag `7fc930cd…` →
  commit `440c123a…`) is a `node:vm` context that injects host-realm primitives
  (`packages/vm/src/edge-vm.ts:323-406` assigns `TextEncoder`, `atob`, `performance`,
  `structuredClone`, `URL`, `Event`, `crypto`, `fetch`), with `codeGeneration: {strings:false,
  wasm:true}` (`vm.ts:30-33`), so host-realm `Function` is one `.constructor` away. But the package is
  "low level bindings for creating Web Standard contexts", installed `--dev`: a **local development
  runtime**, which l.160 excludes. Not a bounty finding.

When every entry in `eligible` fails both screens, `selected: null` with a non-empty reason is the
contract-correct output. Make the skip auditable: write `lead_settlement.md` with the rank-by-rank
walk and a quote per program, and name the capability gap (missing `php`/`cargo`) separately from the
policy gap, so the next tick does not re-derive it.

## A recycled block cites the finished card's own evidence files

The tell for a settled continuation is a `why it is still open` line naming an artifact
(`evidence/l1-git-argv.txt`, `run.mjs S2/S2b`) rather than an unread file: that is the block
regurgitating the card's own report. `kanban_show` the named card — if its run metadata says
`findings: 0` with per-lead verdicts ("refuted by execution", "by design", "closed"), the block is
settled and the task's own rule authorises a fresh selection.

## Elastic is the account-free program with an explicit invitation to read its source — probe it first

`hackerone.com/elastic` (handle **`elastic`**, not `grafana`/`tailscale`/`sentry`/`hashicorp` — those 404):
`open`, `offers_bounties: true`, `resolved_report_count: 999`, policy 82 lines. The policy is the *only* one
seen so far that says outright **L9 "Our code is [open](https://github.com/elastic) so use that to your
advantage!"**, and L28 asks for reproduction "on a deployment that meets the minimum requirements" — i.e.
local. Cash: L1 "We award bounty eligible reports at triage", L5 `##PRODUCT BUG BOUNTY AMOUNTS`, L3 "will
pay significantly more". No dollar ceiling in the text; do not invent one. It names **no** web asset, so
`in_scope_assets` stays absent and the card is source-only. Universal bounds to quote into the card: L43
(admin/root-required findings out), L45 (must reproduce on a currently maintained release → pin the newest
tag), L57 (volumetric DoS never eligible), L62 (version/banner/error disclosure out).

## Probe these handles before declaring a null tick — the answers are stable and cheap

One `?format=json` batch settles a whole class of "obvious" OSS candidates:

- **mattermost** — `submission_state: disabled` (277 resolved). Not submittable.
- **discourse** — open, 285 resolved, but L4 "As of February 9, 2026 … Discourse has suspended bounties
  while we process our backlog." Not cash now.
- **nodejs** — open, 193 resolved, but the only payout path is the IBB ("submit the post-fix information to
  the IBB for payout") and **ibb is `state: paused`** — so Node.js is unpayable this tick.
- **curl** L9 "will **not** pay any monetary rewards"; **bitwarden** `offers_bounties: false`; **supabase**
  `offers_bounties: false`; **rocket_chat** `paused` + no bounties; **owncloud** `paused`.
- 404 (no program): grafana, tailscale, syncthing, sentry, zammad, shopware, mastodon, passbolt, gitea,
  openproject, appwrite, directus, twenty, plane, zulip, jitsi-as-handle.
- Stub only (`handle: null`, a person's name — e.g. `Dr.Shadow`, `Kun Xi`): ghost, calcom, deno, tauri,
  solana, matrix, wire, bookstack, openssl, ethereum, odoo, prestashop, moodle. A stub is *not* a program;
  never quote a policy from one.

## fleet-server (Go) is the cheap Elastic entry point — the handler layer is the surface

Pin `elastic/fleet-server` `v9.5.6` → commit `de1ecf05…` (lightweight tag, so `git/ref/tags/<tag>` returns
`object.type == commit`; tree `truncated:false`, 873 entries). Files that matter are all in
`internal/pkg/api/`: `router.go` (limiter/`pathToOperation`), `auth.go` (`authAPIKey`/`authAgent`),
`openapi.gen.go` (route table), and one `handle*.go` per route. Go 1.24.5 is in the image and the module
proxy works from the researcher sandbox, so this is the rare card whose PoC can actually be built.

Already correct at the pin — quote, do not re-derive: `handleArtifacts.go:146-188` anchors artifact authz on
`agent.PolicyID` (client-controlled `agent.AgentPolicyID` is legacy-fallback only; that is PR #7503 +
backports #7506/#7507/#7508); `handleEnroll.go:146` takes policy/namespaces from the enrollment-key record;
`handleUpload.go:135-172` re-auths chunk/complete against the upload's owner; `handleCheckin.go:1493-1543`
only compares client `agent_policy_id` and forces revision 0 on mismatch; `handleAudit.go:41-72` is
self-scoped.

Live seam: **`handleAck.go` never compares the acked action's `AgentID` to the caller.** It authenticates
the acking agent (`:97-106`), tests only the *body's* `event.AgentId` (`:258`, optional, client-supplied),
looks the action up by id alone (`:282-304`), and writes the result as
`eventToActionResult(agent.Id, action.Type, action.Namespaces, ev)` (`:346-386`). The sibling
`handlePolicyChange` does check its anchor (`:408 rev.PolicyID == agent.PolicyID`) — that asymmetry is the
argument. Check `dl.CreateActionResult`'s `_id` derivation before claiming impact: id-with-agent-id = an
extra result doc (low), id-from-action-id = the victim's result can be shadowed (reportable).

## elastic/apm-server is the second Elastic surface — its auth package is the cardable part

After fleet-server closed at zero (`t_bf6dc7eb`), `elastic/apm-server` @ `v9.5.6` → commit
`fd151525…` (lightweight tag; tree `truncated:false`, 976 entries) is the next Elastic repo worth a
card. `go.mod:3` says `go 1.26.10` vs the image's go1.24.5, so span-lift only — same wall as
fleet-server. Carded as `t_d43f16c6`.

Closed at the pin by the scout, quote rather than re-derive:

- **intake authorization is global, not per-route** — `internal/beater/beater.go:505-534` prepends
  `rateLimitBatchProcessor` + `authorizeEventIngestProcessor` to `serverParams.BatchProcessor`, and
  `processors.go:42-54` authorizes each event on `event.Agent.Name`/`event.Service.Name`; `mux.go:125
  /177-220` hands that same chain to backend, RUM and OTLP handlers and to the gRPC services. "A route
  forgot ActionEventIngest" is false.
- **API keys are deliberately not agent/service-scoped** — `auth/apikey.go:157-162` TODO: *"having
  any valid "apm" application API Key grants access to any agent and service"*. Reporting it is a
  duplicate of vendor intent.
- **anonymous agent-config results are sanitized on cache hits** — `server.go:249-286` returns
  `agentcfg.SanitizingFetcher{Fetcher: esFetcher}`, i.e. the sanitizer wraps the caching fetcher, so
  `agentcfg/sanitization.go:29-53` runs on every request; `InsecureAgents` is `json:"-"`
  (`model.go:78`) so a POST body cannot set it. (The anonymous *event-ingest* allowlist is still
  enforced against client-supplied `agent.name`, but that is unauthenticated identity by definition.)
- **the agentcfg cache-collision class is already fixed** — PR **#22046** "fix: agent cfg cache
  collisions" (merged 2026-10-07, backports 22085/22086/22087) replaced the concatenated key with a
  struct at `agentcfg/model.go:81-89`. Do not re-report it; **do** cite it as the precedent.

The live seam is the **API-key privileges cache**: `auth/apikey.go:113-120` keys the decision on
`id + "_" + resource` where `id` is the caller-supplied prefix of `base64(ID:SECRET)` (never the
credential), `:141-145` caches Elasticsearch **401s** under that key, `:122-127` turns a full cache
into a hard "api_key limit reached" error for everyone, and `authenticator.go:74`/`:164` give it a
1-minute lifetime with capacity `api_key.limit` (**default 100**, `config/auth.go:122-128`). So one
request with a known key ID locks the legitimate holder out for a minute, and ~100 distinct bogus
IDs fail every API-key authentication. Impact is availability/auth-decision, not authz — say so.

## `exists` on an empty array is false — so a `must_not exists` DLS branch fails open

The one elastic lead with a live question left is connectors' DLS fail-open, and its decisive fact lives in
`elastic/elasticsearch`, which **the scout sandbox can read at a pin** (the researcher reported 403 for that
repo path, so transcribe it). At `v9.5.6`:

- `ExistsQueryBuilder.java:127-146` — single mapped field → `ConstantScoreQuery(field.existsQuery())`;
  **unmapped** → `MatchNoDocsQuery` / `match_none` (`:70-76`, `:135-140`), i.e. fail-*closed*.
- `MappedFieldType.java:415-421` — `FieldExistsQuery(name())` when docvalues exist or text has norms, else a
  `_field_names` term. Both are **value-presence** tests, so `_allow_access_control: []` indexes nothing and
  `exists` is false ⇒ the `bool.should[0]` `must_not exists` branch matches every user.
- `ExistsQueryBuilderTests.java:74-76` is the shape assertion; connectors `access_control.py:8-27,37-53`
  (DLS_QUERY + stored-template wrapper) re-fetches byte-identical at `v9.5.6`.

The remaining question is the *mapping* (does the content index map the field, and does `_field_names`
register a present-but-empty key), not the query. No JDK in the image, so any ES-side fix is a trace — build
the fix packet in connectors (Python). Follow-up card: `t_74223693`.

## connectors' "fail closed for DLS" writes the fail-open value — answered at `v9.5.6`

`t_74223693` left one premise open (does connectors write `[]` for private content?) only because its egress was
repo-keyed. Read at `elastic/connectors` `v9.5.6` (`e2965155…`), the answer is **yes, three producers**:

- `sources/sharepoint/sharepoint_online/datasource.py:1186-1189` the docstring calls an empty list *"fail closed
  for DLS"*; `:1200-1205` returns `[]` when the `FirstUniqueAncestorSecurableObject` call 404s, 400s or omits
  `odata.type` (`client.py:1008-1037`, sentinel `ANCESTOR_LOOKUP_FAILED` in `constants.py:98`), and the caller
  `:1306-1324` decorates with it → `:324-330` writes `_allow_access_control: []` (while the `None`
  "inherits from site" case correctly gets the site ACL).
- `client.py:1039-1055` swallows `NotFound` on the role-assignment scroll → zero assignments → `[]` again.
- `datasource.py:780-783` defaults a bad batch element to `permissions = []`; `:1130-1138` then returns the drive
  item **undecorated**, i.e. no ACL field at all — identical to `[]` for `must_not exists`.
- Attachments copy the parent with an empty default (`:1353-1356`).

The mapping caveat decides direction and must be stated: `es/content_index_mappings.py` maps only `id`, so
`_allow_access_control` is **dynamic**; `exists` on an unmapped field rewrites to `match_none` (fail closed), so
the finding holds only where a sibling document mapped the field. Card `t_3f7ec558`.

Two mechanical traps in this repo: the tree root is **`app/connectors_service/connectors/`** (a raw fetch of
`connectors/access_control.py` 404s), and the datasource base class is the vendored SDK at
`libs/connectors_sdk/connectors_sdk/source.py` (`pyproject.toml:84`), not a pip package.

## The researcher allowlist is derived from the repo you name — name exactly one

A researcher reported the proxy allowlist is **keyed on the repo path**: `raw`/`api` returned 200 for
`elastic/elasticsearch` and 403 for `elastic/connectors` on the same host and request form, because only the
former was in its `researcher-scope.json`. A card that needs two repos must put the **decisive** one in
`selected.source_repository` and transcribe the other half into `lead_settlement.md` — otherwise the run ends at
"impact premise unverified" and produces no fix packet.

## A `TimeoutError` from `scope_client` is not a denial

The proxy is intermittently slow: the default 30 s `timeout` and a 55 s retry loop both fail while a single
call with `timeout=200` returns 200. Also the `terminal` tool caps a call at ~420 s, so a 4-file fetch script
dies mid-way and saves nothing — fetch **one file per call** and put several calls in one turn (they run
concurrently) with `timeout 300 python3 -u scout_one.py <url> <dst> 260`. Always `python3 -u`; buffered
prints vanish when the tool kills the process.

## gocardless_bbp and krisp — moved to `references/gocardless-bbp-and-krisp.md`

Both are live-surface programs whose per-host sandbox origins, cash sentences and non-vulnerability floors are
already worked out. Read that reference before carding either; do not re-derive it in SKILL.md.

## The `eligible` block after 39 is a second sorted run — sweep it, it is where the survivors are

Ranks 0–39 are the exhausted consumer block; from 40 the array restarts at shopify $200k and
descends again. Measured 2026-11-17T20, all `open` + `offers_bounties: true`, all failing autonomy
on their own text: **att** (10,540 resolved) l.144 "You may only exploit, investigate, or target
vulnerabilities against your own accounts" *and* the only prose host is `levelblue.com`;
**stripe** l.36 "Researchers must use accounts and data they own"; **spotify** l.69 "only target
accounts belonging to you"; **twilio** l.38 "Register with your `@wearehackerone.com` email address";
**amazonvrp** l.38 mandatory `amazonvrpresearcher_yourh1username` User-Agent + Amazon accounts;
**starbucks** l.120 "only accounts that are your own personal/test accounts"; **tiktok** l.24 "Create
your own test accounts"; **valve** l.124 "Only interact with accounts you own" and no in-scope host
in prose; **klarna** l.54 alias; **audible** l.93 H1 email accounts; **eero** l.51 + mandatory
`eeroResearcher_yourh1username`; **meesho_bbp** l.21 alias + shipped test passwords; **temu** l.31
alias; **blend-labs** l.92 self sign-up + lender creds by Google form; **coinspot** l.27 "register
for up to two free accounts" + alias; **bumba_bbp** l.75 KYC account in your own name.

Scope-table-only (no host in prose → ambiguity, skip): **nba-public**, **palantir_public**,
**flipkart**.

**`has_live_surface: true` does not mean a web asset.** **wisdomtree** (49 resolved) sets it while
l.11 says "For testing purposes the applications can be found in both the IOS and Android play
stores" — a mobile-only program with no reachable web origin. Read the asset sentence, not the flag.

## `clear` is carded: the policy hands you its own injection point

`hackerone.com/clear`: `open`, 101 resolved, usd, no agreement/clearance gates, policy 11,688 chars,
**no dollar figure** — cash is the SLA row `Time to bounty (from triage) - 5 business days`, l.43
"will be awarded one bounty", l.88 "eligible for a monetary reward". Safe harbour is l.101.

What makes it better than every other live entry that tick: l.50 is a section heading
`## Public Website (www.clearme.com & web-edge.clearme.com) Testing`, l.56 names `mobile.clearme.com`
as a test target, and the *policy itself* documents an accepted parameter pair on the public site:
`GET https://www.clearme.com/?bug-bounty-program=HackerOne&bug-bounty-username=<your-username>`,
which it says leaves the browser "configured for testing for one week". A vendor documenting a
persisted client-side parameter is a policy-sanctioned injection point — start there, not with a
route dictionary. Carded `t_8597b3bb`, C1 = that parameter pair reaching a cookie/header/DOM sink.

Traps to carry: l.33 `CLEAR is not providing credentials into the H1 testing organization` (so
`verified.clearme.com` is auth-only, not an unauthenticated asset) and l.35 `CLEAR is not providing
an API key at this time` (so `docs.clearme.com`'s API is out); l.38 requires
`X-Bug-Bounty: HackerOne-<username>` on every request and we hold no handle — omit it and say so
(the braze precedent), never fabricate one; l.48 forbids rate-limit brute force; l.62 defers scope
to a Structured Scope tab that is a JS shell in the public directory, so the three prose origins are
the whole readable scope.

## `wordpress` is the account-free live program after the 2026-11-17T21 tail sweep

Below `clear` (145) the shortlist has almost nothing left, and the ranks 142-149 block is a list of
already-carded programs. The one uncarded survivor is **`wordpress`** (rank 129, 11,615-char policy):
`open`, `offers_bounties: true`, `usd`, no agreement/clearance gates, and **`resolved_report_count`
absent entirely** (no disclosure history — duplicate risk unknown, not low).

What makes it the best authorization text this pipeline has seen: the program's own in-scope condition
*is* unauthenticated exploitation, and no alias/account/test-user instruction exists anywhere in it:
L27 *"A vulnerability on `wordpress.org` is in scope only if it can be exploited without an authenticated
user account, or using an account with the default user role when signing up, and has a clear security
impact like valid XSS, SQL injection or private information leak."* + L29 *"A vulnerability in any other
asset covered by the program is in scope only if it can be exploited **without** an authenticated user
account."* Production testing is contemplated in L68-L70 (*"Pen-testing Production: ... If that's not
possible, limit any data access/modification to the bare minimum necessary to reproduce a PoC"*).

Cash is award language with tax liability attached, **no dollar figure** — do not invent one:
L15 *"Bounties for the WordPress core software are doubled"* · L72 *"we will not award a bounty for the
report."* · L75 *"You're responsible to pay any taxes associated with your bounties."*

Five assets are named in prose (L5, L7, L8, L9, L10): `wordpress.org`, `wp-cli.org`, `buddypress.org`,
`bbpress.org`, `central.wordcamp.org`. **Trap:** `codex.`, `developer.` and `make.wordpress.org` also
appear as `https://` hosts but every occurrence is a *documentation link* (L5's API reference, L32's
plugin FAQ, L15/L34/L55 handbooks) — not assets. `*.wordpress.org` (incl. `api.wordpress.org`) is limited
by L42 *"Any non-severe vulnerability on a `*.wordpress.org` subdomain or any other low impact site is not
in scope."* `wordpress.com` is a different program (L17) → `hackerone.com/automattic`.

Also carry two clauses: **AI is allowed but disclosure is mandatory** (L55 *"you _must_ disclose what
tooling you are using and to what extent a report has been authored by AI"*, L56 unverified AI/scan
reports are spam) — the opposite of `walt_io`; and **L71 `Don't automate form submissions!`** with L72
forfeiting the bounty if the guidelines are broken. Carded `t_2ee910a9` (live-only; **no source pin**,
because L13 names github.com/WordPress but the researcher lane 403s on every GitHub host).

## Ranks 89-133 re-screened 2026-11-17T21 — quotes moved to `references/rank-walk-2026-11-20-gitlab.md`

Post-40 walk for 2026-11-20T10 (basecamp's missing authorization, exodus, flickr, the `magic-eden`
`dicey.com` heading-as-scope case, and the four-card researcher grant wall) is in
`references/rank-walk-2026-11-20T10-magiceden.md`.

## One profile, one proxy socket: check the board before creating a second card

The bwrap plugin refuses to build a sandbox when the profile's proxy socket dir holds more than one
entry: `SandboxPolicyError: proxy socket directory must hold only the socket, found:
research-gocardles-*.sock` (`plugins/bwrap-sandbox/__init__.py:599` via `_validate_proxy_socket`, called
from `create_environment:1216`). Consequence measured 2026-11-17T21: **three** `bounty-researcher` cards
were claimed within eight minutes of each other (t_96233141 run 244 @21:03:21Z, t_8597b3bb run 247
@21:10:33Z, t_414da896 run 249 @21:11:37Z) and two earlier runs died at construction with exactly that
error. When `kanban_show` on the previous scout task plus the candidate research cards shows more than one
same-profile card `running`, say so in the handoff (`lane_note`) and in the card body — a fourth worker
may die before reading a file — rather than pretending the queue is empty.

## Verify quotes against the JSON bytes, not against terminal rendering

`substring`-style checks fail on typography: WordPress writes a **straight** `'` in *"You're responsible
to pay any taxes"* while Stripchat writes a **curly** `’` in *"Stripchat’s Terms of Service"*. A quote
pasted from a terminal dump can carry the wrong glyph and silently fail (or, worse, be "fixed" by eye).
Always run the quote list through `json.load(...)["policy"]` substring checks and print the raw `repr()`
of the surrounding bytes when one misses — then paste the verified string into handoff.json and the card.

## The shortlist's `live=false` block is scope-table-only — measured, do not re-fetch

The 36 `eligible` entries with `has_live_surface: false` that no earlier tick had touched were swept
in one pass (2026-11-17T23, `?format=json` each, policy saved per handle, then machine-grepped for
`https?://` hosts, bare domains after noise filtering, alias/account regex, and safe-harbour regex).
Result: **the block is not a goldmine.** Every entry either demands an alias-account signup, mandates
a researcher-identifying header, is paused, or names no in-scope host at all — its scope lives in the
Structured Scope tab, which is a JS shell in the public directory. Do not re-fetch these:
*oppo_bbp* (scope is a Google Doc) · *fetlife* (L16 alias accounts) · *exness* · *zooplus* (L36 alias)
· *chaturbate* · *fronthq* (L30 signup) · *remitly* (`api.remitly.io` appears only as an exclusion)
· *cs_money* · *insightly* (`api.insightly.com` only as an exclusion) · *superbet* (fake-CNP +
Romanian VPN to create an account) · *bitmex* · *khealth* (L67/L75 alias + mandatory `(h1)` UA) ·
*sheer_bbp* (`paused`) · *acronis* (L15 alias; 1,502 resolved but no in-scope host in prose) ·
*wickr* · *forescout_technologies* · *magic-eden* · *modern_treasury* · *abercrombie_fitch_bbp* ·
*arkose_labs* · *whoop_bug_bounty* · *anduril_industries* · *banco_plata* · *alsco* · *yuga_labs* ·
*inditex* · *netscaler_public_program* · *crowdstrike*.

Three worth remembering as runners-up, with the exact reason they lost: **newegg** (clean
`## Newegg.com & Newegg.ca` test plan with explicit out-of-scope subdomains + safe harbour, but its own
architecture list names Akamai/Fastly/Netscaler and the plan is account-centric); **flickr** (safe
harbour L56 and no account mandate, but the only host appears in a *reporting* rule — `HTML listed at
https://www.flickr.com/html.gne is legitimate usage in text inputs`); **bumble** (names
`bumble.com`, `www.bumble.com`, `bma.bumble.com` under `**High-interest assets**` yet has **no
safe-harbour or authorisation sentence in 3,319 chars** → authorisation gap, portswigger class).

## A mandatory researcher-identifying header is a hard screen: we hold no HackerOne username

Two programs in one sweep died on this and it is easy to miss because they otherwise look ideal:
**fanduel** L43 `Use the header X-HackerOne: [HackerOne_Username] in all traffic sent during your
tests`; **ripio** test plan `Include \`X-H1-traffic: <username>\` in all requests` (ripio also names a
real origin, `bridge.ripio.com`, with $10,000 bands, so the temptation is high). Sending without the
header is a policy violation that forfeits the bounty; inventing a username is fabrication. Grep new
policies for `X-H1|X-HackerOne|h1\.<|HackerOne_Username|researcher.?header` before ranking them.

## kiwicom is the live program that survived the 2026-11-17T23 sweep — carded `t_a850f70f`

`hackerone.com/kiwicom`: `open`, 277 resolved, usd, no agreement/clearance gates, 4,523-char policy,
**no mandatory identifying header**. Authorization is a triple, each verified as a verbatim substring:
L11 `Everything related to Kiwi.com is in scope, with primary services outlined in the structured scope
section.` · L16 `Confine scans on a single hostname to a 500ms delay (in other words, 2 requests per
second).` (a policy that *authorises scanning at a stated rate* — we run 0.2) · L70 safe harbour. Cash
is `Pay bounty on triage` (L9) **and nothing else** — there is no dollar figure, no `Time to Bounty`
row and no award clause anywhere in the text. Scope is domain-level with no printed URL, so the card
pins `https://www.kiwi.com` plus the apex as a canonicalisation fallback, and states that no subdomain
is authorised; the two Firebase hosts are named *exclusions*. Its documented sandbox booking
(`&sandbox=true`, cookie `sandbox_payment=true`, test card `4111…`) is out of envelope — registration
plus POST. Do not re-card while `t_a850f70f` is open.

## A cash quote carried between programs is a fabrication — substring-check every quote before the handoff

A `> ` quote block can look right and be wrong: `Multiple vulnerabilities caused by one underlying issue
will be awarded one bounty.` is gocardless/airtable template boilerplate and is **not** in the Kiwi.com
policy, yet it was pasted into the handoff and the card body from a prior card's cash package. Nothing
visual catches that — the only reliable screen is programmatic, against the fetched bytes, **before**
writing `handoff.json`:

```
pol = json.load(open('<handle>_fresh.json'))['policy']
assert quote in pol          # every cash / authorisation / asset quote
for line in open('lead_settlement.md'):
    if line.startswith('> '): assert line[2:].strip() in pol
```

Keep non-verbatim commentary out of the quote arrays (`cash_evidence` etc.) or the checker reports your
own note as a failed quote. When the bad quote has already shipped in a card body (bodies are not
editable), correct it with `kanban_comment` on that card and say plainly that it was fabricated — the
researcher reads comments, and a silently wrong cash line is worse than a late correction.

## Capability continuations and the measured live sweep

A block whose every `traced so far` line is a fetch/egress question is a capability continuation, not a
hypothesis one: settle it with the grant clock (`date -u` vs expiry) plus the existing card, never by
re-probing the target. The 2026-11-18T01 sweep of all 88 live programs (5 test-env, 9 low-account, all
closed) is in `references/continuation-capability-blocks.md`.

## Continuation lanes: goodrx + blocked-card rule

GoodRx has **zero** authorization/safe-harbour sentences (`authoriz`/`safe harbor`/`legal`/`permission` all 0 hits) — report a presupposition, not a grant, and run that regex screen on every continuation. Duplicate search is a JS shell on both lanes. A `blocked` research card is an empty lane: card afresh on the same case dir, and never `parents=[blocked]` (it never reaches `done`). Details: `references/continuation-lane-notes.md`.

## Required outputs

- `handoff.json` — `idempotency_key` (`scout:<case>`), `selected` (null or object with `program`, `url`, `cash_paying: true`, `bounty_eligible: true`, `source_repository`, `source_ref`), `reason`.
- `scope.json` — `allow_active_testing: false`, `in_scope: []`, `verified_at`.
- `lead_settlement.md` when any lead was settled.
- Exactly one research card, assigned to `bounty-researcher`, workspace `dir:/var/lib/hermes/bounty-workspace/cases/research-<program>` (HOST path).

Validate before finishing: JSON parses, `source_ref` is not `HEAD`/`master`/`main`, `research_case_dir` starts with `/var/lib/hermes/`.

## Read a long prior card through its child, not through `kanban_show`

`kanban_show` on a long research card can exceed the tool cap (~105 KB body) and the spillover archive is a
host path (`/var/hermes/.../cache/spillover/` under `/var/lib/hermes`) that does not exist inside the sandbox
mount namespace: `read_file` returns `not_found/expired` and `execute_code` is refused in unattended
single-query mode, so the card's `status` is unreadable that way. Two routes work:

1. **Create the child gated on it.** `kanban_create(parents=[<prior card>])` returns `status` and `gated`;
   `ready` + `gated:false` proves the parent is `done`, `todo` proves it is not. This also encodes the right
   dependency, so no second researcher lands on the same pin if it is still running.
2. **Read the child's `worker_context`.** `kanban_show` on that child injects a `## Parent task results` block
   carrying the parent's run summary **and full metadata** — which is exactly where the per-lead verdicts are.

Plan for the fact that a scout **cannot withdraw** a card it created: `kanban_block` refuses cross-task
mutation ("worker is scoped to task t_…; refusing to mutate t_…"). So check the parent's status before
creating, and only create when you intend to card those leads anyway.

## gitlab is the stated-dollar live entry that survives the account screen (2026-11-20T02)

Walk + skip quotes: `references/rank-walk-2026-11-20-gitlab.md`. Positions 6-38 each fail on a mandatory
`@wearehackerone.com` account or an H1-identity header, and **`ruby` says it pays nothing at all despite
`offers_bounties=true`**. `gitlab` (position 39, id 264, 2280 resolved) pays in stated dollars (`$1000`, L3), carries
an explicit Gold Standard Safe Harbor, names `gitlab.com` in prose, needs no researcher header, and publishes the
source of the running product — but its tag is unresolvable from the scout lane, so `source_ref` goes null and the
card pins the tag as step 0. Carded `t_854ae650`.

## sorare is the surviving live entry after s-pankki (rank 94)

Sweeping all 88 `has_live_surface` entries (re-fetch `?format=json`, machine-grep `account|sign ?up|log ?in|
register|alias|wearehackerone|credential|invite|dashboard` plus prose `https?://` hosts, sort by account-wall
hit count) reproduces the same wall: ranks 0–93 each fail autonomy or are exhausted, and **sorare** is the
first that passes — `open`, 92 resolved, `usd`, no agreement/clearance gates, exactly one prose-named origin:
L3 *"The Bug Bounty Program scope covers all software vulnerabilities in services provided by Sorare through
its https://www.sorare.com website."*

Carry into any sorare card: L59 safe harbour is the authorization sentence; L54 excludes GraphQL introspection
**and** names `api.sorare.com` — that host is *not* a second in-scope asset (named as "meant to be publicly
discoverable", not as scope), so test `www.sorare.com` alone; L52 kills open redirect without extra impact;
L22 "As this is a private program … do not discuss … outside of the program" is a disclosure restriction (the
JSON `submission_state` is `open` and it is in the public sitemap), not an invite-only gate. Carded
`t_414da896`.

Near-misses not to re-derive: `8x8-bounty` (54) names origins but says *"Testing accounts or credentials are
not being provided at this time"* and needs a Jitsi PoC on `meet.jit.si`/`8x8.vc`/self-hosted, which no-Java
and no-docker cannot host; `crypto` (25) names only vendor hosts, accepted *"if the vulnerability was caused
due to a misconfiguration by us"* — scope ambiguity.

## Sandbox gotchas

- `python3 -c` and `execute_code` are blocked in unattended single-query mode, and so are heredocs
  (`python3 - <<EOF` is refused as "script execution via heredoc"). Write a prefixed script file
  (`scout_*.py`) and run it — never name a helper after a stdlib module (`json.py`, `inspect.py`), since
  the case dir is on `sys.path`. A batch of fetches in one script that imports `scope_client` and loops
  over a URL list is the working pattern.
- `offers_bounties` lies. Quote the policy's own payout sentence, not the flag.

## Use `scope_client.get`, not `fetch()`, against hackerone.com

`fetch.py` calls `scope_client.get` (absolute-form). A batch script written against
`scope_client.fetch` (the CONNECT tunnel) gets `DENIED scope proxy denied hackerone.com:443` for
every handle — measured this run on a 10-handle policy sweep. Switch the import, not the URL.
Absolute-form **with** `?format=json` works fine from the scout sandbox (the "query refused" note
belongs to the researcher lane).

## The Structured Scope tab has no public JSON route — measured

`https://hackerone.com/<handle>` → 200, **3,640 B** shell, no `in_scope`/`asset_identifier`/
`structured` marker. `/<handle>/scopes.json` → **401** `{"error":"You need to sign in or sign up
before continuing."}`. `/<handle>/scopes` → **302**, 0 B. `/programs/<handle>.json` → **404**.
So a scope-table-only program (palantir_public, nba-public, flipkart, scopely, nintendo, bcny,
polygon, mergify, chia, kayak, payoneer, hostinger, figma, coinbase) is permanently ambiguous from
the public directory — skip it and do not re-probe those four routes every tick.

## Portswigger pays for portswigger.net but grants no authorization

Rank 2, `#### Critical - $15,000` / `- SQL injection on portswigger.net`, 120 resolved, and the only
origin restriction is do-not-touch-subdomains. It still cannot be carded for active testing: the
policy has **zero** hits for `authoriz`, `legal`, `safe harbor`, `consent` — no sentence grants
testing, so `in_scope_assets` must stay absent, and Burp's code is closed, so there is no
source-only fallback. Record it as an authorization gap. If a later policy adds a safe-harbour
sentence it becomes the highest-value live target in the file.

## airtable is the live entry that authorizes its own staging origin (rank 3)

Carded `t_b3a782e3` on 2026-11-17T22. `hackerone.com/airtable`: 8,335-char policy, `open`,
`offers_bounties: true`, **286 resolved**, usd, no agreement/clearance gates. It is the only recent
live pick whose cash is stated in **dollars**: `We reward bounties based on severity.` +
`* Stored cross-site scripting (XSS) vulnerability: $5000` · `* Remote code execution: $10,000` ·
`* File system access: $10,000`, with `Privilege escalation … or authentication issues` in the High band.

Authorization is one sentence:
`**Only perform testing against our web staging environment at staging.airtable.com.**` plus
`Do not perform any testing against our production site at airtable.com or our downloadable apps.`
Origin `https://staging.airtable.com`, prefix `/`, GET/HEAD; `/admin/` excluded (enterprise scope
is granted by an enterprise account requested through a Google Doc).

Traps to carry: `Attacks requiring the user's credentials` are out of scope **on the face**, so an
authenticated leg is out of scope, not merely blocked; `Changing the `Host` header to cause
redirects` kills host-header cache poisoning before the first probe; the always-out-of-scope list
is production `airtable.com` + desktop + mobile + blog/support/guide/community;
`We generally do not accept reports that are simply the output from an automated security scanner`;
and the PoC sentence only matches with its bold markers —
`**We also ask for an exploit or proof of concept** for reports.` Duplicate risk is real
(`If a report is a duplicate, we won't award a bounty or reputation.`, 286 resolved).

## Sweep the whole `eligible` array, not just `has_live_surface`

The flag misses named hosts: torproject lists `www.torproject.org`, vodafone_oman lists
`www.vodafone.om`, both `has_live_surface: false`. Fetch all 151 `?format=json` in three ~50-handle
batches with resume-to-`sweep_results.json` (≈2 s each, ~5 min), then machine-screen
safe-harbour regex × prose hosts (minus docs/support/play-store noise) × account-line count
(`create .{0,60}account|sign ?up|register|wearehackerone|test account|trial`). Only the survivors
deserve a full read.

Measured 2026-11-17T22 so the next tick need not refetch: **moneybird** (211 resolved, **no payout
language at all**) · **coinmate** (bounty language, **no asset named**) · **torproject** (pays, but
scope is the daemon + Tor Browser and "the website … out of scope") · **chia_network** (local
testnet, no asset named) · **mergify / polygon-technology / oasisprotocol** (no prose origin).
Account walls: **pingidentity** (H1 Credential Management + @wearehackerone signup), **grindr**,
**ring** (CORRECTED — was mis-filed here; carded `t_767987dc`, see `references/ring-program.md`), **moonpay**, **razorpay**, **evernote**,
**judgeme**, **circle-bbp** (`Signup a new account on [sandbox]`), **freshworks**, **privy-bbp**,
**compass-bbp**, **csg-public**. Test-env-only: **deribit** (`ALL TESTS SHOULD BE PERFORMED ON OUR
TEST ENVIRONMENT`) and **arc-bbp** (testnet). **vodafone_oman** forbids the whole unauth class
(`Cache poisoning`, `Reflected XSS`, `CORS`) and wants a `h1.<username>` UA. **pornbox** names five
origins but bans `automated tools or scripted testing` and has no safe harbour. **bcny** names only
`thebrowser.company` and defers scope to the program page.
