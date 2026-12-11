# The grant gate decides the selection, not the shortlist rank

Rank order is only a tiebreaker among programs the host will actually arm. A card for a program
the owner never authorized costs a whole tick: the researcher spends its run recording a
61-byte refusal.

## What the evidence looks like

- `has_grant()` is unrunnable in the scout sandbox (no `scripts/` mount, no `/var`, `python3 -c`
  blocked). Record **UNRUNNABLE**, never `False`, and never convert it into a pass by inference.
- Provisioning is **not** driven by `handoff.json` → `selected.in_scope_assets`. Verified once and
  refuted once: hyatt declared six exact policy-named hosts and still got
  `researcher-scope.json` with `status: inactive`, `allow_active_testing: false`, `in_scope: []`
  → 9 CONNECTs, 403, `denied by scope proxy: active HTTP testing is not authorized`. So the
  armed set is host-side and per-program.
- The only positive evidence available to the scout is **pipeline history**: a program whose
  earlier researcher card received target bytes. Check the board for that program's cards before
  selecting; a program with no such card has no grant evidence, which fails the body's gate.

## Ranking consequence

Walk `program_shortlist.json` in order and stop at the first entry that passes **all** of:

1. open + `offers_bounties` + a verbatim cash sentence (never the flag alone),
2. a policy sentence naming an **exact** origin — a wildcard-only policy (`*.x.com`) cannot be
   quoted for a bare host, so it cannot produce a legal `in_scope_assets` entry,
3. an unauthenticated lane: no mandatory identifying header whose value the sandbox does not hold
   (priceline `X-Bug-Bounty:<h1 username>`, deriv `X-HackerOne-Research:<h1 username>`), no
   test-account creation as a precondition,
4. a Safe Harbor sentence,
5. grant evidence in pipeline history, and
6. an **unspent** lane: read the last card for that program. `deriv` is spent — 3/3 lanes measured
   UNTESTABLE on 19 granted GETs — so re-carding it compounds nothing even though it is armed.

Write the skip reason for each program passed over into `handoff.json.reason` / `skipped[]`, in
terms of which leg failed. "Ranked lower" is not a reason; "its policy never names an exact host"
is.

## Measured walk 2026-12-02: `s-pankki` is the first entry that passes legs 1-4

- **`s-pankki` (rank 35)** passes all of legs 1-4: cash is award language
  (`* Multiple vulnerabilities caused by one underlying issue will be awarded one bounty.`,
  `Time to bounty (from triage) - 10 business days`, zero `$` in the policy), the exact origin is
  `https://www.s-pankki.fi`, there are **zero** `X-` header requirements and no account precondition,
  and safe harbour is verbatim. It was carded as `t_c2ae6887` and is **exhausted** — zero findings, H1-H3 settled (see
  `s-pankki-and-rank-17-34-skips.md`), so **do not arm or re-card it**; an "arm s-pankki first"
  recommendation is stale. Caveat to carry into the card body: the same policy forbids
  `Automated tools or scans, botnet, compromised site, end-clients or any other means of large
  automated exploitation or use of a tool that generates a significant volume of traffic` — a
  0.2 req/s GET lane has to be justified there, not assumed.
- **`clear` (rank 44) is a leg-3 fail, not a caveat.** `Any web traffic sent to CLEAR assets as part of
  testing must contain the following header: "X-Bug-Bounty: HackerOne-<username>"`. Traffic that omits a
  header the policy says must be present is outside the policy, so the older braze "omit it and say so"
  note does not cover CLEAR's public-website lane.
- **`portswigger` (rank 2)** re-measured 2026-12-02: still **zero** `authoriz|safe harbor|permission to
  test` sentences in 8,918 chars, so it stays an authorization gap no matter its $15,000 SQLi row.
- **`deribit` (rank 106)** is the only program in the shortlist with pipeline grant history
  (cards `t_a0577cba`, `t_50e340e9`). It is test-environment-only (`Testing is only allowed on our test
  environment.`) and both cards may already be spent, so treat it as the fallback after an owner
  confirmation, not as a fresh selection.

## Continuation vs. settled

If the CONTINUATION block is unreadable because the body is truncated in both `kanban_show` and
`worker_context`, reconstruct the lane from the board (last scout card → the research card it
created → that card's latest comment/block reason). A lane is settled when the deciding
measurement can no longer come out the other way — grant-absent refusals, byte-identical proxy
walls, an exhausted surface. Settled is the body's own licence to select fresh; untested-but-
unreachable is not a reason to keep re-carding the same program.

## 2026-12-02T17: the armed set is fully spent, so null is the honest tick

Every program with grant history in this pipeline is now measured to closure: `automattic`
(`t_b9ed120e`, 103 transcripts, H1-H3 refuted), `wordpress` (`t_2ee910a9`, 54 probes, W1-W3
refuted), `hyatt` (`t_c5c39b3b`, 6/6 origins, H1-H4 refuted, H5/H6 unmeasurable), `deribit`
(`t_50e340e9`, 42 GETs, H1-H4 refuted), `krisp` (`t_23a06329`, 55 tx, api/upld edge-403),
`gocardless_bbp` (5 cards, remaining legs POST-only) and `sorare` (`t_414da896`, 38 requests all
301/0 B — the www origin is an S3 redirector; reopen only on apex A1, a non-zero body, or a
non-guessed route).

Two measured anti-patterns to stop repeating: (1) carding an unarmed program on "unverifiable !=
false" reasoning — `t_aad6e12a` (airtable) returned `403 / 61 B denied by scope proxy: active HTTP
testing is not authorized` on every request form, the fourth such card; (2) treating a missing
authorization sentence as survivable — airtable, affirm and portswigger have **zero** matches for
`authoriz|authoris|safe harbou?r|legal action` in their policy text, which is a leg-4 failure
independent of the grant.

When the armed set is exhausted, the constructive tick is `selected: null` plus a
`parked_recommendation` naming the exact owner action required (a grant for a specific origin, or
an account the pipeline may use). Do not re-walk ranks 0-20 to rediscover the same account walls;
byte-assert the skip quote once in `handoff.json.skipped` and cite it.

## 2026-12-02T18: 19 rows re-read, and whatnot is the only policy-shaped agent lane

A null tick that re-measured 19 policies (superhuman, snapchat, basecamp, hubspot, s-pankki,
whatnot, plaid, doppler, toolsforhumanity, notion, reddit, twilio, stripe, shopify, tiktok,
amazonvrp, spotify, mercadolibre, valve). Do not re-read them; each deciding quote is tabulated in
`cases/scout-2026-12-02T18/lead_settlement.md` and in the tick's `handoff.json.skipped[]`.

Two measured facts worth carrying:

- **An absent authorization sentence is common in the biggest programs.** basecamp, hubspot,
  spotify, mercadolibre, valve, reddit, stripe, shopify and tiktok returned **zero** matches for
  `/safe harbou?r|authorized conduct|considered authorized|we will not initiate legal action|authorized activity/`.
  grep before ranking: a $200k row with no permission-to-test sentence cannot host a card.
- **whatnot is the only row whose policy explicitly permits the operating model**:
  `Please rate-limit any automated tooling to a maximum of 100 requests per second, per unique
  endpoint. Limit of 10,000 total requests per day.`, with exact origins
  (`https://www.whatnot.com` + `api.`/`live-service.`/`auction-service.whatnot.com`), a verbatim
  `$10,000 | $5,000 | $1,000 | $300` table and a safe-harbour grant. It still fails autonomy:
  `In cases such as unauthenticated requests … please include the header: X-HackerOne-Research:
  [your H1 username].` The unauthenticated lane also needs that header value, so the unlock is
  host-side. But do **not** call it "one owner value away": the same policy makes an alias account a
  bounty-eligibility precondition for the core service (`To be eligible for a bounty, you must create
  your account using your HackerOne email alias.`) and the directory JSON carries no
  `resolved_report_count` at all, so the payout evidence is the stated table only. The owner must
  settle the account question as well as the grant.

Grant check stays UNRUNNABLE (sixth tick, verbatim `ModuleNotFoundError: No module named
'active_testing_grant'`). Do not convert that into False or into a pass.

## 2026-12-02T19: seven fresh reads confirm null; two stale screens corrected

Re-read whatnot, superhuman, snapchat, portswigger, basecamp, vercel and wordpress from fresh
`?format=json` bytes. Every skip quote is a literal substring (the handoff builder aborts otherwise).
The outcomes are unchanged: ranks 0-2 fail autonomy or authorization, basecamp fails on its OSS
self-XSS/own-account text, and vercel's OSS surface is spent — `eve` is already one of the 11 closed
cards (SKILL line 742), not an untried repo, so do not reach for it as a thirteenth.

- **whatnot is not one value away** (see the correction above). It stays the best-shaped live
  candidate — exact origins, safe harbour, an explicit automated-tooling rate — but the owner must
  also settle the `@wearehackerone.com` eligibility account, and there is no resolved-report history.
- **matomo's "no php" wall is stale**: `php 8.4.28` and `composer` exist in this image. matomo is
  still not cardable because its shortlist `source_payability` is `unverified`, which the body says
  is never a pass. The blocker is the host screen, not the toolchain — do not re-derive either.
- **The source lane closes in one place**: the five `covered` rows are toolsforhumanity (policy bars
  source-review-only), plaid (repos discretion-only), doppler (alias accounts), wordpress (no payout
  history, Gutenberg lane spent) and vercel (11 cards, all zero). The `not-named` rows (basecamp,
  enjin, databricks, crypto, 8x8-bounty, fetlife) are closed by their own text or need accounts.

When the live gate is unrunnable and the source rows are spent, the correct output is
`selected: null` + the parked recommendation; a card created anyway burns a tick on a 61-byte refusal.
