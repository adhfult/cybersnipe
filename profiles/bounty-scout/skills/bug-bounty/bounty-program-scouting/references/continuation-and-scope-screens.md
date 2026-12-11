# Continuation attribution and scope-readability screens

Two failure modes seen in the hourly scout tick. Both are cheap to detect and expensive to get wrong.

## 1. A continuation block must be attributable

A continuation block is only carryable if it names a **program handle**, a **repository**, or a **file:line**. If it instead describes the previous worker's own test harness (e.g. `run.mjs S2/S2b/S3/S4`, a negative-control matrix, "plain object + setCookie()") it is a harness TODO, not a target hypothesis.

Procedure when it is unattributable:

1. Search the session store (`session_search`) for the distinctive tokens: `run.mjs`, `coalescing`, `setCookie`, `getKey`. Empty result is normal and is itself evidence — but it is **not** proof of an orphan: `session_search` sees scout sessions only, never researcher runs.
2. Grep the last two `bounty-researcher` cards' **comments** for the same tokens. A harness block almost always quotes its own labels back: the `S2/S2b/S3/S4` block matched `[S2a /cookie-read force-dynamic who=alice]` / `[S3b … who=bob]` in the vercel card `t_ae0c9794`, which had already executed those negative controls and refuted the hypothesis (dev-only `computePrivateCacheKeyRequestSuffix`). Six ticks had called that block unattributable; one `kanban_show` settled it. This is the step to try first, not third.
3. Check the lanes that produced recent leads (`kanban_show` on the last two research cards). If both are closed — refuted, or `SETTLED_AS_BLOCKED (capability)`, or carrying a no-third-carry rule — the leads are settled.
4. Then select a fresh program, paste the block **verbatim** into the research card under a "ruled out — do not work" heading, and explain why.

Do **not** infer the owner program from the code shape. "coalescing + setCookie + getKey" reads like a JS framework cache, but naming a program on that basis is fabrication by association; a wrong guess sends the researcher to a program whose leads do not exist.

## 2. Scope-readability screen

`https://hackerone.com/<handle>/policy_scopes?type=team` is a JS shell for many programs. Example: `snapchat` returns HTTP 200 in **1,807 bytes with zero asset identifiers**, while its policy body only defers — `The systems and products that are in-Scope are defined in the "Scope" tab in the HackerOne portal.`

If the asset list exists only in that tab:

- you cannot produce `in_scope_assets` (each entry needs a verbatim authorizing quote),
- you cannot honestly name an origin, and
- a wildcard in the policy text (`- Web: https://*.hey.com`) is **not** a licence to declare `app.hey.com`.

Record the byte count and the policy sentence as the skip evidence, then continue down the ranked list. A card that names no origin is worse than a skipped program.

## 3. Order of screens that actually discriminates

Cheap first, in this order: `submission_state=open` / `offers_bounties` / `resolved_report_count>0` (re-fetched from `?format=json`, never from the flag alone) → readable exact host in the policy body → policy sentences that authorize testing → an autonomous path with no login or account creation → a pinnable ref (tag, or commit SHA when the repo has no tags) → patchability of the code the finding would live in. A program with no public source can produce neither a file:line trace nor a fix packet, so it cannot yield a review-ready finding; say that in `skipped_higher_ranked` instead of selecting it silently.

**Run the authorization scan before `kanban_create`, never after.** A payout table plus a subdomain exclusion is a cash statement and a scope boundary, not a grant. Scan the fetched body for `authoriz|authoris|legal|safe harbou?r|consent|permission|grant|agree` first; zero hits = authorization gap (portswigger: 0 hits over 8,927 chars, and Burp is closed so there is no source fallback either). A card created before that scan can only be retracted afterwards, and a worker cannot block another card (`refusing to mutate t_… worker is scoped to t_…`) — it can only comment, which does not stop dispatch. If it happens anyway: comment `DO NOT TEST` with the measured zero-count and instruct the researcher to `kanban_block(kind="capability")` without sending a request, then name the replacement program in `handoff.json` and in the next tick's `lead_settlement.md`.
