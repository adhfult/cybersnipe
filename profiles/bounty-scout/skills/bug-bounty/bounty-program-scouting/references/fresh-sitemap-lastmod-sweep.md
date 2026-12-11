# Fresh sitemap discovery by `lastmod`, and the funnel that kills it

When the `eligible` array yields nothing (again), the productive move is **new coverage**, not a fifteenth
re-screen. Procedure, cost and measured yield as of 2026-11-21T17:

## Procedure

1. `https://hackerone.com/sitemap.xml` → 38 `<loc>`s; letter pages are `?first=a` … `?first=z` (~0.9-5.3 MB each,
   22 MB total, ~4 min). One page is ~5,000 `<url>` blocks, of which only ~50-60 are programs.
2. Keep `<url>` blocks with `<priority>0.7</priority>` → **6,272** handles. That number is stable across ticks and
   is the **parse control**: if the total is not 6,272, the block regex is wrong, not the directory.
3. Keep `lastmod >= <cutoff>` — a month cutoff yields ~750 handles. `lastmod` is on the `<url>`, not the `<loc>`.
4. Subtract the shortlist's `eligible` + `rejected` handles **and** every handle named anywhere in this skill
   (grep the SKILL.md dump; the reference files add more). 748 fresh → **514 candidates**.
5. `?format=json` each candidate, saving the raw JSON, with a resumable records file (the terminal tool kills a
   long script at ~180 s by default; pass a larger tool `timeout` and make the loop skip recorded handles).
   514 fetches ≈ 8 minutes across three calls.

## The screen that decides them

Machine-count per policy, then read only survivors:

| screen | regex |
|---|---|
| authorization | `safe ?harbou?r\|will not (sue\|initiate\|pursue)\|considered authoriz\|authoriz\w+ (conduct\|testing\|you)` |
| account wall | `create .{0,40}account\|sign ?up\|register (an\|a\|for)\|wearehackerone\|test account\|your own account\|accounts you (own\|create)` |
| identifying header | `X-Bug-Bounty\|X-HackerOne\|X-H1-\|HackerOne_Username\|researcher.?header` |
| prose host | `https?://` minus docs/support/store/chat/social noise |
| cash | `\$\s?[0-9]`, `Time to bount`, `awarded one bounty`, `resolved_report_count > 0` |

A card needs all five plus a **quotable** asset sentence.

## Measured funnel (2026-11-21T17, `lastmod >= 2026-11-01`)

513 program records, 0 fetch errors → 51 `open` + `offers_bounties` → 47 with `resolved_report_count > 0` →
19 with an authorization sentence → 12 naming a prose host → 1 with zero account lines → **0** with neither an
account line nor an identifying header. This reproduces the 2026-11-18 conclusion (612 handles, 31 near-misses,
zero account-free authorised live surfaces) on a newer slice; the rotation was never hiding a target.

## A host inside a *prohibition* is not an asset declaration

**floqast** (292 resolved) is the near-miss to remember: safe-harbour sentence present, **no** identifying header,
and it explicitly bans the only thing this pipeline does well — *"Authenticated testing is NOT in scope at this
time."* It still is not cardable, because the sole prose host sits inside a *do-not-do-this* sentence
(*"Please DO NOT request a demo of our product through https://www.floqast.com"*) and the binding asset list is the
unreadable Scope tab (*"the report must be for Bounty eligible assets as defined in the scope section of these
Terms"*). Same shape as flickr. Also carry: its first line still reads *"we temporarily paused our program and are
only offering a maximum $50 bounty"* — a paused cap that outlived its own "back to previous values in 2026"
promise, so never assume a pause notice expired.

**kubernetes** (144 resolved) — `kubernetes.io` in prose is documentation; the program is about the project's Go
code, and the Go artefact is unreadable from the researcher lane (module zips 302 to `storage.googleapis.com`,
denied). Source-only programmes on Go/Java lose even when they pay.

## Whatnot's unauthenticated leg is identity-walled — quote line 48, not line 42

A continuation keeps returning whatnot because "zero origin bytes" reads as untested. It is closed on policy
text that does not depend on any grant: whatnot's rules require `X-HackerOne-Research: [your H1 username]` **even
for unauthenticated requests** (*"In cases such as unauthenticated requests … please include the header:
X-HackerOne-Research: [your H1 username]"*), so the one envelope this pipeline has needs an identity it cannot
truthfully supply. Line 42 (`@wearehackerone.com` for bounty eligibility) covers the account case; line 48 is the
decisive one for GET/HEAD. Reopening needs a grant **and** a policy change.
