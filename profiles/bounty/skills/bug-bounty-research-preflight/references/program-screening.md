# Enumerating and screening bounty programs

Depth for step 0.5 of the preflight: how to get a candidate pool and rank it, without spending a
cycle on a program that cannot pay or that you cannot work.

## Getting the handle list

A machine-readable directory endpoint is often absent. A per-program JSON route
(`/<handle>?format=json`) usually carries the policy text, the payout flag, `submission_state` and
the resolved-report count — that is the reliable read.

**Use the sitemap, not the directory page.** A program directory page is usually a JavaScript
shell: a `200` of a few KB with no records and the real data behind a blocked endpoint. The
sitemap is server-rendered and needs no login — fetch `/sitemap.xml`, expect an index of
`?first=a` .. `?first=z`, and each shard returns thousands of program URLs. Confirm the body
actually contains URLs before believing it. A disclosed-report index (a public repo of past
reports grouped by year and program) is the better source when you want programs with *proven*
payouts rather than merely listed ones.

## Screening the policy text

**The payout flag lies; the policy text is the truth.** `offers_bounties: true` survives long
after a program suspends payment. Screen the body for disclaimer phrases and keep the matched
phrase as the rejection reason so the decision is auditable.

**Keep the suspension pattern specific to the bounty, not to the word.** Policies routinely say
"do not suspend accounts", "the portal may be suspended", "terms may be modified, suspended or
terminated" — a bare `suspend` match disqualifies most of the directory and buries the real ones.
Require the suspension to be *about* payment (bounty / program / paid / cash / monetary as the
object), test both directions on real policy excerpts, and re-screen cached verdicts after
tightening the rule or the cache carries the looser screen's decisions forward. Two real shapes
worth matching: "has suspended bounties while we process our backlog" and "temporarily paused our
program".

**A policy phrase that excludes one asset does not disqualify the program.** "Fizzy is not
eligible for bounties as it's a free app" excludes one app from an otherwise paying program.
Read the sentence around the match: an exclusion scoped to a named asset keeps the program; an
unscoped one ("we do not pay", "temporarily suspended") kills it.

**A repository link in the policy is not a scope grant, and the sentence around it decides.**
Two programs both link GitHub from their policy text: one lists the repository as an in-scope
asset, the other says data repos "may be accepted at our discretion but is not guaranteed". The
second is not a source-eligible target no matter how many repos the link resolves to, and ranking
it first because it has three of them spends a cycle on work that cannot be submitted. Extract
the repo *and* read the granting sentence.

**Filter the repo list to things that could contain a bug.** A policy links its product source,
its policy repo, its docs site, its Burp extension and its example apps with equal weight, so
"has any repo" promotes programs whose only link is `org/bug-bounty-server-profiles`. Drop
`compiled/`, `dist/`, `vendor/`, `node_modules/`, `externals/`, `.github`, `*-docs`, `*-config`,
`*-profiles`, `*-examples` and `*.min.js` before counting, and record the filtered count so a
shortlist of zero-source programs is visible as a filtering result rather than an empty pool.

## Ranking

The three signals that decide whether an hour of sandboxed research can pay, in priority order:

1. **No code-only downgrade.** A policy saying findings proved by code review alone are
   "assessed at a lower severity" caps what a sandboxed role can earn. Prefer programs without
   that clause even when they pay less at the top.
2. **In-scope source.** The only path that needs no accounts, no login, no human.
3. **A stated payout range.** Extract the dollar figures from the policy text and use them to
   rank otherwise-comparable programs — never to reject one, since policies mention caps and
examples loosely.

This ranking is counter-intuitive and worth stating: a program with more disclosed reports and a
larger headline maximum can be the worse target if it downgrades source-only work. Rank by the
ceiling on *your* evidence class, not by the program's prestige.

## Incremental screening

**The pool is far larger than one run can sweep.** Tens of thousands of handles behind a sub-1-rps
limiter is many hours; a per-run sweep from the start never finishes. Cache verdicts by handle,
screen a bounded batch per run, skip anything already cached (including cached failures), and
cache the enumerated handle list too. Report `screened_total` alongside `screened_this_tick` so a
partial sweep is visible as partial rather than looking like a complete directory read.

**Sample ACROSS the pool, not from the front.** A directory of ~300k handles has ~25k starting
with one letter, so a batch taken from the head of the id list spends dozens of cycles inside that
letter and never reaches the programs worth working. Bucket by first character and round-robin,
rebuilding the buckets from the unscreened set each run. After a few runs, assert the set of first
characters covered spans the whole alphabet — a record count cannot tell "spread across the pool"
from "stuck at the front". If a run still produces an empty shortlist, seed the cache with
programs already known to qualify rather than concluding the screen is broken.

## An empty shortlist is a valid outcome

When the screened pool contains nothing with in-scope source, the correct result is a null handoff
with the screening evidence and the reason — not a card for the least-bad program. Record which
candidates were re-verified and why each was rejected. The repair is a wider pool, never a relaxed
eligibility rule.
