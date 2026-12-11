# Carding when `has_grant` cannot be run

`python3 -c "...active_testing_grant.has_grant(...)"` fails in the scout bwrap: there is no
`scripts/` dir, no `/var` mount, no `AUTHORIZATION.json`, and `-c` execution is blocked in
unattended runs (`execute_code` too). Do not conclude the program is unarmed from that alone —
that is a scout capability wall, not a policy verdict.

## The scout cannot probe a grant either

The scope proxy's allowlist is bound per case, not per program: the scout case can read
`hackerone.com`/`github.com` and is refused everything else. Measured 2026-12-02:
`https://example.com/` -> 403 `scope proxy denied the request`, `https://hackerone.com/robots.txt`
-> 200. So a target-origin probe never reaches the target (good) and never reveals arming (also
true), meaning live arming is unobservable from this stage.

## Consequence: prefer a card whose policy forbids the live lane

A live card needs a verified grant, and a failed grant check burns the tick (a card on an unarmed
program is refused `active HTTP testing is not authorized` minutes later). A source-only card
needs no grant at all. The clean way to get both is a program whose own policy bans live testing
for the in-scope source and still pays for logic in that source:

- `source_payability: covered` (structured row is bounty-eligible for logic)
- a policy clause that *requires* local reproduction
- an explicit ban on touching production for those findings

Vercel is the reference case: Tier 1 repos (`vercel-labs/skills`, `next.js`, `nuxt`, `swr`, ...),
bounty band "Highest OSS rate", plus "No production testing for open source findings: reproduce
open source vulnerabilities locally. Do not run proof-of-concept testing or active exploitation
against live Vercel services...". The ban is not a compromise — it is the program's rule — so
`in_scope_assets` is omitted, `allow_active_testing` stays false, and no grant question arises.

Do the same for any program with a local-repro clause. Report the unrunnable grant check in
`handoff.json.grant_check` and say plainly why the source lane was chosen.

## Screening order that actually terminates

1. `source_payability`: `covered` only. `supply-only` can never pay for logic; `unverified` is a
   failed lookup, never a pass; `not-named` needs a quoted policy sentence covering the repo.
2. Live origin legs, when the lane is live: bare `https://host` literally named in policy, no
   wildcard-only scope, no account/test-account requirement, no alias/UA header ritual.
3. If 1 and 2 both fail on the top ranks, take the highest-ranked `covered` program with a
   local-repro clause rather than carding an unarmed live target or writing a null tick.

Ranks are not sacred: the `eligible` array appends newly screened programs at the tail, so a
`covered` entry can sit at index 149 while ranks 0-15 all fail an account or wildcard leg.
