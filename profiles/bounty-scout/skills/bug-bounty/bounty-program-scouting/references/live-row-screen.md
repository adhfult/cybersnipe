# Screening eligible rows for a *live* (non-source) case

Use when the source leg is closed and you must decide whether any live row can carry a card.
Run it as one pass over the whole `eligible` array, not a sample — the shortlist rebuilds each tick
and rank order is not payout order.

## The pass (one script, ~151 fetches, ~2 min)

For each handle: `https://hackerone.com/<handle>?format=json`, then record

1. `submission_state == "open"`, `offers_bounties`, `resolved_report_count`
2. **authorization sentence present?** regex for `considered authorized conduct`,
   `provides you authorization`, `you are authorized to`, `safe harbor`. Safe-harbor boilerplate
   counts as quotable authorization; a disclosure clause (`Do not disclose ... without X's
   permission`) does NOT.
3. **scope expressed only as wildcards?** `\*\.[a-z0-9-]+\.(com|io|...)`. A wildcard cannot become an
   `in_scope_assets` origin (bare host, no wildcard), so wildcard-only scope is a dead end for the
   contract even when the program qualifies on money.
4. **credential / account hand-out?** `claim testing credentials`, `request credentials`,
   `test account`, `create an account`, `sign up`, `h1@` — any hit fails the autonomous-path rule
   (no login, no account creation, no owner assistance).
5. **bare in-scope host named in policy prose?** harvest `https://host/path` from the policy text and
   drop allowlisted noise (hackerone.com, github.com, t.me, twitter/x, youtube, google, docs of the
   scanner vendors).

A row is promotable only when 1–5 all pass AND it pays cash. Expect very few.

## Hard limit: the scope table is not readable from the scout stage

`?format=json` returns `structured_scopes = None` for every program, including HackerOne's own
`/security`. The rendered scope widget is not server-rendered anywhere the sandbox can read. So
per-asset `quote` values cannot be produced here for any program — do not spend a tick hunting for an
endpoint; there isn't one. Consequences:

- Report the limitation plainly in `handoff.json` (`structural_finding`) instead of inventing origins.
- A program whose *prose* names a bare in-scope host is the only kind that can be carded from this
  stage. Most big programs do not: their policy text describes categories and the hosts live only in
  the unreadable table.
- The scout proxy is a fixed directory allowlist (H1 + GitHub); program origins are `Denied`, so
  reachability cannot be tested from here either. That is the researcher's job, not a scout blocker.

## Traps that look like hits

- **Wildcards read as scope**: `*.grammarly.com`, `*.hubspot.com`, `*.gs.com` — no bare origin.
- **CTF/challenge bounties**: a flag hidden in another user's document (`under user h1_ctf@...`) needs
  an account and access to someone else's data. It is not a no-login path and fails autonomy.
- **Credential hand-out dressed as convenience**: "hackers with Signal 3+ can claim testing credentials"
  is owner assistance.
- **Prose hosts that are not scope**: help-centre links, `support.*` pages and vendor docs are usually
  excluded by the same policy; they are not in-scope assets.
- **`max_payout = 0`**: means no stated maximum, not "pays nothing" — but it fails the
  "stated max payout" preference, so a 0-max row should never outrank a stated-max row.

## Before carding anything live

Run the grant check first (`active_testing_grant.has_grant`). If the module or
`state/active-testing/AUTHORIZATION.json` is not mounted, no live card can be created — write
`selected: null` (or the parked selection with reason `no active-testing grant`) and record the
missing mount in `handoff.json` plus the exact host-side fix. A grantless live card is crew-blocked
minutes later and burns the tick.
