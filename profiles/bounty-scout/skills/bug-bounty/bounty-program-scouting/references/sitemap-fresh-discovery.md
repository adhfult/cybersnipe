# Fresh-program discovery from the sitemap (measured 2026-11-18T15)

When every entry in `program_shortlist.json` is exhausted or walled, the tick is **not** a null tick.
The shortlist is a rotating ~600/tick sample and it omits real cash programs: on 2026-11-18T15 the
149-entry `eligible` array contained **no `github`** entry, while `hackerone.com/github` was open,
`offers_bounties: true`, 2,214 resolved, with a $10,000+ cash sentence and a CFAA/DMCA safe harbour.

## Isolate the program block before sampling

Each `https://hackerone.com/sitemap.xml?first=<letter>` page is ordered: an alphabetically sorted
**program block** first, then a block of individual researcher profiles. Sampling uniformly over the
whole page lands almost entirely in the profile block — 170/170 profile stubs (a ~780 B body with no
`policy` field) on the first attempt.

Detection is order-based, not name-based: walk the `<loc>` handles in page order and stop at the first
handle that sorts before its predecessor. That yields **6,270 program handles** across a–z
(`scout_sitemap.py` → `programs_by_letter.json`).

## Yield, measured

Two stride-15 samples (offset 0 and 7) of those handles, minus the shortlist's 249 already-judged
handles → 984 `?format=json` fetches (~1.1 s each) → **81 real programs**, of which **9** were open +
`offers_bounties: true`. Of those 9, one (github) survived the autonomy screen; the other eight are
documented skips:

- **faraday_inc** — L32 `Sign up at https://app.faraday.ai/signup`; L53 cross-account proof needs two
  accounts (`Sign in as the attacker, confirm /v1/me … copy a fresh JWT`). Autonomy fails.
- **netflix** — L103 `please only target your own account and do not attempt to access data from
  anyone else's account.` + 26 account/registration hits. Autonomy fails.
- **brave** — no authorisation sentence anywhere (the `unauthorized` hits are report-class titles).
  Authorization gap, same class as portswigger.
- **visa** — `usa.visa.com` appears only as a VDP submission link; L106 scope is the Scopes table;
  L74 `You must check in via your unique URL daily prior to testing Visa assets.` → no check-in URL.
- **trip_com** — scope is a wildcard table (`https://<locale>.trip.com`, `*.cheaptickets.nl`), no
  authorisation sentence (only an `Authorization Flaw` reward-table row), L26 accounts-you-own.
- **discourse** — L3 bounties suspended (`As of February 9, 2026 … suspended bounties`).
- **instacart** — scope lives on `hackerone.com/instacart/policy_scopes` (JS shell); L71 no test
  credentials; L157 `you should create multiple test accounts`.
- **coupang_tw** — no prose `https?://` host at all (scope-table-only).

## github survived because its scope is domain blocks, not a table

L104/L130/L151/L155 grant `github.com` (minus 18 named subdomains), `githubassets.com`,
`githubusercontent.com`, `githubapp.com`, `githubwebhooks.net`, `github.net`, `npmjs.com`,
`npmjs.org`. A bare origin is a concrete instantiation of that grant, so six origins are quotable
without the scope tab: `github.com`, `api.github.com`, `gist.github.com`, `raw.githubusercontent.com`,
`www.npmjs.com`, `registry.npmjs.org`.

Traps to carry: L44/L56 forbid testing repositories or organizations you do not own (so no
cross-tenant probing and no gist/repo writes at all); L68 forbids touching others' PII; L45 only
*recommends* a HackerOne alias, so no account is required; the ineligible-bug list lives on
`bounty.github.com`, which the scout proxy refuses (`REFUSED: scope proxy denied the request`), so
the exclusion list is unread, not empty.

## Cost

26 letter pages (~60 MB) + ~1,000 policy fetches ≈ 20 minutes of wall clock in 250–280 s script
batches. That is cheaper than re-screening the same 149 exhausted ranks a fifteenth time, and it is
the only route that finds a program the pre-ranked array has never seen.
