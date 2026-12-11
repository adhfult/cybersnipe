# Sitemap slicing and scope_client arity (measured 2026-11-26T21)

## `scope_client.get` returns three values

`scope_client.get(url)` returns `(status, headers, body)` — the body is `res[-1]` and may be
`bytes`. A batch script written as `st, body = scope_client.get(...)` fails on every handle with
`too many values to unpack (expected 2)`, and if the loop swallows the exception into a per-row
error field you get `fetched 0 errors 152` and, after the fix, a second full pass. Decode with
`body.decode('utf-8','replace')` before `json.loads`.

## The sitemap cannot isolate *new* programs by `lastmod`

Measured this tick: `hackerone.com/sitemap.xml` pin list is 38 entries — `sitemap/base.xml`,
`www.hackerone.com/sitemap.xml`, and `?first=a..z,0..9` (36 letter/digit pins). Walking all 36
gives **313,258** URLs.

Two markers separate the two page kinds:

- **`<priority>0.7</priority>` = program pages (6,337 of them); `0.6` = reporter profiles**
  (12,537 on the `?first=n` page alone). Filter on priority, not on slug shape — both are
  `hackerone.com/<slug>`.
- **`lastmod` is a crawl stamp, not a launch date.** `notion` (an old program) carries
  `2026-11-26`, the same value as a program that launched that day, and 42,090 distinct slugs carry
  `lastmod >= 2026-11-19` — overwhelmingly profiles. So "filter recent lastmod, screen the rest"
  does not find new launches; the earlier `common_codes` find was luck of the slice, not a method.

Consequence: fresh-program discovery needs the host's screened cache (the shortlist reports
`screened_this_tick: 600` from `screened_total: 169485`). Do not promise a "new programs this
tick" sweep from the sitemap alone; say the route is negative and move on.

## Cheap positive screen when the sample is exhausted

`offers_bounties` + `submission_state == open` + `resolved_report_count` is not enough. The three
screens that actually decide are, in order of how often they kill a candidate:

1. **researcher-identifying header** (`X-HackerOne`, `X-H1-Username`, `X-Bug-Bounty`,
   `HackerOne/<handle>`, `yourh1username`) — we hold no handle, so this is terminal, grant or no grant.
2. **account / alias / KYC mandate** (`create your own test account`, `use your
   username@wearehackerone.com`, `Register accounts`, `sign up`, `KYC`).
3. **no origin named in prose** — the scope table is not readable, so a table-only program has no
   quotable asset and the card would have nothing to aim at.

A policy can pass (1) and (2) and still be nothing: `torproject` pays only for Tor/Tor Browser and
says the website and bug tracker are out of scope; `phabricator` forbids testing any install you do
not own; `arc-bbp` is testnet-only.
