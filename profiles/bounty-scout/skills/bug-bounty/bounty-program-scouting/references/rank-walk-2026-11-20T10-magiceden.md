# Rank walk 2026-11-20T10 + the `magic-eden` pick (dicey.com)

Measured from a bulk fetch of **all 152** eligible `?format=json` records (3 batches, ~2 s each, zero
errors) then machine screens: safe-harbour regex, cash language, account-wall hits and prose hosts.

## A section heading can be the whole prose scope grant

`magic-eden` names no `https://` URL as scope. Its scope is a Markdown heading:

```
## dicey.com Program Scope
* Original games
* Bonus points
* High-severity technical vulnerabilities
* RNG vulnerabilities
* Payout vulnerabilities
```

plus `## dicey.com | Out of Scope` (third-party games, third-party wallets, general exclusions). That
is enough to pin `https://dicey.com` with `paths: ["/"]`, `GET/HEAD` — a bare host named as the
program's subject, with the carve-out naming what is *not* testable. Quote the heading block verbatim
as the asset `quote` and put the Safe Harbor sentence in `active_testing_evidence`; that keeps both
substring-verifiable against the policy bytes.

Cash there has **no dollar figure and no `Time to Bounty` row** — award language ("will not be
eligible for a reward", "awarded one bounty") plus `offers_bounties: true` and 97 resolved reports.
`max_payout: 0` / `payout_confidence: "mentioned"` in the shortlist is the tell; say "no amount
asserted" rather than inventing one.

## basecamp is the near miss: cash and origins, zero authorization

`basecamp` (index 139) states *"Bounties range from USD $100 to $10,000"*, has 631 resolved reports,
and names exact origins in prose (`https://app.basecamp.com`, `https://launchpad.37signals.com`,
`https://app.fizzy.do`, HEY `https://*.hey.com`). It still cannot be carded for active testing:
grepping the whole policy for `authoriz|authoris|legal action|safe harbor|permission|consent` returns
**only** an unrelated "authorizing an app" line — no safe-harbour sentence exists — and every in-scope
entry is qualified *"Your own Basecamp accounts only."* Also `Fizzy … not eligible for bounties as
it's a free app`, so its public source is unpaid. Do not re-derive.

## Ranks 40-148, decided lines (read first-hand this tick)

- **exodus** (49): `$100`–`$100,000`, 123 resolved, Safe Harbor — but the only in-scope statement is a
  domain class (*"websites and subdomains underneath Exodus's control"*) and L38 requires
  `h1-<Your-HackerOne-Username>` in the `User-Agent`. Every named host sits in the *known-findings*
  table, i.e. out of scope. No exact origin → skip.
- **hostinger** (51): L26 *"we do not provide access to shared testing accounts. Instead, … must
  register a [Hostinger account]"*; Agency-plan testing needs a coupon by email.
- **coingecko-class table-only entries** — `coinbase` (48) L6 *"Please see the Scope page for more
  details"*, `oppo_bbp` (53), `circle-bbp` (107) L45 *"Signup a new account on [sandbox]"*,
  `insightly` (69, no asset list at all), `khealth` (74) L74 mandatory `User-Agent: … (h1)` + alias,
  `acronis` (81) alias + only docs/advisory hosts, `wickr` (101) L20 mandatory
  `wickrvrpresearcher_yourh1username`, `ripio` (102) hands out test credentials and requires a 2FA
  bypass, `arkose` (112) docs host only, `mergify` (111) Safe Harbor but no host, `coinmate` (108)
  1,846 chars and no host, `whoop` (113) *"We do not provide credentials. You are welcome to purchase
  or trial WHOOP"*.
- **flickr** (148): Safe Harbor and 175 resolved, but the only prose URL
  (`https://www.flickr.com/html.gne`) appears inside an **out-of-scope** carve-out about permitted
  HTML, and scope is deferred to *"the structured bounty table above"* (unreadable). No quotable
  origin grant → skip rather than overclaim.
- **whatnot** (150): full Safe Harbor section, but L41 *"To be eligible for a bounty, you must create
  your account using your HackerOne email alias"* — alias identity we do not hold; also already
  settled by earlier ticks.
- Unchanged from earlier notes: `stripe`, `plaid`, `zooplus`, `bumble`, `figma`, `remitly`,
  `evernote`, `superbet`, `bitmex`, `judgeme`, `newegg`, `polygon-technology`, `pornbox` (bans
  automated testing), `epicgames`, `stripchat`, `wisdomtree`, `deribit`, `temu`, `eero`,
  `doppler`, `torproject`, `chia`, `oasisprotocol`, `banco_plata`, `bumba`, `arc-bbp`,
  `linkedin`, `razorpay`, `bcny`, `freshworks`, `compass`, `fanduel`, `yuga_labs`, `netscaler`,
  `crowdstrike`, `8x8-bounty` — no exact prose origin, or an account/alias/UA gate.

## The researcher lane is grant-walled, not research-walled

The four cards before this one — `t_a851401c` (CLEAR), `t_ce8d1529` (Udemy), `t_56d2107d` (Sorare),
`t_c99aeb8b` (Hyatt) — all came up with an **empty `/workspace`** and had every granted origin answer
with a proxy-generated `403 destination not in scope` (`text/plain`, `elapsed_s` ≈ 0.00, no origin
headers). Positive controls from permitted hosts (`registry.npmjs.org` → 200, `hackerone.com/<h>.json`
→ 404 JSON) proved the socket and pacing worked in the same run, so this is missing grant data, not a
broken sandbox.

Consequence for the scout: keep creating the card — a walled card still produces a labelled
limitation — but put the probe in **step 0** of the card body, tell the researcher to stop after one
refused origin (capture the refusal + one positive control, label the hypotheses UNTESTED, write
`ledger.md`), and transcribe the policy bytes into `lead_settlement.md` so the run is not empty even
when nothing is reachable.

## T11 continuation: the grant answered, and the route table was still unmined

Run 1249 (card `t_8e46b6e9`) was **not** walled: `GET https://dicey.com/` → `302` with real Cloudflare
headers, 30 GETs, 22 minutes, zero findings. D1 refuted on-origin but walled at the data plane
(`config.service` hardcodes `https://api.dicey.com/v1/graphql`; `dicey.com/v1/graphql` and
`dicey.com/graphql` both 404 with the app's own document). D2 refuted with a byte-compared bogus-path
control, D3 (all documents `private, no-store`), D4 (correct entity encoding; WAF 403 not evaded),
D6 observed without impact (`.data` omits `Cache-Control`, but `cf-cache-status: DYNAMIC` and no
per-visitor fields).

Two rules fall out of it. **When the body names the program, a fully-refuted continuation still gets
a card — aim it at the surface the last run fetched but never mined.** Run 1249 captured
`/sitemap.xml` (100,524 B) and `/robots.txt` (4,959 B) and mined neither, testing six routes by hand;
card `t_54aeacc3` therefore opens the sitemap template walk weighted to the scope headings (bonus
points, payout), a bounded `.data` identity re-check, and the route-discovery manifest — and tells the
researcher explicitly not to re-fetch `/provably-fair`, `/casino`, `/casino/originals/*` or the same
six `/assets/*.js` bundles. **A heading-only grant covers the bare host it names, not its API
subdomain**: `api.dicey.com`, `cdn.dicey.com` and `sports-api.dicey.com` are not named by the prose,
so they are listed as out of grant rather than added as a convenience, and the highest-value thread is
reported as a capability wall, not a refutation.
