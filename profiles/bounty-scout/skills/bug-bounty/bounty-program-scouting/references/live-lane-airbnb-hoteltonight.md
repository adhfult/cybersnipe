# airbnb / HotelTonight test environment — the live lane that survived 2026-11-26T11

Carded **`t_e68b80af`** (case `research-airbnb`) on 2026-11-26T11 by scout `t_073fe95f`. Shortlist rank 40
($25,000 max, 1,696 resolved). This is the first tick to card it; the 2026-11-25 off-shortlist note called it
"the fallback worth reaching for" and it was still uncarded a day later.

## Live record and the quotes that carry it

`offers_bounties=true`, `submission_state=open`, `resolved_report_count=1696`, policy 12,698 chars,
policy sha256 `520365c9a33dc3deea65c4f608cae52f06fbb587be9c7623eb2fc716788be869`,
payload sha256 `810e30f380ab21f1384acb48643d5881b645a013f8d3e250a11815dec1284706` (2026-11-26T11:14Z).

- Cash: `Our maximum bounty is $25,000 USD.` plus a per-severity table. HotelTonight sits in
  `## Lower Impact Scope` → Critical $5,000 / High $3,000 / Medium $500-$1,000 / Low $250.
- Authorization: `Provided that you’ve made a good faith effort to abide by this policy, we will not take legal
  action against you or ask law enforcement to investigate you.` (curly apostrophe — a straight-quote copy
  fails the substring check).
- Assets, all in `## Lower Impact Scope` as backticked bullets: `` `hoteltonight-test.com` ``,
  `` `api.hoteltonight-test.com` ``, `` `places.hoteltonight-test.com` ``, and the test plan names
  `https://www.hoteltonight-test.com` ("if using a desktop browser … mobile user-agent").

## Two readings a future tick must not re-derive

1. **The `## Applicable to HotelTonight` property list sits under `# Out of Scope Vulnerabilities`.**
   `hoteltonight.com`, `hoteltonight.build`, `hoteltonight-test.com`, `partners.hoteltonight.com`, iOS app and SSO
   are bulleted there. Read in context the bullets scope the exclusion list to those properties; the paid scope
   is `## Lower Impact Scope`, which lists the same test hosts. Record the ambiguity; do not resolve it by
   widening to production.
2. **Accounts are an instruction for authenticated testing, not a gate.** `Researchers will need to self-provision
   the customer accounts by signing up using their email on our mobile web app.` and `Ensure you use test accounts
   and data.` We create none, so the lane is unauthenticated GET/HEAD and every authenticated class is parked.
   Same class of misread as hyatt L56 and ring's UA line.

## Envelope and policy conditions

`GET`/`HEAD` only; the documented flows (`?client_loginWithOTPAndPhone=control`, test card
`4111 1111 1111 1111`) are POST and account creation, so out of envelope. `No testing on real user data permitted
for any HotelTonight assets.` The custom header ask (`X-HackerOne-Researcher: <H1 username>`) is soft — inside a
report-detail checklist, prefixed `e.g.` — so omit it and disclose (braze precedent). `Do not perform brute force
testing to determine whether rate limiting is in place` and `Unvalidated or unreproducible scanner results` are
out of scope: small hypothesis-driven GETs only, no crawl, no wordlist.

## Reachability is unmeasured, and that is the lane's main risk

The scout egress allowlist is directory hosts only, so none of the four origins could be probed from the scout
side. The environment dates from the 2019 HotelTonight acquisition and may be dark; the card therefore opens
with a four-origin census + one control, a ≤15-minute stop, and the `403`/66 B vs `502`/72 B classification
from `SKILL.md`, then a capability-block with the byte-exact failures rather than a long run against a dead host.
Duplicate risk is high and UNMEASURED (1,696 resolved); the card tells the researcher to argue duplicates before
spending requests.

## Fresh policy facts on neighbouring handles (2026-11-26T11, 41 fetches, 0 failures)

Handles whose *current* bytes close them — do not re-fetch to re-derive next tick:
`snapchat` (scope deferred to the Scope tab; only prose host `https://support.snapchat.com/` is explicitly NOT in
scope), `goldmansachs` (0 authorization hits in 33,172 chars + `X-Bug-Bounty`), `eternal`/`anthropic`/`temu`
(`X-Hackerone`/`X-HackerOne`), `wealthsimple` (`X-BUG-BOUNTY`, no prose host), `meesho_bbp` (`X-Hackerone` +
`h1-username`), `wellsfargo-bbp` (`X-Bug-Bounty`), `audible`/`eero` (mandatory researcher UA), `semrush`
(`X-hackerone`), `klarna` (`submission_state=paused`), `reddit`/`flutteruki`/`starbucks_china`/`starbucks_japan`
(no authorization sentence), `yoti` (no authorization; `developers.yoti.com` prohibited),
`epicgames`/`bookingcom`/`greenhouse`/`shein`/`rockstargames` (no authorization, no prose host), `judgeme`
(names `judgeme-pentest.myshopify.com` but zero cash text), `torproject` (website out of scope),
`palantir_public` (only prose host is `disclose.io`).
