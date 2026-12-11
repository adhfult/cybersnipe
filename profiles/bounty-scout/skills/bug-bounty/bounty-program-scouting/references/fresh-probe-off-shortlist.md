# Off-shortlist brand probe — the cheap way out of an exhausted shortlist

> Newer, cheaper route when the shortlist is saturated: the sitemap `lastmod` slice (183 fresh handles in one
> 12-minute run at the 2026-11-20 cutoff, yielding `common_codes`). See
> `references/tick-2026-11-26T19-fresh-slice-common-codes.md` before probing brand handles again.

Measured 2026-11-25T00Z. When every `eligible` entry fails a screen, do **not** conclude a null tick and do not
re-walk the 152 policies a third time. Probe ~90 well-known brand handles directly; the shortlist only screens
~600 of ~34,500 programs per pass, so big cash programs are routinely absent from `eligible`:

```
GET https://hackerone.com/<handle>?format=json     # open + offers_bounties + resolved>0 + len(policy)>500
```
90 handles cost about 3 minutes and returned **11** cash+open programs the shortlist had never listed.

## Those 11 and the exact line that kills each (all substring-verified)

| handle | res | killed by |
|---|---|---|
| paypal | 2520 | `X-PP-BB: HackerOne-<username>` — mandatory identifying header, brands named in prose (`https://www.paypal.com`, venmo, xoom, braintree, loanbuilder, hyperwallet). **Best near miss in the file**: if the pipeline ever holds a handle this becomes the top live target |
| slack | 2381 | `Conducting vulnerability testing of participating services using anything other than test accounts` |
| github | 2217 | `you must use accounts you own` |
| cloudflare | 450 | `All attacks must be executed against your own Cloudflare Account.` (44 KB policy; PoC mandatory) |
| vimeo | 1726 | `please only use your own accounts` |
| uber | 2698 | `Do perform testing only using accounts that are your own personal/test accounts.` |
| instacart | 574 | `you should create multiple test accounts` |
| robinhood | 152 | `X-Test-Account-Email: <TestAccountEmail>` + test account |
| doordash | 35 | `create a DoorDash account using your wearehackerone.com email address` |
| brave | 624 | **no cash and no authorization sentence at all** (`$`+digit = 0, `legal|safe harbor` = 0) despite naming six live origins in prose (`https://search.brave.com`, `https://api-dashboard.search.brave.com/`, `https://account.brave.com/`, `https://talk.brave.com`, `https://creators.basicattentiontoken.org/`, `https://subscriptions.bsg.brave.com`). Cannot be selected outside the shortlist: nothing to quote for cash. Re-check before writing it off — its policy changes often |
| yelp | 541 | names **no host** (`We'd love to have you muck around with our web apps, mobile apps, and infrastructure`); deriving `www.yelp.com` would be inventing an origin |

Also in the same probe and out for other reasons: `linkedin` (no host in prose, no `resolved_report_count`),
`moonpay` (no host at all — only hackerone.com docs links), `discourse`/`nodejs`/`mozilla`/`imgur` (paused),
`blockchain`/`fireblocks`/`1password`/`netlify` (disabled), `duckduckgo`/`coursera`/`khanacademy`/`docusign`
(`offers_bounties=false`), `kraken`/`binance`/`bitfinex`/`gotaddy`-class handles (stub records: `name` is a person).

## airbnb survived the probe and is the fallback worth reaching for

`hackerone.com/airbnb`: `open`, 1,696 resolved, usd, `Our maximum bounty is $25,000 USD.` (Highest Impact
$18k–$25k / Lower Impact Critical $5,000, Medium $500–$1,000, Low $250), safe harbour
`Provided that you’ve made a good faith effort to abide by this policy, we will not take legal action against
you or ask law enforcement to investigate you.`

It is the one live program that **documents a test environment in prose**:
`**HotelTonight Mobile Web App**` / `* Accessible from https://www.hoteltonight-test.com ...` and
`**HotelTonight Mobile APIs**` / `Mobile APIs that power our mobile apps are located at:` /
`* api.hoteltonight-test.com` / `* places.hoteltonight-test.com`. Highest Impact Scope is the wildcard
`*.airbnb.com`, so `www.airbnb.com` is the only concrete production host derivable (the policy's authoritative
`policy_scopes` page is a JS shell / 401 publicly).

Traps: the policy **documents self-provisioned test accounts** (`using a fake credit card`) — we never create
one; `Ensure you use test accounts and data.` is satisfied because the HotelTonight environment holds only
synthetic data. It **asks** for a custom header with the H1 username inside its report-detail list (`e.g.
"X-HackerOne-Researcher: <H1 username>"`) — soft phrasing, omit and disclose (braze precedent), unlike
paypal's mandatory `X-PP-BB`. Out-of-scope floor includes `Publicly accessible login panels`,
`CSP Weaknesses`, `Software version disclosure`, `Email enumeration / account oracles`, and
`Techniques allowing you to view user profile photos (these are considered public)`.

The HotelTonight test env dates from the 2019 acquisition: a card there needs a **Phase-0 reachability gate**
(one `GET /` per origin, ≤15 min) and `UNMEASURED`, never `REFUTED`, if the names do not resolve.

## Mechanic: do not base64-attach a 13 KB policy
`kanban_attach` needs the whole payload inline, and a 17.9 KB base64 blob risks being truncated in the terminal
read — a corrupted attachment is worse than none. If a card body promises a policy attachment you did not ship,
correct it with `kanban_comment` on the card (bodies are not editable) and tell the researcher to fetch
`?format=json` itself and verify the sha256 you recorded.
