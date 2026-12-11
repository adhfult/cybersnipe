# Extract scope hosts from policy TEXT, not from `https://` URLs

`?format=json` gives you `policy` and nothing structured, so the only source of an origin is the policy prose.
A host-finder that matches `https://([A-Za-z0-9.]+)` misses most real scope statements. Measured 2026-11-24.

## The three shapes a policy actually uses

| shape | real example | `https://`-only regex |
|---|---|---|
| markdown table | Trendyol: `\| Trendyol \| Web / API \| www.trendyol.com \|` under *"Our core target assets are listed in the table below."* | **missed** |
| backticked wildcard | Priceline: *"``*.priceline.com`` is in scope"* | **missed** |
| plain domain sentence | Grindr: *"...not excluded subdomains of grindr.com, grindr.io, grindr.mobi, and grindr.work"* | **missed** |

A `https://`-only pass therefore emits "no in-scope host named in policy prose" for programs that name their
scope perfectly well — and that verdict is what closes a program. It nearly closed Trendyol (rank 27, a
server-rendered scope table naming the storefront) and it is why the previous tick's table lists reddit,
wealthsimple and matomo under "no host in prose" when all three do name assets.

Use a bare-domain matcher instead: find every `[a-z0-9*][a-z0-9.*-]*\.[a-z]{2,12}` token, then drop the
noise list — `*.hackerone.com` / `docs.hackerone.com`, third-party vendors (owasp, mitre, apple, google, aws,
stripe, paypal, zendesk), CDN/asset extensions (`*.png`, `*.js`, `*.css`), and email domains from alias
instructions (`wearehackerone.com`). What survives is usually the scope.

## Wildcard vs. exact host is a grant question, not a formatting question

The scope file the host provisions is keyed by exact origin; a wildcard policy domain yields apex/www only.
So when the policy says `*.wealthsimple.com`, plan for `https://www.wealthsimple.com` and ask whether the
application actually lives there. Wealthsimple is the cautionary case: the safe harbor is clean and the table
pays $500-$20,000, but the app needs Canadian KYC while the provisionable www host is the marketing site.
Prefer a policy that names `www.<app>.com` as the asset itself (Trendyol) over one whose interesting surface
sits behind a wildcard subdomain.

## `max_payout` in the shortlist is a regex over marketing copy

Verify it before repeating it. `goodrx` carries `max_payout: 20` / `payout_confidence: "stated"` because its
policy contains *"we've helped people save more than $20 billion since 2011"*. Its real policy states no bounty
amount at all. Conversely a real table can be invisible: Wealthsimple's `| Critical | 20,000 |` has no `$`, so a
`$`-anchored extractor reports 0.

Rule: quote the payout table row if one exists; otherwise report `max_payout: null` and say the cash evidence is
`resolved_report_count` + the policy's own bounty language. Never pass a shortlist number through as fact.

## Re-derive earlier ticks' "no host in prose" verdicts

Those verdicts are claims from a tool with the defect above. When the ranks they closed sit above the one you
are about to card, re-run the extractor (bare-domain version) on them first; on 2026-11-24 that reopened
reddit (`*.reddit.com`), wealthsimple (`*.wealthsimple.com`), matomo (`*.matomo.org`) and notion
(`notion.so`, `notion-static.com`, `*.notion.site`) — all of which had been filed as hostless.
