# Live-lane screening: priceline (selected 2026-11-18T11) and the ranks that keep failing

Companion to the "Programs screened and skipped" list in SKILL.md. These are measured results with quotes, so
a future tick does not re-fetch and re-read the same policies.

## Ranks 6-19: what the policy text actually says

| rank | handle | resolved | why it fails |
|---|---|---|---|
| 6 | goldmansachs | 526 | 33k-char policy, 28 account hits incl. *"Register accounts using your `<username>@wearehackerone.com` addresses."* The **only** prose hosts are `example.com` and the H1 disclosure guidelines — scope-table-only. |
| 8 | yoti | 118 | the one prose host is `datacollection.scan.yotiai.algorath.com`, and its own instructions require a **Gmail login** (*"log in using a Gmail account"*); the rest are docs/pricing pages. |
| 9 | eternal | 1,341 | the biggest resolved count in the list, and it still fails: the policy prose names **no** asset at all (only links to the googleplay/zomato programs) and says *"please use test accounts"*. |
| 11 | anthropic | 521 | no in-scope host in prose (H1/ToS links only) plus *"you **must** use your `@wearehackerone.com` email address when creating any accounts"*. |
| 13 | semrush | 853 | no in-scope host in prose; *"Test only with your own account(s)"*. |
| 15 | reddit | 725 | 13,840 chars with **zero** authorization/safe-harbour sentence, and *"In-scope domains — Check the Scope tab"*. Line 9 calls subdomains of reddit.com "fair game", but no bare origin can be named from prose. |
| 17 | flutteruki | 578 | brands in scope by name, hosts table-only (*"Please carefully review the scope section"*), a UK/IE IP recommendation, and *"your own account (or a dedicated test account)"*. |
| 19 | udemy | 505 | **passes** — `www.udemy.com` named plus a Safe Harbor section. The fallback if priceline stalls, not a second card. |

Rule of thumb this tick confirmed: a high `resolved_report_count` says nothing about workability — eternal
(1,341) and semrush (853) both fail on scope prose.

## priceline: the first program where all four legs hold

Rank 16, 643 resolved, 9,650 chars. Quotes, all substring-verified against the live `?format=json`:

- scope in prose: *"`*.priceline.com` is in scope. However, the decision of the program to reward any reported
  asset under it will be dependent on the impact of the reported issue and the purpose of the reported asset."*
- literally named live surface: `https://www.priceline.com/penny` (the Penny assistant), with *"Help us test it
  out"* and its own guidelines section.
- a **real** grant rather than a presupposition: *"Any activities conducted in a manner consistent with this
  policy will be considered authorized conduct and we will not initiate legal action against you."*
- the unlock goodrx never had: *"Presence of `X-Bug-Bounty:your-HackerOne-username` header in your request is
  must to avoid possible blocking since priceline has WAF and necessary security measures in place."* The
  program hands you the way past its own WAF — put that header in the card body, and treat a block **with**
  the header as a capability result rather than a finding.

No path-based exclusions exist (unlike goodrx's four scanning-refrained prefixes). Exclusions are by class and
by write behaviour, so `excluded_paths: []` is correct, not lazy. Reportable classes the program itself lists:
business-logic bypass, pricing manipulation, PII access, prompt injection **leading to sensitive internal
disclosure**, SSRF, injections, XSS, data poisoning. Known issues therefore **not** findings: Penny jailbreak,
system-prompt disclosure, competitor discussion. The GET/HEAD envelope makes the write half of pricing
manipulation unreachable by construction — no booking, no purchase, no account.

Lane state: card `t_350ec1fe`, case dir `/var/lib/hermes/bounty-workspace/cases/research-priceline`,
hypotheses H1 conversation-object IDOR on the Penny surface / H2 read-side price influence / H3 shareable-GET
XSS / H4 GET-reachable logic bypass. Continue this lane instead of re-screening it.

## A recycled continuation block can lag a whole card behind

The 11:18Z goodrx block still carried H1/H2 as open while card `t_0be3f980` had already completed at 10:31Z
with both closed capability-blocked and `program_status: "exhausted from this sandbox"`. The generator had not
picked that card up yet. Before honouring a continuation, read the program's **newest** card in the
dispatcher's recent-work list (the block names the older one): an exhausted program is a settled one, and the
correct move is a fresh selection, not another tick of the same failed probes.
