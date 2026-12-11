# Lane settlement + top-15 leg screen (scout tick 2026-11-27T14)

## Refusal-class taxonomy (per-destination vs global)

The scope proxy has TWO distinct refusal classes; distinguishing them tells you whether the
host has armed *any* grant vs. simply not *this* origin:

- Global deny: `denied by scope proxy: active HTTP testing is not authorized` (61-63 B, every
  host incl. the hackerone.com control). Means no grant is armed at all (hyatt 2026-11-26T22).
- Per-destination deny: `denied by scope proxy: destination not in scope: <host>` — body length
  is `49 + len(host) + 1` bytes (63 B for `www.udemy.com`, 59 for `udemy.com`). Means the
  allowlist is live and non-empty, this origin just isn't in it (udemy 2026-11-27T14).

If the control (`hackerone.com/<handle>?format=json`) returns 200 in the same minute as the
target 403, the proxy is up and the refusal is authoritative, not an outage. A researcher with
eight target-named requests all byte-identical 403 and a live 200 control is UNTESTABLE
(grant absent), NOT a negative result.

## Top-15 cash programs all fail an autonomous leg

First-hand `?format=json` policy reads (all open + offers_bounties=true) on 2026-11-27 showed
every one of the top 15 ranked programs fails at least one leg that blocks an autonomous,
unauthenticated, exact-host case. The recurring legs:

1. Test-account requirement: superhuman, snapchat, basecamp, airtable, anker, eternal.
2. Mandatory identifying header (`X-Bug-Bounty`/`X-Hackerone`/`X-HackerOne`) — the sandbox
   holds no H1 handle: bykea, goldmansachs, eternal, anthropic, priceline.
3. Owner assistance (credential request form / assigned tenant): hypr-corp.
4. No exact host in prose (scope lives in the unreadable structured table): hilton, yoti.
5. No prose authorization sentence at all: portswigger, basecamp, airtable, hubspot, affirm.

Consequence: with no continuation block AND no grant AND no autonomous-ready program, a null
tick is the correct output — write handoff.json selected:null with the two-layer reason, plus
scope.json allow_active_testing:false. Never burn a card on an unarmed program: udemy/hyatt/deriv
each proved a card created without a grant dies in ~10 min with 0 target bytes.

## Reusable Safe Harbor / authorization regex

`(considered authorized conduct|considered authorized and exempt|constitute .{0,12}authorized
.{0,12} conduct|we will not initiate legal action|provides you authorization|will not bring a
(?:civil|DMCA))` — matches the prose authorization sentences actually in use (hypr-corp, anker,
snapchat's CFAA clause, eternal's CFAA clause). PortSwigger and several others have none.
