# Live candidates that need no account

Verified 2026-12-01 by fetching `https://hackerone.com/<handle>?format=json` for all 153
shortlist-eligible programs and reading `policy` verbatim. Re-verify before use: policies change
and the shortlist re-ranks each tick.

When the grant check is unrunnable (no `scripts/active_testing_grant.py`, no
`AUTHORIZATION.json`, `python3 -c` blocked by the sandbox command policy), these are the programs
worth naming in `handoff.json.parked_candidate` so the owner can issue a grant. Do not create a
live card for them without a verified grant.

## clear
- Cash: `offers_bounties` true, `submission_state` open, 103 resolved reports; no stated max.
- Authorized surface, no account needed: `https://www.clearme.com` and
  `https://web-edge.clearme.com`.
- Policy quote (section heading): `## Public Website (www.clearme.com & web-edge.clearme.com) Testing`
- Account quote: `CLEAR is not providing credentials into the H1 testing organization at this time.`
- Safe harbor: `Any activities conducted in a manner consistent with this policy will be considered authorized conduct and we will not initiate legal action against you.`
- Requires header `X-Bug-Bounty: HackerOne-<username>` on all testing traffic.

## portswigger
- Cash: $15,000 stated max, 126 resolved reports, open.
- Authorized surface: apex `https://portswigger.net` only; subdomains strictly out of scope.
- Quote: `SQL injection on portswigger.net` (payout example); `Non-whitelisted subdomains of portswigger.net are **strictly out of scope**. Do not test these.`
- Rate: `Unthrottled automated scanning - please throttle all tools to one request per second.`
- No safe-harbor sentence in the policy text: `active_testing_evidence` cannot be quoted, so it is a
  weaker grant target than clear.
- Academy labs are excluded from bounty; `We deliberately allow unauthenticated access to Academy lab URLs (*.web-security-academy.net)` is not a bounty surface.

## Re-scan 2026-12-01T16 — ranks 0-60 are all credential-gated
Re-read the 61 top-ranked eligible policies this tick. Every `unauthenticated` /
`publicly accessible` hit was an exclusion clause (CSRF in unauthenticated forms, publicly
accessible `xmlrpc.php`, ...), not a grant of anonymous testing; ranks 0-8 (superhuman, snapchat,
hubspot, affirm, deriv, bykea, goldmansachs, yoti, eternal) all demand self-created or
program-issued credentials. `clear` and `portswigger` stay the only two quotable options, in that
order, and neither is cardable without a verified grant. Do not re-scan 0-60 next tick.

## 2026-12-02T04 — ranks 0-35 re-read; hyatt and hilton closed
Re-fetched all 36 policies at or above the selection point (all HTTP 200, all open, all
`offers_bounties` true). Two programs that earlier write-ups left unaccounted are now screened out
on quotable text, so no future tick needs to re-open them:

- **hyatt (#18, 774 resolved)** — looks ideal (40+ explicitly named hosts, `No additional subdomains
  unless explicitly mentioned.`, a Safe Harbor sentence, and `Limit automation/rate scraping to 100
  requests per minute`), but its testing requirements are delegated to an unreadable HackerOne
  attachment: `Please review the F2216536`, and its account surface demands program-shaped test
  accounts (`Create World of Hyatt test accounts to these specifications:`). Scope ambiguity + a
  document the scout cannot fetch = skip, per the ambiguity rule.
- **hilton (#24, 481 resolved)** — Safe Harbor present and 56 exact hosts named, but it mandates a
  custom User-Agent on every request: `You must append the string "HackerOne" to your user agent for
  all HTTP/HTTPS traffic before performing any testing.` The standing grant schema carries origins,
  methods and a rate — not required headers — so this is not cardable, same class as deriv/bykea/
  priceline/trendyol/wealthsimple.

`clear` (#44) is also header-gated (`X-Bug-Bounty: HackerOne-<username>`), so **s-pankki (#35) stays
the lowest-ranked-but-first-passing entry**: single bare origin `https://www.s-pankki.fi`, Safe Harbor
sentence, no header token, no account needed for GET/HEAD, 139 resolved.

## Programs that look live but are not usable
- exodus: the unauthenticated hosts (`api.passkeys.network`, `fiat.a.exodus.io`) appear in a
  "Known Findings" table, i.e. already-reported duplicates; exchange/XOSWAP testing is forbidden.
- snapchat / airbnb / mercedes-style programs: scope lives only in the Scope tab, and policy demands
  test accounts; no quotable asset list in `policy`.
- toolsforhumanity: source-only is voided by policy (`...based solely on source code review without a
  working proof of concept ... are ineligible`), so it cannot serve as the source fallback either.
