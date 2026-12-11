# Shortlist rejection classes (verified by reading policy JSON)

Evidence from scout runs against `program_shortlist.json`. Read this before re-fetching these
handles: every entry below was read in the program's own `?format=json` policy text and failed a
hard screen. Quote the failure class when a later tick needs to justify skipping it.

## Barrier classes that kill a live card

- **identity header** — policy mandates a per-request header containing an H1 username
  (`X-HackerOne: [H1 username]`, `X-HackerOne-Researcher: <H1 username>`). We have no H1 account,
  so traffic would be unattributable and bounty-ineligible. Examples: `8x8-bounty`, `airbnb`
  ("e.g. X-HackerOne-Researcher", advisory but program-wide), `evernote` (automated scanning only).
- **alias or account provisioning** — testing requires accounts created with a `@wearehackerone.com`
  alias, a trial portal, or credentials handed out by the owner (form / invitation e-mail).
  Examples: `hubspot`, `affirm`, `gocardless_bbp` (sandbox accounts with H1 alias),
  `hypr-corp` (Google Form + invitation), `basecamp` (own accounts only).
- **no in-scope host in prose** — scope lives only in the JS `policy_scopes` shell, or prose names
  only app stores / chat links. Examples: `snapchat` (scope tab; support.snapchat.com explicitly
  out), `trendyol`, `bykea` (only t.me / whatsapp links), `greenhouse` (no host at all).
- **no authorization sentence** — policy names hosts and pays, but never says testing is authorized
  and has no safe-harbour paragraph, so `active_testing_evidence` cannot be quoted. Examples:
  `portswigger` (apex-only, 1 req/s, no authorisation text), `yoti`, `affirm`.
- **forbids active testing** — `eternal` ("doesn't permit/allow for active hunting or testing").
- **wildcard-only** — only `*.host` is named, no bare host, so no origin can be declared:
  `goldmansachs` (`*.gs.com`, `*.marcus.com`, `*.gsam.com`).
- **source-only** — no live host; the source row cannot pay for logic (`supply-only`/`not-named`):
  `enjin`.

## Clean shape (what actually passes)

Single bare `https://host` (no wildcard, no port) + a verbatim "activities conducted in a manner
consistent with this policy will be considered authorized conduct" paragraph + no identity header,
no alias, no account provisioning + a public unauthenticated surface. `s-pankki`
(`https://www.s-pankki.fi`, 139 resolved) is the reference example; `gocardless_bbp` and `evernote`
have the clean safe-harbour text but fail on accounts / header respectively.

## Ordering note

Shortlist order is not payout order (`airbnb` with a stated $25,000 sits below several `max_payout: 0`
entries). Take the highest-ranked entry that clears the screens above; do not sort by payout.
