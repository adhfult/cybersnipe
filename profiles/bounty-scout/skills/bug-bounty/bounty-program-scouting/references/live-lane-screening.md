# Live-lane screening results (measured against policy JSON)

Fetched with `python3 fetch.py "https://hackerone.com/<handle>?format=json"` and scanned for
account-gating and unauthenticated authorizations.

## Account-gated (not autonomous: login/signup/verification required)
- superhuman: "Do not create more than 5 test accounts"; the $100,000 figure is a CTF doc-read, not a scope award.
- hubspot: trial account + API key required for API testing.
- shopify: must create a Shopify account and test only stores you created.
- blend-labs: borrower account via Sign Up on knox.beta.blendlabs.com.
- gitlab: "you must use test accounts"; gitlab.com testing needs alias accounts.
- coinspot: one test account with hacker alias required.
- vercel: free account signup required.
- airbnb: test customer accounts / test bookings required.
- epicgames: "only use an account you own that has been created for security testing".

## Unauthenticated authorization that does not help
- portswigger: "We deliberately allow unauthenticated access to Academy lab URLs
  (*.web-security-academy.net)" - wildcard of intentionally vulnerable lab hosts, so no bare
  origin can be named and lab-by-design behaviour is not bounty-eligible.
- deptofdefense: offers_bounties=false (VDP, no cash).

## Closed programs seen
- klarna, mozilla: submission_state=paused.

## Sandbox egress shape
- Directory mode only: `fetch.py https://www.hubspot.com/` -> "REFUSED: scope proxy denied".
  Only hackerone.com, www.hackerone.com, github.com, api.github.com, raw.githubusercontent.com.
- `scripts/active_testing_grant.py` is absent from the case workspace and /var is not mounted,
  so the prescribed grant check raises ModuleNotFoundError every tick.
