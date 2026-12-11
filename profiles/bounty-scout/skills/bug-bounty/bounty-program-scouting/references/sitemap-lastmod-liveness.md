# Sitemap liveness filter

The sitemap letter pages (`hackerone.com/sitemap.xml?first=a..z`) mix program pages with hacker
profiles, so blind `?format=json` sampling wastes ~92% of requests on profiles. Two cheap filters
cut that to almost nothing:

1. **`priority` separates the two kinds.** Program pages carry `<priority>0.7</priority>`; profiles
   carry `0.6`. Parsing on `0.7` yields the whole program set (~6.3k handles across 26 letters) in
   26 requests instead of hundreds of thousands of candidates.
2. **`lastmod` is a liveness proxy.** An entry's `lastmod` moves when the program page changes, so
   `lastmod >= <previous year>` selects programs that are actually alive. In one run: 6,272 program
   handles, 769 with `lastmod` in the current year and 823 with `>= previous year`, versus ~4.9k
   frozen at 2018 (dead or archived). Fetching only the 823 cost ~18 min and produced 214
   `submission_state=open` + `offers_bounties=true` programs — a far better rate than stride
   sampling, which needed ~984 fetches for 81 program bodies and 9 open+cash.

## After the sweep, screen on policy text, not on flags

For each open+cash record, require all four before selecting: a cash amount in the prose, a verbatim
authorisation/safe-harbour sentence, a bare `https://host` named in prose (the structured scope table
is a JS shell — `/<handle>/policy_scopes` returns ~1.8 KB of nothing), and no account-creation or
`@wearehackerone` registration mandate. `offers_bounties=true` alone proves nothing, and a policy can
pay handsomely while containing **no** authorisation sentence at all (PortSwigger: $15,000 critical,
zero safe-harbour text) — that is a skip, not a grant.

## Quote discipline

Pull every quote from the fetched policy bytes **by line number** and assert it is a substring before
writing it anywhere. When quoting a second program's policy in a settlement, read it from that
program's own record — a helper that indexes line `n` against the wrong policy silently produces
plausible-looking text that fails verification.

A table row under an `**In scope:**` header is a legitimate per-asset quote; concatenating the header
and a later row with a space creates a string that is **not** a substring of the policy and the
contract check will (correctly) reject it.
