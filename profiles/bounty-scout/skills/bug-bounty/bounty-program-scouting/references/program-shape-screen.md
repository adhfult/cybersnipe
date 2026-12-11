# Program-shape screen (learned running the pipeline, 2026-11)

Read this before walking `program_shortlist.json`'s eligible array. The array is policy-screened for
cash but says nothing about whether THIS pipeline can work the program.

## Three screens that decide selection faster than payout does

1. **Can any origin be quoted?** The HackerOne structured-scope tab is a JS shell to an
   unauthenticated client, so scope is legible only where the *policy prose* names a host. A program
   whose policy says "in scope per the Scope tab" is unquotable no matter how much it pays — the
   highest-ranked entry in the shortlist is often exactly this (e.g. snapchat rank 0). Skip it and
   say why; do not infer origins from a program's reputation.
2. **Does the testing route require an account?** Any of these closes the program to an autonomous
   run, because the pipeline forbids login/signup/verification/payment:
   - "please use test accounts" / "Create a free account at ..." (snapchat, coda)
   - trial-portal signup as the stated testing method (hubspot: `offers.hubspot.com/free-trial`)
   - request-an-account flows for enterprise features (airtable)
   A program can still authorize anonymous testing of named hosts while gating the app; that is the
   shape to look for, not the reverse.
3. **Are the priced bug classes reachable with GET/HEAD?** Prefer programs whose own payout table
   names read-path classes: path traversal / arbitrary file read, reflected injection, IDOR on read
   endpoints, open redirect (low but real). Cross-tenant IDOR, stored XSS and account-takeover chains
   need writes or sessions — they cannot be confirmed by this pipeline and the card will burn.

## Authorization evidence is a separate axis from cash

- Cash: quote the payout sentence ("Critical - $15,000 ... SQL injection on portswigger.net").
- Authorization: quote a sentence that permits contact. Some programs have a real safe-harbor clause
  (notion: "Any activities conducted in a manner consistent with this policy will be considered
  authorized conduct"); some only declare a scope (airtable: "Only perform testing against our web
  staging environment at staging.airtable.com").
- Some have **neither** — portswigger's policy contains no 'authoriz', 'safe harbor', 'permission'
  or 'legal action' sentence at all. Its paid targets are named on the apex host and the only scoping
  prohibitions are subdomain targeting and unthrottled scanning. Report that as
  `active_testing_evidence_gap` with the verbatim fragments, do not manufacture a grant sentence.

## Report the policy's own dead ends into the research card

The best scout artifact is not a hypothesis, it is the list of lines the program already closed.
Most mature policies carry a "common mistaken reports" section (deliberately-shared links, known
bypasses, "we already scanned our site", by-design code execution). Copy those verbatim into the
card so the researcher does not spend a 90-minute budget confirming a documented non-finding.

## Grant state is unreadable at scout stage

`has_grant()` cannot run here: `python3 -c` is refused in single-query mode and the module import
fails because only the case directory is mounted. Record `UNRUNNABLE` — never `False` — and create
no card only when the researcher-side ledger says the gate is absent. Tell the researcher in the
card to read its own ledger first and to stop within 10 minutes, honestly, if it is inactive.
