# Screening recipe (proven on 2026-11-25T21 tick, 70 policies re-fetched)

## Pass signature
The only programs the pipeline can actually work are those whose **policy prose** carries all four:

1. an exact, non-wildcard `https://host` named as a test target (not a link to the Scope tab),
2. a verbatim authorization sentence (`safe harbor`, `authorized conduct`, `CFAA`),
3. cash text (`$<n>` amount or an explicit per-severity payout statement),
4. no mandatory identifying request header and no credential hand-out you must request.

If any one leg is missing, skip the program; do not substitute inference for the quote.

## Failure modes seen in the wild (rank 0-40)
- **Scope deferred to the Scope tab** (`basecamp`, `anker`, `gitlab`, `spotify`, `plaid`, `coinbase`, `yoti`): policy text says "listed on our scope page" / "Structured Scope Section". Structured scope is unreadable unauthenticated, so no quotable asset exists -> skip.
- **No authorization sentence at all** (`portswigger`, `goodrx`, `affirm`, `mercadolibre`, `att`): rich cash tables, named hosts, nothing that authorizes testing. `att`'s only `authoriz*` hits are "Authorized Resellers" - regex hits are not authorization.
- **Mandatory request header** (`hilton` user-agent must contain HackerOne, `bykea` X-Bug-Bounty, `enjin` X-H1-Username, `eternal` X-Hackerone, `anthropic` X-HackerOne-Handle, `stripe`/`clear`/`twilio` X-Bug-Bounty): the researcher's grant is GET/HEAD only, so a required header is unmetable.
- **Named asset is the excluded one** (`snapchat` names only support.snapchat.com, which it excludes): wildcard-free host present but out of scope.
- **Wildcard-only scope** (`crypto` "any asset within Crypto.com's control"): cannot produce a bare host origin.

## Fast screen script shape
For each candidate: pull `https://hackerone.com/<handle>?format=json`, strip HTML, then per program print
`dollars = len($\d)`, distinct hostnames minus a skip-list (hackerone/github/google/example), mandatory-header hits, and the first two sentences matching `authoriz|safe harbor`. Sort: authorization present, no header, dollars>0, host count desc. Then read the top few in full - the regex only ranks, it does not decide.

## Pitfalls
- `python3 -c` is blocked in single-query mode; put every check in a named `.py` file (`grantcheck.py`, `screen.py`) and run `python3 file.py`.
- The kanban board reader truncates long task bodies (omh readback drops ~5 KB), so a CONTINUATION block appended at the very end can be invisible. Say so in `notes` rather than pretending the body was fully read.
- `scripts/active_testing_grant.py` is not mounted in the scout sandbox -> `has_grant()` is unrunnable, not False. Declare the exact policy-named origins anyway and tell the researcher to intersect with its gate.
