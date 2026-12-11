# Duplicate screening and lead discovery from the scout sandbox

## What the scout can actually reach

`fetch.py` allowlist is `hackerone.com`, `www.hackerone.com`, `github.com`, `api.github.com`,
`raw.githubusercontent.com`. Everything else is `REFUSED: scope proxy denied the request` — measured:
`rubygems.org` is refused. So a released *gem*/artifact's contents cannot be verified from the scout stage;
name that as a wall in the handoff instead of guessing the bundled dependency version.

`python3 -c` and heredocs are refused by the command guard (the whole command is blocked). Put every probe in a
`.py` file and run `python3 file.py`.

## GitHub issue search as the duplicate screen

`api.github.com/search/issues?q=repo:<org>/<repo>+<term>` works unauthenticated from the scout proxy and is the
only duplicate screen that returns real data (HackerOne hacktivity is a JS shell). Unauthenticated rate limit is
low (keep to ~10 queries/minute). Query the class, not the payload: `xss`, `html injection`, `security`,
`attachment content`, `sanitiz`.

Read `total_count` and the titles, not just the hits. Closed titles are the known-issue baseline to hand the
researcher so it does not re-report a fixed class; open titles are leads. On basecamp/lexxy this surfaced an open
issue (#1325) that the released gems bundle an older DOMPurify than the tag pins — a shipped-artifact defect the
source pin does not show.

## Lead pattern worth reusing: released bytes vs. vendor's later fix

A released artifact is a target when the vendor's own later commit, open issue, or security fix contradicts it:
pin the last release, read the fix on `main`, state that the fix is in no release (Trix 2.1.19 vs. the 2026-10-08
hardening; Lexxy gems vs. issue #1325). That is evidence the class is real and the shipped bytes are vulnerable,
which is what makes a short source run worth doing. Never present the vendor's issue text as a finding: it is the
baseline, and the card must say so.
