# When the grant check cannot be run

`has_grant(handle, workspace=...)` needs `scripts/active_testing_grant.py` plus `/var`; the bwrap
scout sandbox mounts neither, and `python3 -c` is refused unattended, so the command in the tick
body usually cannot execute. Treat that as **unverified**, never as a pass.

## Do not read the proxy 403 as grant state
The scout sandbox holds a read-only allowlist (HackerOne + GitHub hosts). Any target origin
answers `403 / 61 B / "denied by scope proxy: active HTTP testing is not authorized"` regardless of
which program you probe, because the *scout* may never contact targets. That byte-identical
refusal is proof of the scout's own scope, not of the program's grant. A null tick justified by it
is an over-read.

## What to card instead
A source-only card needs no grant: omit `in_scope_assets`, set `allow_active_testing: false`, and
make the card carry the depth (pinned sha, verbatim `file:line` excerpts, falsification steps) in a
comment, since the researcher has no GitHub egress and card bodies truncate near 2k.

Pick the program on two independent legs, not on rank alone:
1. cash screen — open, `offers_bounties`, resolved count, policy quote;
2. policy sentence that puts the **repository** in scope *and* a sentence that says how a source
   finding becomes payable (e.g. Basecamp: "In general, vulnerabilities in our open-source projects
   that don't translate into a vulnerability in our paid in-scope apps won't be eligible" — so the
   card must demand the chain to HEY, not just a repo bug).

Prefer repos whose code ships to a paid in-scope app over repos that are the free product (a free
app's own bug cannot translate, so it cannot pay).

## Reading `?format=json`
`structured_scopes` is absent for several programs (basecamp, superhuman return 0 entries; only
`can_view_scope_versions`). Record that as an enumeration limitation and fall back to the policy
text sections; do not report an empty scope list as "no assets".
