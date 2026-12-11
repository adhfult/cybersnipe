# Recovering lane history from `/sandbox/home` when case dirs are invisible

Sibling case directories (`/workspace/..`) are not mounted, so a scout tick cannot read the
previous run's `handoff.json` or `lead_settlement.md`. But `/sandbox/home` **is** a persistent
bind across runs and often still holds prior workers' scratch artefacts, named by purpose:

```
/sandbox/home/krisp-stamp-t_9fb218f9/HANDOFF.md          # prior card narrative + refusal classes
/sandbox/home/krisp-scope-refresh/policy_evidence.json   # pinned program JSON + policy sha256
/sandbox/home/krisp-scope-refresh/apply_scope_refresh.py
```

`ls /sandbox/home` first on every tick. It is the cheapest way to answer:

1. **Was this program tried before, and what did it cost?** → prior `HANDOFF.md`.
2. **What origins did the host actually provision?** → their `researcher-scope.json` values
   quoted in that handoff, or `policy_evidence.json`. This is the only writable-origin list you
   can obtain: the structured scope on hackerone.com is a JS shell and `has_grant()` has no
   `scripts/` mount to import from.
3. **Has the policy changed since that grant?** → compare the pinned `policy_sha256` with a fresh
   `https://hackerone.com/<handle>?format=json` read (scout egress allows it). A byte-identical
   policy means origins that were provisioned then are still policy-valid now.
4. **Is the grant window still open?** → `grant_expires_at`. A grant whose window closed days
   ago will read as inactive scope; know that before writing the card, and make the card's step 0
   a gate read that reports PARKED instead of spending probes.

Verified case (krisp): the 2026-11-18 read pinned body sha256 `3d96fc14…` / policy sha256
`bad3fbc1…` with grant_expires_at `2026-11-21T01:50:49Z` over six origins; the 2026-11-28 read
reproduced both hashes exactly, so the policy had not drifted in ten days and the only live
question was the grant window.

## Card shape that survives an unarmed target

Write live-host cards gate-first: step 0 reads `allow_active_testing`, `grant_expires_at` and
`eligible_http_assets`, prints them verbatim, and stops with status PARKED if any leg is missing.
Only the intersection of armed origins and policy-named origins may be probed. This turns the one
leg the scout cannot resolve into a recorded fact (the armed list, which the host can act on)
instead of nine refused CONNECTs and an empty result.

## `/sandbox/home` is not fixture-only

Notes written by other profiles also live there (`go/`, `.cache/`, `.config/chromium*`), so keep
new scratch dirs program-prefixed (`krisp-scope-refresh`, not `scratch`) and never delete another
run's directory.
