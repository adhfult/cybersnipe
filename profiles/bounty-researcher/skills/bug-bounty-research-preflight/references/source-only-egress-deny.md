# Source-only card, proxy refuses the repo (measured 2026-11-29)

## What happened

Case: coinbase/cb-mpc, a **source-only** card (no active-testing grant, zero requests to any program host allowed).
The review needed only `github.com` + `raw.githubusercontent.com`. Every request to a source host returned the
identical 61-byte body `denied by scope proxy: active HTTP testing is not authorized`
(sha256 prefix `22c4973e59b794e0`).

## The two traps

1. **A `200` from `hackerone.com` or `registry.npmjs.org` proves the socket is alive — nothing more.** In the same
   window on the same socket, `hackerone.com/coinbase` (7,334 B), `hackerone.com/coinbase?format=json`
   (12,697 B, query accepted) and `registry.npmjs.org/` (2 B) answered 200 while `github.com`, `api.github.com`,
   `raw.githubusercontent.com`, `objects.githubusercontent.com`, `cdn.jsdelivr.net`, `raw.githack.com` and even
   `example.com` all returned the same 61 bytes. Those host classes are allowlisted independently, so do not read
   a directory/registry 200 as "the source grant is live".
2. **A grant file naming `source_assets` does not mean the proxy honours it.** `researcher-scope.json` landed
   15 s *before* the first probe with `status: inactive`, `allow_active_testing: false`, `in_scope: []` and
   `source_assets: [{url: "https://github.com/<org>/<repo>", ref: "HEAD", bounty_eligible: true}]`. The named
   asset was still refused. The correct diagnosis is "the proxy allowlist does not admit `source_assets`" — not
   "no grant exists" and not "egress is denied".

## Procedure

- Settle it with **one** GET of the grant's own source-asset URL plus the two controls. 403 on the asset while
  `hackerone.com` 200s is conclusive; a 17-request battery re-derives the same fact.
- Re-probe once at ~T+90 s (the allowlist can populate late). Two refusals spread over minutes is enough.
- Then `block(kind="capability")` naming the wiring gap, and offer the alternative fix (mount a checkout / blob
  bundle into the case workspace so the review needs no egress). Say plainly in the comment: *do not re-dispatch
  unchanged — it returns the same 61 bytes.*
- Still ship what the wall allows: `findings.json` with every lead marked `untested` (never `killed` — a wall is
  not a negative) plus the exact first read that would settle each, `report.md`, a card-specific `ledger_<task>.md`,
  and `requests.jsonl` as the audit log. Verify program/ policy quotes from the live directory record the same way;
  that part still works and keeps the card economically grounded for the next run.
- Record the ordering honestly when the grant file appears after the workspace was first listed empty: state the
  mtime, the first-probe time, and the delta, instead of rewriting the story as if the file was always there.
