# Grant + evidence pitfalls

## Unprovisioned case: `active HTTP testing is not authorized` on every host

Signature (observed on an Airtable live-app card, 2026-12):

- absolute-form `GET https://<target>/` → 403 `denied by scope proxy: active HTTP testing is not authorized` (167 B)
- the same message, byte-identical (same sha256), for `example.com` — a host that is not on any allowlist
- `hackerone.com/<program>?format=json` → 200 on the *same* socket, twice, minutes apart (transport alive)
- `/run/scope-proxy/` holds only the generic `proxy.sock`, inode mtime *older than the dispatch*
- the mounted case dir is empty: no `researcher-scope.json` at repeated checks

Read it as **grant-level, not destination-level**: a scope-list refusal names the destination
(`destination not in scope: <host>`); this text names no host, so it is evaluated before the
destination. Discriminate with one sha256 comparison against a never-listed host plus a 200 control —
do not burn the window re-shaping paths, methods or query strings.

Action: `kanban_block(kind="capability")` naming (a) the missing `researcher-scope.json`,
(b) the missing per-case socket, (c) the socket mtime as proof it was never provisioned for this
dispatch. Leave the self-tested battery + a card-specific `ledger_<task-id>.md` behind so re-dispatch
is minutes. Record `0 bytes reached the target` and `nothing refuted` — no payload was ever reflected.

## Stale vs missing scope file

- Never re-stamp `researcher-scope.json` yourself.
- A stale `verified_at` produces `scope verification is stale (age X > 1 day)`; a stale *file* is not
  the same as a refusal — probe once before believing it.
- `scope.json` can appear seconds *after* the first probe. Check `ls -la` + `stat` and record the
  ordering honestly rather than claiming you ran under a gate that did not exist yet.

## Reads that quietly weaken a finding

- Program policy supersedes the card's focus list. On Airtable, "missing HTTP security headers" is
  explicitly out of scope, so cookie-flag work only counts for *sensitive* cookies with an exploit.
- Two captures of the same policy JSON minutes apart: diff the parsed bodies (not the envelope) before
  quoting; envelope bytes differ while the policy text is identical.
- Manifest every capture: `sha256  path  bytes` in `evidence/SHA256SUMS`, so a silent clobber or a
  placeholder body (identical hash across unrelated paths) is loud rather than plausible.
