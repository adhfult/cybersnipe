# Step 0: separate egress failure from scope denial

Use when the authorized origin is unreachable at Step 0 and you must decide whether this is a
capability wall, a network fault, or a scope decision.

## The discriminating test

Send one read to a directory host through the same proxy socket, e.g.
`https://hackerone.com/<program>?format=json`, then compare with the origin's answer.

- Directory host 200 + origin returning a small local 403 whose body reads
  `denied by scope proxy: destination not in scope: <host>` (typically 65 B, 1-3 ms, no `Server`,
  `Date`, `CF-RAY` or `x-request-id`) => the network works and **the run's scope was never armed**.
- Both failing at the socket => proxy/egress fault.
- Origin answering with a WAF/JS challenge page => capability wall of a different kind; do not
  attempt evasion.

## CONNECT is not the discriminating test

A refusal on `CONNECT` — even for *every* host including `hackerone.com` and `example.com` — says
nothing about the target allowlist: measured on a HYPR case, CONNECT returned the host-named
`403 destination not in scope` for all four policy origins plus both controls, while an
absolute-form `GET https://hackerone.com/hypr-corp` on the same socket returned 200 that minute.
Only an absolute-form GET **per target host** settles it; here those four GETs returned the same
71-73-byte denial, which is what made the "allowlist never armed" verdict defensible at all.

## What to do with each verdict

**An out-of-window grant can present as `destination not in scope`, not as the `scope verification is
stale` sentence — so the absence of the staleness text is not evidence the grant is live.** Measured on an
airtable card whose file carried `in_scope: ["staging.airtable.com"]` with `verified_at` 3 d 19 h old and
`grant_expires_at` 87 h in the past: absolute-form `GET`, `GET?x=1`, `HEAD` and `CONNECT :443` all returned
the **same 70-byte** `denied by scope proxy: destination not in scope: staging.airtable.com`, while
`hackerone.com/<program>?format=json` returned 200 with bytes identical to a four-day-old capture. The four
shapes share one sha, which rules out a query rule, a method gate and a tunnelling-only block in one pass;
the control host rules out a dead socket. Compare the scope file's **mtime and `grant_expires_at` against the
dispatch / first-send instant** before deciding between "different program's grant" and "this grant's window
closed": here the file predated dispatch by four days, so it was the case's own expired grant and no amount
of re-shaping or retrying could help.

- Scope denial: record the exact refused bytes and sha256, retry the origin **at most once**
  60-120 s later, then block the card as `capability`. Quote `grant_expires_at` from the case's
  `researcher-scope.json` in the block reason — an expiry in the past is the usual cause, the
  other being a dispatcher that armed the run with directory hosts only because the program's
  structured scope was unreadable anonymously.
- Never edit `allow_active_testing`, `in_scope`, or the file's mtime to get past a denial. A card
  body is not an owner grant; rewriting the scope file moves the operator's authorization claim
  somewhere it was never issued. Refresh-style stamps that re-derive the flag from the real grant
  file are fine, and when the grant has expired they correctly write `false`.

## Why it matters for the record

An untested hypothesis is `NOT TESTED`, never `refuted`. If no target bytes exist, say so in the
ledger, keep the predicate model and its mutation test (they are the part of the harness that does
not need the target), and emit no `fix.patch` — a fix for behaviour never observed is fiction.
