# Scope-stamp refresh cards (verified_at only, zero traffic)

Use for cards that say "refresh `verified_at` in a case `researcher-scope.json`, send no traffic".

## Check reachability before promising anything

1. `cat /proc/self/mountinfo` — the `-> /workspace` source line names the *one* case dir bound
   for this run. If it reads `cases/default` (the shared default dir), the target case dir is
   invisible: `find / -name researcher-scope.json` returns nothing and no path under
   `bounty-workspace/cases/<case>` exists. That is the card's own block condition; a stamp you
   cannot read back must never be claimed.
2. A zero-traffic card usually carries **no** egress authorization, so a "fresher read" is
   impossible from inside it: `CONNECT hackerone.com:443` through `/run/scope-proxy/proxy.sock`
   returns `403 Forbidden` / `denied by scope proxy: active HTTP testing is not authorized` even
   for a directory host. Cards that fetched policies successfully (CLEAR, krisp t_61512fd1) had
   their own egress grant; do not assume yours does.

## The timestamp is the trap

A pinned read from an earlier card is usually **already older than `MAX_SCOPE_AGE` (24 h)** by
the time the stamp card runs. Do the arithmetic before writing: if `now - pinned_read > 24 h`,
stamping that value produces a file that is born stale — it looks fixed, still denies pre-CONNECT,
and fails the card's own "within 24 h of write time" acceptance. Say so plainly and block; do not
stamp to close the card.

## Leave a tested host-side tool, not prose

When blocked, the useful deliverable is a one-field script the host can run:

* requires `--verified-at` explicitly and refuses it when >24 h old or in the future;
* aborts if `in_scope` lost a main-scope root, `paths != ["/"]`, methods leave GET/HEAD, or
  `requests_per_second` drifted;
* compares pre/post objects with `verified_at` removed and aborts if anything else moved;
* atomic replace, then re-read from disk, re-parse JSON, re-check the invariant, print sha256.
* self-test on synthetic fixtures (refusals + one-field apply) and quote the pass count.

Drop it in the sandbox-home dir — host-visible at
`/var/lib/hermes/.local/state/hermes-bwrap-sandbox/default/home/<dir>` — and give that absolute
path. Do not reuse an older republish script that also rewrites `allow_active_testing`,
`grant_expires_at`, `notes` or `policy_evidence`: those are scope-affecting changes a stamp card forbids.

Re-derive a pinned policy sha from the stored raw body (hash the `policy` field) before citing it;
that proves the evidence file is self-consistent even when it cannot be refreshed.
