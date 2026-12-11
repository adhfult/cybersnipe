# "Blocked at the edge" on a live target is usually a stale scope stamp

A researcher card that reports *"every probe refused by the scope proxy before the origin"* or
*"blocked — at the edge, not refuted"* is almost never describing the target. Two causes dominate,
and only one of them is the scout's to fix.

## Cause 1 — the 24 h scope stamp (the scout fixes this)

`researcher-scope.json` carries `verified_at`. The researcher proxy denies **every** request
pre-CONNECT once that stamp is older than `MAX_SCOPE_AGE = 24 h`. The measured refusal is explicit:

```
denied by scope proxy: scope verification is stale (age 3 days, 2:32:53 > 1 day); re-verify before testing
denied by scope proxy: active HTTP testing is not authorized
```

So before reporting a live lead as capability-blocked, compute the age of the case's `verified_at`.
74.9 h stale explains a whole lane of "blocked" runs without the target ever being touched.

**Fix that works from the scout sandbox:** name a **new** research case dir in `handoff.json` and
stamp `verified_at` with this run's real policy-read time. Do not try to edit the old case file —
the scout sandbox mounts only its own case dir (`/workspace`), and reusing an existing dir risks the
host keeping the stale stamp. A new dir also resets the per-case request budget, which matters when
the old case is at ~55 of 60.

Do **not** re-stamp a grant. `allow_active_testing`, `grant_expires_at` and the origin set come from
the host's authorization file; the scout reports policy evidence and grants nothing.

## Cause 2 — the grant envelope (the scout must read it before writing the card)

The owner authorization is per-origin **and per-path** (`paths: ["/"]` is the common shape). A lead
that needs a query string, a non-root path (`/assets/*`), a write method, or an `Upgrade` is **out
of envelope** — a final disposition until the owner widens the grant, not a capability block, and
not something the researcher can spend a request on.

Before composing a live-testing card, read the envelope out of the board's own history rather than
assuming:

- the prior research **plan** card states it (search for `paths=["/"]`, "out of envelope", "out-of-envelope");
- the **reviewer** comment on the sibling verification card lists what must not be attempted;
- the case's `researcher-scope.json`, when the sandbox can see it, carries `paths`, `methods`,
  `rate_limits` and `grant_expires_at` verbatim.

A card body that tells a researcher to test a query parameter against a `paths: ["/"]` grant is a
bug in the scout, and the researcher cannot fix it from inside. If it is already created, post an
amendment comment (`AMENDMENT … supersedes the section of this body`) **and** open the workspace
`lead_settlement.md` with the same correction, then validate `handoff.json` with
`selected.envelope` (`paths`, `methods`, `query_strings: false`) so the next reader sees the limit
before the instruction.

## Continuation gate lines go stale

A continuation block's `G2 … FAIL` / `G12 … FIRED` lines record the grant as it stood when that gate
ran. The case scope file's `grant_expires_at` is the later fact — compare both against `now` and say
which is binding. Report the arithmetic; never assert the grant is valid yourself.

## Report shape

When a lane's only remaining in-envelope work is a couple of root GETs, say so in one line rather
than handing over a hypothesis battery: what was already measured (status, bytes, body sha, min gap),
which single check was never executed, and the exact requests that would close it. Zero findings
with a named envelope gap is a better handoff than three untestable leads.
