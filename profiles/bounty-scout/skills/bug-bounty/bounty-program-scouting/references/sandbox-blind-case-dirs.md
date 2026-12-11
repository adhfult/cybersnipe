# When the worker sandbox cannot see the case files

SKILL.md is at its size limit; this is the full procedure the main file could not absorb.

## Policy text: the scopes page is a JS shell

`https://hackerone.com/<handle>/policy_scopes` answers HTTP 200 with ~1.8 KB of client-rendered
HTML — useless as evidence. The same policy text is on the public program record:
`https://hackerone.com/<handle>?format=json` (HTTP 200, JSON, `policy` field plus
`offers_bounties`, `submission_state`, `last_policy_change_at`). Record the read start/end UTC, the
HTTP `Date` header, and `sha256(policy)` — those three are what make `verified_at` evidence rather
than a guess.

## Case-dir blindness under bwrap_sandbox

`cat /proc/self/mountinfo` shows what is actually mounted. A misconfigured worker binds
`bounty-workspace/cases/default` at `/workspace` (plus `toolchains`, `state/scout-proxy/run`,
`/sandbox/home`, `/tmp`). Consequences:

- `/var` does not exist, so the real case dir and `state/active-testing/<program>.json` are
  unreadable **and** unwritable from `terminal`, `read_file`, `write_file`, `search_files`, and `find`
  finds nothing. Confirm cheaply with one `read_file` on the target path before planning.
- A scope republish therefore cannot preserve unknown keys or derive grant flags. **Do not invent
  either.** Reproducing a scope JSON from prose is fabrication with a security meaning.

## What to deliver instead

1. Do the verification leg properly and pin the evidence (policy sha256, `Date`, timestamps,
   verbatim main-scope block, verbatim authorization/rate sentences, ambiguities list).
2. Write to `/sandbox/home/<topic>/` — host path
   `/var/lib/hermes/.local/state/hermes-bwrap-sandbox/default/home/<topic>/`. Keep the raw program
   record, a `policy_evidence.json`, and an apply script; cite every file with its sha256.
3. The apply script must: change only `verified_at`, `notes`, `policy_evidence` and the two grant-derived
   fields; assert the existing `in_scope`/`paths`/`methods`/`rate_limits` still match the policy and
   abort otherwise; abort when its evidence is already >24 h old (a stale restamp re-arms the exact
   block it was meant to clear); write atomically; honour `--dry-run`.
4. Test it against a synthetic fixture shaped from the card body, and say plainly in the handoff that
   it is fixture-tested, not production-tested.
5. `kanban_comment` the evidence and the one-line command, then `kanban_block(kind='capability')`
   naming the bind mismatch. A stale scope is a host-side fix; a fabricated one is worse than a block.
