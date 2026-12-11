# Shortlist traps and unreadable-continuation handling (2026-12-03T13 tick)

## `source_repos` can be the policy's EXCLUSION list

`program_shortlist.json` derives `source_repos` by matching GitHub URLs in the policy text, and the
policy text contains both the in-scope list and the "Out of Scope" list. 8x8-bounty is the worked
example: its `source_repos` is `jitsi/Smack, jitsi/cla-enforcer, jitsi/eslint-config-jitsi,
 jitsi/excalidraw, ...` — every one of those appears under 8x8's **Out of Scope** heading, while
its in-scope source is "Source Code: https://github.com/jitsi" minus that list. Before treating a
repo as coverage, read the surrounding policy text and check which heading the URL sits under.

Corollary: `source_payability: not-named` on such a row is meaningless — the structured scopes
name no source row, and the named repos may be explicitly out of scope.

## A policy that names source but refuses code analysis

Enjin (rank 7, `not-named`, `enjin/indexer`, $60-$1,500 stated) reads like the ideal source lane and
is not: "We will not accept any reports revolving around code analysis, issues ... with running the
indexer locally ... as the source code is provided out of behavioural transparency", plus "you are
able to demonstrate an exploitable, reproducible, vulnerability that impacts one or more of our
production environments". Always grep the policy for `code analysis`, `demonstrate`, `production`
before selecting a source row.

## Prior-card verdicts can be unreachable from the sandbox

`kanban_show` projects large cards to `core_fields_only`: the body is cut to one line, and all
comments/events are dropped (a card with 5 comments + 34 events did this). `session_search` with
`profile=<researcher>` returned only old "oneshot" smoke sessions, never the real run, so the
researcher's completion summary was not recoverable either. What survives is the **scout's own**
run metadata (`summary`, `metadata`), which usually quotes the prior card's title and state.

Consequence: when the tick body is dispatcher-truncated (this one lost 13,237 chars at
"WRITE THE LEAD"), you may be unable to tell whether a CONTINUATION block exists. Say so in
`handoff.json`, and decide from board state: a terminal gate card (`... Gate <lead> for submission`)
that is `done` means the lane is settled, which is the condition the body itself gives for
selecting a new program.

## Cheap pre-read before committing a Go monolith

For a repository whose in-scope surface is an authz stack, read the authorizer before writing leads.
At chainlink v2.75.0 the obvious seams were already bound — `authorizer.go` `validateSecretOwnersMatchAuthorized`,
`request_replay_guard.go` (mutex, check-and-record in one critical section), aggregator quorum by
identical digest (2F+1), and node-mode re-authorization. Better to find that in 20 minutes as the
scout than to hand a researcher three dead leads.
