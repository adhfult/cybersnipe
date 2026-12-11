# Continuation blocks: verify before you re-run

A CONTINUATION block in the task body is a claim, not a measurement. Before you paste it into a
research card and re-select the program for the same lane, check whether the leads are already
closed:

1. `kanban_show(task_id=<prior card>)` for the program's last research card. Its completion
   metadata usually carries `hypotheses[].decision` and `observations_rejected`. If the block's
   O-numbers appear in `observations_rejected` with the same reasoning the block calls "why it is
   still open", the block is reproducing **rejection rationale as pending work** — the leads are
   settled, and a card that re-runs them burns a full cycle to re-falsify.
2. Check whether the pin moved. `api.github.com/repos/<owner>/<repo>/releases/latest` → compare
   `tag_name` to the ref the closed work used. Unchanged tag ⇒ nothing new was introduced that could
   reopen the lead in either direction.
3. If the leads are closed and the pin is unchanged, keep the program (continuation priority) but
   pick a **different lane on the same program** — preferably one the prior ledger records as
   attempted-and-refused (proxy 403 / allowlist wall). A capability wall recorded in the previous
   ledger is the highest-value lead available: it is untested surface, and a scout-stage fetch can
   usually prove the wall is passable once the new card pins that repo.

## Worked example (stripe, 2026-11-22)

Prior card read `stripe-python` v17.1.0 and its ledger §6 listed continuation O1–O5 verbatim as
rejected. `releases/latest` was still v17.1.0. The same ledger §7 recorded `stripe-node` v23.2.0 and
`stripe-ruby` v21.1.0 as 403'd by a repo-scoped proxy allowlist. Re-selecting stripe with
`source_repository=stripe/stripe-node, source_ref=v23.2.0` continues the program without re-running
closed work.

## Grounding a new lane cheaply (one contents call per file)

`https://api.github.com/repos/<o>/<r>/contents/<path>?ref=<tag>` returns base64. Decode and grep for
the parse/decode/compare seams (`TextDecoder`, `split(`, `timingSafeEqual`, `parseInt`, `JSON.parse`)
to name real `file:line` anchors and per-file sha256 in the card. Cross-SDK lanes exist where the
implementations genuinely diverge — e.g. python's strict UTF-8 decode + `split('=', 2)` + first-`t`
vs node's non-fatal `TextDecoder` + `split('=')` + last-`t`-wins + `NaN` timestamp. Say which deltas
you read; never assert a delta you did not open the file for.

Also check the pin's own test suite before treating a surface as a candidate: if
`test/*.spec.ts` (or `tests/`) already asserts the attacker model for it, it is a documented,
tested diagnostic and re-testing it re-falsifies a known result. Name the spec line so the
researcher can skip it.
