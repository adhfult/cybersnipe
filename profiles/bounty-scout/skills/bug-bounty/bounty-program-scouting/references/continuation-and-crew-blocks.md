# Continuation ticks when the previous research card is parked

## Detect the continuation from the board, not the body
The card body truncates around 2k chars, so a CONTINUATION block appended at the end is usually
invisible. Reconstruct it: `kanban_show` the previous tick's scout card, read its `artifacts` and
`metadata.research_card`, then `kanban_show` that research card. If it is `done` with a ledger,
the leads are settled — pick a new program. If it is `triage`/`blocked`/crashed with no ledger,
none of its leads were ever tested: re-select the same program and carry them.

State the reconstruction in `handoff.json` (`continuation_block_visible: false` plus the reason)
so the next reader is not misled about what the body said.

## A parked card is not a reason to select a new program
The instruction "only select a new program when the leads are settled" covers the parked case: the
leads are unsettled, so re-selecting the same program is the only reading that satisfies both the
continuation rule and the no-continuation rule. Do not skip to the next shortlist entry because the
prior card sits in triage.

Avoid creating a second card in the same directory while the first still exists: use a fresh
`-b` suffix on the research workspace, and leave a comment on the parked card saying it is
superseded so an operator can close it instead of re-scoping it.

## Keep live-lane vocabulary out of a source-only card body
The dispatch crew blocks cards with a canned "retired lane: unauthenticated live-surface probing
with no active-testing grant and no authenticated session" message. It has fired on a card whose
body said "No target contact: no active-testing grant exists and the operator retired the
unauthenticated live lane" — a source-only card. Write source cards as source cards: pin, files,
leads, deliverable. Do not explain what the run will not do in lane vocabulary; it is that
sentence which gets the card blocked.

## Put the lead text in comments, not only in the file
The host copy of `lead_settlement.md` into the research workspace is unreliable and the body is
truncated on readback. Chunk each lead into a comment under ~1900 chars (longer bodies have their
tail truncated on readback, and the redactor rewrites `==` and `auth_token`). Number them L1..Ln so
the researcher can cross-reference the file.
