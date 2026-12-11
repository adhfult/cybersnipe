# Woken root card after a reviewer marked do_not_dispatch

A research root card that was decomposed fans back in when its children complete. If the children
include a review card that concluded `do_not_dispatch` and the target surface has not changed, the
root card has **no research left to do**. Re-running the battery produces a byte-identical round and
spends the program grant for no new fact.

## Procedure

1. `kanban_show()` the root card. Read the reviewer's comment and the review card's handoff
   (`metadata.root_card_do_not_dispatch` / `reopen_only_on`). Those are the operative instruction.
2. Confirm the surface really is unchanged from case bytes, not from prose:
   - run the reviewer's own verifier (e.g. `review_all_independent.py`) and record its PASS/FAIL count;
   - run your own one-off recount over the JSONL logs and raw `.response.http` captures
     (statuses, body bytes, content-type rows, host split, `api.*` attempts);
   - check the grant file (`researcher-scope.json`) is still active — the option to re-probe must
     exist and be deliberately not taken, not absent by accident.
3. Send **zero** requests. State that at the top of the deliverable.
4. Append a delimited `## Root consolidation` section to `ledger.md` — do **not** rewrite the file.
   In this case `ledger.md` was a hotspot with 6+ writers and had already been overwritten once.
   Keep a copy of just the new section in a sibling file for recovery.
5. The appended section must carry, for each hypothesis: the required *If … then* form with
   input → sink → missing check → impact, one row per materially different approach with its verdict
   and the bytes that decided it, an explicit statement that no `file:line` exists when
   `source_repos: []`, the duplicate-screen queries with exact statuses, the compliance line
   (methods, one origin, measured rate including any breach, nothing submitted, no data retained),
   and the reopen conditions.
6. Preserve verdict language: a lane that was never exercised is `CLOSED AS A LANE, NOT A NEGATIVE`.
   Never let it drift into "no SSRF" / "proxy safe".
7. `kanban_complete` with the structured handoff — this is a closure, not a blocker, because the
   reviewer already performed the review. Do not create a new blocker for a documented zero.

## Why not `kanban_block`

The work is finished: the hypotheses are closed and the record is written. Blocking would re-queue a
card whose only remaining action is the one the reviewer forbade.
