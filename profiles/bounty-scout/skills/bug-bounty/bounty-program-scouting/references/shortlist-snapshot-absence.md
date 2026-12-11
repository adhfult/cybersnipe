# The shortlist snapshot is per tick, not cumulative

`program_shortlist.json` is regenerated from a sliding screen window (`screened_this_tick`), so a
program picked as a **continuation** can be missing from it entirely even though it is still open and
cash-paying. Absence is not ineligibility and is not a re-screen trigger on its own.

Do this instead, and record it:

1. Fetch `https://hackerone.com/<handle>?format=json` and print `submission_state`,
   `offers_bounties`, `resolved_report_count`, and `sha256(policy)`.
2. Compare the policy hash with the previous tick's (it is in the prior handoff.json metadata).
   Identical hash means the earlier eligibility screen still holds — no re-screen needed.
3. Quote the cash sentence verbatim in `handoff.json` (required for any selection outside the
   shortlist) and add a `shortlist_note` saying the handle was absent from the snapshot and why the
   direct fetch still qualifies.

Worked example (2026-12-05T01, chainlink): 0 occurrences of `chain` in a 152-row snapshot with
`screened_this_tick=600`; direct fetch showed open / offers_bounties / 138 resolved and policy sha256
`e9a968af…d17309` identical to the 00:21Z fetch, so the lane continued.

## Related trap: a continuation card that never executed

`kanban_show` on the prior research card is the fastest way to tell whether a lane is really open.
A card whose runs all end `crashed` with `Kanban owner refused: Kanban execution unknown; retained by
owner` never reached a researcher — its byte comments were never read. Re-supply those bytes on the
new card instead of pointing at the old card's comments, and say so in the body.
