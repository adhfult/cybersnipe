# When a CONTINUATION block is the previous researcher's own probe register

Measured 2026-11-25T02Z (case `scout-2026-11-25T02`). A continuation block can carry leads that the
*previous research card already measured and closed in the run that produced them*. Re-card that
program and the researcher spends a full cycle re-issuing 404 probes.

## The tell

The leads are **requests, not hypotheses**: each line starts with a path (`/fi/api/dialogs/<guid>`,
`/globalassets/...jpg`, `/`), the titles are empty (`### D01: ` with no sentence), and the
"why it is still open" field is a probe label ("positive control: the route is live", "negative
control A", "error contract", "language-branch contract"). That is an evidence register, not a
research plan.

## The reconciliation (do this before selecting anything)

1. Find the card that produced it: the most recent scout task's `children`, then that child's
   `runs[0].metadata`.
2. Map every lead to a line of that metadata (`hypotheses`, `carried_leads_closed`,
   `site_state_changes_observed`, `observations_not_reported`). s-pankki's 12 leads mapped 12/12:
   Host override → `421`, GUID positive control → "200 with exactly 5 public keys", two impossible
   GUIDs → "byte-identical 404", canary → "fixed 400 JSON", `?epieditmode=true` → "sha-identical",
   `/globalassets/` miss → "same path-independent 404".
3. If every lead maps to a measured result, the block is **settled**, and the contract's own escape
   clause applies: *"Only select a new program when there is no continuation block, or when the
   leads are settled or the program is no longer cash-paying/open."* Write the mapping table into
   `lead_settlement.md` (with the recorded result column) and select a new program.
4. Re-verify the old program anyway before leaving (`?format=json`): program-open is a different
   fact from lane-exhausted, and the handoff should say both.

Do **not** paste such a block verbatim into the new research card. Replace it with a short
"settled before you arrived" section pointing at `lead_settlement.md`; otherwise the next
researcher reads twelve paths as twelve hints about a program they are not working on.

A lead that is genuinely open looks different: it names a symbol, a route with a parameter to
control, or a sink, and its "why" is a question rather than a control label.
