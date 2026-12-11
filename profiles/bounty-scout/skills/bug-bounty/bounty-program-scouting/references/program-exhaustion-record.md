# Recording a program as exhausted

When a researcher reports `program_exhausted` on one vantage (usually the automated GET-only apex), the scout's job is
to convert that into a record the next tick can act on — not to re-measure the wall (the scout egress allowlist is
the directory hosts: `hackerone.com`, `www.hackerone.com`, `github.com`, `api.github.com`,
`raw.githubusercontent.com`; the target is almost always unreachable, so say "0 requests, 0 bytes" and cite the
researcher ledger instead of implying you reproduced it).

## Verify first-hand what you CAN reach

- `GET https://hackerone.com/<handle>?format=json` → programme fields: `offers_bounties`, `submission_state`,
  `rejecting_submissions`, `resolved_report_count`. Recompute the **policy sha256 and char count** and cite them.
- Run the authorization screen on the full policy text: case-insensitive counts for `authoriz`, `safe harbor`,
  `safe harbour`, `legal`, `permission`, `you may`. All zeroes = `authorization_gap`, and it stays a gap even if a
  bounty-scope sentence exists ("if you find a way to modify X we'd consider that in-scope for a bounty" is a scope
  presupposition, never a grant).
- Quote verbatim: the cash-scope sentence, the automated-scan exclusion list, and the unlisted-subdomain clause
  (that clause is what makes a wildcard/static-host unlock a human scope-capture task, not a probing task).

## The record itself

Two files, task-id-suffixed (never a generic `handoff.json` — the case dir is shared with concurrent workers):

- `<handle>-program-exhausted-<task>.md` — verdict, first-hand facts, measurements **relied on** (labelled
  `verified_by_this_task: false` with source card ids), spent axes, unlocks, limitations.
- `<handle>-program-exhausted-<task>.json` — `schema: program-exhaustion/1`, `verdict`,
  `verdict_scope` ("automated GET/HEAD probing of <origin>", so nobody reads it as "program closed"),
  `resume_allowed: false`, `resume_condition`, `unlocks_required[]` (id/kind/host_side/satisfied/blocked_by),
  `spent_axes[]`, `hypothesis_states`, `duplicate_card_flag`, `target_contact`, `limitations[]`.

Also keep the raw `?format=json`, the dumped policy text, and the fetch script beside them so every count is
re-runnable. Declare the two primary files in `kanban_complete(artifacts=[host paths])`.

## Host paths without guessing

`/workspace` is a bind mount; `/proc/self/mountinfo` names its host source, e.g.
`... /var/lib/hermes/bounty-workspace/cases/default /workspace rw,...`. Declare artifacts using that host path —
no base64 attach round-trip needed, and `/var/...` paths are what the board and notifier resolve.

## Killing the next duplicate without overstepping

A concurrent scout tick may already have queued a research card on an axis you just proved subsumed. Do **not**
cancel or block another worker's card. Comment on it with (a) the measurement that subsumes the axis, (b) the one
falsifier that would make a single probe worthwhile, and (c) the axes already spent so it does not re-derive them.

Common subsumption to check first: if the edge challenge returns one normalised sha across N paths **including a
path that cannot exist**, then no path family (robots.txt-declared or otherwise) can resolve differently. A new path
list is not a new axis.

## Be honest about enforcement

No program-exhaustion registry is read by the hourly scout tick as of 2026-11-18. A record's effect is the board:
completion metadata, the comment on any live duplicate card, and the attached files. Say so in `limitations[]`
rather than claiming scheduling is now stopped.
