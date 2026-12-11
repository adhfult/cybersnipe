# Establish "defect vs documented" from the PR that introduced the field

A source finding dies on "working as intended" unless the vendor's own intent is quoted. The
cheapest source of intent is not the docs site (usually unreachable) and not the code comment:
it is the **pull request that introduced the field**, which the scout can read from
`api.github.com/repos/<owner>/<repo>/pulls/<n>` while the researcher lane 403s on every GitHub host.

Measured 2026-12-05 (doppler, L1):

- Code: `pkg/cmd/setup.go:71` `expandedPath, _ := filepath.Abs(repo.Path)`, written to the global
  config at `:168`; `setupFileErrorCheck` (`:296-320`) only rejects blank-path-when-multiple and
  duplicates, and `useRepoConfig := true` (`:81`) makes `--no-interactive` accept it unprompted.
- Intent: `pulls/394` body — "adds a new `path` field. If no `path` field is specified, then it
  refers to the root directory. If one is specified, **it's relative to the root directory**."
  `filepath.Abs` resolves against the process CWD and confines nothing, so the shipped code
  contradicts the sentence that introduced it: defect, not documentation gap. That removes the
  program's "working as intended but documentation is incorrect" escape clause (doppler l.57)
  from the report and makes the PR body the report's evidence appendix.

Method, reusable:

1. Find the PR that introduced the symbol: `search/issues?q=repo:<o>/<r>+<field>+in:title,body`,
   then `/pulls/<n>` for `.body` and `.merged_at`. Squashed PRs keep the description even when the
   commit message is one line.
2. Quote the sentence verbatim in `lead_settlement.md` with its source URL; note the merged date.
3. Re-read the cited function at the **default-branch head** as well as the tag and record the
   sha256 of both: byte-identical means the seam is open at both refs; a diff means the pin is
   stale and the lead is a duplicate (see `source-lead-hygiene.md`).
4. Screen issues and PRs for the same topic before carding: a matching open issue retires the lead
   (see `tick-2026-12-03T23-doppler-dup-and-stripe-sprint.md`).

When the board readback truncates a CONTINUATION block, resolve it from state rather than guessing:
`kanban_show` the previous scout task, then its `research_card_created`; if that card is `done` with
per-lead verdicts (`CONFIRMED`/`FALSIFIED`), the leads are settled and the task body's own escape
clause authorises keeping the program for a new deliverable. Say in `handoff.json` that the block
was not legible and how the state resolved it — never invent a lead you could not read.
