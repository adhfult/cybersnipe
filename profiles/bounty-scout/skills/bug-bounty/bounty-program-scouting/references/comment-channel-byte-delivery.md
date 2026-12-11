# Card comments are the only readable byte channel to a researcher

Measured on the chainlink ticks 2026-12-02T11/T12.

## What the researcher sandbox can actually see

- Its own case dir, bound at `/workspace` — that is all.
- `kanban_attach`/`kanban_attach_url` bytes land under `/var/lib/hermes/.hermes/kanban/...`, which is
  **not mounted** in the researcher sandbox: `kanban_attachments` lists names and sizes, `read_file`
  says File not found. Attaching to the research card is refused anyway (own-card only), so the
  attachment channel is dead end-to-end for source review.
- `lead_settlement.md` is copied host-side "when it can" — it did not arrive on two consecutive ticks.
- **Card comments are readable** and are stored in full: a 3264-byte comment came back with
  `len: 3264`. Do not believe the old "comments cut at 2.1 kB" note — what is bounded is the
  `kanban_show` readback you see, not what the other worker sees when it pages the thread.

## Procedure that works

1. Fetch the pinned files yourself (scout egress reaches raw.githubusercontent.com; the researcher's
   is 403 for every GitHub-family host and `proxy.golang.org` `.zip` 302s to denied storage).
2. Emit line-numbered spans (`N|code`) with a per-file sha256 header, and auto-pack them into
   comments of ≤1900 bytes. Render leading tabs as four spaces and say so in the first comment —
   token content stays verbatim, whitespace becomes display-safe.
3. Post one narrative comment first: the gate → sink → effect chain with `file:line`, the crux the
   researcher must judge, and explicit FALSIFY-IF conditions. Then the code comments.
4. Post a final compact restatement. `kanban_show` bounds its readback, so the newest comment is the
   one guaranteed to survive; make it self-contained and name the comment ids of the others.
5. Write the same spans to `lead_settlement.md` in the case dir as a second copy, and say in the card
   body that comments are the input of record.

## Consequences for card design

Source cards must be decision-grade, not build-grade: no checkout means no patch and no test. Say
"judge, do not build" in the card, ask for CONFIRMED/FALSIFIED per lead with the deciding file:line,
and tell the researcher to request a specific file+line range in a comment instead of re-attempting
403'd hosts. Also pre-empt the duplicate screen honestly: HackerOne hacktivity is a JS shell and
`?format=json` returns 406, so "no duplicate screen was possible" belongs in the card, not a novelty
claim.

## Mainline check that saves a whole tick

Before writing any source card, fetch the same file from the default branch and `cmp` it against the
pinned tag. chainlink v2.75.0 == develop for `router.go`, `loop_registry.go` and
`pipeline_runs_controller.go`, which proves the lead is not already fixed upstream. A DIFFERS result
is a duplicate signal — check whether the diff is exactly the fix.
