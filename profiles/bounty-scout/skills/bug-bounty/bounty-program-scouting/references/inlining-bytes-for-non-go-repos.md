# Delivering pinned bytes to a researcher with no GitHub egress

Measured 2026-12-03 (8x8/Jitsi tick).

- The `bounty-researcher` profile's scope proxy reaches go-module + sumdb only: `raw.githubusercontent.com`
  and `api.github.com` return 403. A pin in any non-Go repo (JS, TS, Lua, Java, Python) is therefore
  **unreadable** to the researcher unless the scout inlines it.
- `kanban_attach` / `kanban_attach_url` are worker-scoped to the dispatched task; they are refused on a
  card created for another profile. Comments are the only byte channel.
- The reader truncates comment bodies near **2 KB**. Keep each comment at or below ~1,900 chars and split
  long files by line range. A comment of 2,256 chars lost about four trailing lines.
- Post a repair comment when any body accidentally exceeds the cutoff: re-state the cut tails verbatim.
  Card bodies cannot be edited after creation, so if the body cites comment numbering, match it exactly on
  the first pass or correct it in a comment.

Shape that worked:

1. One comment per lead, each with: the claim to settle, the decisive `file:line` excerpt (verbatim, with
   the real line numbers as `N|code`), the elisions marked `...`, and the exact measurement to run.
2. One provenance comment: pin chain (tag -> annotated tag -> commit), tree blob count and `truncated`
   flag, fixability score, full-file sha1 + byte size per file, and an explicit list of the line ranges
   that are NOT inlined. The researcher must be told to cite only what it can read.
3. State the out-of-repo dependencies (Prosody `util.jid`, `sessionmanager`, MUC dispatch; module zips)
   and require those points be marked unmeasured rather than asserted.

A Lua target is still testable offline: the researcher reimplements the quoted function in Python and
models the decision table. Say that in the card so it does not stall on a missing interpreter.
