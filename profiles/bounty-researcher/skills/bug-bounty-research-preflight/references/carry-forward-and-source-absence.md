# Carry-forward safety and source-absence protocol

Two rules learned the hard way in a multi-round case (chainlink round 3). SKILL.md is at its
100 KB cap, so this lives here; treat both as mandatory.

## 1. Never overwrite an earlier round's ledger or report

A case directory accumulates `ledger.md`, `report*.md`, `evidence/` across rounds. Before the first
write:

1. `ls -la ledger* report*` and read size + mtime. A file you did not create this run belongs to a
   prior round.
2. Check `kanban_attachments` on the card and its parents. Prior deliverables are often *not*
   attached, so an overwrite is unrecoverable — the file survives only in the operator's copy.
3. Apply the card's own suffix convention to **every** new file. A card that says "write new work
   with the `-read` suffix" means `report-read-authz.md` **and** `ledger-read.md`.
4. Otherwise copy the old file to `ledger.prev-run-<tag>.md` and append; never truncate in place.

Measured failure: a 35,139-byte, 3-day-old `ledger.md` was replaced by a fresh 5 KB file. The write
tool does not warn on size collapse, no attachment existed, and the content was gone. If it happens,
write a pointer note at the original path naming the new file, the lost size and mtime, and what
survives — do not leave a fresh ledger sitting under the old name as if it were the record.

## 2. When the pinned source is neither on disk nor fetchable: UNDETERMINED, not NEGATIVE

A clean NEGATIVE verdict requires having read the decisive line. Without it, say so.

**Prove the wall first (cheap, 3-4 requests):**

- Probe once per *kind* of source host: raw file host, module proxy, release tarball host, one
  independent mirror.
- A mode-denial body (`denied by scope proxy: active HTTP testing is not authorized`) names no
  destination and fires identically for every host → `allow_active_testing=false`. That is a mode
  denial, not a host-allowlist miss; do not keep probing hosts.
- Cross-check the wire log for the same body in an earlier session: it proves the condition is not
  something your own run caused.
- `grep -rl '<decisive symbol>' <case dir>` to prove the tree is genuinely absent rather than in some
  subdirectory you have not looked at. Note that workspace `probes/fixtures/` files are often
  **synthetic** stand-ins (self-labelled "call sites only") and are not evidence.

**Then deliver, in this order:**

1. Verdict `UNDETERMINED at the pin`, with the exact function/expression that decides it.
2. Every fact the readable *dependency* tree does prove — file:line plus sha256 of each cited file in
   an evidence file, and the version gap stated (wrapper pin vs dependency pin).
3. A pre-committed decision rule: for each possible expression (`<expr>` from the registry record /
   from workflow-authored config / from the deployment request / org-only), the verdict and severity.
   Written before the read so the result cannot be retro-fitted.
4. The exact file list and `grep -n` commands that settle it, plus the cheapest access paths.
5. Limitations that include "the card's premise is inherited, not verified" when you are quoting the
   card rather than the source.

**Do not** produce the patch or the PoC. A fix for a gate whose input provenance is unread is a fix
for an unproven defect, and it will be rejected at review. Do not paraphrase card-quoted excerpts as
if you had read them; label them `card-quoted` every time.

Finish with `kanban_block(kind="capability")` naming the access needed (read grant on the source
host, or a tarball dropped in the case dir) — completing a card whose central question is unanswered
hides the fact that it needs an operator.
