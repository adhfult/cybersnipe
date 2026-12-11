# Supplying pinned source to a researcher whose sandbox has no source egress

When the researcher blocks on `raw.githubusercontent.com` / `api.github.com` / `codeload` refusals, the
scout sandbox still reaches GitHub. Do not re-create the same card on the same wall — carry the
source in the card itself. Proven on vercel/vercel-labs/skills @ e7fd0e9e (2026-11-28T11).

## Procedure

1. **Verify the pin this tick**, never from the prior card: `/git/refs/tags/<tag>` → annotated tag
   object → `/git/tags/<sha>` → `object.sha` is the commit. Then `/git/trees/<commit>?recursive=1`
   and check `truncated: false`.
2. **Fetch the decision-point files** from `raw.githubusercontent.com/<owner>/<repo>/<commit>/<path>`
   (CDN, not rate-limited like the API). One script, one file per call, ~0.2 s apart.
3. **Run `fixability.py --list tree.txt`** and put the score + note in the card. A 1.0 score means a
   fix packet is deliverable and the researcher should plan for `fix.patch`/`fix-test`/`fix.json`,
   not just a PoC. The host added this module for exactly that reason.
4. **Post the code as a series of comments, each under ~2 KB.** Comment bodies are truncated to
   roughly 2 KB in `worker_context` and in readback, so one giant comment loses its tail. Keep each
   comment single-topic with `path:line` headings; number them C1..Cn and point at them from the
   card body.
5. **State falsifications as loudly as leads.** A prior lead that reads as already-defended
   (e.g. installer symlink containment) gets its own comment with the guard quoted, so the
   researcher does not re-derive it.
6. **Name the leak in the handoff**: comments posted after `kanban_create` may land after the
   researcher binds (create 06:18:11Z, bind 06:18:18Z, last comment 06:18:49Z). Post a timing note
   telling it to re-read before probing the network.

## What the card must say

* "No network needed" up front, plus the measured wall (host list + control) so the researcher does
  not re-probe.
* The policy sentence that forces source-only, verbatim, and `allow_active_testing: false`.
* The exact ask-back loop: "comment the paths and line ranges you need; the scout transcribes next
  tick" — so a second block is a request, not a dead end.

## Do not

* Do not attach the tarball: `kanban_attach` is scoped to the caller's own task and a 280 KB source
  mirror does not fit inline base64 anyway.
* Do not write the mirror into the research case dir: the scout sandbox mounts only its own case
  dir; the sibling is not reachable, and the mount is read-only outside it.
* Do not claim the researcher can read your workspace — it cannot.
