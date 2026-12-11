# Delivering pinned bytes, and what the grant check cannot do

Measured on the chainlink tick (2026-12-02T11).

## `kanban_attach_url` is the only attachment channel that keeps base64 out of context

- `kanban_attach_url(url=..., filename=...)` on **your own** task makes the host fetch the URL with its
  open egress and store the exact bytes; the reply carries `size`. Compare it to your local
  `wc -c` before believing the transfer — nine chainlink files matched byte-for-byte.
- Attaching to the research card is refused: `error: worker is scoped to task <your-task>; refusing to
  mutate <card>`. That is not a bug to route around; the research card gets a **manifest comment**
  instead: task id to call `kanban_attachments(task_id=...)` against, filename, byte count, sha256, plus
  the instruction to block `kind=capability` rather than reconstruct code from the scout's quotes.
- `kanban_attach` itself still needs inline base64 and stays reserved for small files.

## The body's GRANT CHECK command cannot be satisfied in this sandbox

`python3 -c "...import active_testing_grant..."` is refused by the single-query approval layer
("script execution via -e/-c flag"), and there is no `scripts/` directory in the case workspace. So the
check returns neither True nor False. Combined with a per-worker egress allowlist of
`hackerone.com`/`www.hackerone.com`/`github.com`/`api.github.com`/`raw.githubusercontent.com` (every target
origin answers `DENIED`), no live-testing card can be justified from the scout stage.

Consequence: when the program has in-scope source, the honest output is a **source-only** card —
`in_scope_assets` and `active_testing_evidence` omitted entirely rather than left empty — and a handoff
`reason` that names the unrunnable grant check and the denied target egress. Parking with
`selected: null` when a workable source lane exists produces nothing at all.

## Give the researcher bytes, not line numbers

The researcher's sandbox is 403 for every GitHub-family host and the chainlink module zip 302s to denied
`storage.googleapis.com`. A scout-side read is therefore the only way a source lead gets decided. Do all
three: transcribe the decisive spans into `lead_settlement.md` with `N|` line prefixes and sha256 per file
(host copies it when it can), attach the raw files to your own card, and keep the card comments to
file:line + the falsification test. Memory note says the `lead_settlement.md` copy is unreliable — the
other two channels are the fallback, which is why the manifest comment must stand alone.
