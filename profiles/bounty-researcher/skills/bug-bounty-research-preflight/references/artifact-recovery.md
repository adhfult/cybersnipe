# Recovering a lost handoff artifact

When a handoff names a file (`lead_settlement.md`, a transcription, a source bundle) that is not
in the case directory, do not conclude it is lost. Worker workspaces are not shared, but each
worker's **session DB survives in its own profile** and `session_search` can read it read-only:

1. `session_search(query="kses", profile="bounty-scout")` — discovery. FTS5 indexes
   user/assistant text; tool output often needs `role_filter="user,assistant,tool"` and a
   distinctive term, and punctuation-heavy queries return nothing.
2. If discovery misses, take the upstream `worker_session_id` from the parent task's handoff
   metadata and read it: `session_search(session_id=..., profile="<upstream-profile>")` returns
   the head and tail plus `around_message_id` pagination.
3. Scroll with `around_message_id` + `window` to the `write_file` / `read_file` calls. A
   generated artifact's generator script and the pinned `read_file` windows are both in there,
   which is usually enough to restore the facts even when the whole file is not recoverable.
4. Write what you recover into the case directory (`src_transcription/…`) and say plainly which
   parts are verbatim, which are excerpts and which are still missing. Do not present a
   recovered excerpt as a runnable file.

# Package registries when a code host is denied

A source-only case whose `source_assets` is empty usually still has a proxy allowlist for
package registries. Probe one host per form before reporting "no network": npm, Packagist and a
Go module proxy have all answered 200 on cases where GitHub, codeload, jsDelivr, Docker Hub and
the project's own distribution hosts were 403. Record it as a matrix (`logs/network_matrix.json`):
host, request form, status, body prefix.

What this does **not** buy: PHP/JS source that is not published to a registry. `@wordpress/*` on
npm is JS only; a Packagist mirror of a project (`johnpbloch/wordpress-core`) has the right
version but its dist URL points back at the denied code host. Say so in the block reason instead
of implying a registry route exists.

Do **not** use `kanban_attach_url` or any host-side fetch to pull bytes the case proxy denied.
That is a circumvention of the scope control, not a clever workaround.
