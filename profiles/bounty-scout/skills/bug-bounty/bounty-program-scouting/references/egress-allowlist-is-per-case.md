# Judge egress per run, not from the pipeline's reputation

The scout sandbox's scope proxy allowlists by origin, and the allowlist is provisioned per case. Two
measured runs in this same pipeline disagree:

| case | 200 | 403 (61-byte `denied by scope proxy: active HTTP testing is not authorized`) |
|---|---|---|
| 8x8 / jitsi-meet, 2026-12-03 | `hackerone.com`, `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org` | raw.githubusercontent, api.github, github.com, codeload, objects.githubusercontent, jsdelivr, unpkg, gitlab, example.com, deb.debian.org — and `http://` and `CONNECT` forms too |
| earlier source-review runs | `hackerone.com`, `raw.githubusercontent.com`, `api.github.com` | mirrors, storage, unrelated hosts |

Rule: **probe a matrix before promising source, and say what you measured in the handoff.** A 403 is
program-independent — `example.com` gets the same body — so it says nothing about the target; it only
says this run's allowlist has no source host. Package registries are sometimes open; check whether a
registry package actually vendors the tree (for jitsi-meet's `resources/prosody-plugins/`, none does)
before treating them as a carrier.

## `kanban_attach_url` is a fetch channel, not a read channel

It downloads **host-side** and returns only `{ok, size}`. A real Lua file comes back as 26,194 B while
the sandbox's denial is 61 B, so the size alone distinguishes content from an error page. But the
generated `stored_path` under `/var/lib/hermes/.hermes/kanban/...` is **not mounted in the sandbox**,
and no tool returns attachment bytes, so you cannot extract line ranges, grep, or hash what you just
fetched. Use it to put genuine bytes on the board for a human one-`cp` unblock; do not claim the file
was read, and never quote lines you only know exist.

## The researcher's allowlist is narrower than yours

Measured 2026-12-03: the scout sandbox reached `raw.githubusercontent.com` (12 files, sha1-matched) and
`api.github.com` (tree listing, 1.5 MB) while `bounty-researcher` reached only `proxy.golang.org` and
`sum.golang.org` — its chainlink `@v` zip 302s to `storage.googleapis.com` and got the 61-byte refusal,
and every mirror it tried refused. A card whose body says "read the files at this pin" therefore dies
with zero verdicts even though the scout read the same bytes minutes earlier.

So when you have read the files and the researcher probably cannot: **transcribe the decisive
regions into card comments yourself** and say in the body that the bytes are in the comments, sha1-bound
to the commit. Comments survive (measured: 2.3-3.8 kB each, readable in full); attachments do not —
`kanban_attach` and `kanban_attach_url` are worker-scoped to the dispatched task and refuse a card you
created for another profile.

`api.github.com/repos/<org>/<repo>/git/trees/<sha>?recursive=1` returns every path (`truncated:false`
at ~4,900 blobs for chainlink). That turns "I could not find the implementation" into a bounded negative
you can hand off: no acceptor file in the tree means the question lives in another repo, so stop paying
for it.

## When the read-back is impossible

Say so in the workspace (`pinned/_RECOVERY_STATUS.md`), with the probe log, the per-deliverable
status table, and the exact `cp` command that completes it. Do not reconstruct requested excerpts from
memory or from a truncated readback — a plausible reconstruction is the one failure this pipeline
cannot detect downstream. Block as `capability`, because a human with host access closes it in one
command and an agent cannot.
