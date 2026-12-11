# Handoff → research-card wiring (the leg that silently loses a selection)

A selection can be correct on every policy check and still produce zero research, because the
handoff and the card disagree about where the research happens. Wire these three things to ONE
string before calling `kanban_create`.

## The rule

Name exactly one case dir, `research-<program>`, and use it in all three places:

1. `handoff.json` -> `selected.research_workspace` (also mirror to `selected.case_dir` and
   `selected.workspace_path` so a host reader keyed on any of them lands on the same path),
2. `kanban_create(workspace_kind="dir", workspace_path="/var/lib/hermes/bounty-workspace/cases/research-<program>")`,
3. the card body's first line, so the researcher knows which dir it is bound to.

Never invent a suffix (`research-<program>-b`, `-c`) to "start clean". The host creates and
provisions scope into the program-derived dir; a suffixed path gets no bind and no scope, and the
researcher then reads whatever `researcher-scope.json` happens to sit in the older dir — typically
`status: inactive`, `allow_active_testing: false`, `in_scope: []`, with an mtime hours BEFORE the
card existed. Result: every CONNECT returns
`denied by scope proxy: active HTTP testing is not authorized`, and the run measures nothing.

## How to tell a wiring bug from a real grant refusal

Read the refusal string; they are different layers and only one of them is about authorization:

| body | layer | meaning |
|---|---|---|
| `active HTTP testing is not authorized` | grant | no grant armed for this program/dir |
| `destination not in scope: <host>` | allowlist | origin not on the owner's list |
| `is not an eligible asset` | asset | program granted, this asset is not |
| `upstream connect failed` | network | allowlisted, no DNS/route |

If the scope file's mtime predates the card, or the card's declared dir does not exist in the
researcher's sandbox, it is a wiring bug: re-create the card on the program-derived dir instead of
concluding the program is unavailable.

## Gate before the first request

Make the card's STEP 0 a zero-request check: read `/workspace/researcher-scope.json`, print path,
mtime, sha256, `status`, `allow_active_testing`, and whether the nominated origins appear in
`in_scope` / `eligible_http_assets`. If not armed, comment those measured values and
`kanban_block(kind="capability")`. A refused CONNECT costs the same wall-clock as that file read
and yields strictly less information.
