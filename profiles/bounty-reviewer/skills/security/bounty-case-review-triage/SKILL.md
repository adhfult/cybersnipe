---
name: bounty-case-review-triage
description: Use when a review card's case files are unreadable.
version: 1.0.0
author: bounty-reviewer
license: MIT
platforms: [linux]
metadata:
  hermes:
    tags: [bug-bounty, review, sandbox-triage, evidence]
    related_skills: [hermes-agent]
---

# Bounty case review triage

## When to Use

Load this when a review card names a case directory, source tree, or evidence
file that you cannot open, or when a verdict has to be recorded without the
artifacts the card assumes exist.

Review cards frequently arrive pointing at a case directory the review sandbox
cannot see. Establish *what is actually reachable* before forming any verdict,
and never report a gate as passed or failed on artifacts you could not read.

## 1. Prove the access state first

Do not stop at `ls` of the path the card names. The terminal backend is
`bwrap_sandbox`; `/var/lib`, `/run` and `$HERMES_KANBAN_WORKSPACE` are commonly
absent even when the host has them.

```
ls -la /                              # is /var or /var/lib mounted at all?
find / -xdev -name 'verdict.md' -o -name 'fix.patch' -o -name '*dupsearch*'
kanban_attachments                    # cards sometimes carry the case
```

Then test egress, because a reviewer without the pin may still fetch it:

```
cat /etc/resolv.conf; curl -sS -m 10 -o /dev/null -w '%{http_code}' https://github.com/
ls -la /run/scope-proxy/ 2>/dev/null   # the socket prior cases used
```

The socket is named **per case** (`/run/scope-proxy/<case-slug>.sock`), while
`HERMES_SCOPE_PROXY_SOCKET` exports a non-existent `.../proxy.sock` — point it at the real
socket before importing `scope_client`. Only absolute-URI `scope_client.get()` is authorized;
`scope_client.fetch()` uses `CONNECT` and every `CONNECT` is denied by policy, so a `fetch()`
loop reads as "no egress" when egress is fine. Space requests at the policy rate (0.2 rps).
If the socket disappears mid-run, every file and terminal tool dies with
`SandboxIsolationError: proxy socket missing` — that is total loss of sandbox access, not a
path problem, so finish the verdict from what was already read and say which checks were cut.

`Could not resolve host` + no resolver file + a refused raw-IP connect means no
network at all. The browser tool also refuses under bwrap (`terminal.backend is
bwrap_sandbox, which cannot host a screen yet`). Confirm both before claiming
reproduction was impossible.

## 1a. Proxy-socket collision (the reviewer profile hits it too)

Distinct from a missing socket: the plugin validates that the proxy socket
directory holds *only* its own socket, and a sibling worker's case socket makes
every sandbox-backed tool fail before the sandbox is built:

```
SandboxPolicyError: proxy socket directory must hold only the socket,
found: research-sorare.sock, research-udemy.sock
```

Raise site `plugins/bwrap-sandbox/__init__.py:599 _validate_proxy_socket` via
`__init__:459` / `create_environment:1216`. It kills `terminal`, `read_file`,
`write_file`, `patch` and `search_files` together - you cannot even read the
card's own input files, let alone write the report. Confirm the blast radius in
one pass, then stop retrying:

- `write_file` to `/tmp` fails identically, so it is not a path problem.
- A `delegate_task` child fails identically (children inherit the profile).
- `execute_code` is separately `BLOCKED` in single-query mode; `browser_exec`
  refuses because `terminal.backend is bwrap_sandbox`; `kanban_attachments` on
  the card and its parents is often `[]`.
- The foreign socket *set changes minute to minute* (sorare alone, then
  sorare+udemy). That churn is the proof of live same-profile concurrency and
  of why an operator sweep of the directory is the wrong remedy - it only
  clears the way for the next collision. Durable fix is host-side per-task
  socket names or serialised dispatch.

When the deliverable is a new document and the inputs are unreadable, this is a
`kanban_block(kind='capability')` with the verbatim error, the tool matrix and
the socket-churn evidence - never a completed card with an invented report.

## 2. Recover residue before declaring nothing exists

The Go build cache survives scratch-workspace cleanup and holds prior runs:

```
grep -rl '<distinctive claim symbol>' /sandbox/home/.cache/go-build
strings -n 10 <entry>-d | grep -oE 'go:string\.[^ ]{10,200}'
```

This yields the PoC's assertion strings, test names, and embedded source paths.
Use it to characterise what was built - but state plainly that it is residue,
not evidence, and that no run output survives.

## 2b. Check the board before blocking on access

A re-dispatched review card is often a duplicate of a card that already ran with the case mounted.
Before writing "no access", list the board and read every card with the same finding title:

- `kanban_list` / the `Recent work by @<profile>` block in `worker_context`, then `kanban_show(task_id=...)`.
- A sibling card with `workspace_kind: dir` may have had the case bound at `/workspace`, run the PoC,
  fetched the pin, and left a full gate table in its comment (e.g. a chainlink card reviewed a second
  time here: first card verified 15 files byte-identical to the tag and rejected on merits; the
  re-dispatch could not see the case at all).

If an access-complete review of the identical case exists, `kanban_complete` with a REJECT that cites
it — do not `kanban_block(kind='capability')` again. Blocking is for the case where *no* review of the
finding has ever been possible; a second identical capability block only queues a loop and tells the
operator nothing new. Say plainly which gates you verified yourself and which you are taking from the
prior card's durable comment, and prefer rejecting on gates that fail on the case's own record
(packet never written, duplicate search self-declared INCOMPLETE) so the verdict does not depend on
your missing mount.

## 3. Separate model-grade from pin-grade reproduction

A PoC under a `model` package with `fakeTask`, `loggingShim`, an in-memory `DB`,
and a hand-written SQL string compared against one file of the pin is
**model-grade**. It validates logic, not reachability: it does not exercise the
real router, middleware, resolver wiring, or handler bodies. Say so; do not let
"DRIFT GUARD PASS" stand in for reproduction against pinned code.

## 4. Verdict mechanics

- A gate you cannot read is a **missing** gate, not a weak one. Reject.
- Rejecting for missing access is not a finding that the bug is false. Write
  that distinction into the card; it decides whether the case is re-run.
- If the review could not be performed at all, `kanban_block(kind='capability')`,
  not `kanban_complete`. Completing buries a possibly-valid finding.
- Put the full audit in a `kanban_comment` (durable) - the sandbox copy of any
  report is lost when the scratch dir is reused.
- Flag a shared `/workspace` as a hotspot: without a per-task mount, one case's
  source tree overwrites another's and destroys reproduction inputs.

## Pitfalls

- `bash -c` and `python3 -c` are blocked in single-query mode; write a file and
  run it, or avoid the flag.
- A leftover `/workspace` almost always belongs to a *different* case. Identify
  it from filenames before assuming it is this case's source tree.
- Do not create the packet or the submitter card on a failing review.
