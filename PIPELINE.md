# PIPELINE.md — Scout → Researcher → Reviewer shared contract

Status: contract and guards implemented and tested offline. Sandbox isolation and
scope enforcement are now **verified** (see `state/commissioning_notes.md`): workers run
in a bubblewrap sandbox with no network, and the only egress is a scope-enforcing proxy.
The Scout has read public HackerOne directory pages through that proxy; **no target asset
has been contacted and no report has been submitted.** Live dispatch remains off by default
(`bounty_scout_tick.py` creates blocked cards unless `--dispatchable` is passed).

This file is the shared contract for every role. It is normative: a role that
cannot satisfy a requirement stops and reports, and never reroutes around a
guard. `scripts/handoff_guard.py` enforces the mechanical parts; the rest is
role discipline that the reviewer and the owner audit.

## Non-negotiable rules

1. **Fail closed.** Ambiguous, missing, stale, or unverifiable evidence denies.
   A denial is a stop, never a prompt to find another path.
2. **No live actions in this pipeline.** The current stage verifies contracts
   offline. Do not create live cards, contact targets, submit reports, or use
   credentials.
3. **Only verified cash-paying programs and explicitly bounty-eligible assets.**
   Non-paying, paused, ambiguous, or excluded scope denies.
3a. **Nothing that cannot pay.** No unpaid disclosure work at all: no GitHub security
   advisories where there is no bounty, no `security@` emails, no "for the good of the
   project" reports, and no hypotheses that fall inside a program's published exclusions
   (for example "insufficient fix of a published advisory" where the program pays only for
   RCE-class). A real bug with no paying path is recorded as won't-pursue, packet intact,
   and the pipeline moves on. Enforced at dispatch: `block_nonpaying_work` blocks a ready
   card whose program the screen calls non-paying, and the screen's own false negatives
   (Elastic) must be fixed rather than worked around.
4. **Zero findings is an acceptable outcome.** Never fabricate a finding,
   evidence, a duplicate search, a review, or an approval.
5. **No denial of service, auth bypass, guessed credentials, unnecessary data
   access, or destructive testing.**
6. **Guards are not advisory.** If `scope_guard`, `pipeline_guard`, or
   `handoff_guard` denies, stop and report the denial verbatim.

## Board and workspace

- **Dedicated board only:** `bug-bounty`. The `default` board and every other
  slug are refused (`handoff_guard.check_board`). Cross-board links are not
  possible and must not be worked around with free-text references.
- **Binding, not labelling.** Validating the `--board` argument is not enough:
  Hermes resolves the board DB from `HERMES_KANBAN_DB`, then the explicit
  `board=` argument, then the current-board context, and inside a dispatched
  worker (`HERMES_KANBAN_TASK`) or a delegated descendant
  (`HERMES_DELEGATED_CHILD_CONTEXT`) the env pin deliberately outranks
  `board=`. A guard that only checked the label could therefore read `default`
  while believing it read `bug-bounty`. `handoff_guard.open_board` opens the
  connection and then proves, from the connection itself
  (`PRAGMA database_list`), that its main database is exactly
  `<kanban home>/kanban/boards/bug-bounty/kanban.db`
  (`bound_db_path` / `check_bound`). A connection to any other file is refused
  as *not bound*, and `check_handoff` re-verifies every connection it is handed,
  so a caller cannot pass an unbound one. A process pinned to the dedicated
  board is accepted; one pinned elsewhere is denied.
- **No implicit creation.** A missing `bug-bounty` board denies; the guard never
  creates it, because an empty board would read as "no handoff".
- **Workspace:** persistent `dir:` kind with an **absolute** path under the
  shared workspace root (`$BOUNTY_WORKSPACE`, defaulting to `~/bounty-workspace`). `scratch` is refused because it is
  deleted on completion, which would destroy durable evidence; relative paths
  are refused because they resolve against an ambiguous CWD.
- **Role assignees are exact.** Each card must be assigned to its role's
  profile: `scout` → `bounty-scout`, `researcher` → `bounty`,
  `reviewer` → `bounty-reviewer`. Any other assignee, a case variant, or no
  assignee denies. A case whose `author` is the reviewer profile denies as
  non-independent.
- **Idempotency key:** exactly `<role>:<case_id>` for `role` in
  `scout | researcher | reviewer`. Retries reuse the card instead of forking a
  new one. A second card for the same role and case denies the handoff as
  ambiguous, including one created under a forked key (`<case>-retry`). A card
  whose key names a *different* case (`<case>-extra`) is that case's work and is
  ignored; the board's own evidence (links, workspace) distinguishes a retry
  fork from a neighbouring case id.

## Handoff shape

```
scout:<case>  --link-->  researcher:<case>  --link-->  reviewer:<case>
```

Each link is a real parent→child dependency edge on the board. The child stays
`todo` while its parent is open and is promoted only when the parent completes.
A missing, reversed, or absent link denies the handoff. The reviewer card must
reach `done` before any submission gate passes.

Lineage is exact: the scout has **no** parent, the researcher's only parent is
this case's scout, and the reviewer's only parent is this case's researcher. Any
other parent edge denies — a shortcut (`scout → reviewer`), a parent from another
case, a stray card, or a back edge all mean the chain is not the pipeline.

## Synthetic test cases

Any case id beginning `synthetic-` is a test case and **must stay inactive**:
no card in its lineage may be `ready` or `running`, because a dispatchable card
could be picked up and act. Synthetic cases are also exempt from nothing else —
they pass through every other gate exactly like a real case.

## Role behavior

### Scout (`bounty-scout`)

- Enumerate accessible public HackerOne directory pages and official policies
  only. **Never contact target assets.** No account creation, login help,
  CAPTCHA, or verification codes.
- Record what was covered and what was excluded, compare qualifying finalists,
  and select **at most one** program per run.
- Choose only programs with verified cash-paying status and explicitly
  bounty-eligible assets. Record policy evidence and a verification timestamp.
- A **source-only** program is acceptable when nothing is HTTP-testable: record
  `allow_active_testing: false`, `in_scope: []`, no HTTP assets, and pin each
  source asset with `bounty_eligible: true` and a `ref`. Source-only is not a
  weaker gate — the cash gates and active status still apply, and target HTTP
  stays denied for that case.
- Hand off: the case directory with `scope.json`, the selected program, the
  coverage/exclusion record, and the idempotency key `scout:<case>`.
- If no program qualifies, complete with zero findings. That is success, not
  failure.

### Researcher (`bounty`)

- Work only inside the case directory in the shared workspace. Hypothesis-led:
  state the hypothesis, the test, and the expected observable before testing.
- Before any active HTTP request, every destination — including each redirect
  hop — must pass `scope_guard.authorize`/`authorize_chain`. Source-only cases
  deny target HTTP entirely.
- **Scope freshness is enforced at authorization, not just at submission.**
  `scope_guard.check_fresh` refuses a `verified_at` that is older than 24 hours
  or in the future, and `authorize`, `authorize_chain`, and `min_interval` all
  call it, so a stale scope authorizes nothing. `handoff_guard.check_cash` and
  `pipeline_guard.validate` share the same window (`MAX_SCOPE_AGE` lives in
  `scope_guard`), so there is one rule, not three. Every gate takes an optional
  `now=` clock so the window is testable offline.
- Obey published rate limits; absent a limit, at most one request per second per
  host with no bursts (`scope_guard.RateLimiter`).
- Preserve a ledger of attempts. Try distinct autonomous approaches, and make a
  second pass after a no-finding result before concluding.
- A finding requires real evidence, reproducible impact, and a documented
  duplicate search (queries, sources, results). Evidence stays under the finding
  `evidence/` directory as nonempty regular files; no symlinks, no escapes.
- Hand off: `finding.json`, `report.md`, `reproduction.md`, evidence files, and
  the idempotency key `researcher:<case>`.

### Reviewer (`bounty-reviewer`)

- **Independent.** The reviewer must not be the author of the work it reviews;
  self-review denies. Review is a fresh, separate card and a separate profile.
- Independently reproduce the finding, re-confirm scope, re-run the duplicate
  check, and confirm every evidence file. All four must be true.
- Record a verdict (`pass`/`fail`), notes, and a timezone-aware `reviewed_at`.
  Reviews older than 24 hours are stale and deny.
- A `fail` verdict denies the handoff. Send work back; never upgrade a verdict
  to move the pipeline along.
- Hand off: `review.json` on the reviewer card, ending with `done`.

## Submission (owner-gated)

Submission is **not** part of the automated handoff. Before any public report is
submitted, all of the following must hold (`handoff_guard.submit_gate`):

1. Verified cash eligibility for the program (`check_cash`).
2. `pipeline_guard.validate()` passes on the packet — including an independent
   passing review, a complete duplicate check, and no prior submission attempt.
3. A fresh, independent, passing review (`check_review`).
4. **A specific owner approval** naming this exact case and finding, the action
   `submit-public-report`, a unique `approval_id`, and the `scope_hash` of the
   scope it was granted against. A blanket, reused, consumed, or stale approval
   denies. Approval is required **per public report**, every time.

The submission gate returns a finding id and an approval id; it does not submit.
Submission itself remains a manual, owner-performed action with fresh scope and
program-state checks and exact-browser authentication verification.

## Evidence requirements

Every handoff carries machine-readable evidence, not prose alone:

| Field | Requirement |
|---|---|
| `scope.json` | Active status, `cash_paying: true`, `policy_evidence`, `cash_bounty_verified: true`, timezone-aware `verified_at` within 24h, and either exact `eligible_http_assets` with `bounty_eligible: true` (active testing) or a source-only shape: `allow_active_testing: false`, `in_scope: []`, no HTTP assets, and at least one pinned (`ref`) `bounty_eligible: true` source asset |
| `finding.json` | Nonempty id/title/asset/scope_entry/summary/confirmed_impact, reproduction steps, `bounty_eligible: true`, complete duplicate check |
| `evidence/` | Nonempty regular files, relative paths inside the finding, no symlinks or `..` |
| `report.md`, `reproduction.md` | Nonempty regular files |
| `review.json` | `verdict: pass`, all four confirmations, notes, independent reviewer, `case_id` matching |
| `submission.json` | Absent or `status: draft` with **no** `attempted_at`; an attempt marker blocks automatic retry |
| Approval record | `approver: owner`, exact `case_id`/`finding_id`, `action: submit-public-report`, `approved: true`, unique `approval_id`, unconsumed, matching `scope_hash`, within 24h |

## Network boundary (enforcement, not just authorization)

`scope_guard` is an authorization function: it decides, but it cannot stop a socket. The
**scope proxy** (`scripts/scope_proxy.py`) is the enforcement point.

- **The sandbox keeps an empty network namespace** (only `lo`, no route). It has no direct
  egress at all, so nothing can bypass the proxy by ignoring an environment variable.
- **The proxy is a unix socket bind-mounted into the sandbox** at `/run/scope-proxy/proxy.sock`.
  The socket's directory must hold nothing but the socket, and both the directory and the
  socket are re-verified before every command spawn.
- **Every request is authorized by `scope_guard.authorize`** — host scope, out-of-scope
  exclusions, exact asset origins and path prefixes, and the 24-hour `verified_at` window.
  `CONNECT` is authorized by host and port; a plain absolute-URI request by its full URL.
- **Only ports 443 and 80** can be tunnelled, so a scope entry cannot reach another service.
- **Redirects are not followed by the proxy.** The client follows them and each hop is a new
  request that must pass `authorize` again.
- **Per-host pacing** uses `scope_guard.RateLimiter` with the program's published limit (never
  below 1 req/s), shared across all clients so two workers cannot double the rate.
- **A denial is a 403 and no connection.** The destination is never dialled.
- **Browser traffic uses the same controls.** Chromium's `--proxy-server` needs `host:port`, so
  `scripts/scope_client.py --loopback-relay` runs a loopback TCP listener *inside* the
  sandbox's own namespace and forwards to the proxy socket. The sandbox still has no external
  interface, so the relay is the only way out and every request through it is authorized.
- **`scripts/scope_client.py`** is the in-sandbox client: `fetch(url)` and `connect_tunnel()`
  speak to the proxy and raise `Denied` on a refusal. The sandbox has no site-packages, so it
  is dependency-free.

Verified end to end inside a real sandbox: an in-scope host tunnels and returns the upstream
body, an out-of-scope host and port 22 are refused, and a direct external connect returns
`101` (no route). See `scripts/verify_scope_proxy_e2e.py` and
`scripts/verify_browser_scope_e2e.py`.

## Verification

Run the offline tests (no live cards, no target contact). The suite needs the
Hermes runtime venv, because the system interpreter cannot import `hermes_cli`:

```bash
PY=$(find "${HERMES_ROOT:-$HOME/.hermes}/installs" -maxdepth 4 -path '*/venv/bin/python3' | head -n 1)
"$PY" -m unittest discover -s tests -p 'test_*.py'
```

`tests/test_handoff_guard.py` builds a throwaway Kanban home per test via
`HERMES_KANBAN_HOME` and creates a real `bug-bounty` board there, then exercises
real parent gating, idempotent retries, board binding and refusal, workspace
refusal, assignees, exact lineage, synthetic inactivity, cash gates (including
source-only scope), independent review, and the submission approval gate.

Isolation rules the suite relies on:

- The kanban layer is imported directly from the Hermes agent directory.
  `hermes_bootstrap` is **never** imported: it takes dependency leases and can
  write under the installation, so a read-only install must still run the suite.
  `test_loading_kanban_never_runs_hermes_bootstrap` asserts this.
- Every test gets its own `HERMES_KANBAN_HOME`; no test reads or writes the
  live board. The suite passes with `HERMES_KANBAN_HOME` pointed at an
  unrelated empty directory, and leaves that directory empty.
- `HERMES_KANBAN_DB`, `HERMES_KANBAN_BOARD`, `HERMES_KANBAN_TASK` and
  `HERMES_DELEGATED_CHILD_CONTEXT` are cleared per test, so the only thing that
  can select a board is the guard's own binding.

## Known blockers

- Sandbox and scope enforcement are not yet verified by the owner, so the
  pipeline stays uncommissioned and no live card or target work may start.
- Submission is manual by design; no automated submitter exists or should.
- The 24-hour freshness windows for scope, review, and approval are the
  conservative defaults in `scope_guard` (`MAX_SCOPE_AGE`) and `handoff_guard`
  (`MAX_REVIEW_AGE`); the owner may tighten, never loosen, them. Scope freshness
  is checked on every authorization (`scope_guard.authorize`), on cash
  eligibility (`handoff_guard.check_cash`), and in the packet gate
  (`pipeline_guard.validate`).
