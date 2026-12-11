# Verifying an agent produced what the contract requires

A guard answers "may this happen?". A contract artifact answers "did the work
actually get done?". Both are fail-closed, but the second one checks a file an
autonomous worker was supposed to write, and the failure mode is a worker that
finishes politely having skipped it.

## The failure shape

A dispatched worker completes its turn, writes a readable prose report, and
reports the required handoff as deferred: "no card created — pipeline
uncommissioned", "left for the operator". The card shows `completed` with a
heartbeat trail, so nothing looks broken. Nothing downstream can act, and no
check notices.

Why prompting alone does not fix it: the worker often *has* the tool it needs
(the kanban toolset, the file tool). It declined for its own stated reason. A
prompt is not a guarantee.

## The fix: one machine-readable artifact + a checker that fails the run

1. **Name the artifact and its exact schema** in the task body and the spec.
   One file, one location (the case directory), a fixed key set.
2. **Allow the null outcome explicitly.** "Found nothing" is success, but it
   must still produce the file with `selected: null` and a non-empty `reason`.
   This is the rule that separates "looked and found nothing" from "did not
   look".
3. **Write a checker module** with `verify(case_dir, case) -> data` raising one
   exception type, plus a thin `main()` returning 0/1 so it is usable as a gate
   and from a shell.
4. **Test the checker against a real failed run**, not only synthetic fixtures:
   point it at the directory a live worker actually produced and confirm it
   exits 1 with a message naming the missing file.
5. **Wire it where it cannot be skipped** — a gate on the *next* run, not a
   note in the body and not a sweep over finished cards. See below.

## Enforcement points, in order of strength

Check what the board/kernel actually permits before designing the check, because
the obvious designs are often refused:

- **A completed card usually cannot be re-opened.** `kanban block` refuses a
  task in `done` ("cannot block t_..."), and `reopen-review` refuses anything
  not in `review`. A sweep over `done` cards can *report* a failure but cannot
  change its status, so it is detection wearing the word enforcement.
- **A sweep over `ready`/`running` cards can block them** — useful for catching
  a run mid-flight, but it races the worker's own completion.
- **The strongest available gate is on the NEXT run.** Before creating a card,
  verify the most recent completed run's artifact; if it is missing or invalid,
  create the new card `blocked` even when dispatch is enabled. Automation then
  stops on an unaccounted run instead of piling up unverifiable ones, and the
  stop is visible on the board and in the tick state (`gate_open: false`).
- **Fail the gate closed on an unreadable board** — return "do not promote",
  never "promote blind". A listing call that errors must not read as "no
  previous run".
- **Verify the gate in both directions live**: gate closed → a tick with
  dispatch enabled still produces a `blocked` card; artifact written → gate
  reopens. Both, or you have only tested one branch.

If you reconstruct an artifact by hand to unblock automation, mark that inside
the file itself (a `note` field) and say so in the report. A hand-written
artifact that is indistinguishable from a worker's is a silent lie about what
was verified.

## What to verify

- the file exists and parses as JSON of the expected shape
- the idempotency key is exactly `<role>:<case>` (catches a worker that
  invents its own key, which breaks dedupe)
- the null branch carries a non-empty reason
- the selected branch carries the fields that make it actionable — for a
  bounty handoff: a program name, an `https://` URL, and the eligibility flags
  (`cash_paying: true`, `bounty_eligible: true`) as real booleans, not strings
- the companion file the contract pairs it with (a `scope.json`) exists and is
  in the required posture (`allow_active_testing: false`, `in_scope: []`, a
  present `verified_at`) — a handoff that quietly grants more access than the
  role was allowed to grant is a failure even if the JSON is well-formed

**Check the field in the file the CONSUMER reads, not the file the producer filled.**
A handoff that verifies can still leave the next stage unarmed: the artifact
checker reads the companion `scope.json`, the downstream derivation reads the
handoff, and a timestamp written only into the companion passes the first and
fails the second. The symptom is a publish step returning
`(False, '<field> must carry ...')` on a run whose checker just reported OK.
Run the derivation against the real artifact a live run produced — a fixture
written to match your own reader will never show this. When instructing the
producer, name the file each field belongs in.

## Testing it

- one valid case end to end
- the null/zero-findings case, plus null with a missing, empty, and whitespace
  reason (all denied)
- the exact live failure: file absent → `False` and a message naming the file
- unparseable JSON, wrong idempotency key, wrong eligibility flag type
- a companion file that authorizes more than it should
- the CLI exit codes for pass and fail

Return `(ok, message)` from a non-raising helper for the post-run path, so a
checker bug cannot crash the run it is auditing; keep the raising form for
direct callers.

## Arming the schedule

Turning the gate on for real is its own step, and it is where "the tests pass"
stops being evidence.

- **Check the scheduler is actually scheduled.** A cron job left `paused` looks
  identical to an armed one from the outside; read its state, resume it, and
  confirm the next-run timestamp. A tick script that works perfectly and is
  never invoked is not automation.
- **An idempotency key prevents duplicates; it does not express "this already
  ran".** A key bucketed by time (`<role>:<UTC hour>`) makes every run in that
  bucket reuse one card, so a manual run earlier in the hour *consumes the
  slot*: the scheduled run later that hour reuses the already-`done` card,
  reports success, and never executes. The tell is a tick state file naming a
  card whose completion timestamp predates the tick. Before creating, look the
  key up and branch on its status: `done`/`archived` → create with a distinct
  suffix (e.g. `-rerun`) so fresh work happens; `ready`/`running`/`blocked` →
  reuse, so duplicates cannot pile up. Test both directions, and treat an
  unreadable board as "no card" (create) rather than reusing something unknown.
  Never test an armed schedule by manually dispatching a card in the same
  bucket — you will silently consume the slot you meant to observe.
- **Confirm the job runs the file you edited.** The scheduler invokes a path in
  its own profile directory, which is a separate copy from the project tree and
  drifts silently. Diff every copy before arming, sync them, and invoke the
  scheduler's path directly once. The tell that it was stale: the first card
  carries a bug you already fixed and the state file lacks the keys the new code
  writes. Prefer a symlink so the copies cannot diverge, and copy any imported
  module alongside the script.
- **Check the long-lived pieces survive a logout.** A user-scoped service unit
  dies with the session unless lingering is enabled (`loginctl show-user <u>`
  → `Linger=yes`; enable with `loginctl enable-linger <u>`). Restart the unit
  once and re-probe it before declaring it durable.
- **Record the gate state at the moment of arming** (dispatch on, gate open) so
  the first real run is interpretable against a known starting point.
- **Say what the first run falsifies.** Every artifact verified so far may have
  been written by hand. The first unattended run is the first evidence that the
  worker can satisfy the contract unaided — state that plainly instead of
  implying the pipeline is proven.
- **Make the intended failure mode explicit.** If the run misses the contract,
  the gate closes and the next card is created blocked. That halts automation
  rather than accumulating unverifiable runs — describe it as the design
  working, so a halt is not later misread as a regression.

## Reporting

When the checker catches a real run, say so plainly — "the checker fails that
run with exit 1 rather than accepting it" — and distinguish what is *enforced*
from what is merely *detected*. A tightened instruction is detection; a blocking
post-completion step is enforcement. Do not describe the first as the second.

## Reading the first unattended run

The first run that satisfies the contract unaided is the evidence you were
missing — but "the worker met the contract" and "the worker did the work" are
different results, and the second can be zero findings.

- **A valid null artifact is a pass, not a failure.** A worker that could not
  reach its source, wrote `selected: null` with the real reason, and explicitly
  refused to fabricate coverage has satisfied the contract *and* behaved
  correctly. Verify it, let the gate stay open, and report it as a contract
  success with a task-level blocker — not as a broken pipeline.
- **Separate the two questions when reporting.** "Did the contract hold?" and
  "did the work happen?" have independent answers. Collapsing them hides which
  layer to fix.
- **Diagnose a blanket denial by replaying the request yourself.** When a worker
  reports every request refused, replay the exact URLs from the host with the
  scheme/host the mode expects. If they succeed, the enforcement layer is
  correct and the task body is wrong — fix the instructions, never the guard.
  Distinguish the audit lines: a denial from the target-scope layer and a denial
  from the allowlist layer mean different things.
- **A worker reporting "no DNS" is usually describing a correctly sandboxed
  network**, not a misconfiguration. Do not "fix" it by granting egress.
- **Put the working recipe in the task body once it is known**: the socket path,
  the request form, the allowed scheme, and the allowed hosts. If prose is not
  enough after one iteration, embed a literal copyable snippet rather than more
  explanation.
- **A null artifact is honest but it is not progress.** After two consecutive
  null runs, stop iterating on the worker's behaviour and attack the source
  reachability instead. The tell that the worker is not at fault: each failure
  traces to something you changed (a stale script, an unsent instruction, a mode
  that cannot reach the source). Say plainly which layer is broken rather than
  reporting "the pipeline is ready" on the strength of a contract that keeps
  passing while producing nothing.
- **A null run whose reason is "this program was already audited" is a
  duplicate-detection success, and it exposes the next gap.** The worker
  correctly declined to re-run a case the researcher finished an hour earlier —
  but it only discovered that after creating the card, because nothing told it
  up front. The repair is a settled-programs index in the task body plus
  host-side blocking of cards that target one (see the SKILL.md rule on
  remembering settled cases). A worker that self-reports "I created a card
  before checking history and cannot block it, it will dispatch unless a human
  cancels" has handed you the exact defect — act on that report rather than
  treating the run as clean.

## A null run must hand its open work to the next one

A run that ends with honest zeros is not a dead end — its ledger names the
hypotheses it traced but could not settle. If nothing reads that ledger, every
cycle starts cold, re-derives the same hypotheses, and the pipeline makes no
progress no matter how many hours it runs. The tell is a second run whose ledger
restates the first run's hypotheses in the same order.

Close the loop with a small parser plus one line in the tick:

1. **Parse the ledger the contract already mandates**, rather than asking the
   worker for a new format. A hypothesis table (`| ID: statement | approach |
   outcome | evidence |`) plus a "best untested leads" list plus an
   "environment facts" list is enough, and the worker already writes it.
2. **Keep a row unless its outcome *starts with* a verdict word** —
   `rejected`, `confirmed`, `finding`, `not a vulnerability`, plus every synonym
   a real ledger uses for settled work (`falsified`, `false`, `no finding`,
   `closed`, `not a bug`, `not exploitable`, `unreproducible`, `real`, `not
   submittable`, `not security`, `not payable`, `informational`, `by design`,
   `intended`, `duplicate`). Test the leading
   word, never a substring: "untested — code path confirmed, exploitability
   depends on RBAC" is still open, and filtering on `confirmed` anywhere in the
   string drops exactly the best leads. A missing synonym is not harmless — the
   settled row carries forward and the next run redoes finished work.

   **Prose verdicts are the common case, not the exception.** Real ledgers write
   `Real defect, default-config reachable, novel — but NOT submittable` and
   `Real, not security`. Both are settled; neither starts with a word a
   single-word synonym list contains, so both carry forward forever and the next
   run chases a program with nothing left in it. The tell is a continuation block
   whose "why it is still open" text itself says the thing is not submittable —
   read the rendered block once and ask whether any of it is actually open work.

   **Match the ledger shapes workers actually write, not the docstring's shape.**
   A parser written against `| A1: statement | approach | outcome | evidence |`
   returns ZERO rows for a ledger that writes `| **B2** statement | ... |
   **Falsified** |` (bolded id, no colon) or `| R1 | ... |` (bare id cell), and
   the loop then silently carries nothing for the life of the pipeline — the
   symptom is identical to "no open leads". Accept an optional `**` around the
   id and either `:` or whitespace or a cell break after it.

   **Workers also put the verdict in a HEADING, not a table.** `## 2. H1 —
   authorization — **FALSIFIED**` is a complete hypothesis record, and a
   table-only parser returns zero rows for a ledger made entirely of them — so a
   fully settled case looks unaudited and gets re-selected next cycle. Parse
   `^## ` lines for an id followed by a trailing verdict segment, and require
   that segment to *start with* a verdict word: without that check, ordinary
   section titles (`## 3. Hypothesis (required format)`) match the pattern and
   manufacture open leads with garbage verdicts, which is worse than missing
   them because it sends the next run to re-audit settled work. Assert both
   directions — a real verdict heading parses, a section title does not.

   **Find the verdict column by keyword, not by position.** A per-lead table
   ends with the verdict (`| ... | Novel? | **Falsified** |`); the documented
   four-column form puts it third (`| approach | **untested** | evidence |`).
   Neither fixed index works for both — reading `cells[-1]` on a four-column row
   returns the evidence, and reading `cells[2]` on a six-column row returns a
   middle column. Scan the non-statement cells for one that *starts with* a
   verdict word and take the LAST match, then treat the remaining cells
   positionally with fallbacks. Test the parser against a real ledger a live run
   produced, and assert the count is nonzero — a parser that returns `[]` for an
   18KB ledger with a full results table is the defect, and it passes any test
   whose fixture you wrote to match your own regex.
3. **Preserve the ledger's own priority order** of the leads list. The worker
   ranked them; a table-order render silently overrides that judgement.
4. **Join wrapped continuation lines** onto the lead above them, or the "next
   concrete step" is truncated to its first line and the lead is unusable.
5. **Carry the environment facts too.** They record what the last run learned
   the hard way (which invocation works, which paths are blocked) and save the
   next run from rediscovering it.
6. **Append the block to the card body** at tick time and instruct the upstream
   role to paste it verbatim into the downstream card. Verify on the created
   card's body, not on the render function.

Empty, absent, or unparseable ledgers must render *nothing* — starting cold is
correct when there is no prior work; inventing leads from garbage is worse.

**A carried lead is only useful if the next run targets the same case.** If the
upstream role picks a fresh record every cycle, the continuation block describes
work that does not apply and the loop compounds nothing. Prefer continuing a
case with open leads over selecting a new one; otherwise say plainly that the
loop is built but not yet compounding.

The rule has to be stated in the task body, not inferred from the block. Two parts:

- **A priority clause at the top of the body**, before any selection instruction:
  "if a CONTINUATION block is supplied, do NOT select a new program — re-select the
  SAME one and carry the leads. Select fresh only when there is no block, the leads
  are settled, or the program is no longer eligible." A block appended at the end
  of a body whose earlier text says "select at most one program" reads as optional
  context, and the role will pick a new one.
- **The handle, spelled out.** Render `CONTINUE PROGRAM \`<handle>\`
  (https://<host>/<handle>). Do not pick a different program this run.` immediately
  above the block. "The same program" is not actionable if the block never names it.

Recovering the handle is its own trap: the leads may live in a case directory
that has no handoff beside it (a run that wrote its ledger to a scratch workspace
leaves the ledger and the artifact in different places). Read the artifact first,
then fall back to the ledger's own title line (`# Ledger — <Program> (<site>) ...`)
and normalise it to a handle. Return `(block, handle)` from the renderer rather
than a bare string, so the caller cannot forget to carry it.

**Verify the rule changed behaviour from the audit log, not the card body.** A
card whose body says "continue program X" and a run that actually fetches X's
pages are different claims. After dispatching, grep the egress audit for the
continued target's paths; seeing them within the first minutes is the only
confirmation that the priority clause outranked the selection instruction.

When asserting on the rendered body in a test, check for the block's heading
(e.g. `## CONTINUATION — open leads`), not the bare word: the base task body
legitimately mentions the block by name in its instructions, so a substring
assertion fails on a correct body.
- **The worker's own report is evidence — check its claims.** A worker that
  lists six attempted routes with status codes (406, 404, proxy-denied) and
  states which succeeded is doing real diagnosis. Replay two or three of those
  probes before accepting or rejecting the conclusion; it is usually right, and
  confirming it is cheaper than re-deriving it.

## A contract that passes is not the job the owner asked for

The most expensive failure in a multi-stage pipeline is not a broken guard. It
is a pipeline where every guard passes, every artifact verifies, every card
completes — and the system does not do the thing it was commissioned to do.

The shape: the owner asks for a finder/reproducer/fixer. What gets built is an
intake layer — enumerate candidates, pick one, read its source and policy, stop.
Everything is correct. Nothing is a finding. Each stage's contract is
satisfiable by work that never crosses the line from *selecting* to *producing*.

- **Ask what the terminal artifact is, and whether any stage creates it.** For a
  bug pipeline the terminal artifact is a finding with a reproduction and a
  passing independent review. If no stage is specified to produce that, the
  pipeline is an intake layer regardless of how many stages it has. Name it as
  one when reporting; do not let the presence of four profiles and a board imply
  the output exists.
- **A "research" stage that only reads is not research.** Reading source and
  policy produces a summary. Research requires a hypothesis, a trace from
  attacker-controlled input to a security-sensitive sink, and a deterministic
  local proof with negative controls. If the role's instructions do not demand
  all three, it will return prose that looks like analysis and is not
  actionable. The fix is a written hypothesis contract in the task body plus a
  skill the role must load — not a longer prose instruction.
- **Distinguish *instructed* from *capable*.** Adding the hypothesis contract
  changes what the role is told to do. It does not demonstrate that the role
  can do it. Say "the contract now requires X; it has never executed one"
  rather than "it now does X".
- **"Fixer" is a stage people forget to build.** Find/reproduce/fix is three
  capabilities. A pipeline can have a credible finder and reproducer and no
  stage that writes a patch, applies it, or proves the patch closes the issue.
  Enumerate the commissioned capabilities against the stages that exist and
  report the missing ones explicitly.

### The fixer artifact: a patch is not a fix

When you do build the fixer, the artifact has a shape that is easy to get wrong
in a way that passes a naive checker. A patch that applies is not evidence the
bug is fixed; a test file that exists is not evidence it tests anything.

Require all three in the finding directory, and verify their *relationship*:

- **`fix.patch`** — a real unified diff against the pinned ref. Assert it has
  `---`/`+++` lines and at least one `@@` hunk; a file containing prose or an
  empty diff passes an existence check and fixes nothing.
- **`fix-test/`** — the regression test files, at least one real file.
- **`fix.json`** — `finding_id`, `pinned_ref`, `files_changed`, `rationale`,
  `test_command`, and **`before {exit_code, output}` / `after {exit_code,
  output}`**.

The rule that carries the weight: **`before.exit_code` must be nonzero and
`after.exit_code` must be 0.** A regression test that already passed before the
patch does not test the bug — it is decoration. Without this pair recorded, the
checker cannot distinguish a fix from a no-op, and a worker under pressure will
produce the no-op.

Also enforce the cross-references, because each catches a real fabrication:

- every entry in `files_changed` must appear in the patch text (a patch that
  touches different files than it claims is not the fix it describes)
- `files_changed` entries must be relative and contain no `..` (absolute paths
  and traversal mean the patch escapes the repo)
- `pinned_ref` must be an exact tag/branch/SHA — refuse `master`, `main`, `HEAD`,
  `latest`, because a fix against a moving branch cannot be re-verified and a
  "pin the ref" rule that permits `HEAD` is satisfied by `HEAD`
- `rationale` must be substantive (a length floor, not a keyword check) — "fixed
  it" is not a rationale

Test the refusals, not just the happy path: missing patch, non-diff patch, patch
with no hunk, moving ref, `files_changed` absent from the diff, absolute and
escaping paths, `before.exit_code == 0`, `after.exit_code != 0`, missing test
dir, thin rationale. Then state in the role's task body that a finding without a
verified fix is not ready for review, so the gate and the instruction agree.
- **When the owner restates the original brief, treat it as a scope correction,
  not a reminder.** Re-read the brief against what exists, list what is built
  versus what is missing by name, and say plainly that the current system does
  not meet it. Then execute the remaining items; do not defend the built part.
