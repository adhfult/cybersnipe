---
name: bug-bounty-research-preflight
description: Use before any bounty research. Hypothesis-first hunting with enforced evidence.
version: 1.1.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [bug-bounty, research, hypotheses, evidence, scope, screening]
---

# Bug-bounty research preflight

Run this before starting any research card. It is a gate, not a suggestion: a candidate that
fails a step here is not a finding.

## When to Use

Load this before opening, resuming, or reviewing any bounty research card, and before changing
the selection, evidence, fix or handoff rules that govern one. Also load it when a run returns
zero findings — the gate is what tells you whether the run was honest or the target was wrong.

## 0. Read the case first

Read, in this order, before writing any code or sending any request:

1. `scope.json` in the case directory — what is authorized, and what is not.
2. Any prior `ledger.md` — what has already been tried. Do not repeat a failed probe and call
   that persistence.
3. The program's official policy text, saved in the case directory.

If `scope.json` is missing, malformed, or `allow_active_testing` is false, you may read source and
run local analysis, but you may not send a single request to a target host.

## 0.5 Confirm the program actually pays, and that you can do the work

Two facts decide whether a run can ever be payable. Verify both before spending a card on it.

**The payout flag lies; the policy text is the truth.** A program's `offers_bounties: true` is a
listing attribute that programs leave set while their policy says otherwise — "no monetary
bounties", "temporarily suspended our paid program", "not eligible for bounties", "swag only".
Read the policy body and search it for those phrases. A program that fails this check is a
VDP: skip it entirely rather than deprioritising it, because a run against it cannot produce
the thing the owner asked for. Record the skip and its reason.

**Keep the suspension pattern specific to the bounty, not to the word.** Policies routinely say
"do not suspend accounts", "the portal may be suspended", "terms may be modified, suspended or
terminated" — a bare `suspend` match disqualifies most of the directory and buries the real ones.
Require the suspension to be *about* payment (bounty / program / paid / cash / monetary as the
object), test both directions on real policy excerpts, and re-screen cached verdicts after
tightening the rule, or the cache carries the looser screen's decisions forward. Two real shapes
worth matching: "has suspended bounties while we process our backlog" and "temporarily paused our
program".

**Match the target to the capability you actually have.** A source-only, fully autonomous role
can only work programs that put code in scope. Prefer programs whose policy names an exact
repository or package and a pinnable ref, and check the ref resolves before writing the card.
Two selection errors cost whole runs:

- **A heavily audited codebase is a poor first target.** A giant, exhaustively fuzzed project
  yields honest non-findings, cycle after cycle, because its obvious bugs are already fixed and
  its subtle ones need a live cluster or a fuzzer you do not have. Prefer a smaller project with
  recent security-relevant changes and less duplicate pressure. "Well known" is not a virtue
  when the goal is a finding.
- **A policy that demands a PoC on a live deployment is still workable if the deployment can be
  self-hosted.** "Demonstrate on the public instance or a self-hosted deployment" is autonomous:
  you build it locally. "Demonstrate on our production app" is not, and needs an account you
  must not create. Read which one the policy says before rejecting the program.

**Read the severity clause before promising a payout.** A policy that says code-only findings
are assessed at lower severity means a real bug may pay little without a live reproduction.
State that to the owner up front — it changes what a finding is worth, not whether it is worth
finding.

**Then check the eligibility clause, which is separate and easier to miss.** A program can put
its whole open-source surface in scope and still say "vulnerabilities in our open-source projects
that don't translate into a vulnerability in our paid in-scope apps won't be eligible for a
bounty". That sentence turns every source-only finding into a non-payer unless you can name the
path into a paid app. Write that path into the ledger for anything you consider a candidate; a
mechanism with no route into a paying product is a research note, not a finding. Also check
whether the policy carves out individual apps as non-paying (a free tier) even though their code
is in scope as a route into something else.

Enumerating paying candidates, screening the policy text, ranking them, and sweeping the pool
incrementally: `references/program-screening.md`. Read it before building or changing any
selection step — it carries the sitemap-vs-directory-page distinction, the suspension-pattern
trap, the repo-link-is-not-a-scope-grant rule, the ranking order, and the round-robin sampling
that keeps a large pool from crawling one alphabet letter at a time.

**Check what the previous runs already settled before selecting anything.** A program whose
ledger closes every hypothesis is finished work, not a fresh candidate — re-selecting it spends
a full cycle re-deriving conclusions that are already on disk. Read every prior `ledger.md`,
not just the ones with open leads, and treat a program with zero open hypotheses as excluded
until its pinned ref moves. A run that finds nothing new should say "already audited at <ref>
by <case>" in its reason, which is a real result, not a failure.

**An empty shortlist is a valid outcome; a card built on a bad candidate is not.** See
`references/program-screening.md` — the correct result is a null handoff with the screening
evidence and the reason, and the repair is a wider pool, never a relaxed eligibility rule.

**Verify the shipped fetch helper actually runs before writing the card.** A case directory that
receives `fetch.py` but not the module it imports fails on the worker's first command with
`ModuleNotFoundError`, and the worker then hand-writes its own client instead of stopping —
minutes of a bounded budget spent rediscovering the proxy protocol, producing an untested client.
Run `python3 fetch.py <one allowed url>` from inside the case directory and require `STATUS 200`
as part of preflight; a helper you have not executed is not a capability you have.

**A policy phrase that excludes one asset does not disqualify the program.** "Fizzy is not
eligible for bounties as it's a free app" excludes one app from an otherwise paying program.
Read the sentence around the match: an exclusion scoped to a named asset keeps the program; an
unscoped one ("we do not pay", "temporarily suspended") kills it.

## 1. Capability probe

Establish what you can actually do before planning around it:

- Can you run code locally? (`python3 -c 'print(1)'`)
- Can you read the pinned source? (fetch the exact ref, not `main`)
- Can you reach the network at all? The sandbox has no DNS and no direct egress; the only path is
  the scope proxy socket. Confirm it answers before assuming it does not.
- Is there a build/test toolchain for the target language?

Record the answers. A hypothesis that needs a capability you lack is not testable this run —
write it down as an untested lead, do not fake it.

**Run the authorization check offline before the first request, and treat its refusal as the
gate.** `scope_guard.authorize()` is the same function the proxy calls, it makes no network call,
and it returns the exact refusal the proxy will give. For each planned request (method + URL),
call it and print the verdict. Two walls show up here and nowhere else:

- **Scope freshness.** `verified_at` older than `MAX_SCOPE_AGE` (24 h) refuses every destination,
  even with a live grant: "scope verification is stale … re-verify before testing". A grant
  re-mint does not refresh it — `verified_at` comes from the Scout handoff, so a case whose grant
  was just reissued can still be dead on arrival, and "the grant is valid" is not evidence that
  traffic will be admitted. Confirm the stamp, not the expiry, before planning a run.

  The default correct outcome is to block for a re-verification card. Before you do, check whether
  the case is merely dated to an **older record than one you already hold**: the publisher derives
  `verified_at` from the newest handoff that *names this research directory*, so a case created by a
  day-old handoff keeps that stamp even after a later Scout run verified the same origin under a
  sibling case. A real verification of the same program and origin, on disk, newer than the case's
  stamp, may be re-derived through the pipeline's own function (`researcher_scope.write_researcher_scope`
  with the owner grant passed explicitly) — it is not a blind stamp, because the written value is
  the Scout's recorded instant and its provenance is checkable. Do **not** hand-edit `verified_at`.

  If the corrected stamp is reverted within minutes, the defect is in the publisher, not the data:
  stamp selection that prefers the handoff unconditionally moves a live case's `verified_at`
  *backwards*. Fix the selection to take the freshest parseable stamp, add a regression test, prove
  it fails on the pre-patch module, and say so on the card — a manual re-derivation cannot survive an
  hourly re-publish, and the same wall will otherwise hit every case whose handoff ages past 24 h.

  The other defensible exception: re-read the policy **first-hand** from the program's own endpoint,
  prove the case's scope fact still holds (asset still named, authorizing sentence still present)
  and that the policy **text hash is unchanged** against the case's existing capture, and only then
  write `verified_at`. Record the fetch (status, bytes, payload sha256, policy-text sha256) in the
  scope file and in the log so the stamp is auditable by whoever reads it next — a stamp you cannot
  show a fetch for is fabrication. If the fetch is refused, do not stamp: log the refusal and block.
  A blind stamp to unblock your own traffic is the one thing this rule exists to stop.
- **Methods and paths per asset.** Authorization is per-asset and per-method, so a host can be in
  scope while the method you planned is not.

**A unique cache-buster is not automatically an isolation mechanism — measure it before you rely
on it.** Cache-poisoning cards are written on the assumption that a fresh query key creates a
fresh edge entry, so a probe never touches a live user's object. On CloudFront-fronted hosts the
query string is frequently not in the cache key at all: every distinct key returns the same
`Age`, advancing with the wall clock, and `x-cache: Hit`. Verify with a key that has never been
requested plus a differently-named parameter; a hit with a non-zero, wall-clock-tracking `Age`
proves the buster isolates nothing. Re-plan with the opposite safety posture — any write to that
key lands on live users — and treat a persisted canary as a live incident to escalate, not a lead
to explore. Derive the effective TTL from `Age` across two storage epochs rather than assuming
one, so the exposure window is a measurement.

**Grant paths are prefixes, not exact paths.** `paths: ["/"]` authorizes every path on the host,
so a grant a reader would call "root only" will admit `/robots.txt`, `/favicon.ico` or anything
else. Decide path scope from the proxy's matcher (`startswith`), not from how the grant reads,
and if the envelope intends root-only, say so in the card body — the grant file cannot express it
without exclusions.

**Match the request form to the compliance requirement.** Required attribution headers are
injected by `scope_proxy` only on the absolute-URI path (`GET https://host/path HTTP/1.1` sent to
the socket); a `CONNECT` tunnel is relayed opaquely, so a tunneled request goes out with no
program-mandated header while every local artifact still looks compliant. Never use a
CONNECT-based helper for a program that requires `X-Bug-Bounty`, `X-Program-Header` or similar;
speak the absolute form. Also check whether the shipped helper supports the method you need —
`scope_client.get()` is GET-only, so the HEAD half of a HEAD/GET baseline needs a client that
sends `HEAD <absolute-url>` itself.

## 2. Form a hypothesis, not a scan

A hypothesis is a sentence of this shape:

> **If** `<attacker-controlled input>` reaches `<security-sensitive sink>` without
> `<the check that should stop it>`, **then** an attacker can `<concrete impact>`.

It must name:
- the **entry point** (a route, a parser, a CLI flag, a message handler),
- the **sink** (a filesystem write, a query, a deserializer, an authorization decision),
- the **missing or wrong check** between them,
- the **impact** in one clause.

"Run a scanner and see" is not a hypothesis. "The code looks old" is not a hypothesis. If you
cannot name all four parts, you have a hunch, and a hunch is not worth a card.

## 3. Trace it in the source

Follow the data, not the file list. For each hop, record `file:line`. The trace is the evidence
that the hypothesis is about *this* code at *this* ref.

Stop and reconsider when:
- the input is sanitized before the sink (say so, and drop the hypothesis),
- the sink is unreachable from the entry point,
- the "missing check" is actually enforced by a framework default.

## 4. Prove it locally

Code inspection alone is **not** a confirmed finding. Produce a deterministic, harmless PoC:

- **Synthetic data only.** No real user data, no live target, no third-party systems.
- **Negative controls.** Show the same input fails to trigger the bug when the check is present
  (or in the fixed version). Without a negative control you have not distinguished a
  vulnerability from innocent behavior.
- **Deterministic.** Same input, same result, every time. No timing-dependent flakiness.
- **Harmless.** No destruction, no data exfiltration, no persistence.

A local harness, a mock service, a unit test against the pinned source, or a
published-package-vs-adjacent-version diff all count. "I read the code and it looks vulnerable"
does not.

## 5. Persistence rules

A failed tool, install, harness, or first PoC does **not** reject a plausible hypothesis. Try up
to **three materially different** approaches:

1. a minimal local unit harness,
2. a mock service that exercises the same code path,
3. a comparison against a published package or adjacent version.

Repeating the same failed probe three times is not persistence. If all three approaches fail for
environmental reasons, record why and mark the hypothesis `untested` — do not downgrade it to
"not a bug".

## 6. Duplicate search

Before spending real time on validation, and again before handoff, search for existing work:

- the program's public disclosed reports,
- the issue tracker of the pinned repository,
- the advisory databases.

Record the exact queries and what they returned. `duplicate_check.status=completed` is a claim
that searches actually happened — never set it because you believe the bug is novel.

## 7. Reject list

Reject your own candidate, without waiting for the reviewer, if it is:

- missing required headers or otherwise a non-issue,
- a version guess rather than a demonstrated behavior,
- self-XSS or requires the victim to attack themselves,
- generic hardening advice ("add a CSP"),
- scanner output with no traced path,
- behavior the policy explicitly excludes,
- unproven impact ("could potentially lead to..."),
- a severity you cannot justify from the evidence,
- **a real mechanism whose fix is already public.** A measured, reproducible bug that an upstream
  commit already addresses is *not* a finding — it is a confirmation that the pinned ref predates
  the fix. Check the merge date of the fix against the ref's date before grading it: a ref pinned
  before the fix is genuinely unpatched, but "real and already fixed upstream" is still a
  non-submission, and submitting it damages standing with the program. Record it as
  `not novel`, name the commit, and move on. The same check tells you whether to re-pin to a
  newer ref, which is often the more valuable outcome than the bug itself.

## 8. Ledger

Write `ledger.md` in the case directory every run, including on zero findings:

| hypothesis | approach | outcome | evidence |
|---|---|---|---|

Plus a short list of **best untested leads** — the hypotheses you could not test this run and
why. That is what the next run starts from.

An automated loop reads this file and hands your open leads to the next run, so write it for a
machine as well as a reader:

- **Start each outcome with a verdict word** — `untested`, `rejected`, `confirmed`, `falsified`.
  The loop keeps a row unless its outcome *begins* with a settled verdict, so `untested — code
  path confirmed, exploitability depends on RBAC` is correctly carried forward and `rejected —
  no escalation constructible` is correctly dropped. An outcome that buries the verdict
  mid-sentence will be misread.
- **Put the verdict in its own table cell, and make that cell the last one.** The loop finds the
  verdict by scanning the row's cells for one that starts with a verdict word, so a verdict
  buried inside a prose cell ("Reachable? = No — CN list and header list publish atomically") is
  invisible and the row is carried forward as if untested. A per-lead table ending in
  `| ... | Verdict |` / `| ... | **Falsified** |` is the shape that parses reliably.
- **Use a plain `| ID | ...` or `| **ID** ... |` first cell.** Both parse; a first cell that
  opens with something other than the hypothesis id does not.
- **Rank the best untested leads and number them `1. **A1** — <next concrete step>`.** The loop
  preserves your order, so this list is the next run's plan; a table row without a lead entry
  still carries, but without a next step.
- **Keep each lead's next step on one line if you can.** Wrapped lines are joined, but a step
  split across a bullet boundary loses its second half.
- **Record environment facts** that cost you time (the working invocation, the blocked hosts,
  which paths are unwritable). They are carried forward verbatim and save the next run from
  rediscovering them.

If you cannot test a hypothesis for an environmental reason, say so and mark it `untested` —
that is a lead, not a failure. Never mark something `rejected` because you lacked the tool.

## 9. Handoff

Only when steps 2–6 are all satisfied:

- write `finding.json`, `reproduction.md`, `report.md`, and real files under `evidence/`,
- keep every evidence path relative and inside the finding directory,
- **produce the fix** (step 10) — strongly preferred, never a veto on the finding,
- create the review card.

Zero findings is an acceptable outcome and must be reported honestly. A manufactured candidate is
worse than an empty run, because it costs the reviewer time and damages trust in every later
finding.

## 10. Fix it

A finding is not a fix, and a patch that applies is not a fix either. Produce all three in the
finding directory:

- **`fix.patch`** — a unified diff against the pinned ref (real `---`/`+++` lines and at least
  one `@@` hunk).
- **`fix-test/`** — the regression test that demonstrates the bug.
- **`fix.json`** — `finding_id`, `pinned_ref`, `files_changed`, `rationale`, `test_command`,
  and `before {exit_code, output}` / `after {exit_code, output}`.

The rule that makes it a fix: **run the regression test on the unpatched ref first.** It must
FAIL (`before.exit_code` nonzero). Then apply your patch and it must PASS (`after.exit_code` 0).
If the test already passed before the patch, it does not test the bug — rewrite the test, do not
record a passing "before".

Also:
- every file in `files_changed` must actually appear in the patch,
- paths must be relative and stay inside the repo,
- `pinned_ref` must be an exact tag/branch/SHA — never `master`, `main`, or `HEAD`,
- the rationale must explain *why* the change closes the issue, not that it does.

Verify with `python3 scripts/fix_guard.py <finding_dir>` before handing off. If the fix cannot be
written — the correct change is a design decision only the maintainers can make, or it would
break compatibility — say so in `fix.json` with the reason and hand off the finding without a
patch rather than writing a plausible-looking one.

**A missing fix never downgrades a confirmed vulnerability.** HackerOne reports do not require a
patch, and the submission gate accepts a finding with no fix packet. If a run concludes "real,
default-reachable, novel — but not submittable because I could not patch it", the contract has
thrown away the finding, not the evidence. Record fix status as its own field (`fixed` /
`not-attempted` / `blocked:<reason>`) and hand the finding on. The three decisions are separate
and each is gated on its own requirement: is there a demonstrated eligible vulnerability; is the
report ready for independent review; is there a verified remediation.

## 11. Prefer a runnable lab over a read-only sweep

A long record of falsified hypotheses on well-audited code is usually not a research failure —
it is a capability and selection failure. Reading source and reasoning about it produces
reimplemented harnesses in another language, which prove your *model* of the code and not the
code. Before spending another cycle on static analysis, check whether the target can actually be
**executed** in the sandbox:

- Does the target's language have a working toolchain, verified by loading a stdlib module from
  *inside* the sandbox rather than by running the interpreter on the host?
- Is the interesting code real source, or a prebuilt vendor bundle? A guard living in
  `compiled/` or `dist/` cannot be patched, so the run ends with a PoC and no fix. Score the
  tree before investing (a fixability check that counts source files against generated ones and
  reports which languages are buildable).
- Can two synthetic tenants be created locally with distinct roles and ownership, so an
  authorization boundary can be exercised rather than described?

When the answer is yes, the run's goal changes from "form hypotheses and falsify them" to "get
the application running and attack it". Say that in the card, and ask for the exact command that
boots it — a run that cannot boot the app must report the precise blocker rather than silently
falling back to reading code. When the answer is no, fix the capability or change the target;
more hypotheses on an unrunnable target compound nothing.

**A lead you cannot settle because the callee is in a dependency is a provisioning gap, not a
dead end.** When a trace reaches a call into a first-party package the repository does not vendor
(a gem, an npm module, a sibling repo), the answer lives in that package's source. If the role's
egress is pinned to the target repo only, it will correctly refuse to claim the finding and hand
the same unresolved lead to the next run, forever. Two moves, in order: pin the dependency as a
second readable asset so a later run can settle it, and settle it yourself now if you can — read
the callee, decide, and write the verdict into the next card's body as ALREADY SETTLED with the
file:line chain. A lead that flips between runs without new evidence is this shape.

**Do not state a capability in the card that you have not verified from inside the sandbox.**
A body saying "<language> is installed and on PATH — you can run this application" is a claim
about a bind list. When it is wrong, the worker spends its budget producing an evidence table
that the interpreter is absent, then audits statically anyway — correct behaviour, wasted run.
Phrase it as a check ("confirm the runtime loads a stdlib module, and if it does not, report the
blocker and stop") and re-verify the claim whenever the sandbox config changes, because the
tick-authored body outlives the provisioning it described.

**A lab run that cannot boot is a provisioning result, not a research result.** When the ledger
opens with a boot-blocked section, read its evidence table before writing any hypothesis: it is
telling you which mount or package is missing. Fix that first and re-dispatch the same target —
re-running the audit statically on the same unrunnable target reproduces the same null result and
looks like the target was exhausted when it was never executed.

**A lead that ends at a dependency is yours to settle, not the next run's.** When a trace reaches a
call into a first-party package the pinned repository imports but does not vendor, the worker will
refuse to claim it (correctly) and hand the same unresolved lead forward indefinitely. Two moves:
pin the dependency as a second readable asset so a later run can read the callee, and settle it
yourself now — fetch the package source through the role's own chokepoint, read the callee, decide,
and write the verdict into the next card as ALREADY SETTLED with the file:line chain. A lead that
flips between runs with no new evidence is this shape. Settling one this way is also the cheapest
way to find out that the guard is sound: the answer is usually that the caller does check, and the
mechanism is a non-finding.

**A hypothesis is settled empirically when you can run the guard, not when you can read it.** The
strongest available evidence short of a live target is loading the real component under its real
runtime and watching it reject the payloads — a pure-Ruby guard with stdlib-only dependencies needs
no framework, no database and no booted app, only an interpreter. When a run reports "the mechanism
is real but I cannot determine the guard's behaviour", check whether the guard itself is runnable
in isolation before accepting the lead as unresolved: `require` it, feed it the payload list, and
record the pass/fail counts. That converts a carried lead into a settled verdict and is the
cheapest real evidence a source-only run can produce.
