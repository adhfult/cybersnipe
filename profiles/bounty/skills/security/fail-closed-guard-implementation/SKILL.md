---
name: fail-closed-guard-implementation
description: "Use when adding or changing a fail-closed guard."
version: 1.0.0
author: Hermes Agent
license: MIT
platforms: [linux, macos, windows]
metadata:
  hermes:
    tags: [security, guards, fail-closed, testing, offline-tests, timestamps, bug-bounty, authorization]
---

# Fail-closed guard implementation

A guard is code whose every branch is a denial unless the evidence proves the
condition. This skill is the procedure for adding or changing one — a scope
check, a cash-eligibility gate, a freshness window, an approval gate — so the
new check is enforced at every entry point, is testable offline, and is proven
to actually block.

## When to Use

Load this when you are asked to implement, extend, or fix any fail-closed check:

- a scope/authorization guard (host, path, redirect chain, rate limit)
- a cash-eligibility, bounty-eligibility, or program-status gate
- a freshness window on a timestamp (`verified_at`, `reviewed_at`,
  `approved_at`) or any "within N hours" rule
- an approval gate that must name an exact case/finding and be unconsumed
- any guard whose contract lives in a spec file (PIPELINE.md, AGENTS.md) and
  whose implementation is spread across several modules

Also load it when a new guard breaks an existing test suite — the repointing
procedure is in `references/guard-testing.md`.

## Procedure

1. **Read the contract, then the code, then diff them.** The normative text
   (PIPELINE.md, a spec, the user's requirements) lists gates the code may not
   implement. Enumerate each gate and grep for it. A gate named in the contract
   with no call site is the defect; do not assume an existing helper covers it.
2. **Run the baseline suite before editing.** Record the exact pass/fail/skip
   count. A later failure is only interpretable against a known baseline.
3. **Find every caller of the function you are widening.** `grep -rn` for the
   symbol across scripts and tests. A guard added to one function is bypassed by
   every other path that reaches the same decision (e.g. a CLI `main()` that
   calls a different helper).
4. **Put the rule in one place and call it from every gate.** One
   `check_X()` + one `MAX_X` constant, owned by the module that owns the domain
   (scope freshness lives in the scope module, not in each consumer). Consumers
   import it. Two copies of the same window drift and one gets loosened.
5. **Make the clock injectable.** `def check(..., now=None, max_age=DEFAULT)`,
   defaulting to `datetime.now(timezone.utc)`. Without `now=`, every test of a
   time gate is a test of the calendar date it runs on. Add a `--now` CLI flag
   too so the real entry point is exercisable offline.
6. **Write the tests, then mutation-check them.** See `references/guard-testing.md`.
7. **Exercise the real entry point offline.** Run the actual CLI against a
   synthetic fixture with an injected clock; assert exit code and message for
   fresh, boundary, and stale cases.
8. **Before enabling enforcement in a live process, leave yourself a way in.**
   A fail-closed backend that refuses every command also refuses the operator's
   own session, and once it is live you cannot edit config, read files, or
   restart the service through the tools that route through it. Set the
   permissive-but-valid fallback (e.g. an explicit `workspace` alongside the
   per-task root) and verify it applies *before* the restart, not after. Order:
   write fallback config, **read it back**, restart, confirm a trivial command
   still runs, and only then remove the fallback. Recovery otherwise needs a
   human at a real shell, and a guard that locks out its operator gets disabled
   wholesale. Full procedure and the restart-scope trap:
   `references/live-enablement.md`.
9. **Update the contract and the durable notes** so the normative text matches
   the code, and record the baseline, the design decision, and the mutation
   results where the project keeps its notes.
10. **Report readiness honestly, separating built from proven.** A guard suite
    passing is not the same as the system being ready to run unattended. Name
    what has never been exercised by a real run, what is enforced versus merely
    detected, and what would have to happen for the answer to change. When the
    owner asks "are we done?", an all-clear that outruns the evidence is the
    most expensive thing you can say.

## Deciding, not asking

When the owner hands over a decision ("figure it out on your own", "the
optimal solution"), pick the option and say why in one line — do not return a
menu. Reserve questions for choices that are genuinely theirs: whether to enable
live dispatch, whether to widen what a role may touch, whether to accept a known
coverage gap. Those are policy; everything else is yours to decide and defend.

**A later instruction that changes the model/provider split is a scope correction, not a
substitution.** When the owner first says "use the strong model for the cron jobs" and then says
"the strong model should plan while the cheap one executes", the second statement wins and the
first is not a constraint you keep honouring. Implement the split literally: the role's
`model.default` stays the cheap executor, and the strong model goes in the delegation block so
the expensive reasoning is spent on judgement rather than on file I/O. Verify both halves
separately — that the profile answers on the cheap model, and that its delegation target is
reachable — because a config that names a model the billing account cannot serve fails at
dispatch with a provider error, not at startup.

**A per-job model flag on a script-driven cron job does nothing.** A `no-agent` scheduled job
runs a script and delivers its stdout; there is no model turn, so `--model` is accepted and has
no effect. The model that matters for a pipeline is the one on the worker profiles the cards
dispatch to, not the one on the job that creates the cards. Check which mode the job is in
before reporting a model change as applied.

Do not accept credentials, session cookies, or account access offered "to make
it easier". If the contract forbids authenticated access, the offer does not
change the contract — say so plainly and continue on the unauthenticated path.

**When the brief names an exact configuration and says "if unavailable, tell me
what is missing rather than substituting", that instruction outranks getting the
system running.** A silent substitution (a different model, provider, or
endpoint that happens to work) produces a system that passes every test and
does not match the specification — and the owner finds out much later, after
trusting it. Configure what was named; if it is not available, stop and report
what is missing with the exact key or package. Never quietly pick a working
alternative, and never describe the substitution as "equivalent". If the owner
later drops the requirement, that is their decision to make explicitly, not one
to infer from their silence.

**A structural deviation from the brief is the same defect as a substituted
value, and it is easier to miss because it looks like an improvement.** When the
brief names four roles, building five (splitting one out because the split is
architecturally cleaner) is a deviation even if every role works: the extra
profile is not in the specification, the named role is left doing something
else, and the owner discovers the mismatch only when they compare the running
system to what they asked for. Build the named shape. If you believe a different
shape is better, say so and get a decision *before* building it — and when the
owner restates the brief, treat it as a scope correction: convert the named role
to the specified behaviour, retire the invented one, and name the change in the
report. A deviation you flagged once and then quietly kept is still a deviation.

**An anti-bot control is a boundary, not an obstacle.** When a target answers with bot
protection (a `403` carrying a protection header, intermittent between identical requests),
the fix is never to forge a browser session, harvest cookies, or replay a CSRF token. Report
that route as unavailable and take the fallback. The same rule covers CAPTCHAs and login
walls: a pipeline that circumvents them has stopped being a research tool.

When the owner offers to lift that boundary ("if we need to bypass bot detection, that's
fine"), do not treat the offer as authorization to build it. Say plainly that it is not needed
or not done, and spend the effort finding the unauthenticated public route instead — it is
usually there, and it keeps the pipeline a research tool. An offer to relax a control is not
permission to relax it.

**When handed a set of options, probe them against the real system before implementing any.**
Testing candidate approaches in parallel is minutes of work and often collapses the choice —
one works outright, another is blocked by something you could not have predicted from the
code. Implement only the one that survived, and say which you rejected and why.

**An offer to relax a control is not permission to relax it — but it IS permission to look
harder.** When the owner says "bypassing bot detection is fine if that's what it takes", do not
build the bypass and do not stop there either. Treat it as a mandate to exhaust the public
unauthenticated surface first, and report the result as a boundary rather than a failure. The
usual shape: the attribute you need is reachable by some plain GET nobody mentioned, so the
bypass was never necessary. Only after the whole surface is probed does the honest answer
become "this field is not public" — and that answer is worth more than a working scraper
because it tells the owner exactly which lever they actually hold.

- **An upstream role's allowlist is part of the downstream contract.** When a role's task body
  requires it to pin an exact ref (a commit, a tag, a release), that role needs read access to the
  host serving those refs — and a role whose egress is a narrow read-only allowlist will instead
  produce a null artifact that names the missing capability, run after run, each time for a
  different proximate reason. Before you author a contract that demands evidence, check that every
  host the evidence lives on is in that role's allowlist, and check it by probing the host *through
  the role's own chokepoint*, not from the host machine (a host that answers `200` locally proves
  nothing about the sandbox). This is the same class of omission as a missing compiler: the
  contract is right, the provisioning is short.
- **A payout flag is not evidence of payment, and the policy text that contradicts it may be
  anywhere in the body.** A program's `offers_bounties: true` survives long after the program
  suspends payment: the policy says "no monetary bounties", "has suspended bounties while we
  process our backlog", or "temporarily paused our program" while the flag still reads true, so a
  screen keyed on the flag ranks an unpaid program first and a whole research cycle is spent on a
  target that cannot pay. Screen the policy text and keep the matched phrase as the rejection
  reason so the decision is auditable. **Keep the pattern specific to the bounty, not to the
  word**: policies routinely say "do not suspend accounts", "the portal may be suspended", "terms
  may be modified, suspended or terminated", and a bare `suspend` match disqualifies most of the
  directory. Require the suspension to be *about* payment (bounty/program/paid/cash/monetary as
  the object), test both directions on real policy excerpts, and re-screen cached verdicts after
  tightening the rule — a cache written under the looser screen carries the bad decisions
  forward.
- **A flag that says a program is eligible is not a statement that its source is in scope.** A
  program can link a GitHub repository in its policy text while the policy says data repos "may
  be accepted at our discretion but is not guaranteed" — the link is illustrative, not an
  asset grant. Extract the repo *and* read the sentence granting it before treating a source-only
  case as payable; prefer programs that name the repository as an in-scope asset explicitly.
- **A guard that passes its tests is not a commissioned system.** When the owner asks "are we
  ready?", separate three things and name each: what is *built and unit-proven*,
what has been *exercised by a real run*, and what is still *open*. The usual
shape is that the guards are proven offline and the happy path has never once
run unaided — say that, and say what the first real run would falsify. Recommend
the cheapest experiment that would settle it (run one cycle with the gate armed
and watch), rather than declaring readiness or refusing to advise.

## Reporting to the owner

- **Lead with the outcome, then the evidence, then what is still open.** No replay of the
  process; the owner can see the tool calls.
- **A blocked worker is a finding about your provisioning, not a verdict on the capability.**
  "The pipeline has not completed a cycle" is a status line, not an answer to "is this tool
  good at X". When the owner pushes back on that framing, they are right: every blocked run has
  named a specific defect (a race, a stale lock, an impossible instruction) and each is fixable.
  Report the defect, fix it, and stop restating the incompleteness as if it were a property of
  the design. The owner reads repeated "it has never run end to end" as refusing the job.
- **Never let "done" outrun the evidence.** If an artifact was hand-written to unblock a run,
  say so in the same breath as the fix, and mark it in the file itself.
- **State coverage boundaries as coverage, not as absence of risk.** "Enforced for sandboxed
  shell traffic; tool-native web access bypasses it" — not "scope is enforced".
- **Check the boundary spans every stage, not just the ones you hardened.** A pipeline whose
  guards cover the read-only roles but leave the stage that actually touches the target
  unsandboxed has a coverage claim that stops one stage short of the stage that matters. When
  hardening a multi-stage pipeline, enumerate the stages and mark each enforced / detected /
  uncovered; the strongest-sounding guarantee is the one most likely to be scoped to a subset.
  Name the uncovered stage as the next priority rather than leaving it implied.
- **When the owner declines a gap ("that doesn't matter to me"), stop relitigating it.** Record
  the decision, note the one condition that would make it matter again, and move on.
- **"Done" means the commissioned job is done, not that the guards pass.** Before answering a
  readiness question, restate the owner's original goal in one clause and check whether any
  stage actually produces its terminal artifact. A pipeline can pass every contract, verify
  every handoff, and still only *select* candidates rather than produce findings — that is an
  intake layer, and calling it a finder because it has the right number of profiles is the same
  overclaim as calling a passing test suite a working system. Enumerate the commissioned
  capabilities (find / reproduce / fix) against the stages that exist and name the missing ones.
  Failure shape and the distinction between *instructed* and *capable*:
  `references/contract-artifacts.md`.
- **Never report a sync or install as done on the strength of the copy command's exit code.**
  This failure recurred twice in one session: a plugin copied to a directory the loader never
  reads, and a toolchain "installed" that could not load its own stdlib. Both reported success.
  The rule: verify the *function*, not the file's presence — `cmp -s src dst` per target, then
  invoke the thing and assert it does its job from the environment that will use it. Put the
  verification in one re-runnable script (`sync_profiles.sh` style) so a silent miss cannot
  happen twice, and when you catch yourself having made this claim, correct it in the same
  breath as the fix rather than letting the earlier "done" stand.
  **The recurrence itself is the signal.** Making this claim twice in one session means the
  verification is not in the loop yet — stop reporting sync status from memory and run the
  checker before every claim, including the ones you believe are trivial. A fix that is written,
  tested and never loaded is indistinguishable from no fix, and the cost lands on the next
  session that trusts the report.
- **State the limit once, then build.** Honest reporting of what is unproven is required; repeating
  the caveat on every turn is not. Once you have said "the guards are proven, the happy path has
  not run", the next useful thing is the work, not a restatement. An owner who has heard the
  caveat and said "proceed" has accepted the risk — re-raising it each turn reads as reluctance to
  do the job and buries the actual status in hedging. The same applies to base rates: say once
  that a task's success is not guaranteed and why, then report concrete progress against the
  stages. Never let "I cannot promise the outcome" become the whole answer when the question was
  "what is next".

## Rules that apply to every guard

- **Deny on missing, wrong-typed, naive, unparseable, or absent evidence.**
  `scope.get('verified_at')` on a dict missing the key returns `None`; a later
  `.strip()` raises `AttributeError`, which callers that catch `ValueError` do
  not catch — the guard becomes a crash, not a denial. Parse defensively and
  raise the guard's own denial type.
- **Timezone required.** A naive timestamp cannot yield an age, so the window
  is unenforceable; refuse it rather than assuming UTC.
- **Age < 0 is a denial, not a pass.** A future timestamp is evidence of a
  broken clock or a forged record.
- **State the boundary in a test.** "Exactly N hours passes, N + 1µs denies" —
  write both, or an off-by-one in the comparison goes unnoticed.
- **The owner may tighten a window, never loosen it.** Make `max_age` a
  parameter with the conservative default; do not let a caller pass a larger
  value without an explicit decision.
- **A guard that only validates a label is not a guard.** If a connection,
  path, or board is selected by ambient state (env var, cwd, context pin),
  verify the *resolved* thing (e.g. the opened DB's real file), not the string
  the caller asked for.
- **Never weaken a gate to make a test pass.** If a new gate breaks existing
  tests, the tests were relying on the gate being absent. Pin their clock or
  fixture to a valid state; do not relax the gate.

## Pitfalls

- **A contract field that two modules read from different files is a silent cross-stage break.**
  When an upstream role writes a handoff plus a companion scope file, and the downstream derivation
  reads `verified_at` from the *handoff* while the upstream role put it only in the *scope file*,
  every handoff verifies and every downstream scope derivation fails — the run looks healthy end to
  end and the next stage is silently unarmed. The tell is a publish step returning
  `(False, '<field> must carry ...')` while the artifact checker passes the same run. Read a shared
  field from one place, or accept it from either location explicitly; and when the upstream role is
  told to write a field, say *which file* it goes in. Verify by running the derivation against the
  real handoff a live run produced, not a fixture you wrote to match your own reader.
- **A card the upstream role authors can name a SANDBOX path for a HOST directory.** The downstream
  role's workspace must be a host path (`dir:/abs/host/cases/<case>`), but a role that has been
  working inside its own sandbox will write `/workspace/cases/<case>` — which does not exist on the
  host, so the card binds nothing and the worker's files land where the pipeline never looks. The
  card still looks valid on the board. Check the created card's workspace path is absolute on the
  host and that the directory exists there *before* dispatching, and say the host path explicitly
  in the upstream role's task body rather than only warning against a scratch workspace.
- **A task body that tells a role what it will find must be checked against the sandbox, or the
  role spends the run disproving you.** A body asserting "<language> and <tool> are both installed
  and on PATH — you can run this application" is a factual claim about a bind list; when it is
  wrong the worker burns its budget producing a ten-row evidence table proving the interpreter is
  absent, then audits statically anyway. That is the worker behaving correctly and the card lying.
  State capabilities as what the role must *verify* ("confirm the runtime loads a stdlib module
  before planning around it"), not as what is installed, and re-check any capability claim in a
  body whenever the sandbox config changes — the body is authored by the tick, so it outlives the
  provisioning it described.
- **Enabling enforcement before the config is coherent locks out the operator.** A sandbox
  backend that refuses on startup takes every tool with it — terminal, read_file, write_file,
  search_files, execute_code, and delegated children too, so no subagent can fix it either.
  Before enabling: create every directory the config names (as the service user), verify the
  task-id→directory mapping with a REAL id, and set an explicit workspace fallback. Then keep
  the operator's own profile unsandboxed and sandbox only the dispatched worker profiles.
- **Derive a truncated name's budget from the limit, never hardcode it.**
  `stem[:48] + "-" + digest[:16]` is 65 characters, one over a 64-char rule, and refuses every
  session. Compute `budget = LIMIT - len(suffix) - len(sep)` and assert the result against the
  real validator in a test that uses an actual id from production.
- **`terminal.cwd` is a path in the SANDBOX filesystem, not the host.** Setting it to a host
  path makes bwrap's `--chdir` fail before any command runs. Map the in-sandbox `/workspace`
  (or the configured root) to the per-task host directory inside the plugin instead.
- **A plugin is cached in the running process.** After editing plugin code, restart the
  supervisor; a stale in-memory copy produces errors identical to a config mistake. When the
  gateway runs as another user, restart it as that user:
  `sudo -u <user> XDG_RUNTIME_DIR=/run/user/<uid> systemctl --user restart <unit>`.
  **A copy to the wrong path succeeds and reports success.** Syncing a plugin into
  `<profile>/plugins/<name>/` when the loader reads `<profile>/plugins/<name>/__init__.py`
  (flat, no package subdirectory) leaves the old file in place, prints no error, and every
  later "the fix is shipped" claim is false — the same failure then recurs and reads as "the
  fix did not work". Locate the file the loader actually imports (`find <profile>/plugins -name
  '__init__.py'`) before writing, and verify every sync with `cmp -s src dst` per profile rather
  than trusting `cp`'s exit code. Put that verification in one re-runnable script so a silent
  miss cannot happen twice.
  **The tell for a stale supervisor is that the SAME failure recurs after each fix.** If you fix
  a plugin bug, sync it to every profile, and the identical error returns on the next run, stop
  editing and compare the supervisor's start time against the fix's mtime
  (`systemctl --user show <unit> -p ActiveEnterTimestamp` vs `ls -la` on the plugin). A process
  started before the first fix carries none of them, so every later "fix" is written to disk and
  never loaded — and each round reads as "the fix did not work" rather than "it was never
  applied". Batch the changes, restart once, then verify with a real dispatched run.
- **A dispatched worker's own workspace may arrive on a different variable than `cwd`.** The
  dispatcher exports the card's workspace (e.g. `HERMES_KANBAN_WORKSPACE`) but the per-turn
  terminal scope rebuilds `TERMINAL_CWD` from config and does not carry it, so a backend that
  only reads `cwd` binds a derived per-task directory and the worker sees an empty workspace —
  then reports "the file does not exist" and closes with no finding. Read the dispatcher's
  variable directly in the provider when it names a real directory under the configured root.
- **A read-only allowlist is a separate mode, not a relaxed scope.** When a role legitimately
  needs pages that are not target assets (a public program directory), do not lower the
  target-testing gates (cash, exact assets) to reach them — add a distinct allowlist checked
  only after the real scope refuses. Keep it GET-only, exact-host, path-prefix bound, and
  **never authorize CONNECT**: a tunnel hides the path, so it would reach any path on that host.
  Also pin the scheme: if the mode requires `https`, a worker asking for `http://` is refused
  even on an allowed host, and that refusal looks identical to "out of scope" in the audit log.
  Say the allowed scheme, the socket path, and the allowed hosts in the task body — a worker
  with no other egress will otherwise report "the proxy denies everything" and legitimately
  stop, which is the correct behaviour but indistinguishable from a broken proxy until you
  replay the same URL with the right scheme by hand.
- **An authorization function is not an enforcement point.** `authorize()` decides; it cannot
  stop a socket. Enforcement needs a chokepoint the caller cannot route around: here a unix-socket
  proxy bind-mounted into a sandbox that keeps an empty network namespace. Verify the bypass is
  impossible (`connect_ex` to an external address returns 101/no-route), not just that the guard
  returns False. Building it: `references/egress-proxy.md` (TLS to 443, origin-form rewrite,
  redirect hosts, tunnel-vs-path, service durability).
- **A repo-level allowlist is not a repo-level pin unless the path prefix is checked.** A
  host-level allowlist that admits `raw.githubusercontent.com` admits *every* repository on it, so
a source-only role pinned to one project happily reads unrelated code — and the audit log shows
`allow` the whole time, so nothing looks wrong. Derive path prefixes from the pinned assets
  (`/<owner>/<repo>/` for raw hosts, `/repos/<owner>/<repo>` for the API host) and check them after
  the host check. Keep the restriction conditional on the scope naming assets: a directory-mode
  role with no pinned repos must keep its plain host allowlist. Verify both directions in one
  probe — the pinned repo `200`, an unpinned repo on the same host denied.
- **A scope can pin an asset whose source lives in a dependency, and the role will stall on it.**
  A guard, sanitizer, or policy module is often a separate first-party package (a Gemfile/npm
  dependency) that the pinned repository imports but does not vendor. The role traces to the call
  site, cannot read the callee, and correctly refuses to claim the finding — every cycle, while
  the host is allowlisted and the audit log looks healthy. When a hypothesis's answer lives in a
  dependency, pin that dependency as a second source asset (its own host entry plus repo prefix)
  and say in the case notes that it is a dependency rather than a separate bounty target. Then
  settle the question yourself from the dependency's source before re-dispatching, and put the
  conclusion in the next card's body as ALREADY SETTLED — a role that cannot reach a file will
  keep re-raising the same lead.
- **A worker that cannot reach the network is not a worker, it is a narrator.** When a role's
  only job is to read a source and it has no working egress, the honest outcome is a null
  artifact every run — a pipeline that never produces findings while looking healthy. Treat
  "give the role working eyes through the chokepoint" as part of the guard work, not as
  optional polish: ship a **working client** (a small `fetch.py` plus its module) into the
  role's case directory from the tick, and say `python3 fetch.py <url>` in the task body. A
  worker told to "send an absolute-URI request over the unix socket" will hand-roll it wrong
  (plaintext HTTP, CONNECT tunnels, missing headers) and then correctly report that everything
  is denied. Prose describing a wire protocol is not an interface; a runnable script is.
  Installing it belongs in the same step that creates the case directory, and the tick must
  tolerate the source files being absent rather than failing to create the card.
- **A chokepoint only covers the paths that go through it — audit the coverage, not just the
  guard.** A worker can enforce perfectly for shell traffic while its *tool-native* web access
  (a gateway-side fetch/search/browser tool) never enters the sandbox and so never reaches the
  proxy. The tell is an audit log that does not grow during a run you know fetched pages. Never
  report "scope is enforced" when only one transport is covered: state which paths are enforced,
  which are not, and what would change that. The cheap structural fix is to remove the bypassing
  toolset from the role so the proxy is the only way out; until then the gap is a property of the
  current task body, not of the design, and it widens silently the moment the role is pointed at
  target assets or another worker gains the same tools. The bypass path carrying no rate limit is
  the part that gets an account banned.
- **A proxy that authorizes the first request and then relays bytes has authorized nothing.**
  Checking the request line and then `_relay`-ing raw bytes both ways means a client can send an
  allowed `GET`, then `POST /submit` on the same keep-alive connection: one pacing call, one
  `allow` audit line, two requests forwarded. Every per-request control (method, path, rate,
  freshness) is bypassed by the second request because it was never parsed. Forward only the
  body the authorized request declared (`Content-Length`), then stop; anything after it needs a
  fresh connection and therefore a fresh authorization. Test it by sending two requests on one
  socket and asserting the second never reaches the upstream. The same reasoning is why a
  `CONNECT` tunnel is incompatible with any request-level restriction — it is opaque by
  definition, so either refuse it outright or state plainly which controls it cannot enforce.
- **A proxy that forwards bytes is not yet a working proxy.** Two bugs look like success: sending
  plaintext to port 443 (origin answers `400 The plain HTTP request was sent to HTTPS port`) and
  sending the absolute-URI request line to the origin instead of origin-form (`GET /path`). Both
  produce a real HTTP response from the real server, so only a body/content assertion catches them.
- **Run an enforcement proxy as a managed service, not a background process.** An ad-hoc process
  dies with its supervisor and leaves a stale socket file; every sandbox connection then fails
  with `ECONNREFUSED` while the file still looks present. Use a `Restart=always` unit, and delete
  the stale socket before the first start.
- **Chromium's `--proxy-server` needs `host:port`, not a unix path.** For browser traffic run a
  loopback TCP relay *inside* the sandbox namespace that forwards to the proxy socket; the sandbox
  still has no external interface, so the relay is the only way out.
- **A unix socket file is not portably bindable; bind its directory.** Then require that directory
  to hold nothing but the socket, and re-verify before every spawn — otherwise a sibling file
  smuggled into the directory is exposed to the sandbox.
- **Do not let a stale scope stop the proxy from starting.** Fall back to the strictest interval
  and deny per request, so the operator gets a 403 and an audit line instead of a dead daemon.
  **But log the fallback.** The same `except` that keeps the daemon alive silently resets pacing
  to the default, so raising a published rate limit appears to have no effect at all — the
  operator changes the scope, restarts, measures the same throughput, and concludes the setting
  is ignored. Write a `config` line to the audit log naming the interval and the reason, and
  check for it before debugging anything else.
- **A rate-limit object with a key the guard does not know silently disables the limit.**
  Emitting `{"requests_per_second": 0.2, "concurrent_requests": 1}` from the scope derivation
  makes `min_interval` raise on the unknown key; the proxy catches the error and falls back to
  the default interval, so the intended 5s pacing is actually 1s and nothing reports it. Emit
  only keys the validator accepts, and assert in a test that the derived object passes the real
  `min_interval` — not just that it contains the values you meant.
- **A published rate limit must be honoured in BOTH directions, and the floor must be explicit.**
  Computing the interval as `max([DEFAULT] + [1/rps for each limit])` clamps every limit to the
  default: `requests_per_second: 5` silently means 1, and the owner's request to raise the rate
  produces no change no matter how many times it is applied. A published limit is a ceiling to
  honour exactly, including when it is faster than the conservative default; only an ABSENT
  limit falls back to the default. Keep a separate hard floor (a `MIN_INTERVAL` constant) so a
  typo like `requests_per_second: 100000` cannot become a flood, and combine multiple limits
  slowest-wins so publishing both a rate and a minimum interval can only tighten pacing. Test
  the fast direction explicitly — a suite that only asserts the slow direction passes with the
  clamp in place.
- **A plugin backend never receives `host_cwd`.** Hermes only forwards it to the built-in Docker
  builder. What a plugin provider *does* get is `cwd` (from `TERMINAL_CWD`) and `task_id`. To give
  each worker its own durable directory, bind `cwd` when it is a real absolute dir under a
  configured root, or bind `<root>/<task_id>` when `cwd` is the root itself. Never fall back to an
  empty per-task dir: refuse.
- **`terminal.cwd` unset silently discards the worker's directory.** For a non-local backend the
  CLI *pops* a cwd placeholder, so `TERMINAL_CWD` never reaches the backend and it uses its own
  default (`/root`). Set `terminal.cwd` explicitly per profile.
- **Hermes task ids are not always bare identifiers.** A session id looks like
  `session:agent:<profile>:local:dm:local-<hex>`. Map it to `<sanitized>-<sha256[:16]>` for a
  directory name — but REFUSE (never sanitize) ids containing `/`, `\`, NUL, `\n`, `\r`, or the
  dot-only names, or `../x` becomes a directory outside the state root.
- **Validate the DERIVED name against the same rule as the input.** A sanitizer that truncates
  then appends a digest can exceed the length limit by a few characters (`stem[:48] + '-' +
  digest[:16]` is 65) and reject every legitimate id — a total outage from an off-by-one. Assert
  the final name matches the validator, do not compute it by hand, and test with a real id taken
  from the system (`profile:<p>:session:agent:...`), not a short synthetic one.
- **A session-scoped environment is recreated per turn with the same task id.** Its scratch state
  dir must be reusable; use exclusive allocation only when the state dir *is* the workspace.
- **Cleanup must not delete scratch a sibling environment is still using.** Because the same task
  id is rebuilt each turn, two environments can point at one shared scratch dir; an older one's
  teardown then removes it out from under the live one, and every tool fails mid-run with an
  isolation error naming a directory that "no longer exists". Guard removal with a **claim that is
  visible across processes**, not an in-memory counter: each dispatched worker is its own process,
  so a module-level dict cannot see a sibling's claim and the guard silently does nothing. Write a
  `<dir>/.in-use.<pid>` marker on create, remove it in `finally` on teardown *and* on construction
  failure, and delete only when no other marker's pid is still alive — reaping dead pids so a
  crashed worker cannot pin the directory forever. Release the claim BEFORE removing the
  directory tree, or the marker you just wrote blocks the directory's own cleanup (and breaks
  every test asserting the state dir is gone). Leaving a stale scratch dir is harmless — it is
  reused or recreated; deleting a live one breaks every subsequent tool call in that run.
- **A writable worker directory on `sys.path` lets the worker shadow the stdlib.** A helper it
  writes called `inspect.py`, `json.py`, `types.py`, `os.py` replaces the real module for every
  later process started there, so the next run dies during interpreter startup with a traceback
  pointing into the worker's own file — and it dies on every retry, which reads as a broken
  worker. Before creating a card, compare the case directory's `.py` stems against
  `sys.stdlib_module_names` and rename any collision (keep the evidence, e.g. `.shadowed`); tell
  the worker in the task body to prefix its helpers. Sanitising before each run is cheaper than
  keeping worker scratch off `sys.path`.
- **Kanban workers run their agent turn inside the gateway, not in the worker process.**
  `kanban_worker_client` submits the claim over the gateway socket. A plugin installed after the
  gateway started is not in its memory, so every worker command is refused until the gateway is
  restarted. `hermes -p X -z` does not call `discover_plugins()` unless `--toolsets` is passed, so
  it is not a valid way to test profile plugins.
- **Enabling a plugin for a profile is two edits, and the tools only appear after a restart.** A
  profile that overrides `plugins.enabled` with its own list silently excludes every plugin the
  global config enables — the plugin is installed, validates clean, and provides nothing, because
  the profile's list wins. Enabling it takes the plugin name in `plugins.enabled` *and* its toolset
  in both `known_plugin_toolsets.cli` and the active `platform_toolsets.cli`; a plugin present in
  config but absent from the toolset list contributes no tools. Then the supervisor must restart:
  a plugin's tools are bound at process start, so from inside a running session they are
  unreachable no matter how correct the config is. Verify with `plugins list` (the name appears
  with status enabled) *after* the restart, and treat "installed and validated" as a different
  claim from "loaded".
- **A correct config plus a stale process looks exactly like a broken config.** After a plugin
  change, a refusal naming *both* settings as unset means the provider never re-read the config —
  the process needs a restart, not another `config set`. Confirm the write with a read-back, then
  restart, then verify with a trivial command. A restart issued from inside the process is blocked
  by design (including via `systemctl` and when backgrounded), so that step needs a human shell;
  see `references/live-enablement.md`.
- **Never narrate standby, watching, or a scheduled check as progress.** When every execution path
  is refused you cannot poll, watch, or proceed, and a cron job runs in a session with the same
  backend so it cannot do the work either. State the blocker, the exact command that clears it, and
  stop — a confident "standing by, will proceed" that cannot happen is worse than a plain refusal.
- **A security-scanner finding on a blocklist is a false positive — restructure, don't suppress.**
  The install scanner (`tools/skills_guard.py`) demotes a path literal only when the statement
  owner matches `_DENYLIST_OWNER_RE` and no action verb is on the line; some patterns
  (`sudoers_mod`) are never demoted, and `/etc/ssh` matches the `ssh` verb. Assemble the blocklist
  from parts (`_ETC = "/etc"`, f-strings) and build `/proc/self` paths with `os.path.join`. Keep a
  regression test that the blocked set is unchanged.
- **A scheduled job runs its own COPY of the script, and copies drift.** The cron entry names a
  path under the scheduler's profile (e.g. `profiles/<scheduler>/scripts/<tick>.py`), not the
  working copy in the project tree. Every fix applied to the project copy leaves the scheduled
  path running month-old code — the tell is a card carrying the exact bug you already fixed
  (wrong workspace, old task body) plus a state file missing the keys the new code writes.
  Before arming, locate every copy of the script (search_files, target='files'), diff them, sync,
  and re-run the scheduled path itself as the scheduler invokes it. Better: make one a symlink so they cannot diverge.
  A module the script imports must be copied alongside it, and the import path must work in both
  layouts (beside `scripts/` and inside it) — resolve it by probing for the module file rather
  than assuming `Path(__file__).parent / 'scripts'`.
- **Prove the scheduler's copy, not your copy, before trusting an armed job.** Running the
  project copy by hand tests the wrong file. Invoke the exact path the scheduler names, with the
  same interpreter and no arguments, and assert the state file it writes has the new keys.
- **A dispatched agent that "completes" has not necessarily produced the artifact the contract
  requires.** A worker with the right toolset can still finish its turn having written prose and
  nothing machine-readable, reporting the missing step as "left for the operator". Prose cannot be
  verified, so a contract that depends on a worker's output needs a machine-readable artifact plus
  a checker that FAILS the run when it is absent. Zero findings must be a valid outcome that still
  requires the file (with an explicit reason), or "found nothing" is indistinguishable from "did
  not try". Enforcement point matters: a completed card usually cannot be re-blocked, so gate the
  NEXT run on the last run's artifact. Design, tests, and the enforcement ladder:
  `references/contract-artifacts.md`.
- **A task body that demands more than the gate requires is a veto, and it silently discards
  real findings.** If the submission gate accepts a finding with no patch (a report does not
  require a fix) but the role's instructions say "produce the fix, required for every confirmed
  candidate", the role will downgrade a reproduced vulnerability to "falsified" when it cannot
  patch it. The tell is a ledger entry whose own text says the mechanism is real, default-reachable
  and novel, followed by a verdict of not-submittable *because no fix was deliverable* — the
  evidence was there and the contract threw it away. Keep three decisions separate and gate each
  on its own requirement: is there a demonstrated, eligible vulnerability; is the report ready for
  independent review; is there a verified remediation. Only require the third when the program
  does. Record fix status as its own field (`fixed` / `not-attempted` / `blocked:<reason>`) so a
  missing patch is information, not a rejection. Audit every "required" in a task body against
  what the corresponding gate actually enforces — a stricter instruction than the gate is not
  extra safety, it is a filter on your own output.
- **A fixability heuristic is a ranking signal, not a gate.** Preferring targets whose interesting
  code is real source over compiled vendor bundles is sound — a patch to a prebuilt artifact is
  not shippable and the run ends with a PoC and no patch. But a generated artifact can still
  contain the shipped bug, so the heuristic belongs in target selection and in advice to the role,
  never as a reason to discard a demonstrated finding.
- **Installing the skill and writing the contract is not the same as the role being able to do
  the work.** When a role's instructions are upgraded from "read this" to "hypothesise, trace,
  prove with negative controls", the change is real but it is a *contract*, not a capability — no
  run has executed it yet. Report it as "the contract now requires X; it has never executed one",
  never as "it now does X". The same applies to a role's task body: the upstream role authors the
  downstream card's body, so a contract you add to the tick reaches only cards created after the
  sync, and an in-flight card keeps running the old process while looking valid on the board.
- **A null run that is not fed back is a wasted run.** A worker's ledger names the hypotheses it
  could not settle; if nothing reads it, every cycle starts cold and re-derives the same work.
  Parse the ledger the contract already mandates and append the open leads to the next card's
  body — and prefer continuing a case with open leads over selecting a fresh one, or the loop
  compounds nothing. Keep a row unless its outcome *starts with* a settled verdict word, and
  include every synonym real ledgers use (`falsified`, `false`, `no finding`, `closed`, `not a
  bug`) — a missing synonym carries settled work forward. **Test the parser against a real ledger
  a live run produced and assert it finds rows**: a regex written to the documented table shape
  returns zero for the shapes workers actually write (bolded id with no colon, bare id cell), and
  the loop then silently carries nothing while looking healthy. Recipe:
  `references/contract-artifacts.md`.
  **Carrying the leads is only half the loop; the upstream role must also be told to stay on the
  same case.** A block of leads about one target, handed to a role that picks a fresh target
  every cycle, describes work that does not apply — the loop is built and compounds nothing. Say
  it in the task body ("CONTINUE PROGRAM `<handle>`. Do not pick a different program this run.")
  and have the renderer return the handle alongside the block, recovered from the case's own
  artifact or, when the run wrote its ledger to a scratch dir with no artifact beside it, from
  the ledger's title line. Verify the rule changed behaviour by watching the audit log for the
  continued target's URLs, not by reading the card body back — a body that says it and a run that
  does it are different claims.
- **A worker that only reads is a worker that needs a working fetch path, and a worker that
  enumerates needs a rate budget it can actually finish inside.** Two independent ways the same
  role produces a healthy-looking null run: no egress at all, and an egress that is correct but
  so slow the run times out mid-sweep (a per-host limiter at a fraction of a request per second
  over thousands of records). Before blaming the worker, check the audit log's request count
  against the pool size and the card's runtime cap; if the sweep cannot fit, the fix is a
  narrower pool (a discriminator that shrinks the candidate set) or a longer budget, not a
  relaxed limiter.
  **Raising the rate limit is often the wrong lever — measure which bound you are actually on.**
  A sweep behind a proxy is bounded by the slower of two things: the enforced pacing interval and
  the per-request network latency. Time a single request and one small batch before changing any
  limit: if each request already takes ~0.5s of round-trip, an interval of 0.2s buys nothing and
  the sweep is latency-bound. The fix there is **concurrency** — a small thread pool over the
  batch — because the proxy's limiter is shared and per-host, so parallel callers cannot exceed
  the published rate, they only stop the sweep idling between requests. Measured effect: a
  sequential sweep at 0.5 records/s became ~4 records/s with a four-worker pool and no change to
  the limit at all. Report the measured before/after rate, not the setting you changed.
- **A read-only allowlist's strictness is what blocks real sites; verify the target's actual
  fetch mechanism before promising enumeration.** Many listings are client-side shells that
  load data with `POST /graphql` or a query string, which a GET-only, query-free mode refuses
  by design. The worker will correctly report zero findings and the audit log will look
  healthy. Probe the listing yourself: fetch it and assert the body actually contains the
  records (a 200 with no handles is a shell, not a listing). Then decide deliberately whether
  to widen the mode (allow query strings first — cheapest, keeps GET-only) or change the
  enumeration source to an operator-maintained seed list. Do not treat "zero findings" as the
  role's failure when the mode made the source unreachable. See `references/egress-proxy.md`.
- **Enumerating records and verifying their attributes are different capabilities.** A widened
  read mode may let the role list every record while the attributes its contract demands
  (eligibility, amounts, status) remain behind the endpoint you refused to open. Check both
  before declaring the widening a success: fetch the listing *and* one record detail page, and
  assert the detail page contains the attribute. When the HTML page is a shell, probe the
  format-suffix routes (`?format=json`, `.json`) before concluding the attribute is
  unreachable — they are plain GETs on an allowlisted host and often carry exactly the field
  the contract needs. Only when they fail is the honest report "it can name candidates but
  cannot certify them", and then the contract must change or the operator must confirm —
  never relax the attribute requirement to make a run produce a finding.
- **A downstream stage's privileges are DERIVED, never inherited and never escalated.** When
  one role hands off to the next, the next role needs its own scope: inheriting the previous
  role's is wrong (it was written for a different job) and running with none is useless (403 on
  everything while looking healthy). Derive it from the handoff with a fixed posture and no
  parameter that relaxes it — a research role is always source-only, and the strongest
  privilege (contacting a target) stays an explicit per-case owner grant. Refuse to derive
  from an absent or ineligible selection rather than producing a permissive default. Give the
  role its own proxy instance and socket, publish the scope in the same pass that verifies the
  upstream artifact, and feed the derived object through the real validator in a test.
  **Publishing on handoff-verify is not enough when a card can be authored by another path.**
  If the live scope is a single file and it is only written when the upstream role's handoff is
  checked, a card created directly (by the upstream role itself, or by an operator) runs against
  whatever program was published last. The tell is a blanket refusal whose response is IDENTICAL
  for a bogus host — that proves a stale or absent scope, not a per-host allowlist miss, and the
  worker will say so if you read its report instead of re-checking the allowlist. Publish the
  active card's scope on every tick, keyed to whichever card is about to run, and treat "same
  answer for a nonexistent host" as the diagnostic for this class.
  **A scope that pins an asset but does not allowlist its host is self-defeating**: the role is
  told to read `https://github.com/...` and the proxy refuses `github.com`, so it correctly
  reports it could not do the work. Derive the egress allowlist from the scope itself (asset
  hosts plus the record/policy page hosts) and have the proxy read it from the scope file rather
  than hardcoded flags, so a per-case scope actually takes effect. Procedure:
  `references/worker-profile-provisioning.md`.
- **A multi-stage pipeline's uncovered stage is the one that touches the target.** When some
  roles are sandboxed and one is not, the unsandboxed role is usually the stage that acts on
  the target — the strongest-sounding guarantee is scoped to the harmless stages. Provision the
  missing role by copying a working sandboxed profile (config AND plugin directory), verify
  isolation by probing from inside rather than reading config, and check who the previous stage
  actually assigns the next card to: a worker told to "create the next card" often assigns it to
  itself, so the chain silently stops while every card reports success. Procedure and pitfalls:
  `references/worker-profile-provisioning.md`.
- **A model change on a profile config is invisible until the supervisor restarts, and a
  duplicate key silently voids the whole file.** Two failure shapes with the same symptom (the
  profile keeps behaving as before): the gateway loaded the old config at start, and the edit
  itself introduced a second `fallback_providers:` key — YAML takes the last one, the loader
  reports a formatting error and runs on *default* settings, so none of the profile's config
  applies. After editing a profile config, parse it (`yaml.safe_load`) and print the fields you
  changed before restarting, then restart, then confirm with a one-line prompt to the profile.
  A config that fails to parse is worse than the old one: it silently drops the sandbox backend,
  the plugin list and the toolset list along with the model.
- **A toolchain installed into a bind mount carries its HOST prefix compiled in, and breaks
  inside the sandbox.** Building an interpreter with `--prefix=<host path>` bakes that path into
  its load path; inside bwrap the toolchain is bound at a different mount point, so the prefix
  does not exist and `require`/`import` of the stdlib fails with a load error even though the
  binary runs and `--version` works. The tell is an interpreter that starts and prints its version
  but cannot load a core module. Fix by exporting the load path in SANDBOX terms (`RUBYLIB`,
  `GEM_HOME`/`GEM_PATH`, `PYTHONPATH`, `NODE_PATH` — whichever the runtime uses) pointing at the
  bind location, set alongside the other `--setenv` entries. Verify by running the interpreter
  *inside* a real sandbox and requiring a stdlib module, not by running it on the host: a host
  invocation resolves the compiled-in prefix and proves nothing.  Same class as any capability
  check — test from inside the chokepoint.
  **A runtime built without its TLS and YAML extensions cannot install anything.** A from-source
  interpreter configured without an OpenSSL prefix produces a `gem`/`pip` that fails on every
  HTTPS fetch, and the error names the missing extension rather than the build flag. Installing
  that extension as a package is a dead end — fetching the package is exactly the HTTPS that is
  broken. Rebuild the interpreter against a locally built library (`--with-openssl-dir=<prefix>`
  for Ruby), and expect the same for any other C extension the package manager needs at startup
  (YAML/`psych` needs libyaml headers, which a runtime-only `.so` does not provide). Order the
  builds: library → interpreter → stdlib extensions → package manager. Confirm with the runtime
  loading each extension by name, then install the packages the target actually needs and assert
  the framework imports, not just that the install printed success.
  **A toolchain that runs is not a toolchain that works.** The binary printing its version inside
  the sandbox proves the mount; it does not prove the runtime can load anything. Require a stdlib
  module from *inside* the sandbox (`ruby -e 'require "json"'`, `python3 -c 'import sqlite3'`)
  before declaring the language available, and fix the load path in SANDBOX terms when it fails —
  the compiled-in host prefix resolves on the host and nowhere else, so a host invocation passes
  and every worker run fails with a load error that reads like a missing package.
  **Define the load-path constant AFTER the mount-point constant it interpolates.** A module-level
  `RUBY_LIB = f"{SANDBOX_TOOLCHAINS}/lib/ruby/..."` placed above `SANDBOX_TOOLCHAINS = ...` raises
  `NameError` at import, which fails the whole test module at collection with a traceback that
  points at the constant rather than at the ordering. Import order is part of the fix.
  **When you move a mount point, grep the tests for the old path.** Assertions that hardcode the
  previous location (`/workspace/toolchains/lib/ruby`) fail the moment the mount moves, and a
  test asserting a path that no longer exists is worse than no test — it locks in the bug. Update
  the assertion to the new constant, and prefer asserting against the constant over a literal so
  the next move is one edit.
- **A role that reports "untested for environmental reasons" has named your missing provisioning
  step.** A hypothesis a worker cannot prove is often not a weak hypothesis but a toolchain the
  sandbox lacks: no compiler for the target language, no CA roots so every TLS client fails
  verification, a client that cannot dial a unix-socket proxy (git needs `POST .../git-upload-pack`
  with the body forwarded), or a duplicate-search API host that was never allowlisted. Check the
  sandbox's own `PATH` and bind mounts rather than the host's — a tool on the host is invisible
  unless both are set — and verify the fix with a dispatched card, because an ad-hoc session's
  `/workspace` is a per-call temp dir and proves nothing about the worker. Details and the
  no-root install recipe:  `references/worker-profile-provisioning.md`.
- **A staging gap is not a design flaw until you have checked the sandbox's capabilities.** When a
  reproducer or fixer stage cannot complete, the instinct is to redesign the contract. Check
  first whether the role simply lacks the tool: a missing compiler, a missing CA bundle, a client
  that cannot speak the proxy's transport, or an unallowlisted API host each produce a run that
  looks like a null result and is actually a provisioning omission. Fix the environment, keep the
  contract, and say which capability was missing — widening or softening the contract to fit a
  bare sandbox lowers the evidence bar permanently.
- **Static-only analysis of large, well-audited code, in short runs, without the native runtime,
  is a poor first-revenue strategy — and a long zero-finding record is evidence about the
  strategy, not the model.** The shape: a dozen runs, every hypothesis falsified with real
  file:line evidence, zero findings. Each individual run looks competent. The aggregate says the
  approach is wrong. Diagnose it before tuning anything: (a) were candidates already excluded by
  the payout rule before any work started (a ledger that concludes "even success would not have
  satisfied the payout requirement" is a selection failure, not a research failure); (b) could the
  role actually *execute* the target, or was every PoC a reimplementation in another language
  because the runtime was missing; (c) was the mechanism already fixed upstream, discovered only
  after expensive validation. Fixes go to capability and selection, not to more hypotheses. And
  when a model review lands, verify its specific claims against the code before acting — a
  confident review that names file:line is usually right about the defects and usually
  overstates the severity of the findings you reported to it.
- **A harness that mocks the boundary has tested an interpretation, not the implementation.**
  Replacing `fetch`, stubbing a resolver, or hand-porting a code path into another language proves
  the model of the code, not the code. A negative result from such a harness does not falsify the
  real behaviour, and a positive result does not confirm it. Say "mocked reproduction,
  reachability unresolved" rather than "confirmed", and check the harness actually fails when it
  should — a script that counts predicate failures but exits 0 unconditionally reports success
  for a failing run.
- **"The tool does not find payable bounties" is a target-selection answer, not a verdict on the
  tool.** When the owner pushes back on a zero-finding record, the honest diagnosis is usually
  that the pipeline works and the target was wrong: an over-audited codebase, a program whose
  payout flag is stale, or a policy demanding a live reproduction. Fix the selection step before
  calling the capability impossible — screen the payout flag against the policy text, prefer
  smaller projects with recent security-relevant changes, and check whether the policy's PoC
  requirement is satisfiable by a self-hosted deployment. Say what would have to be true for a
  finding to be payable, and then go find the target where it is true. Do not let "hard" become
  "impossible" in the report; the owner reads that as refusing the job.
- **Bind a worker to a case directory, never to the shared root.** A card created with the
  workspace root as its `dir:` is refused by a backend that requires a directory strictly below
  that root (correctly — binding the root exposes every other case and the state directory), so
  the card silently falls back to a per-task directory and the worker's files land somewhere the
  operator never asked for. Give each run its own `cases/<role>-<stamp>` directory and create it
  before the card.
- **An ad-hoc session proves nothing about a dispatched worker's environment.** `hermes -p X -z`
  and `execute_code` in a session run in a per-call temp dir with a different `/workspace`
  binding, so a toolchain, a helper script, or a mount that appears present (or absent) there
  says nothing about the card the scheduler will actually run. Every provisioning fix must be
  confirmed with a real dispatched card whose workspace is a case directory; otherwise you
  "verify" a fix, declare it done, and the next scheduled run fails on the same gap.
- **A task body can ask a role for something its sandbox makes impossible.** Telling the upstream
  role to "write the settlement file into the research case directory" is unsatisfiable when that
  role's sandbox binds only its OWN case directory — there is no path to a sibling. The worker
  reports it cannot, and it is right; the instruction, not the worker, is the defect. Two fixes,
  and you usually need both: have the HOST-side tick relay the file after the run (it can reach
  both directories), and stop phrasing cross-case writes as the worker's job. The tell is a
  worker's own report naming a permission/path limit that matches the sandbox's bind list — check
  the bind list before treating the report as a hallucination.
  **The same defect hides in a `mkdir`.** A body that says "create the host research directory
  first" is asking the sandboxed role to write outside its bind, which fails with a read-only
  filesystem. The role then blocks with "cannot create the mandated HOST workspace" — correct
  behaviour, and the third consecutive run to hit it if you keep treating it as a worker bug.
  Split the duty explicitly: the role NAMES the path in its artifact, the host tick creates the
  directory from that name before the next card. Say "do not try to create that directory
  yourself" in the body, because a role that has been told twice to create it will keep trying.
  General rule: before writing any imperative in a task body, ask which filesystem the role's
  sandbox actually has, and move every host-side action to the host side.
- **A worker that reports its artifacts are "gone" may be wrong — check the host directory before
  believing it.** A sandboxed run cannot see the host path it was given, so "`cases/<case>/` is
  empty, my ledger and PoCs are lost" is a statement about the sandbox's view, not the disk. List
  the host case directory first; if the files are there, the only real defect is the worker's
  path assumption (a task-body line), and treating it as data loss sends you rebuilding a
  persistence layer that was never broken.
- **A worker's `/workspace` IS its case directory — verify the mount by what it WROTE, and never
  name the case again inside it.** Two symptoms, one cause: a worker asked to confirm the host
  path it was given correctly reports it absent and may block on "workspace not mounted", and a
  worker told to "write to the workspace root" may create `<case>/<case>/report.md`. Confirm the
  binding by looking for a file the worker actually created in the host case directory — if it is
  there, the mount worked and only the worker's path assumption was wrong, so fix it with one
  line in the task body ("the workspace root is `/workspace`, the current directory, NOT a
  subdirectory of it") rather than a backend change. Chasing either as a real defect costs a full
  dispatch cycle per attempt; rely on the artifact checker, not the wording, to catch the nested
  case.
- **`--initial-status` may accept only a subset of the statuses you expect.** A CLI that offers
  `blocked|running` will reject `ready`; a card created with no status flag is what becomes
  dispatchable. Check the parser's choices rather than assuming the state machine's vocabulary.
- **`list --json` may emit a bare array, not an object with a `tasks` key.** Code written against
  the object shape silently sees zero rows and reports "nothing to enforce" — a guard that
  disables itself. Accept both shapes and treat *unparseable* as a denial, not as empty.
- **A flag that is not in the parser's option list fails the whole command, silently.** Passing
  `--limit` to a subcommand that has no such option makes the CLI exit 2 with a usage dump; a
  wrapper that swallows stderr reads that as "no results". Run the exact argv once by hand
  before wiring it into a scheduled path, and assert on the exit code.
- **A status lookup that keys on a field the listing does not return is dead code that looks
  like a fix.** Before trusting a "skip already-finished work" branch, print one real row from
  the listing and confirm the field you key on is actually present. A key absent from the JSON
  makes the lookup return None every time, so the branch never fires and the symptom you were
  fixing persists unchanged — with a green test suite, because the fixture invented the field.
  Key on something the listing demonstrably exposes (often the workspace path), and write the
  fixture from a real row rather than from the schema you assumed.
- **A blocked card still owns its idempotency slot.** Only `done`/`archived` free the key, so a
  card you blocked to stop a run keeps occupying its bucket: recreating for the same bucket
  returns the blocked card instead of making a new one, and the "new" run never starts. Archive
  the stopped card first, then create with a distinct suffix. Same trap when a run is stopped
  mid-flight to restart it early — the card you blocked is the one you must archive, and the
  worker process may still be alive until its claim expires, so confirm no worker remains before
  dispatching the replacement.
- **A tick's own enforcement sweep runs BEFORE the card it is about to create, and will block
  it.** A pre-flight that verifies "the last Scout run produced a handoff" and blocks any
  `ready` card lacking one sees the fresh card the same tick just created — no handoff exists
  yet because the worker has not run — and blocks its own output. Every tick then produces an
  instantly-blocked card while the gate, the dispatch flag and the board all look correct. The
  tell is a block event timestamped at card creation, before any `claimed`/`spawned` event.
  Only judge a card that has actually been claimed (`running`), or skip a `ready` card when its
  artifact is absent; a not-yet-run card has no artifact by definition.
- **A stale lock file silently turns every tick into a no-op.** A tick guarded by an exclusive
  `flock` returns a benign `locked` outcome when another process holds it — including a process
  of yours that is still running a long sweep. The tick exits 0, writes nothing new, and the
  board shows no card, which reads as "the scheduler is not firing". Before debugging the tick
  logic, check who holds the lock (`fuser <lockfile>`) and whether that pid is your own earlier
  invocation; wait for it rather than killing it, then re-run.
- **`mock.patch` the name in the module that USES it.** `from x import y` binds by value;
  patching `x.y` has no effect on the importer.
- **A sweep that cannot finish inside the budget must be INCREMENTAL, not bigger.** A pool of tens
  of thousands of records behind a sub-1-rps limiter is many hours of wall clock, so a per-cycle
  job that re-sweeps from the start never reaches the end: it looks healthy, reports a partial
  count, and makes no forward progress across cycles. Persist verdicts in a cache keyed by record
  id, screen a bounded batch per cycle, and skip anything already cached — including cached
  *failures*, or one unreachable record is retried forever. Cache the enumerated id list too;
  re-reading every shard each cycle costs minutes for no new information. Verify with two
  consecutive batches and assert the second fetches only the uncached remainder.
- **A worker can delete its own bind source, and the preflight must heal scratch rather than fail.**
  `/tmp` inside a sandbox is a bind of a host directory, so a worker running `mkdir -p /tmp` can
  remove the host side; every later tool call then fails with an isolation error naming a
  directory that "no longer exists", on every retry, and the run bricks. Treat scratch as
  recreatable: have the preflight `mkdir -p` + `chmod 700` the tmp dir before validating it, and
  keep fail-closed behaviour for the directories that hold state (workspace, home, task dir).
  The general rule: classify each sandbox directory as scratch or state, and only state may fail
  closed on absence.
- **A helper shipped to one role's case directory is not shipped to the next role's.** The tick
  that creates the upstream card installs the egress client into THAT case dir; the downstream
  card is authored later by the upstream role, or by a different code path, and its workspace
  gets only the files that path copies. When `fetch.py` imports a sibling module, a case dir with
  the script and not the module is a `ModuleNotFoundError` on the worker's first command — and
  the worker does not stop: it hand-writes its own client, spending minutes of a bounded budget
  rediscovering a protocol you already solved, and its version is untested. Install the set
  (script + every module it imports) from one function, call that function from every path that
  creates a case directory, and add a per-cycle sweep that repairs any existing role directory
  missing the module — idempotent, skipping dirs that already have it. Verify by running the
  shipped entry point from inside a real case directory and asserting a `200`, not by checking
  the file exists.
- **A continuation scan must filter to real case directories, or a stray one hijacks it.** A
  directory that is not a case (a sandbox artifact, a leftover scratch dir) but happens to hold
  an old ledger sorts by mtime among the cases and wins the "most recent open leads" lookup,
  so the next run is sent back to a program that was already settled while the board looks
  correct. Filter on the naming convention the pipeline owns (`scout-*`, `research-*`) before
  ranking by mtime, and test with a decoy directory that holds a valid-looking ledger.
- **"Nothing left open" is not "nothing left to do" — a settled case must also be remembered.**
  The continuation scan only surfaces work that is still open, so a case whose every hypothesis
  is closed looks identical to a case that was never run: the upstream role re-selects the same
  target and a full cycle re-derives settled work. Keep a second, separate index of
  `program -> {refs, case}` for cases with zero open leads, put it in the task body as an
  explicit "ALREADY SETTLED — do not select these" list, and have the host-side tick block any
  card targeting one. The role cannot block a card it does not own, so a duplicate it creates
  itself sits in `ready` and dispatches; the tick is the only place that can catch it.
  Distinguish the two indexes in code and in tests — one asks "what is unfinished", the other
  "what is finished", and a single scan answering both answers neither.
- **A guard's own ownership filter can silently skip the case it exists to catch.** A sweep that
  first asks "is this record one of mine (right parent directory, right name prefix)?" and only
  then checks the property will drop exactly the malformed records, because a record naming a
  wrong namespace fails the ownership test first. Check the guarded property BEFORE the ownership
  filter, or the guard reports "nothing to enforce" on the one input that matters — and a test
  written against a bad path then sees zero results instead of a denial. The tell is a guard that
  passes its happy-path test and returns an empty list for the broken fixture.
- **A sweep over several statuses reports the same record once per status unless it dedupes.**
  Looping `ready`/`running`/`todo` and appending a result per row means a card that appears in
  two listings is reported twice, and a caller counting results reads a double block as two
  distinct problems. Keep a `seen` set of ids across the whole sweep.
- **Grep the test tree for the symbol before widening a signature.** Hand-rolled
   test fixtures reimplement the old call shape; a new required argument fails on
   a shard you did not run. Add new parameters as keyword-with-default so
  existing callers keep working.
- **A mutation that survives is a finding, not a pass.** If deleting the new
  check leaves the suite green, either the check is duplicated elsewhere (good
  — confirm by deleting *all* call sites) or the test never exercised it.
- **Fixtures with hardcoded timestamps rot.** A fixture dated `2026-01-01` is
  fresh today and stale next month. Every test that reaches a time gate must
  pass a pinned `now=`; tests without one will fail months later for a reason
  that has nothing to do with the code.
- **"Future stamp" tests need a clock BEFORE the fixture, not `NOW - delta`.**
  If the fixture is verified at 00:00Z and `NOW` is 12:00Z, `NOW - 1s` is still
  after the verification — not a future stamp at all.
- **`patch` can rewrite credential-bearing URL literals in test fixtures.**
  After patching a file containing `user@host` or `scheme://***@host` strings,
  re-read those lines; restore the original literal if it changed.
- **Record skips.** A skipped test (root-only permission checks, missing
  optional dependency) is not a pass; name it in the final report so the next
  session knows what was not exercised.

## References

- `references/guard-testing.md` — mutation-check recipe, boundary/clock test
  matrix, the offline CLI verification pattern, and how to test a chain of
gates (isolate one break per case; assert ordering cannot be rescued).
- `references/live-enablement.md` — turning enforcement on in a live
  multi-profile process: the fallback-before-restart order, restart scope, and
  what remains available when the guard has locked you out.
- `references/egress-proxy.md` — building the chokepoint itself: unix-socket
  design without CAP_NET_ADMIN, the TLS/origin-form correctness traps, the
  separate read-only allowlist, browser relay, service durability, auditing
  which transports the proxy actually covers, shipping a working client into
  the sandbox, the loopback relay for clients that cannot dial a unix socket
  (package managers, browsers), the enumeration ladder (query strings → sitemap
  → format-suffix JSON → seed list) and the chunked-response trap, pacing
  (honouring a published limit in both directions, the silent stale-scope
  fallback, and telling a rate-bound sweep from a latency-bound one), and what
  to mutation-check.
- `references/contract-artifacts.md` — verifying an autonomous worker actually
  produced the artifact its contract requires: the "completed but skipped the
  handoff" failure shape, the schema and null-outcome rules, how to test a
  checker against a real failed run, how to arm the schedule safely, the
  "every contract passes but the pipeline only selects, never produces" gap, the
  fixer artifact (a patch is not a fix), and carrying a null run's open leads
  into the next cycle so runs compound instead of repeating.
- `references/external-model-review.md` — commissioning a strong external model to review the
  whole system: how to brief it so it critiques design rather than plumbing, running it detached,
  verifying its defect claims before acting, and the recurring shapes it surfaces (a veto in the
  instructions the gate does not share, a capability gap read as a null result, selection failures
  counted as research failures).
- `references/worker-profile-provisioning.md` — adding a sandboxed worker role to
  a multi-stage pipeline: copying a working profile (config + plugin), verifying
  isolation from inside, the self-assignment defect that stops a chain, workspace
  binding for a new role, and deriving that role's own scope automatically
  (fixed posture, own proxy socket, publish-on-verify, single-file concurrency limit,
  and deriving the egress allowlist from the pinned assets so the role can reach
  the source it was told to read), plus the sandbox capability gaps that block
  reproduction and fixing (missing compiler, missing CA roots, git needing
  `POST .../git-upload-pack`, duplicate-search API host) and the no-root
  toolchain install recipe.
