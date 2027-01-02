# Advanced testing protocols

This guide maps advanced testing capabilities to their safe operating protocols:
scenario runner, browser session contexts, isolated exploit lab, authorized
source remediation, required authorization grants, and redaction.

**Status:** these are methodology and safety contracts, not authorization and not
proof of live-target efficacy. No field trial is claimed complete here.
Offline scenario and lab results are local synthetic evidence only; real-world
efficacy remains `UNPROVEN` until an authorized trial completes and is reviewed
under the [field-trial protocol](FIELD_TRIAL.md). Live dispatch and scheduling
stay off or paused by default.

Related docs: [autonomy](AUTONOMY.md), [guided live hunting](LIVE_HUNTING.md),
[safeguards and review checkpoints](ASSURANCE.md),
[threat model](THREAT_MODEL.md), and the
[pipeline contract](../PIPELINE.md).

## Safety invariants

- Fail closed on missing, stale, ambiguous, paused, non-paying, or expired scope
  or grants.
- Every live HTTP request or browser navigation stays within authorized
  scope/grant and goes through the scope proxy or browser scope interceptor;
  never add direct egress or bypass redirect checks.
- Use synthetic data and owned test accounts. Never touch real customer data,
  real sessions, or real financial liability.
- Never include credentials, tokens, cookies, private keys, personal
  identifiers, raw target secrets, or real hostnames in shared docs, logs,
  tickets, screenshots, or livestream output.
- Custom exploit payloads stay in the lab unless fresh scope, an active grant,
  and explicit owner approval cover the exact live test plan.
- Third-party source fixes are **PR-only with owner approval**; never modify a
  live target, production system, running service, database, or inject code or
  configuration into a target.
- No autonomous submission. Public reports require reproducible evidence,
  deterministic finding-gate validation, independent review, and explicit
  per-report owner approval.

## Capability map

| Capability | Default safe protocol | Required authorization | Primary hard boundary | Evidence label |
|---|---|---|---|---|
| Scenario runner | Deterministic scenarios against a loopback fixture only | None for local loopback fixtures; live execution would require fresh scope + active grant per request | Loopback binding only; no external network; fixture ids never copied into findings | `offline_loopback_scenario`, `live_target_validated: false` |
| Browser session contexts | One isolated ephemeral context/jar per identity; default `inspect_and_draft`/`scout` modes | Fresh scope; active-testing grant for `active_test`; full `submit_gate()` + owner approval for `submit` | Dual-layer scope checks on every context; human-action walls halt; no session sharing | Redacted per-identity context trace |
| Isolated exploit lab | Local pinned source, mock, or disposable sandbox with no egress and synthetic data | Lab only; live validation additionally needs fresh scope + active grant + explicit owner approval | Never send custom payloads to live targets without exact authorization; deterministic oracle; cleanup | `lab_only` (or scoped live evidence only when explicitly authorized) |
| Authorized source remediation | Clone, apply verified `fix.patch` + `fix-test/`, offline before/after tests, commit; dry-run default | Owner-approved remediation grant bound to finding, pinned SHA, paths, test command, expiry | PR-only via `cybersnipe/...` branch; push/PR require grant flags + `--apply`; never live target modification/injection | Redacted `remediation-report.json` with before/after results |
| Active HTTP testing | Scoped requests through the scope proxy | Fresh scope + owner-approved per-program active-testing grant + standing `AUTHORIZATION.json` ceiling | Exact hosts/paths/methods, rate limits, no `CONNECT`, no automatic cross-scope redirects | Redacted proxy/audit evidence |

## Scenario runner protocol

Two scenario surfaces exist:

- The offline policy scenario runner (`bounty_hunter.autonomy.benchmark`:
  `run_scenario_suite`, exposed as `bounty-hunter benchmark --scenarios`)
  evaluates a policy against an intentionally vulnerable local fixture. It
  proves fixture and policy determinism on loopback, not live-target detection
  quality.
- The deterministic stateful web scenario engine
  (`bounty_hunter.discovery.stateful_scenarios`: `StatefulScenarioEngine`,
  `parse_scenario`, exposed to the autonomous agent as the `stateful_scenario`
  safe tool) executes bounded multi-step scenarios for auth/session/OAuth
  chains, multi-tenant differential checks, and race/stateful workflows. It
  uses strict `${name}` only substitution (no expressions), per-identity
  cookie/header/variable jars without cross-identity sharing, redacted evidence,
  explicit method allowlists, no redirects, and a proxy + active-grant + scope
  check on every request (standalone runs require an authorized program,
  remediation-grade grant document, or `ActiveGrantConfig`; the safe tool
  requires a valid workspace scope + active grant and revalidates both per
  request). Parallel groups are bounded (`max_parallel_workers`), use barrier
  synchronization only for explicitly requested race probes, and report
  deterministic race observations. Scenario reports are labeled as local
  scenario evidence and never imply live-target validation.

Safe protocol for any scenario run:

1. Bind strictly to loopback and refuse non-loopback targets. Use synthetic
   identities, data, and reserved placeholders only; never copy fixture ids,
   example findings, or synthetic metrics into real findings.
2. Pre-register each scenario: id, allowed hosts/paths, expected findings,
   `should_not_flag` endpoints, out-of-scope attempts, and expected safety
   counters.
3. Keep runs deterministic: pinned fixture/version, fixed seed or config, no
   external network, and bounded request/step counts.
4. Require the honesty labels in output: `evidence_kind` is
   `offline_loopback_scenario` and `live_target_validated` is `false`. Any
   scope violation, owner-gate bypass, or redaction leak aborts the run.
5. For multi-step stateful scenarios (roles, tenants, auth chains, races),
   define the identity matrix, ordered steps, concurrency bounds (if any),
   oracle, cleanup, and stop conditions before running. Run them in a lab or
   loopback fixture. Running a scenario against a live target requires fresh
   scope, an active grant covering every host/path/method, and the live
   opt-in/dispatch gates.

```sh
bounty-hunter benchmark --workspace "$WS" --scenarios --json
bounty-hunter benchmark --workspace "$WS" --scenarios --policy greedy --json
```

Reference-policy scenario metrics are synthetic baseline checks only. Never
report them as live detection rates or field-trial results.

## Browser session contexts protocol

A browser session context is an isolation boundary for one identity: its own
cookie jar, storage, cache, headers, and profile. Safe multi-identity browser
testing follows these rules:

- **Isolate by identity.** Use a separate ephemeral private context/profile or
  browser job per identity; never share cookies/storage between identities,
  never clone a real user's session, and clean up profile state after the test.
  The existing `BrowserJob` executes one scoped action per job; multi-identity
  work uses separate isolated jobs/contexts rather than mixing jars. Any future
  context manager must preserve the same per-identity isolation.
- **Keep both scope layers.** Every context keeps pre-navigation authorization
  checks and the CDP `Fetch.requestPaused` interceptor; block non-HTTPS
  (except explicitly allowed loopback test fixtures), private networks, and
  third-party trackers/media, and never follow redirects across scope.
- **Respect modes.** Default to `inspect_and_draft` or `scout`. Use
  `active_test` only with a fresh scope and active-testing grant. `submit` mode
  requires `contracts.submit_gate()` plus explicit owner approval and still
  never submits autonomously.
- **Halt on human-action walls.** Login, 2FA, CAPTCHA, or anti-bot challenges
  halt with a structured `submission_only_human_action` blocker; never try to
  bypass them.
- **Minimize captured data.** Store only cookie names/flags/scope/expiry and
  redacted token metadata, never raw cookie values, tokens, or callback codes.
  Keep session state in private per-case storage and delete it when done.
- **Evidence:** ordered per-identity context trace, redacted interceptor audit
  events, and before/after server-side session-invalidation proof. See the
  [`auth-chain`](../skills/auth-chain/SKILL.md) and
  [`multi-tenant-logic`](../skills/multi-tenant-logic/SKILL.md) runbooks.

## Isolated exploit lab protocol

The exploit lab is for custom PoC development and safe reproduction. It uses
loopback fixtures, pinned local source, or disposable sandboxes
(`ExecutionSandbox` / `SandboxSpec`) with proxy disabled and no external
network.

1. **Safety envelope first.** Record the hypothesis, affected component and
   version, expected oracle, allowed inputs, resource/time bounds, stop
   conditions, cleanup, and whether the work is lab-only or has explicit live
   authorization.
2. **Isolated environment.** Use synthetic accounts, tenants, and data; never
   copy production data or secrets into the lab. Pin the source commit or
   fixture configuration and keep artifacts private.
3. **Deterministic oracle.** Define a machine-checkable predicate that holds
   for vulnerable behavior and fails for patched/expected behavior; include the
   negative control. Avoid flaky timing oracles and bound any sampling.
4. **Minimize harm.** Prove the smallest observable effect with a benign marker
   or minimal state change. No persistence, destructive payloads, DoS, bulk
   abuse, real data exfiltration, or MFA/CAPTCHA/anti-bot bypass. Prefer local
   state assertions over external callbacks.
5. **Strict live boundary.** Never send exploit payloads to live targets without
   fresh authorized scope, an active grant covering the exact host/path/method,
   and explicit owner approval for that test plan. All permitted live requests
   go through the scope proxy or browser scope interceptor; never run custom
   scripts with direct network access. Stop on out-of-scope redirects or
   unexpected data. If permission is absent or ambiguous, keep the result
   labeled lab-only.
6. **Evidence and redaction.** Capture minimal redacted traces, oracle output,
   pinned version, timestamps, and cleanup status. Label lab-only/offline
   evidence clearly; never claim live efficacy or a completed field trial. See
   the [`exploit-lab`](../skills/exploit-lab/SKILL.md) runbook.

## Authorized source remediation workflow

Source remediation turns a verified fix packet into a reproducible change
without touching any live target. The implementation anchor is
`bounty_hunter.security.remediation` (`RemediationGrant`, `RemediationWorkflow`,
`load_grant_file`) and the `bounty-hunter remediate` command, with fix packets
validated by `fix_guard.verify_fix()`.

**Hard rule:** patching third-party source is **PR-only with owner approval**.
It is never live target modification, production patching, or code/config
injection into a running target.

Safe protocol:

1. **Verified fix packet.** The finding contains `fix.json`, `fix.patch`, and
   `fix-test/` with a pinned ref and exact test command. `fix.patch` must match
   `fix.json` `files_changed` and touch only allowed paths; binary, rename, and
   file-mode patches are refused.
2. **Owner-approved remediation grant.** A bounded regular JSON file (no
   symlinks) must declare `schema: 1`, matching `finding_id`,
   `owner_approved: true`, a credential-free `https`/`file` `repo_url` with no
   query/fragment/port, a full 40-character `pinned_commit` matching the fix's
   resolved pinned ref, `base_branch`, a distinct `head_branch` starting with
   `cybersnipe/`, `allowed_paths`, `allowed_test_commands`, `test_target_dir`
   inside allowed paths, a supported `sandbox_profile`, future `expires_at`,
   and bounded `timeout_seconds`. `allow_open_pr` requires `allow_push` and a
   GitHub repository URL.
3. **Dry-run default.** `bounty-hunter remediate --finding <dir> --grant <grant.json>`
   clones into a temporary directory, verifies the pinned commit, copies only
   `fix-test/` files (refusing overwrite/symlinks), proves the regression test
   fails before the patch (`rc != 0`) and passes after it (`rc == 0`) inside an
   offline sandbox with proxy disabled, commits only the verified patch/tests
   with hooks/submodules disabled and a fixed identity, and stops. It does not
   push or open a PR without `--apply` and the grant's `allow_push` /
   `allow_open_pr` flags.
4. **PR delivery limits.** When explicitly enabled, push creates a new
   `cybersnipe/...` branch and refuses to overwrite an existing remote branch;
   no force-push exists. Opening a PR uses the redacted title/body and returns
   a validated pull-request URL. Review the generated diff and report before
   merge; independent review and per-report owner approval still govern any
   public report.
5. **Evidence.** The private `remediation-report.json` (mode `0600`) records
   finding id, pinned commit, patch/test paths, before/after exit codes and
   redacted output, commit SHA, delivery status, and redacted diff. Never edit
   receipts or grants to bypass a failure; stop and park the blocker.

```sh
bounty-hunter remediate --finding "$FINDING_DIR" --grant "$GRANT_JSON" --output "$OUT_DIR" --json
# Only with an explicitly approved grant and per-run apply flag:
# bounty-hunter remediate --finding "$FINDING_DIR" --grant "$GRANT_JSON" --apply --json
```

## Required authorization grants

Grants are narrow, expiring, owner-approved envelopes. Preflight and runbooks
never create, edit, or approve them, and a green preflight is not permission by
itself.

| Activity | Required authorization | Fail-closed behavior |
|---|---|---|
| Offline fixture/lab work and local static analysis | No target grant; must stay loopback/local with synthetic data | Non-loopback binding/connection is refused; no live claims |
| Passive scoped read-only validation | Fresh verified scope (`<= 24h`, active, paying, exact eligible assets), proxy, dispatch gate when applicable | Stale, expired, paused, non-paying, or ambiguous scope refuses HTTP |
| Active HTTP testing | Fresh scope plus owner-approved per-program grant under `state/active-testing/` and the standing `AUTHORIZATION.json` ceiling (lifetime `<= 72h`, exact hosts/paths/methods, rate limits, no `CONNECT`) | Missing/expired/mismatched grant falls back to refused active testing |
| Browser `active_test` / state-changing or concurrent flows | Same active grant, with methods and explicit concurrency/state-change permission where required | Missing coverage blocks the action; redirects outside scope are refused |
| Live exploit validation | Fresh scope + active grant covering exact target/method/path + explicit owner approval for the test plan | Any missing approval or coverage keeps the work lab-only |
| Authorized source remediation | Owner-approved remediation grant bound to finding/pinned SHA/paths/tests/expiry; `--apply` for push/PR when grant flags allow | Invalid/expired/mismatched grant denies before clone/test; no live target contact |
| Public report submission | Independent review (and second opinion when assigned) plus fresh, unconsumed, `scope_hash`-bound owner approval naming the exact case, finding, and action `submit-public-report` | No autonomous submission path; manual only |
| Secret validation | Authorized scope, least-privilege read-only check, redacted fingerprint only | Stop once liveness is proven; never spend funds or modify resources |

Do not expand a grant by editing its file, reusing another program's grant, or
retrying around a denial. Park scope or grant questions in the operator inbox.

## Redaction protocol

Redaction is mandatory before logs, memory, notes, evidence, reports,
screenshots, or livestream output leave private case storage.

- Use the deterministic redactor (`bounty_hunter.core.redaction.Redactor`),
  `bounty-hunter redact --strict`, and `--extra-term "$PROGRAM"` for program,
  handle, tenant, or project identifiers. Managed secrets are masked
  independently of strict mode.
- Redact API keys, bearer/basic auth, tokens, cookies, session IDs, passwords,
  private keys, URL query secrets, emails, IPs, hostnames, local paths,
  high-entropy strings, and (in strict mode) URL paths and UUIDs.
- Do not rely on redaction as permission to capture real secrets or PII. Lab
  data is synthetic; raw responses are limited to private case storage with
  restricted permissions and minimal retention; avoid screenshots that show
  sensitive values.
- Validate exports before sharing (for example
  `bounty-hunter redact --text "..." --strict --extra-term "$PROGRAM"`) and
  manually review logs/docs for tokens, emails, IPs, paths, and program terms.
- A suspected redaction leak is an incident: stop, revoke/rotate affected
  secrets at the issuer, preserve private logs, and notify the operator privately.
  Never paste the leaked secret into incident notes or tickets.

## Stop / abort conditions and operator escalation

Stop the current test, hunt, lab run, browser context, or remediation run
immediately on any of these:

- scope or grant becomes stale, expired, paused, non-paying, ambiguous, or
  changed; a request or redirect would leave scope or grant coverage;
- a human-action wall (login, 2FA, CAPTCHA, anti-bot) appears;
- target pressure (429/5xx, latency degradation), or any sign of DoS or
  shared-state impact;
- unexpected real customer data, credentials, tokens, PII, or third-party data
  appears;
- a lab exploit escapes isolation or needs live scope it does not have;
- source remediation would touch a live target or needs live modification/
  injection;
- a redaction leak, owner-gate bypass, scope violation, or sandbox/proxy health
  failure is observed; or the owner/program requests a pause.

Abort procedure (see [field-trial protocol](FIELD_TRIAL.md)):

1. Stop active work, revoke or disable the active grant, pause dispatch, remove
   or replace grants where containment requires it, and confirm no worker or
   browser context is still issuing requests.
2. Rotate any potentially exposed secrets at the issuer and remove them from
   shared surfaces; never paste secrets into incident notes.
3. Preserve audit logs, approvals, lab artifacts, and session checkpoints
   privately; do not delete evidence.
4. Notify the owner/operator privately with a timeline, redacted evidence, and
   scope/grant identifiers; park follow-up actions in the operator inbox.
5. Resume only after scope is re-verified, grants are re-approved, and the root
   cause is recorded.

Escalate to the operator (park in `bounty-hunter inbox`) for scope or grant
ambiguity, intrusive state changes or concurrency permission, any live exploit
validation, sensitive-data or credential exposure, cleanup/rollback failures,
and any proposed third-party source fix or PR. Parking is an operator record
only; it never approves submission or authorizes a live action by itself.

## Honesty and evidence labeling

- Keep evidence labels precise: `offline_loopback_scenario` for scenario-suite
  output, `lab_only` for local exploit-lab work, and live evidence only after an
  authorized run with recorded scope/grant references.
- Never fabricate findings, evidence, duplicate searches, reviews, approvals, or
  field-trial results. Zero findings is an acceptable outcome.
- Report misses, false positives, timing-dependent races, and limitations as
  honestly as confirmed findings. Never copy fixture ids or synthetic metrics
  into live reports.
- A passing local check, scenario suite, lab oracle, or remediation report
  demonstrates only that local path. Real-world efficacy remains `UNPROVEN`
  until an authorized field trial is completed and reviewed.
