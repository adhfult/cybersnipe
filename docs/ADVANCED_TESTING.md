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
| Multi-identity browser session manager | `BrowserSessionManager` keeps per-identity isolated contexts (cookies, headers, storage) across pages/jobs, compares identities semantically, cleans up | Same scope/grant gates as browser contexts; no submit mode | Label/redacted references only; no raw cookie or token exposure; bounded steps/timeouts | Redacted identity matrix and per-page semantic summaries |
| Differential authorization harness | Read-only default; synthetic objects; schema-derived bounded variants (ID swap, missing/empty/malformed/duplicate/nested/array/path-vs-body); rate limited | Fresh scope + owner-approved active grant; mutating methods need explicit grant permission and `read_only=false` | Status alone never promotes; owner-only semantic fields or unowned records for empty account after public/shared explanations ruled out | Compact semantic diff, identity matrix, data-minimization and promotion decision |
| Response semantics classifier | Local deterministic classification of GraphQL, REST lists, errors, auth-flow, and CORS responses | No network by itself; used inside authorized engines | Compact semantic summary by default; raw bodies only when needed and redacted | Semantic class, record-count delta, owner marker, error class |
| Mass assignment / merge guardrails | Harmless extra field first, then benign privileged-looking fields; local merge fixtures; live merge only reversible tester-owned fields | Fresh scope + owner-approved grant; clean up accounts/objects and record cleanup | Accepted/echoed field is not impact; stored role/tenant/owner/permission gain is impact | Field inventory, re-fetched authoritative state, cleanup result |
| Stored rendering markers | Unique benign markers (arithmetic for template eval, inert context-proof marker for XSS); render in tester-owned surface first | Explicit authorization/ownership for live render; fixture-first | No data-theft/exfiltration payloads; promote only victim-reachable or privileged render surfaces | DOM context, sanitizer/CSP/Trusted Types, cleanup |
| Workflow integrity checklist | Structured manual checklist; refuses run without explicit manual approval and tester-owned resources | Manual approval before any state-changing test; tester-owned accounts/mailbox/orders/payment sandbox | Stop on scheduled deletion, real payment capture, unconfirmed identifier change, or third-party data | Before/action/after state, redacted confirmations, cleanup |
| High-risk surface detection | Detection/classification only; recommends manual authorized benign-canary validation | Program-approved proof required before promotion; explicit minimal metadata allowance only | Never auto-exploit, write target web roots, use stolen credentials, or access metadata services by default | Surface inventory, trust boundary, blocked promotion reason |
| False-positive ledger | Bounded, private, atomic, redacted workspace memory of killed false positives with reason/category/fingerprint | Workspace-local only | No secrets; used for repeat/similar detection before promotion | Killed false-positive reason and prior-kill references |
| Isolated exploit lab | Local pinned source, mock, or disposable sandbox with no egress and synthetic data | Lab only; live validation additionally needs fresh scope + active grant + explicit owner approval | Never send custom payloads to live targets without exact authorization; deterministic oracle; cleanup | `lab_only` (or scoped live evidence only when explicitly authorized) |
| Authorized source remediation | Clone, apply verified `fix.patch` + `fix-test/`, offline before/after tests, commit; dry-run default | Owner-approved remediation grant bound to finding, pinned SHA, paths, test command, expiry | PR-only via `cybersnipe/...` branch; push/PR require grant flags + `--apply`; never live target modification/injection | Redacted `remediation-report.json` with before/after results |
| Active HTTP testing | Scoped requests through the scope proxy | Fresh scope + owner-approved active-testing grant: persistent blanket `BLANKET_APPROVAL.json` (no expiry, immediately revocable) or legacy per-program grant under the standing `AUTHORIZATION.json` ceiling (lifetime `<= 72h`) | Exact hosts/paths/methods, rate limits, no `CONNECT`, no automatic cross-scope redirects | Redacted proxy/audit evidence |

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
  work uses the `BrowserSessionManager` described below, which keeps one
  isolated persisted context per identity and never mixes jars.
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

## Multi-identity browser session manager protocol

`bounty_hunter.browser.sessions` (`BrowserSessionManager`, `IdentityContext`)
extends browser contexts from job-by-job isolation into a stateful multi-identity
session manager:

- Each identity label (`owner`, `non_owner`, `anonymous`, `empty_account`, or a
  custom label) owns an isolated context: cookies, headers, localStorage, and
  sessionStorage persist across pages/jobs for that identity and are never
  shared across identities.
- Results, comparisons, and evidence carry labels and redacted session
  references only; raw cookies, tokens, and storage values are never returned.
- Scope, grant, proxy, and interceptor checks remain mandatory; submit mode and
  autonomous submission are rejected.
- Cleanup/close clears every identity context and records the cleanup result.

## Differential authorization harness protocol

`bounty_hunter.discovery.differential_auth` turns IDOR/BOLA, empty-account,
analytics, cart, order, and list-endpoint tips into one safe differential test:

- Inputs declare the program scope reference, active grant, endpoint template,
  method, identity labels (owner, non-owner, anonymous, empty account),
  anonymous-allowed and expected-public flags, and cleanup action.
- Baselines are compact semantic fingerprints for each identity. Variants are
  generated mechanically and bounded from the template/schema: object ID swap,
  missing ID, empty filter, malformed ID, duplicate parameter, array-like value,
  nested JSON ID, and path-vs-body ID. Never enumerate real or sequential IDs.
- The comparator uses status, record count, owner markers, sensitive field
  names, error class, pagination totals, and response-size bucket. Status alone
  never promotes.
- Promotion requires non-owner/anonymous receipt of owner-only semantic fields,
  or empty-account receipt of records it cannot own, with public/shared/guest/
  capability-link/sample-record explanations explicitly ruled out. All other
  cases become notes or killed false positives with recorded reasons.
- Read-only is the default; mutating methods require explicit grant/scope
  permission and `read_only=false` with a reversible tester-owned cleanup plan.
  Stop at the first proof of third-party data and redact before storage.

`bounty_hunter.discovery.response_semantics` provides the shared deterministic
classifier behind those decisions: GraphQL (data null/object/list, partial data
with errors, errors only, field nulls), REST lists (empty, own, other-owner,
public, sample, pagination-total mismatch), errors (validation,
authorization, not found, parser, reflected-only), auth flow (approved host
redirect, external redirect, consent, error, code issued/not issued with codes
redacted), and CORS (preflight/actual allowed, credentials, Vary, cacheable
authenticated response).

## Mass assignment and merge guardrail protocol

`bounty_hunter.discovery.mass_assignment` covers registration, anonymous
create, ticket create, profile update, GraphQL mutations, and JSON merge:

- Build field inventory from forms, JS bundles, API docs/OpenAPI JSON, and
  GraphQL schema introspection; bound and normalize deterministic output.
- Test a harmless extra field first to learn ignore-versus-reject behavior,
  then privileged-looking field names with benign values and synthetic
  accounts.
- Verify authoritative state (re-fetch or state callback), not response echo.
  An accepted, echoed, null, or no-op field is not impact; stored role, changed
  tenant, changed owner, or verified permission gain is impact.
- Merge tests start in local fixtures; live merge mutations require an explicit
  grant and only reversible tester-owned fields. Clean up test accounts/objects
  and record the cleanup result.

## Stored rendering marker protocol

`bounty_hunter.discovery.stored_markers` covers second-order template
injection, stored XSS, email-template XSS, and collaborative linkification:

- Inventory stored fields and render surfaces (profile, display name, comment,
  leaderboard, ticket, filename, email template, chat linkifier, admin preview,
  export, PDF, email).
- Use unique benign seeded markers: arithmetic markers (for example `{{7*7}}`
  expecting a `49` marker) for template evaluation and inert context-proof
  markers for XSS. Never generate cookie/data-theft or exfiltration payloads.
- Render in a tester-owned workspace or mailbox first. Capture DOM context
  (attribute/text/script/comment/unsafe tag), sanitizer result, CSP, Trusted
  Types, and cleanup.
- Promote only when the marker reaches a victim-reachable or privileged render
  surface in executable/unsafe context. Self-only render, escaping, sanitizer
  neutralization, or mail-client stripping are downgraded or killed with reason.

## CORS actual-response proof protocol

`bounty_hunter.discovery.cors_proof` separates preflight from actual responses:

- Test the approved origin, an unapproved origin, `null` origin only where
  relevant, and no `Origin`; detect reflected origins.
- Record `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`,
  `Vary`, `Cache-Control`, and whether authenticated/sensitive field names are
  present (redacted summary only).
- Promote only when an unapproved origin can read an authenticated response
  under browser rules, or cache behavior proves cross-user leak of sensitive
  data. Wildcard public APIs and reflected origin without credentials are notes
  or killed false positives unless sensitive data is proven.

## OAuth redirect parser matrix protocol

`bounty_hunter.discovery.oauth_redirects` evaluates parser differentials in
fixtures first and only within authorized scope/grant live:

- Matrix rows: approved exact redirect, extra path, traversal-like segment,
  added query/fragment, duplicate `redirect_uri` in both orders, userinfo
  confusion, whitespace/control-character trimming, and localhost only for
  tester-owned native/dev clients.
- Compare naive/duplicate/URL parser behavior against a strict approved-origin
  policy; identify code/token delivery to an unapproved origin or an open
  redirect chain carrying code/token.
- Error and consent pages are never proof; plain external redirects without
  code/token are notes. All codes, tokens, state, and verifier values are
  redacted.

## Workflow integrity manual checklist

`bounty_hunter.discovery.workflow_integrity` models privacy requests, payment
returns, email change, sibling-session trust, and account lifecycle checks as a
structured manual checklist. It refuses to mark a run runnable or complete
without explicit manual approval and tester-owned resources, validates request
type, confirmation, token binding, expiry, replay, step-up auth, old-address
audit email, and session invalidation, and enforces stop conditions: scheduled
deletion, real payment captured, email changed without confirmation, or another
user's data appearing. Evidence records state before, action, state after,
redacted confirmations, and cleanup.

## High-risk surface detection only

`bounty_hunter.discovery.risky_surfaces` detects surfaces for command
injection, unsafe deserialization, sandbox escape, code runners, template
engines, and file parsers. It classifies the trust boundary and likely impact,
recommends manual authorized validation with a benign canary or local fixture,
and blocks promotion until program-approved proof exists. Hard prohibitions are
enforced: never write to target web roots, never use stolen credentials, never
access metadata services unless explicitly allowed and minimal, and never
generate exploit payloads that execute commands, read files, or contact
metadata services.

## Evidence packet additions and killed false-positive learning

Tip-derived findings attach an optional, validated, bounded `tip_evidence`
object to `finding.json`: authorization basis (program, scope asset, active
grant reference, test account labels), identity matrix, semantic diff,
public/shared explanation ruled out, state change/cleanup result, data
minimization, duplicate search (platform disclosed feed, GHSA, OSV, internal
checklist references), and promotion decision (`note`, `half-finding`,
`reportable`, `downgraded`, `killed_false_positive`). The finding gate enforces
that downgraded/killed/note results cannot be promoted as reportable, that
reversible state changes carry cleanup results, and that third-party data stops
at first proof with redaction.

`bounty_hunter.discovery.fp_ledger` stores killed false positives in a
workspace-scoped, bounded, private, atomic, redacted ledger (for example
`memory/killed_false_positives.json`) with reason, category, fingerprint,
asset, and context. Repeat/similar lookups surface prior kills before future
promotions. The catalog covers public/shared-IDOR mistakes, guest/capability
links, GraphQL optional partial errors, empty-filter own/sample/public records,
echoed-but-ignored mass assignment, reflected CORS without credentials or
sensitive data, OAuth error/consent pages, escaped/self-only stored markers,
mail-client-stripped markers, payment return pages without signed webhook
state change, privacy delete options that do not schedule deletion, intentional
same-trust sibling SSO, timing delays mistaken for blind injection, and opaque
field tampering rejected by signature or schema.

## Automated remediation wiring

Confirmed findings and verified fixer packets automatically create a bounded,
redacted remediation request under the case/finding workspace. When an
owner-approved remediation grant matching the finding and pinned ref exists,
the runtime can run the offline dry-run verification path automatically; push
and PR delivery still require explicit grant flags and an explicit apply
opt-in. Missing grants leave a pending request without failing the hunt;
expired or mismatched grants fail closed and record a redacted blocker.
Autonomous submission remains impossible.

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

## Autonomous online execution model

Once a fresh scope and an owner-approved active testing grant are loaded, the
researcher runs online autonomously: it does not ask for per-request or
per-test approval inside the grant envelope. The grant itself is the approval
boundary. The owner can grant it with the legacy expiring per-program path
(bounded by `state/active-testing/AUTHORIZATION.json` to 72 hours or less) or
with persistent blanket approval at
`state/active-testing/BLANKET_APPROVAL.json`, which covers future live targets
without re-approval or expiry and remains immediately revocable. Persistent
grants are revalidated against the live blanket file on every load and request;
if a blanket file exists but is invalid or revoked, expiring fallback is
disabled and every check fails closed. Every online tool still fails closed on
missing/stale scope, missing or revoked grant, missing proxy, out-of-scope
targets, disallowed methods, or rate limits. Public report submission remains
the only separate owner gate and always requires independent review plus
explicit per-report owner approval.

The runtime wires deterministic helpers directly into that online loop rather
than leaving them as local-only commands:

- **Response signals and playbook cues.** Live `http_request` results attach
  bounded, redacted `signals` and `playbook_cues`, and tool results get a short
  `METHODOLOGY CUES` suffix so the agent can pick the next minimal check
  immediately (`bounty_hunter.discovery.response_signals`, also available as
  the `response_signals` typed tool and `evaluate signals`).
- **Versioned security-check rules.** The researcher system prompt always
  lists the SHA256-versioned Markdown rule catalog so online testing decisions
  follow it; full rule bodies load with `security_rules action='show'` or
  `bounty-hunter rules show <id>`. Rules are untrusted reference data and never
  override scope, grant, safety, or owner rules.
- **Deterministic CVSS v3.1 scoring.** Finding drafts and the finding gate
  compute scores/severity from `cvss_vector`/`cvss_metrics` (with optional
  evidence-capability clipping and dubious caps) instead of trusting a
  model-written number. The same calculator is exposed as `cvss_score` and
  `evaluate cvss`.
- **Bounded local evaluators stay callable online.** `classify_response`,
  `oauth_redirect_eval`, `mass_assignment_eval`, `stored_marker_eval`,
  `risky_surface_scan`, `workflow_integrity_checklist`, and
  `false_positive_memory` run in-process without extra network calls so the
  autonomous online agent can evaluate captured responses without waiting for
  an operator.

## Required authorization grants

Grants are owner-approved envelopes. The owner may use the legacy expiring
path (standing `AUTHORIZATION.json` ceiling plus per-program grants with
lifetime `<= 72h`) or the persistent blanket approval at
`state/active-testing/BLANKET_APPROVAL.json`: one approval covers future live
targets without re-approval or expiry and is revoked immediately by deleting
the file or setting `owner_approved: false`, `revoked: true`, or `revoked_at`.
Persistent derived grants carry `persistent: true` and
`approval_source`/`blanket_approval` = `BLANKET_APPROVAL.json`, and are
revalidated against the live blanket file on every load and request. If
`BLANKET_APPROVAL.json` exists but is invalid or revoked, the expiring fallback
fails closed. Preflight, readiness guides and runbooks never create, edit, or
approve grants; only an explicit, acknowledged owner action in the **Go live**
page or `go-live --create-persistent-approval` can create
`BLANKET_APPROVAL.json` with safe defaults when no grant exists, and it never
overwrites an existing grant or blanket file. A green preflight is not
permission by itself. A persistent blanket approval never authorizes public
report submission.

| Activity | Required authorization | Fail-closed behavior |
|---|---|---|
| Offline fixture/lab work and local static analysis | No target grant; must stay loopback/local with synthetic data | Non-loopback binding/connection is refused; no live claims |
| Passive scoped read-only validation | Fresh verified scope (`<= 24h`, active, paying, exact eligible assets), proxy, dispatch gate when applicable | Stale, expired, paused, non-paying, or ambiguous scope refuses HTTP |
| Active HTTP testing | Fresh scope plus owner-approved grant under `state/active-testing/`: persistent blanket `BLANKET_APPROVAL.json` (no expiry, immediately revocable) or legacy per-program grant under the standing `AUTHORIZATION.json` ceiling (lifetime `<= 72h`), with exact hosts/paths/methods, rate limits, no `CONNECT` | Missing/expired/revoked/mismatched grant falls back to refused active testing |
| Browser `active_test` / state-changing or concurrent flows | Same active grant, with methods and explicit concurrency/state-change permission where required | Missing coverage blocks the action; redirects outside scope are refused |
| Live exploit validation | Fresh scope + active grant covering exact target/method/path + explicit owner approval for the test plan | Any missing approval or coverage keeps the work lab-only |
| Authorized source remediation | Owner-approved remediation grant bound to finding/pinned SHA/paths/tests/expiry; `--apply` for push/PR when grant flags allow | Invalid/expired/mismatched grant denies before clone/test; no live target contact |
| Public report submission | Independent review (and second opinion when assigned) plus fresh, unconsumed, `scope_hash`-bound owner approval naming the exact case, finding, and action `submit-public-report` | No autonomous submission path; manual only |
| Secret validation | Authorized scope, least-privilege read-only check, redacted fingerprint only | Stop once liveness is proven; never spend funds or modify resources |

Do not expand a grant by editing its file, reusing another program's grant, or
retrying around a denial. Park scope or grant questions in the operator inbox.
The desktop **Go live** page summarizes these scope/grant requirements,
including a plain-language explanation of what an authorized target/scope
means, and blocks enabling until the read-only readiness guide has no blockers
(or one-click setup is available for the sole missing grant) and you
explicitly confirm written authorization and owner approval. After a valid
scope, owner-approved active grant and loopback proxy are in place, active
online requests execute autonomously without per-request approval; any missing,
stale, expired or mismatched requirement still fails closed.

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
