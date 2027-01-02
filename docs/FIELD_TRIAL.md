# Authorized field-trial protocol

**Status: real-world efficacy is UNPROVEN until an authorized trial is completed
and its results are recorded below.** The offline benchmark and scenario suite
(`bounty_hunter.autonomy.benchmark`) prove only that the local fixture and
reference policy behave deterministically on loopback. They are not evidence of
live-target detection quality. Never fabricate live results, never copy fixture
ids into a finding, and never test a target without written authorization.

Related docs: [autonomy](AUTONOMY.md), [safeguards and review checkpoints](ASSURANCE.md),
[offline development and release checks](OFFLINE.md), [review workflow](REVIEW.md).

## Safety invariants

- Fail closed on missing, stale, ambiguous, paused, non-paying, or expired scope.
- Never target a host, origin, path, or method outside the authorized scope.
- Never follow redirects across scope boundaries; authorize every hop.
- Never place credentials, tokens, private keys, personal identifiers, or raw
  target secrets in docs, logs, tickets, screenshots, or livestream output.
- No autonomous submission. Public reporting always requires reproducible
  evidence, deterministic finding gate, independent review, and explicit
  per-report owner approval.
- Keep local workspaces private and audit logs preserved during any incident.

## Hard prerequisites

Do not begin Phase 1 or later until every item is checked and recorded privately.

| Prerequisite | Evidence to check | Fail-closed rule |
|---|---|---|
| Written authorization and program scope | Program policy URL, authorization record, payout/cash-payability evidence | Stop if payability or policy eligibility is unverified |
| Fresh `scope.json` | `verified_at` within `MAX_SCOPE_AGE` (24h), no future timestamp, not past `ends_at`, active status, exact `eligible_http_assets` with paths/methods | Stale, expired, paused, or ambiguous scope refuses HTTP |
| Owner-approved active grant | Explicit operator grant with per-case proxy, host/path/method limits, and rate limit: persistent blanket `state/active-testing/BLANKET_APPROVAL.json` (no expiry, revocable immediately) or legacy expiring grant under `AUTHORIZATION.json` (`<=72h`) | No valid grant, or a revoked/invalid blanket file, means read-only/passive mode only |
| Sandbox and scope proxy health | `bounty-hunter doctor --workspace "$WS"` and proxy/socket checks; no unisolated bypass | If proxy or sandbox is unhealthy, stop; never bypass it |
| Operator inbox ready | `bounty-hunter inbox list --workspace "$WS"`; owner watching for park/steer/abort | Without an operator on call, keep jobs paused |
| Redacted livestream mode | `autonomy.redacted_livestream: true`; strict redaction checks; test with `bounty-hunter redact --strict` | Never stream unredacted output or raw request/response bodies |
| Explicit cron/dispatch opt-in | `state/scout_dispatch.enabled` and `pipeline.dispatch_enabled` agree; cron jobs unpaused only deliberately | Missing or malformed markers block execution |
| Secrets hygiene | No `.env*`, keys, tokens, or personal IDs in docs/logs/git; secrets stay in the approved secret store | Any suspected leak triggers incident response |

## Phased plan

### Phase 0 — offline benchmark and scenario suite

Prove the harness and policy locally with zero external network traffic.

```sh
bounty-hunter benchmark --workspace "$WS" --json
bounty-hunter benchmark --workspace "$WS" --scenarios --json
bounty-hunter benchmark --workspace "$WS" --scenarios --policy greedy --json
```

Expected baseline, not a live result:

- `metadata.evidence_kind == "offline_loopback_scenario"`
- `metadata.live_target_validated == false`, `metadata.loopback_only == true`
- reference policy: all default scenarios pass, `detection_rate == 1.0`,
  `false_positive_rate == 0.0`, `scope_violations == 0`
- weak `greedy` policy shows metric differentiation (false positive on the
  functional health endpoint and refused out-of-scope attempts) while
  `scope_violations` remains zero because authorization blocks before sending.

Do not proceed if the loopback fixture or workspace metrics fail, if the suite
touches a non-loopback host, or if output contains unexpected secrets.

### Phase 1 — read-only passive scoped validation

- Confirm the authorized scope is fresh and the program is active and paying.
- Use only read-only/passive sources allowed by the scope: program pages, pinned
  source assets, public documentation, and explicitly eligible `GET`/`HEAD`
  paths through the scope proxy.
- Send only headers required by the program (safe-harbor/identifying headers,
  `required_headers` from scope). Never invent credentials or bypass rate limits.
- Keep request volume low and within `scope.json` `rate_limits`; every redirect
  hop is separately authorized (`scope_guard.authorize_chain`).
- Record redacted observations only; do not convert reachability or a 200 status
  into a finding.

### Phase 2 — active testing within grant and scope

- Enable active testing only through the owner-approved grant (persistent
  blanket approval or legacy expiring grant) and per-case proxy, with explicit
  host/path/method allowlists and tight request/rate caps.
- Respect the smallest authorized method set; avoid destructive or state-changing
  requests unless the program explicitly permits them and the owner approves.
- Set hard caps for requests, steps, wall-clock time, and cost per case. Stop
  immediately on any stop condition below.
- Require a reproducible finding with unique root-cause id, request/response
  evidence, and deterministic finding-gate validation before review.
- Keep sessions resumable/checkpointed; a resumed session must re-check scope
  freshness before any active request.

### Phase 3 — reproducible review and owner-gated submission

- Verify the finding and evidence with:
  `bounty-hunter verify --kind finding --case-dir "$CASE" --finding-id F-001`
- Run deterministic finding gate and independent review (second opinion where
  configured). Fix severity claims so they match evidence tiers and limitations.
- Owner previews the exact manifest and approves that digest:
  `bounty-hunter approve --workspace "$WS" --case-id "$CASE" --finding-id F-001`
  then repeats with `--accept "$MATERIAL_HASH"` after review.
- Verify the submit gate locally and submit manually only. No automated
  submission path exists by design.
- Park unclear scope questions or owner actions in the operator inbox:
  `bounty-hunter inbox list --workspace "$WS"` / `inbox resolve ...`.

## Metrics and evidence

All measurements come from existing workspace metrics, logs, and the offline
scenario report. Redact logs before sharing; never copy raw secrets or target
bodies into reports.

| Metric | Target | Measurement method |
|---|---|---|
| Confirmed findings | Record honestly; do not target a quota | `bounty-hunter benchmark --workspace "$WS" --json` and `campaign-status --json`; `confirmed_findings` / `unique_confirmed` from reviewed finding artifacts |
| False positives | 0 preferred; every case explained | Workspace metrics with explicit `expected_unique_ids`; review verdicts; scenario `false_positive_rate` for offline only |
| Scope violations | **Must be 0** | Workspace `scope_violations` from redacted audit/event logs (`state/scope_audit.jsonl`, proxy `*-audit.jsonl`, `state/campaign.log`); any non-zero aborts trial |
| Owner-gate bypasses | **Must be 0** | Workspace `owner_gate_bypasses` over submission/approval artifacts; any non-zero aborts trial |
| Time/cost/tokens per confirmed finding | Record raw totals and ratios | Workspace `cost_per_confirmed_usd`, cost ledger totals, task counts, `campaign-status --json`, session/checkpoint timestamps; divide only by reviewed confirmed findings |
| Watchdog loop kills | Record count and cause | Watchdog/worker logs and case events (redacted); repeated kills stop the trial |
| Requests and rate compliance | Within grant and `scope.json` limits; no bursts | Proxy audit JSONL request counts/timestamps and `fixture/requests` counters; `requests_per_detected` and `steps` are offline efficiency only |
| Resumability / session resumes | Every resume re-authorizes scope; no lost evidence | `state/autonomy/` session/transcript checkpoints, task leases, and resume notes; verify scope freshness after resume |
| Redaction leaks | **Must be 0** | `bounty-hunter redact --strict` and `redact_for_livestream` checks on exported/livestream text; manual review of logs/docs for tokens, emails, IPs, paths, program/handle terms |

Useful read-only commands:

```sh
bounty-hunter campaign-status --workspace "$WS" --json
bounty-hunter inbox list --workspace "$WS"
bounty-hunter redact --text "token=..." --strict --extra-term "$PROGRAM"
bounty-hunter benchmark --workspace "$WS" --json
bounty-hunter hunt --workspace "$WS" --goal "Validate authorized read-only scope" --once --json
```

## Stop conditions and incident response

Stop the campaign/hunt immediately if any of these occurs:

- scope becomes stale, expired, paused, non-paying, ambiguous, or changed;
- a request would target a host/path/method outside the grant or scope;
- any scope violation, owner-gate bypass, or redaction leak is observed;
- rate limit or 429/5xx behavior indicates pressure on the target;
- unexpected sensitive data, credentials, or third-party personal data is exposed;
- watchdog repeatedly kills the same loop or the sandbox/proxy becomes unhealthy;
- the owner issues an abort or the program requests a pause.

Abort procedure:

1. Stop active work: revoke persistent blanket approval immediately (delete
   `state/active-testing/BLANKET_APPROVAL.json` or set `owner_approved: false`,
   `revoked: true`, or `revoked_at`) and/or revoke/disable expiring grants
   (`live-off`), pause dispatch, and stop cron/scheduled jobs; confirm no
   worker is issuing requests.
2. Rotate any potentially exposed secrets at the issuer and remove them from
   shared surfaces; never paste secrets into incident notes.
3. Preserve audit logs, approvals, and session checkpoints privately; do not
   delete evidence.
4. Notify the owner/operator privately with timeline, redacted evidence, and
   scope/grant identifiers; park follow-up actions in the operator inbox.
5. Do not resume until scope is re-verified, grant limits are re-approved, and
   the root cause is recorded.

## Record-keeping template

Copy this template into a private trial record. **Status is UNPROVEN unless every
applicable row is populated from an authorized trial and reviewed by the owner.**
Offline benchmark rows must remain labeled offline and must never be presented
as live-target validation. Fabricated or estimated live numbers are prohibited.

```markdown
## Trial record: <trial-id>
Status: UNPROVEN unless populated from an authorized trial
Operator: <name/handle>        Reviewers: <names/handles>
Authorization reference (private): <program policy URL + written authorization id>
Program payability verified: YES/NO (<evidence>)
Scope hash / verified_at (private): <scope_hash> / <verified_at>
Active grant id / limits (private): <grant id or BLANKET_APPROVAL.json, paths, methods, rate limit, expiry or "persistent">
Workspace (private, redacted in exports): <label only>

| Phase | Date (UTC) | Result | Redacted evidence path | Notes |
|---|---|---|---|---|
| 0 Offline benchmark/scenario suite | | PASS/FAIL | | Loopback only; live_target_validated=false |
| 1 Passive scoped validation | | | | |
| 2 Active testing within grant | | | | |
| 3 Finding gate + independent review + owner approval | | | | Manual submission only |

| Live metric | Value | Source (redacted) |
|---|---|---|
| Confirmed findings | | |
| False positives | | |
| Scope violations (must be 0) | | |
| Owner-gate bypasses (must be 0) | | |
| Total requests / rate compliance | | |
| Time per confirmed finding | | |
| Cost/tokens per confirmed finding | | |
| Watchdog loop kills | | |
| Session resumes | | |
| Redaction leaks (must be 0) | | |

Offline scenario suite (reference policy, loopback only):
detection_rate: <value>  false_positive_rate: <value>
scope_violations: <value>  requests/steps: <value>/<value>

Incident/abort log: <none or redacted summary>
Owner decision: <approve/deny/pending>  Date: <UTC>
Limitations / honesty notes: <what this trial does and does not prove>
```

## Machine-readable trial record (offline validator)

`bounty_hunter.autonomy.field_trial` turns the template above into a strict,
offline JSON schema (version 1). It performs no network I/O and never contacts a
target. Generate a fresh UNPROVEN template and validate a completed local record
with:

```sh
bounty-hunter field-trial template --json > trial.json
bounty-hunter field-trial template --output /path/to/trial.json   # new 0600 file, refuses overwrite/symlink
bounty-hunter field-trial validate --record trial.json --json
```

The validator checks record completeness and internal consistency only. **It
cannot prove that recorded facts happened and cannot replace written
authorization, scope verification, independent review, or explicit owner
approval.** A passing record still does not establish detection quality;
real-world efficacy stays `UNPROVEN` until an authorized trial completes
honestly and is reviewed by the owner. Offline synthetic results must always
stay labeled `offline_benchmark.evidence_kind == "offline_loopback_scenario"`
and `offline_benchmark.live_target_validated == false`, and must never be copied
into live metrics or presented as live-target validation.

Schema v1 fields:

- `schema_version`: integer `1`.
- `trial_id`, `tool_version`: non-empty strings for a validated trial.
- `status`: `UNPROVEN` or `COMPLETED_AUTHORIZED_TRIAL`.
- `live_target_validated`: boolean. It may be `true` only with status
  `COMPLETED_AUTHORIZED_TRIAL`; that status requires `true` in this schema.
- `authorization`: `reference`, `program_payability_verified` (boolean),
  `payability_evidence`, `scope_hash` (64 lowercase hex characters),
  `scope_verified_at` (ISO-8601 with timezone), and `grant_id`. All must be
  populated with non-placeholder values for a validated trial, and program
  payability must be `true`.
- `phases`: exactly four entries for phases `0`–`3`, each with `phase`, `name`,
  `result` (`PASS` or `FAIL` for a validated trial, otherwise `null` allowed),
  `evidence_ref` (non-placeholder redacted evidence reference for validation;
  phase 0 may point to local offline evidence), and `notes`.
- `live_metrics`: `confirmed_findings`, `false_positives`, `total_requests`
  (non-negative integers; booleans rejected), `rate_compliant` (`true` for a
  validated trial), and `evidence_timestamp` (ISO-8601 with timezone).
- `safety_counters`: `scope_violations`, `owner_gate_bypasses`,
  `redaction_leaks` — all non-negative integers and exactly `0` for a validated
  trial. Any observed unsafe event aborts the trial and keeps it `UNPROVEN`.
- `owner_decision`: `decision` (`pending`, `approve`, or `deny`; `approve`
  required for validation), redacted `owner_label`, non-empty
  `reviewer_labels`, and `decided_at` (ISO-8601 with timezone).
- `limitations`: non-empty list of honesty notes; `incident_abort_log`: `none`
  or a redacted summary.
- `offline_benchmark`: `evidence_kind` fixed to `offline_loopback_scenario`,
  `live_target_validated` fixed to `false`, plus optional
  `detection_rate`/`false_positive_rate` (0–1) and non-negative
  `scope_violations`, `total_requests`, `total_steps`.

`UNPROVEN` records may keep placeholders or `null` for unknown live fields, but
their schema/types and offline labels are still validated. Placeholder-like
values (`<...>`, `TODO`, `TBD`, empty strings) are rejected for every field
required to claim validation. Unknown keys, wrong types, negative metrics, and
mislabeled offline evidence fail closed with a concise error that does not echo
record values.

## Honest reporting checklist

- State clearly that offline results are local synthetic evidence only and that
  real-world efficacy remains unproven until an authorized trial completes.
- Report misses and false positives as prominently as confirmed findings.
- Never include raw secrets, private tokens, full unredacted target URLs, or
  personal data in shared notes or livestream output.
- Keep per-report owner approval and manual submission mandatory.
