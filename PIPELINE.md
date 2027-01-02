# PIPELINE.md — Multi-Platform Scout → Researcher → Reviewer Shared Contract

Status: v3 multi-platform contract and mechanical guards implemented and verified offline.
Workers run inside Bubblewrap (`bwrap`) sandboxes with an empty network namespace, and
the only egress is a host-side `0600` Unix-socket scope proxy (`scope_proxy.py`), reinforced
by CDP `Fetch.requestPaused` inspection (`CDPScopeInterceptor`) for browser jobs. Live
dispatch remains **off by default** (`state/scout_dispatch.enabled` absent; systemd timers
and cron jobs created paused).

This file is the normative shared contract for every role and harness. A role that cannot
satisfy a requirement stops and reports, and never reroutes around a guard. `core/state_machine.py`,
`security/contracts.py`, and `scripts/handoff_guard.py` enforce the mechanical parts; the rest
is role discipline audited by the independent reviewer and the owner.

## Non-negotiable rules

1. **Fail closed.** Ambiguous, missing, stale, or unverifiable evidence denies.
   A denial is a stop, never a prompt to find another path.
2. **No live actions without explicit opt-in.** Offline verification creates no live
   cards, contacts no target assets, submits no reports, and uses no credentials.
3. **Only verified cash-paying programs, accepted payout currencies, and explicitly bounty-eligible assets.**
   Non-paying, paused, archived, ambiguous, illiquid-token-only, or excluded scope denies.
   `core/payability.py` screens disclaimers, scoped exclusions, `accepted_payout_currencies`
   (defaulting to `USD`, `EUR`, `GBP`, `USDC`, `USDT`), and SLSA vs application-logic coverage.
4. **Nothing that cannot pay.** No unpaid disclosure work: no unpaid advisories, no
   unpaid `security@` emails, and no hypotheses inside published exclusions (e.g., SLSA-only
   rows for application-logic bugs). A real bug with no paying path is recorded as
   `won_t_pursue`, packet intact, and the pipeline moves on.
5. **Zero findings is an acceptable outcome.** Never fabricate a finding, evidence,
   a duplicate search, a policy quote, a review, or an approval. Layer-3 website quotes
   must match verbatim text in the raw rendered page (`payability.verify_policy_quote`).
6. **No denial of service, auth bypass, guessed credentials, unnecessary data
   access, destructive testing, or live blockchain transactions.** Web3 testing (`Immunefi` /
   `FoundrySDK`) runs strictly against local forks (`anvil` / `forge test`) with `--broadcast`
   and live transactions hard-refused.
7. **No CAPTCHA or anti-bot bypass ever.** Any login wall, 2FA challenge, or CAPTCHA
   halts immediately with a structured `submission_only_human_action` blocker.
8. **Guards are not advisory.** If `scope_guard`, `contracts`, `fix_guard`, or
   `handoff_guard` denies, stop and report the denial verbatim.

## Storage, board binding, and workspace

- **Canonical keys:** Every program, scope, case, active grant (`state/active-testing/<platform>__<handle>.json`),
  persistent blanket approval (`state/active-testing/BLANKET_APPROVAL.json`), and approval uses canonical `platform:handle` (supported platforms: `hackerone`, `bugcrowd`,
  `intigriti`, `yeswehack`, `huntr`, `immunefi`, `hackenproof`, `direct_vendor`). Legacy
  `scope.json` without `platform` defaults to `hackerone` ONLY when `program_url` host is
  `hackerone.com`/`www.hackerone.com`, otherwise fails closed.
- **Active-testing approval:** The owner may grant persistent blanket approval in
  `state/active-testing/BLANKET_APPROVAL.json` (no expiry, covering future live targets,
  immediately revocable by deletion, `owner_approved: false`, `revoked: true`, or
  `revoked_at`). Derived persistent grants must carry `persistent: true` and
  `approval_source`/`blanket_approval` = `BLANKET_APPROVAL.json` and are revalidated
  against the live file on every load/request. When no grant exists, the explicit
  acknowledged Go-live one-click action or `go-live --create-persistent-approval`
  creates `BLANKET_APPROVAL.json` with safe defaults (GET/HEAD, 0.2 RPS, no expiry)
  and never overwrites an existing grant or blanket file. Legacy expiring grants
  bounded by `AUTHORIZATION.json` (`<=72h`) work only when no blanket file exists;
  an invalid or revoked blanket file fails closed. Public report submission is never
  blanket-approved and still requires independent review plus explicit per-report
  owner approval.
- **Dedicated board & DB binding (`PRAGMA database_list`):** Both `core/store.py` (`Store.verify_binding`)
  and `security/board_store.py` / `scripts/handoff_guard.py` (`bug-bounty` board only) prove from
  the open SQLite connection via `PRAGMA database_list` that the connection is bound to the exact
  expected on-disk DB file (never `:memory:`, never `default`, never redirected by env pins).
- **No implicit board creation:** Missing `bug-bounty` board denies in `handoff_guard`.
- **Workspace:** Persistent `dir:` kind with an absolute path under `$BOUNTY_WORKSPACE`
  (defaulting to `~/bounty-workspace`). `scratch` and relative/symlink paths are refused.
- **Role assignees & lineage:**
  - `scout` (`bounty-scout`) → `researcher` (`bounty`) → `reviewer` (`bounty-reviewer`) → `submitter` (`bounty-submitter`).
  - Downstream tasks require an exact parent edge, matching `case_id`, matching `scope_hash`,
    and completed (`done` / `archived`) parent status before dispatch (`StateMachine.pre_dispatch_barrier`).
  - Idempotency keys (`<role>:<case_id>`) prevent duplicate/forked role cards.

## Synthetic test cases

Any `case_id` beginning `synthetic-` is a test case and **must stay inactive**: no task or card
in its lineage may enter `provisioning`, `ready`, or `running`. Synthetic cases are exempt from
nothing else — they pass through every other gate identically to real cases.

## Role behavior

### Scout (`ScoutRole` / `bounty-scout`)

- Reads public platform catalogs/APIs/mirrors and official policies only through the read-only
  directory proxy (dynamic `directory_hosts` from enabled adapters) or `LightpandaPageObserver`.
  **Never contacts target assets.**
- Prioritizes Day-0 fresh-scope diffs and verified cash-paying programs with accepted payout
  currencies (`USD`/`EUR`/`GBP`/`USDC`/`USDT`).
- Source-only programs require `allow_active_testing: false`, `in_scope: []`, no HTTP assets,
  and at least one pinned (`ref`) `bounty_eligible: true` source asset.
- Produces `handoff.json` v2 (`platform`, `program_key`, `idempotency_key: "scout:<case>"`) and
  `scope.json` validated by `contracts.verify_scout_handoff`. Zero qualifying programs is success.

### Lead Analyst & Planner (`LeadAnalystRole` / `PlannerRole`)

- `LeadAnalystRole` performs semantic reachability and guard/caller tracing on raw AST, Semgrep,
  secret, JS/Wayback, and diff-enriched fix-bypass hits.
- `PlannerRole` generates SHA-cached plans (`state/plans/<sha>.md`) and ordered `checklist.json`
  hypotheses (`H1..Hn`) rendered deterministically to `ledger.md`.

### Researcher (`ResearcherRole` / `bounty`)

- Runs inside `bwrap` (`PYTHONSAFEPATH=1`, `/sandbox/helpers:ro`, empty netns) via `NativeHarness`
  or any configured sandboxed harness (`HermesHarness`, `OpenCodeHarness`, `ACPHarness`, `GenericCLIHarness` + `MCPServer`).
- **Dynamic evidence-scaled time budgets (`BudgetScaler`):**
  - Tier 0 (Quick Screen, 5–8m / 12 turns) → Tier 1 (+15m on mechanical reachable sink + hypothesis)
    → Tier 2 (+35m on executable PoC signal + `evidence_refs`) → Tier 3 (+30m on reliable PoC + non-dup + cash-eligible).
- **3-Layer Watchdog (`core/watchdog.py`):** warns at 2 identical actions, kills branch at 3, cuts
  stagnation after `max_idle_turns=12` idle model turns (useful non-duplicate tool output counts as progress; per-call identical loops are still stopped at 3 repeats), applies 0 retries on permanent policy/env denials, and performs
  context-pruned branch pivots in `checklist.json`.
- On `NO FINDING`, settles immediately and notifies the async orchestrator for `< 1s` next-lead dispatch.
- Every active HTTP request (including redirect hops) must pass `scope_guard.authorize` / `authorize_chain`
  and `scope_guard.check_fresh` (`MAX_SCOPE_AGE = 24h`, enforced identically across authorization, cash
  screening, and packet validation). Source-only cases deny target HTTP completely.

### Fixer & Report Writer (`FixerRole` / `ReportWriterRole`)

- When `fix_guard.assess_fixability` indicates a fixable source repo, `FixerRole` writes minimal
  `finding/fix.patch` + `finding/fix-test/` + `finding/fix.json` against the pinned ref and proves
  inside an offline (`allow_proxy=False`) sandbox that **unfixed fails (`rc != 0`) and patched passes (`rc == 0`)**,
  validated mechanically by `fix_guard.verify_fix()`.
- `ReportWriterRole` executes concurrent `DuplicateSearchService` checks (platform disclosed feed +
  GitHub Advisories/Issues/PRs + OSV.dev) and produces platform-native `report.md`, `reproduction.md`,
  `finding.json`, and `submission_draft.json`.

### Independent Reviewer & Second Opinion (`ReviewerRole` / `SecondOpinionRole`)

- **Independent & cross-family:** `ReviewerRole` runs inside `reviewer_ro` (`/workspace/case:ro`,
  `/workspace/review:rw`) and mechanically excludes `researcher.family`. Self-review denies.
- Independently reproduces the PoC (and re-runs `fix-test/` when a patch is attached), re-confirms
  scope, duplicate check, and evidence files, and writes `review.json` + `review.md` (`MAX_REVIEW_AGE = 24h`).
- `SecondOpinionRole` is optional at runtime. When `second_opinion` is unassigned it is skipped
  after the reviewer PASS and does not block campaigns. When assigned, it runs parallel adversarial
  checks (`LLMRouter.parallel_second_opinion`) with `>= 2` distinct non-reviewer model families
  (excluding `reviewer.family`) and **fails closed** on provider errors, dissent or insufficient consensus.

## Submission (owner-gated)

Submission is **never** autonomous. `SubmitterRole` defaults strictly to `inspect_and_draft` and
validates `target_submit_url` + browser draft staging **before** consuming approval. Any `submit`
action requires all of (`contracts.submit_gate()`):

1. Verified cash eligibility and fresh (`<= 24h`) scope (`check_cash`).
2. Complete packet passing `check_pipeline` (including `fix_guard.verify_fix()` if patch present,
   completed duplicate search, and no prior `attempted_at` marker).
3. Fresh (`<= 24h`), independent, distinct-family passing `review.json` (`check_review`).
4. When `second_opinion` is assigned, validated `>= 2`-family `second-opinion.md` (`check_second_opinion`).
5. **Fresh (`<= 24h`), unconsumed, `scope_hash`-bound owner approval** naming this exact `case_id`,
   `finding_id`, `action: submit-public-report`, and unique `approval_id`, consumed atomically via
   `store.consume_approval_atomic()`. Canonical report URLs are validated strictly per platform adapter
   (`ProgramRegistry.canonical_report_url`).

## Network boundary (dual-layer enforcement)

- **Layer 1 (`scope_proxy.py` + `bwrap.py`):** Sandboxes keep an empty network namespace (`lo` only).
  The host `0600` Unix-socket proxy is bind-mounted at `/run/scope-proxy/proxy.sock` inside its own
  exclusive `0700` directory. Every request checks `scope_guard.authorize`, restricts `CONNECT` to
  ports `80`/`443` (refusing `CONNECT` if a matching root asset has `excluded_paths`), disables
  automatic redirects, enforces `RateLimiter`, frames bodies via `_relay_body_once`, and injects
  host-side safe-harbor headers and repo tokens without exposing secrets into the sandbox.
- **Layer 2 (`browser/interceptor.py` + `browser/engine.py`):** Browser jobs pre-evaluate navigation
  URLs and intercept every `Fetch.requestPaused` event before TLS encryption, blocking non-HTTPS/private/3P
  trackers/media and mutating submission requests in `inspect_and_draft` mode, while logging every
  decision to `browser_audit.jsonl`.

## Verification

Run offline verification on stock Python >= 3.11 (no Hermes venv required):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py'
python3 -m py_compile *.py scripts/*.py sandbox_backend/*.py ops/bin/*.py adapters/hermes_plugin/*.py tests/*.py src/bounty_hunter/*.py src/bounty_hunter/*/*.py src/bounty_hunter/*/*/*.py
PYTHONPATH=src python3 -m bounty_hunter.cli doctor
```

Every test uses throwaway temp directories and mock/loopback servers and never touches live Kanban
boards or live target hosts.
