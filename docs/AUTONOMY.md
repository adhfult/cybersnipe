# Goal-driven autonomy (P0–P3)

CyberSnipe keeps its fail-closed safety boundary while adding goal-oriented
autonomous hunting. Every new capability is opt-in or paused by default, uses
durable workspace state, and never bypasses the scope proxy, dispatch gate, or
owner approval for public submission.

## Safe defaults

The `autonomy` section of `config/pipeline.yaml` (and the packaged defaults)
ships disabled:

```yaml
autonomy:
  enabled: false               # no automatic goal loop
  max_iterations: 12
  max_seconds: 3600
  max_stagnation: 3
  max_no_action: 2
  max_unparseable: 2
  forced_settlement: true
  skills_enabled: false
  memory_enabled: false
  context_compaction_enabled: false
  context_max_tokens: 48000
  redacted_livestream: false
  operator_inbox_enabled: true
  schedules_paused: true
  finding_gate_strict: false      # true makes ReviewerRole require a passing deterministic gate
```

Dispatch remains off and cron jobs remain paused unless an operator explicitly
enables them (`bounty-hunter campaign --enable` / `compile_cron.py` flags).

## P0 — Goal loop, stop engine, park, skills, memory, checkpoints

- **Goal loop + StopEngine** (`bounty_hunter.autonomy.goal_loop`,
  `stop_engine`): a code-owned, deterministic stop engine decides whether to
  continue, pivot, act, settle, or block. Model self-assessment cannot finish a
  hunt without durable evidence on disk (`findings/<id>/finding.json`). Forced
  settlement runs before budget/max-iteration stops. Stagnation, repeated
  no-action turns, repeated focus, unparseable assessments, and explicit blocks
  are bounded.
- **Operator inbox / park** (`operator_inbox`): operators can receive parked
  items on disk (`<workspace>/state/operator/`) for actions that require a human
  (submission, scope clarification, credentials, VPN, authorization). Parking
  never performs the action and never records approval for submission. Steering
  messages are delivered once to matching cases/tasks.
- **Skills / runbooks** (`skills`, repo `skills/*/SKILL.md`): concise public
  methodology checklists loaded as *untrusted reference data* that can never
  override system, scope, owner, or safety rules.
- **Persistent memory** (`memory`): bounded, deduplicated, secret-redacted notes
  under `<workspace>/memory/` rendered as untrusted data with injection defense.
- **Context compaction + resumable sessions** (`context`): conservative token
  accounting, system/recent-message preservation, bounded summaries, and atomic
  private session/transcript checkpoints under
  `<workspace>/state/autonomy/`.

## P1 — Typed tools, deterministic finding gate, chain preservation

- **Safe typed tools** (`tools.safe_agent`): exposes existing scanner SDK
  wrappers (nuclei, httpx, ffuf, katana, semgrep, ast-grep, gitleaks, slither,
  foundry, JS extraction) plus contained `write_file`/`edit_file`. Active tools
  fail closed without an active scope grant; static tools are confined under the
  case directory with symlink/traversal rejection and per-host pacing.
- **Deterministic finding gate** (`roles.finding_gate`): code-owned evidence
  tiers and severity caps (tier 0 info, tier 1 medium, tier 2 high, tier 3
  critical). Rejects severity over-claims, self-rated title labels, missing
  reproduction/evidence/duplicate checks, and lints unmeasured numeric impact
  claims, hedging, missing limitations, and missing PoC output.
- **Chain/lead preservation** (`autonomy.chain`): validates checklist chain
  references/cycles and records durable failure notes so falsified hypotheses
  and half-findings never silently disappear.

## P2 — Discovery/EV integration and scheduling

- **Hunt runtime** (`autonomy.hunt_runtime`): runs the goal loop over the
  existing fail-closed campaign cycle, drains operator steering, converts cycle
  results into durable iteration results/findings, and stops/parks on dispatch
  blocks or owner handoffs.
- **Scheduling** (`autonomy.scheduling`): persisted hunt schedules under
  `<workspace>/state/autonomy/schedules.json` that are paused and disabled by
  default. Only explicitly enabled, unpaused, due schedules become due.

## P3 — Pricing, redacted livestream, benchmark

- **Pricing** (`llm.pricing` + cost tracker/router/spend): configured
  `pricing_per_million` supports input, output, and cached-input rates using
  both list and mapping forms, with provider-qualified keys taking precedence.
  Ledger, caps, and spend display share the same cached-aware estimate. Optional
  offline rate cards can be loaded explicitly; local model discovery only talks
  to loopback unless remote access is explicitly allowed. No API-key-based
  price guessing and no cloud pricing fetches.
- **Redacted livestream/export** (`core.redaction`): deterministic placeholder
  redaction for API keys, tokens, URLs, query secrets, credentials, emails, IPs,
  hostnames, local paths, and custom program/handle terms.
- **Benchmark** (`autonomy.benchmark`): loopback-only local fixture and
  reproducible workspace metrics (confirmed findings, false positives, scope
  violations, owner-gate bypasses, cost per confirmed finding).

## Operator commands

```sh
# Goal-driven hunt over the fail-closed campaign (dispatch gate still applies)
bounty-hunter hunt --workspace "$WS" --goal "Find confirmed IDOR in billing" --once --json

# Operator handoff queue and steering
bounty-hunter inbox list --workspace "$WS"
bounty-hunter inbox park --workspace "$WS" --title "Approve report" --kind submit
bounty-hunter inbox resolve ITEM --decision approve --note "Reviewed manually"
bounty-hunter inbox steer --workspace "$WS" --case-id c1 "Check tenant B"

# Skills and memory
bounty-hunter skills list --workspace "$WS"
bounty-hunter skills show idor-bola --workspace "$WS"
bounty-hunter memory remember --workspace "$WS" "billing API rejects duplicate X-Org"
bounty-hunter memory recall --workspace "$WS" "billing"

# Schedules (created paused/disabled; explicit resume required)
bounty-hunter schedule add --workspace "$WS" --goal "Nightly scope sweep" --interval 3600
bounty-hunter schedule list --workspace "$WS"

# Utility
bounty-hunter verify --kind finding --case-dir "$CASE" --finding-id F-001
bounty-hunter redact --text "token=..." --extra-term "$PROGRAM"
bounty-hunter benchmark --workspace "$WS" --json
```

Public report submission still requires independent review plus explicit
per-report owner approval. Parking/approving inbox items is an operator record
only and never grants submission.
