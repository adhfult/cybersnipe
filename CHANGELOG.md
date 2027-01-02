# Changelog

## Unreleased

- Add explicit one-click live-hunting setup: when active testing has a valid
  scope/proxy and only the grant is missing, the desktop Go-live Enable action
  or `bounty-hunter go-live --create-persistent-approval` creates
  `state/active-testing/BLANKET_APPROVAL.json` with safe defaults (GET/HEAD,
  0.2 RPS, no expiry, immediately revocable) after the owner acknowledgement,
  records an audit entry, and enables live hunting atomically with rollback on
  failure. Existing blanket files and per-program grants are never overwritten
  or replaced; read-only guides/preflight remain zero-write, and the default
  `enable_live_hunting` path remains non-creating unless explicitly opted in.
  Public report submission still requires independent review plus per-report
  owner approval.
- Add persistent blanket live-hunting approval at
  `state/active-testing/BLANKET_APPROVAL.json`: one owner approval covers
  future live targets without re-approval or expiry, while every load/request
  revalidates derived persistent grants against the live file so deletion,
  `owner_approved: false`, `revoked: true`, or `revoked_at` revokes immediately.
  Keep the legacy `AUTHORIZATION.json` + per-program expiring grant path only
  when no blanket file exists; an invalid/revoked blanket file fails closed.
  Keep fresh scope, exact asset/proxy/rate/method/safe-harbor checks and
  independent-review plus per-report owner approval for public submission
  unchanged.
- Add a desktop **Go live** readiness page that explains authorized
  target/scope in plain language, shows the exact read-only/zero-network
  preflight blockers, warnings and next steps, and exposes explicit live
  hunting opt-in controls. Active online testing and continuous scheduling
  opt-in boxes start selected, but enabling requires a separate
  written-authorization/owner-approval acknowledgement, a ready guide for the
  selected options (or one-click persistent-approval setup for the sole missing
  grant), and a backup/audit write through `live_ops.enable_live_hunting`;
  disabling restores safe defaults. Safe workspace defaults remain off, scopes,
  legacy grants, and proxies are never edited by the UI, existing blanket files
  are never overwritten, and autonomy schedules are not changed. Add the
  `unpause_cron_requested` field
  to the enable result and expose Go-live controls to Linux accessibility.
  Real-world efficacy remains `UNPROVEN` without an authorized field trial.
- Add a safety-first autonomous bug-finding hardening suite: deterministic
  response-semantics classification, a differential authorization harness for
  IDOR/BOLA/empty-account/list tips, mass-assignment and JSON-merge guardrail
  checks, stored-rendering benign-marker workflow, CORS actual-response proof,
  OAuth redirect parser matrix, workflow-integrity manual checklist, and
  high-risk surface detection-only analysis; add structured tip evidence and a
  bounded redacted killed-false-positive ledger, stateful multi-identity browser
  session contexts, and automatic gated remediation request staging from
  confirmed findings. All safety defaults (fail-closed scope/grant checks,
  read-only defaults, no autonomous submission, paused/disabled automation)
  remain unchanged; real-world efficacy remains `UNPROVEN` without an
  authorized field trial. Once scope and an owner-approved active grant are
  loaded, the researcher runs online autonomously without per-request
  approval: live HTTP results carry deterministic response signals and
  playbook cues, the system prompt injects SHA256-versioned security-check
  rules, and findings use deterministic CVSS v3.1 base scoring with
  capability/dubious caps.
- Add an authorization-gated source remediation workflow
  (`bounty_hunter.security.remediation` and `bounty-hunter remediate`):
  owner-approved grants bound to a finding, full pinned commit, allowed paths,
  test command allowlist, branch, and expiry; verified `fix_guard` packets are
  applied to a temporary clone, regression tests must fail before and pass
  after the patch inside an offline sandbox, and only verified patch/test files
  are committed on a `cybersnipe/...` branch. Dry-run is the default; pushing
  and opening a GitHub PR require explicit grant flags plus `--apply` and
  refuse existing remote branches, force-pushes, symlinks, path escapes, and
  test-time repository tampering. Includes a deterministic stateful web
  scenario engine (`stateful_scenarios`) plus scope/grant-gated typed
  `stateful_scenario` and `browser_job` agent tools for multi-step auth/OAuth
  chains, multi-tenant business logic, bounded race probes, and authenticated
  browser inspection; adds companion skills for those bug classes, an isolated
  exploit-lab runbook, and [advanced testing protocols](docs/ADVANCED_TESTING.md).
- Add scope-gated deterministic protocol-depth exposure probes
  (`ProtocolScanner` and the typed `protocol_scan` agent tool) for GraphQL
  introspection, OpenAPI/Swagger specs, RFC 9116 `security.txt`, OIDC/OAuth
  well-known metadata, security headers, and cookie flags, routed through the
  grant loopback proxy with safe-harbor headers, pacing, no redirects, and
  opt-in scope-authorized POST. Standalone probes refuse inactive programs,
  plaintext HTTP, unsafe paths, and proxy-bypass environment rules; the typed
  tool revalidates grant expiry per request and preserves partial findings
  across single-probe transport failures. Add live TUI operator commands
  `:status`, `:findings [query]`, `:scope`, and `:resume`/`:unpause` with
  bounded, symlink-safe read-only summaries, malformed-scope rejection, and
  rollback-safe pause/resume callbacks.
- Add deterministic desktop build provenance (`build-metadata.json`) and
  detached OpenSSH signing/verification with `tools/desktop_release.py`, plus
  an offline structural verifier and isolated Linux smoke runner at
  `tools/smoke_desktop.py`.
- Validate authorized field-trial records offline with
  `bounty-hunter field-trial template|validate`, keeping unproven or unsafe
  records from being reported as live-target validated.
- Run the single-version Linux offline tests and Windows recovery smoke test on
  pushes to `main`, with the aggregate release check required for PRs, main
  pushes, manual runs and tags.
- Collect unreachable Tk widget, image and variable cycles on the main thread
  after GUI tests so background test servers cannot trigger Tk finalizers from
  worker threads.
- Add opt-in goal-driven autonomy ([docs/AUTONOMY.md](docs/AUTONOMY.md)): a
  code-owned stop engine and `hunt` loop, operator inbox with parking and
  steering, methodology skill runbooks, workspace memory, context compaction
  and resumable checkpoints, safe typed agent tools, a deterministic finding
  gate, durable chain notes, paused-by-default schedules, cached-aware pricing,
  redacted livestream output, and a loopback-only benchmark. All new behavior is
  off or paused by default and preserves the fail-closed scope, proxy, dispatch
  and owner-approval boundaries.
- Browse [monthly statements](docs/STATEMENTS.md) with daily costs, invoice
  comparisons and CSV exports. Show local data choices in Privacy & storage.
- Add [opt-in case recovery and portable backups](docs/CASE_RECOVERY.md),
  a standalone integrity checker and verified maintenance installs beside
  the previous version.
- Release temporary button images, measure desktop performance against
  explicit targets and extend Linux focus and speech-request checks.
  See the [beta release notes](docs/RELEASE_NOTES.md) for limitations.
- Reopen an unchanged saved case list without duplicating it. Show differences
  before matching fields and make case actions searchable in Commands.
- Add searchable terminal commands, case filters, recorded comparisons and
  screen-reader layouts for local projects and workspace health.
- Show daily workspace spend by router, including sub-cent amounts, current
  key names, estimates and unpriced calls. The day starts at midnight UTC.
- Add opt-in desktop diagnostic history with local clear and erase controls.
- Check first-session usability on three hosted operating systems and add
  a voluntary local study summary. Expose control names and focus to AT-SPI
  in Linux source installations with AccessKit.

- Add searchable desktop commands, a keyboard shortcut reference, high contrast,
  adjustable text and control sizes, and reduced motion.
- Cover the workspace with fictional data for screen sharing. Confirm before
  revealing it again.
- Preview, edit, copy or save feedback locally with optional diagnostic details.
  The public issue form opens without any report content.
- Add desktop timing and resource measurements, optional interrupted-session
  detection and an isolated toolkit comparison. Reuse unchanged Health summaries
  and let the bird land after eight seconds of visible flight. Respect the
  macOS Reduce Motion preference and lower animation CPU use on small banners.

- Identify LLM HTTP requests as `CyberSnipe/<version>` by default instead of
  relying on Python's `urllib`/`httpx` User-Agent, which Cloudflare-fronted
  providers such as OpenCode Go reject with Error 1010. Caller-supplied
  User-Agent headers are still preserved.
- Make the coverage watchdog tolerate long research without disabling loop
  protection: stagnation now counts idle once per model turn and treats useful,
  non-duplicate tool output as progress, with default `max_idle_turns=12`
  while identical action loops still stop at 3 repeats.
- Support optional USD `pricing_per_million` rates for OpenCode Go models,
  keyed by `<model>` or `<provider>/<model>` (including input/output mappings),
  used only when a provider reports no cost.
- Add explicit owner-gated submission verification safeguards confirming that
  submit mode and target-submit URLs are refused before any owner approval is
  consumed, keeping submission draft-only and approval-gated.
- Make campaign stopping and restarting reliable: reconcile a stale
  `running: true` state whose recorded PID has exited so the desktop re-enables
  **Start**, keep the dispatch gate and `state/scout_dispatch.enabled` marker
  enabled when a campaign stops or its thread exits, and enqueue
  `campaign_completed`, `campaign_failed`, `campaign_stopped` and
  `campaign_blocked` notifications through the existing receipt-acked outbox.
  Campaign delivery records include only an allowlisted kind and bounded
  numeric summary; full payloads remain in the private database.
- Make autonomous campaign progress and dead ends visible: while a cycle is
  running, log and persist the active cycle/phase with a heartbeat, and show the
  active phase, last-cycle counts, cycle errors, rejected/skipped lead reasons
  and failed/blocked task details on the desktop **Autonomy** page. Scout
  no-selection now surfaces the blocked reason instead of ending as a silent
  `done`; unpinned source leads are rejected before enqueue with an actionable
  reason; stale completed cases no longer block their target from new leads.
  Existing fail-closed safeguards and safe defaults (dispatch off, cron paused,
  active testing off, approval-gated submission) are unchanged.
- Make Windows desktop campaign start and dispatch saves reliable: load
  `scope_proxy` lazily and fail closed when Python lacks
  `socketserver.ThreadingUnixStreamServer`, so campaign/runtime imports no
  longer break campaign start, and persist the dispatch gate check/enable state
  when saving rules.
- Treat `second_opinion` as optional at runtime: when unassigned in routing
  configuration it is skipped after the reviewer PASS and does not block
  campaigns, so one configured model provider/API key can start a campaign.
  When explicitly assigned, it still requires two distinct non-reviewer model
  families and fails closed on provider errors, dissent or insufficient
  consensus. Public report submission still always requires independent review
  and explicit per-report owner approval.
- In desktop Setup, clearing provider, model or second-opinion candidate fields
  removes the saved assignments, and saving a section reliably clears its
  unsaved-changes indicator. Campaign and status errors show sanitized,
  actionable details instead of "unknown error".
- Make the desktop live dispatch gate save `pipeline.dispatch_enabled` and the
  `state/scout_dispatch.enabled` marker consistently and verify both, surfacing
  write or verification failures instead of reporting success, rolling back
  other rule edits from the same failed save. Safe defaults (dispatch off,
  cron paused, active testing off) are unchanged.
- Harden Windows file handling for private configuration, state and dispatch
  marker writes, and for dispatch marker verification.
- Revamp the README around autonomous bug-bounty research, discovery lanes,
  the multi-role pipeline, sandbox/scope safety and owner-gated submission.
- Copy packaged `config/prompts/**` overlays into workspaces during CLI and
  desktop setup without overwriting existing files, and validate prompt paths
  against packaged defaults.
- Recognize workspace `.env` keys during configuration validation and
  diagnostics, stop reporting optional platform tokens when free sources are
  configured, and count direct `second_opinion` provider/model assignments
  alongside candidates while preserving the two-distinct-family requirement.
  Expose second-opinion candidates and actionable readiness blockers in the
  desktop app.
- Offer original CyberSnipe work under MIT or Apache-2.0, preserve earlier
  MIT notices and document [third-party terms](docs/THIRD_PARTY_NOTICES.md).
- Add a desktop tour, offline example, [contributor guide](CONTRIBUTING.md)
  and [private disclosure instructions](SECURITY.md).

- Make the `second_opinion` role assignment and provider API-key/`api_key_env`
  inputs entirely optional. Unassigned `second_opinion` no longer fails config
  validation when other roles are assigned (explicitly assigned
  `second_opinion` still requires two distinct non-reviewer families), and
  Setup derives an env var name when a key is entered without one. Blank
  `api_key_env` providers are treated as keyless and do not block readiness.
- Start example routing with no active providers or role assignments so clean
  CLI and desktop workspaces require no provider credentials and emit no
  provider-key warnings. Provider and role examples, including optional local
  `llama.cpp` (`local_llama_server`), remain commented. Generate `.env.example`
  from variables referenced by active workspace configuration instead of
  listing preset provider keys; recognize untouched legacy sample routing files
  without warning about their unset example keys while keeping explicitly
  configured providers fail-closed. Unused or optional providers do not block
  readiness.
- Add provider presets and API-key options for OpenAI, OpenCode, OpenCode Go,
  RouterPlus and custom OpenAI-compatible endpoints in desktop Setup and
  commented `config/routing.example.yaml` examples, with optional
  `OPENAI_API_KEY`, `OPENCODE_API_KEY`, `ROUTERPLUS_API_KEY` and
  `OPENAI_COMPAT_API_KEY` entries available through Setup.
- Add the desktop product workflow: workspace onboarding with a persisted
  preference (`~/.cybersnipe/workspace.json`), Setup for providers, API keys
  (stored only in the workspace `.env`, mode `0600`), roles, pipeline rules and
  discovery lanes, Autonomy Start/Stop with live activity log and task/finding
  metrics, and Findings, Health, Cases and Maintenance pages.
- Add the autonomous campaign engine and `campaign` / `campaign-status` CLI
  commands with fail-closed explicit dispatch opt-in (`--enable`/`--disable`
  and a consistent dispatch marker), discovery lanes and per-cycle caps with
  pinned source refs, LeadQueue qualification/ranking, case/task enqueue and
  orchestrator drain. Public report submission remains approval-gated and is
  never autonomous; safe defaults stay dispatch off, cron paused and active
  testing off.
- Add task progression and finding packet output. Load the workspace `.env`
  in the GUI and direct CLI (existing environment variables take precedence);
  systemd units continue to use `EnvironmentFile`. `setup` still creates only
  `.env.example`.

- Add offline project snapshots, tags, search, comparison history, reusable
  baselines and manual feedback export. Introduce a guided example and a
  two-step editor with pinned navigation. Skip unneeded desktop resources
  during native case CLI launches.

- Compare local text or flat JSON files on the desktop and in the terminal.
  Recheck saved cases in batches with structured output and strict exit
  codes. Flag unexpected fields, make examples optional and label the
  temporary session health check explicitly.

- Build standalone desktop betas for Windows x64 and ARM64, macOS Intel
  and Apple silicon, and Linux x64. Include the runtime and open directly
  to an offline case workspace with batch comparison, review notes,
  editable case files and text drafts. Keep health checks available
  from the toolbar. Browser access remains optional.

- Add an optional portable dashboard demo to the offline review ZIP. It
  checks the bundled wheel and runs in a temporary workspace without pip.

- Speed up standalone maintenance `status` by skipping unrelated command
  setup and deferring history and backup imports until needed.
- Keep status, board, diff and dry runs read-only. Preserve local configuration
  on installation and require manual reconciliation after uncertain card creation.
- Block incomplete reviews, missing findings and incomplete ACP sessions.
  Surface worker transition failures and honor shorter scope freshness limits.
- Upgrade the cost ledger to schema 4 on the first writable open. Back up
  existing databases first. Daily totals include usage without a case.
- Leave ambiguous holds blocked. Automatic recovery requires a known block
  reason and timestamp. The watcher no longer releases cards by creation time.
- Replace host-data diagnostics with synthetic, offline sandbox checks.
  Existing installations need a separate review before changing any live profile.

## 0.4.2 candidate

- Keep full CLI previews read-only, including disabled dispatch. Require
  agreement between the local dispatch marker and pipeline settings.
  Show both in Safeguards and include the marker in checkpoint review.
- Authenticate new current-workspace snapshots with a private identity and
  adjacent manifest. Older backups require separate origin review.
- Keep alert payloads out of delivery receipts and refuse webhook redirects.
  Create private store files and show workspace permission warnings.
- Reuse only successful dashboard integrity scans for up to 15 seconds,
  invalidating them on database, WAL or journal changes. Maintenance jobs
  still perform complete checks.

## 0.4.1 candidate

- Check staged changes and full Git history for credentials. Recheck reviewed
  privacy fixtures when their contents change.
- Exercise migration, recovery and dashboard access across the desktop
  Python matrix. Document the existing schema 3 upgrade.
- Show the selected run count and specific recovery suggestions. Improve
  keyboard navigation, touch targets and forced-color support.
- Add an accelerated week of restore drills with controlled backup ages and
  diagnostic retention. Production approval remains separate.

## 0.4.0 candidate

- Preview the exact disclosure manifest before accepting an owner decision.
  A background worker cannot select a finding or contact a report recipient.
- Enforce configured lifetimes at owner review and verification. Reject
  ambiguous pipeline files and duplicate settings.
- Quarantine current backups, require checkpoint reconciliation and
  invalidate running dashboards on local credential changes.
- Separate disposable signatures from publisher verification. Test on
  pull requests and pushes to main. See the release and assurance guides.

### Data and compatibility

- Personal reference archives and workspace notes were removed from the
  working tree. The source export includes only reviewed files. Existing
  installations and Git history are separate.
- The first writable database open upgrades recognized schemas 0 through 2 to
  version 3. Stop writers and create a verified backup before upgrading.
  [Recovery instructions](docs/MAINTENANCE.md) cover restoring the older file.
- An empty installation uses packaged JSON safety defaults. Local JSON and
  YAML settings still take precedence. Examples require explicit opt-in.

### Maintenance

- Added read-only status, optional local metrics, pruning previews and
  verified SQLite snapshots. Delivery attempts retain event and lease
  identifiers across interrupted work.
- Isolated approval rules and provider declarations from storage and optional
  clients. Added generated tests and import checks.
- Added local performance measurements, synthetic language experiments,
  artifact integrity checks and a Linux Python compatibility check.
- Fixed the legacy review script's Python 3.11 syntax compatibility.

### Local automation and verification

- Added a one-shot health and recovery check for schedulers and custom clients.
  It rehearses restoring a recent backup in temporary storage.
- Split configuration validation into focused checks. Status now parses each
  provider declaration once. Malformed jobs and oversized age limits fail validation.
- Added pull request checks for the selected Linux suite and portable maintenance
  smoke tests for Windows and macOS. No service or schedule is installed.

### Standalone administration

- Local diagnostics now read only the selected workspace and packaged
  defaults. Explicit workspace selection takes precedence over BOUNTY_WORKSPACE.
- Added bounded foreground schedules, private job history and an authenticated
  read-only loopback dashboard. The first new history write adds columns.
  Keep older writers separate. Core database schema version 2 is unchanged.
- Added a pre-install dependency review, independent signature and artifact
  verification, import boundaries and complexity limits for maintenance.
- Added reproducible local research tools for configuration reloads,
  simulated scheduling and large-database recovery.

### CyberSnipe dashboard

- Renamed the project to CyberSnipe. The existing package names, command names,
  configuration paths and automation interfaces stay compatible.
- Added expandable maintenance runs with outcome explanations, recorded resource
  use and a summary of the selected runs.

- Added an independently installable maintenance wheel, isolated package
  namespace and CLI. The application still exports its original CLI.
- Separated read-only schema recognition from migration code. Added
  plan previews, opt-in persistent plans, interrupted-run handling,
  missed-interval reporting and disk preflight checks.
- Added UTC date filters, dark mode, storage summaries and a redacted
  JSON download to the authenticated dashboard. An index is added to
  the diagnostic history on its next write.
- Distinguished recovery timeouts and bounded copy progress. Added
  larger local recovery and history benchmarks.
