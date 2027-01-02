# Guided live hunting: preflight, opt-in, and revocation

Live hunting remains **off by default**. Safe defaults are unchanged:

```yaml
pipeline:
  dispatch_enabled: false          # no live dispatch
  cron_paused: true                # scheduled jobs stay paused
  allow_active_testing_default: false
```

`state/scout_dispatch.enabled` stays absent unless dispatch is explicitly
enabled, and must remain consistent with `dispatch_enabled`. Preflight is
read-only and makes **zero network calls**. Enabling requires an explicit
operator acknowledgement per invocation; nothing is enabled by setting a flag
or running preflight.

> Real-target testing requires your own written authorization/owner approval
> for every target, plus fresh verified scope and (when active testing is
> requested) a valid owner-approved active-testing grant. The owner may grant
> active testing through the expiring per-program path or a persistent blanket
> approval at `state/active-testing/BLANKET_APPROVAL.json`: one blanket approval
> covers future live targets selected by the pipeline without re-approval or
> expiry, and remains immediately revocable. Public report submission is never
> covered by that blanket and still requires independent review plus explicit
> per-report owner approval. A green preflight is necessary, not permission by
> itself. When active testing has no grant yet, the desktop **Go live** page or
> `go-live --create-persistent-approval` offers an explicit one-click owner
> step that creates `BLANKET_APPROVAL.json` after your acknowledgement; it never
> overrides an existing grant or invalid/revoked blanket file.

## Desktop Go-live readiness

The desktop app includes a **Go live** page (sidebar shield icon; also
**Commands → Open Go live**). It explains *authorized target / scope* in plain
language and shows the exact blockers, warnings, next steps and inspected
paths from the read-only, zero-network readiness guide. Opening the page never
writes files or contacts a target.

**What authorized target / scope means.** A scope is the program's written
permission and its exact asset list: one verified program, fresh (24 hours or
less), active, cash-paying with policy evidence, and explicit in-scope hosts
and paths. An *active-testing grant* (under `state/active-testing/`) is the
owner's explicit approval for active HTTP/browser testing against those exact
assets. Two grant paths exist:

- **Persistent blanket approval (recommended):** the owner creates
  `state/active-testing/BLANKET_APPROVAL.json` with `owner_approved: true`,
  `persistent: true`, `approved_at` (or `granted_at`),
  `max_requests_per_second` in `(0, 1]`, `default_methods` (no `CONNECT`), and
  optional `allowed_programs`. It has **no `expires_at` and no 72-hour cap**:
  one approval covers future live targets selected by the pipeline without
  re-approval or expiry. Derived per-program grants carry `persistent: true`,
  `approval_source`/`blanket_approval` = `BLANKET_APPROVAL.json`, and are
  revalidated against the live blanket file on every load and request. Revoke
  immediately by deleting `BLANKET_APPROVAL.json` or setting
  `owner_approved: false`, `revoked: true`, or `revoked_at`.

  **One-click setup:** when active testing has a valid scope, loopback proxy and
  no blocker other than the missing grant, the desktop **Go live** page creates
  this file as part of its explicit acknowledged Enable action (or use
  `bounty-hunter go-live --create-persistent-approval`). It writes the narrow
  defaults `max_requests_per_second: 0.2` and
  `default_methods: ["GET", "HEAD"]`, no `allowed_programs` restriction and no
  expiry, with mode `0600`, exclusive atomic creation, and an audit record. If
  any other blocker exists, or an existing blanket file or per-program grant
  file is present, setup fails closed instead of overwriting or replacing it.
  The read-only guide (`live-guide`, opening Go live) never writes anything.
- **Legacy expiring grants:** `state/active-testing/AUTHORIZATION.json` plus
  per-program `<platform>__<handle>.json` files bounded to 72 hours or less.
  This path remains backward-compatible only when no `BLANKET_APPROVAL.json`
  exists; if a blanket file exists but is invalid or revoked, every grant
  check fails closed instead of falling back.

Requests still go through the loopback scope proxy and per-request fail-closed
checks. Missing, stale, expired, ambiguous or non-paying scope, a missing,
mismatched or revoked grant, or a missing proxy remains blocked. The provider's
bug bounty policy, a lab fixture, or a green checklist is not permission by
itself. The persistent blanket never approves public report submission.

The **Live hunting opt-in** area starts with two convenience selections checked
(active online testing and continuous scheduling); they are *not* enabled
until you also check the separate written-authorization/owner-approval
acknowledgement. The acknowledgement resets when you leave the page or after
enabling/disabling. **Enable live hunting** stays disabled until the
acknowledgement is checked and either the readiness guide is ready for the
selected options or one-click setup is available for active testing (all
non-grant blockers resolved and no grant exists yet). Enabling delegates to
`enable_live_hunting` (backup, audit record, dispatch marker,
`dispatch_enabled`, `allow_active_testing_default` and optional `cron_paused`
unpause). With the active-testing opt-in selected, it can create
`BLANKET_APPROVAL.json` in that same explicit owner action and rolls the new
file back if enabling subsequently fails. It never edits scopes, legacy grant
files, or proxies, never modifies an existing blanket file, never unpauses
autonomy schedules (`autonomy.enabled` / `schedules_paused` stay unchanged),
and never submits a report. **Disable live hunting** restores safe defaults
(`live-off`). Once a valid scope, owner-approved active grant and proxy exist,
active online requests run without per-request approval; the existing scope,
grant, proxy and header gates still fail closed.

## Module API

`bounty_hunter.autonomy.live_ops` provides:

```python
LivePreflightReport(
    ready: bool,
    checks: list[dict],
    blockers: list[str],
    warnings: list[str],
    checked_at: str,
    next_steps: list[dict] = [],   # .guidance is an alias
)  # .to_dict() -> JSON-safe dict (includes next_steps/guidance); .format_text() -> str

live_preflight(
    workspace, *, now=None, scope_path=None, grant_path=None
) -> LivePreflightReport

readiness_guide(
    workspace, *,
    now=None,
    scope_path=None,
    grant_path=None,
    active_testing=False,
) -> dict  # read-only, zero-network JSON-safe workflow status

format_readiness_guide(
    workspace, *,
    now=None,
    scope_path=None,
    grant_path=None,
    active_testing=False,
) -> str

enable_live_hunting(
    workspace, *,
    acknowledge_authorized_scope=False,
    enable_dispatch=True,
    allow_active_testing=False,
    now=None,
    scope_path=None,
    grant_path=None,
    unpause_cron=False,
    create_persistent_approval=False,
    persistent_max_requests_per_second=0.2,
    persistent_default_methods=None,
    persistent_allowed_programs=None,
) -> dict
# Default create_persistent_approval=False stays non-creating; existing tests and
# read-only workflows never write grants. When explicitly True with active
# testing and a missing grant, creates BLANKET_APPROVAL.json with the safe
# defaults above (without overwriting existing files) as part of the explicit
# acknowledged enable, and rolls it back if enablement fails.

create_persistent_blanket_approval(
    workspace, *,
    acknowledge_authorized_scope=False,
    now=None,
    max_requests_per_second=0.2,
    default_methods=None,       # defaults to ["GET", "HEAD"]
    allowed_programs=None,      # None covers future live targets
    notes="Owner-approved persistent live hunting via Go-live setup.",
    append_audit=True,
) -> dict
# Explicit owner write action; requires acknowledgement, mode 0600, exclusive
# atomic create, validation via active_grant.load_blanket_approval, and audit.

disable_live_hunting(workspace, *, now=None) -> dict

live_status(workspace) -> dict

format_preflight(report) -> str
```

The CLI exposes `bounty-hunter go-live`, `live-status`, `live-off`, and
`live-preflight` as thin wrappers over these functions (`--json` returns the
dict forms; `go-live` maps to `enable_live_hunting` with
`--acknowledge-authorized-scope`, `--active-testing`, `--unpause-cron`, and
`--create-persistent-approval`).

## Preflight checks

`live_preflight` inspects only local state and filesystem metadata:

- **Workspace/state**: real workspace and `state/` directories; symlinks or
  non-directories fail closed.
- **Config**: existing `config/pipeline.yaml` (or `.json`) loads cleanly,
  pipeline flags are boolean, and freshness limits satisfy the 24h ceiling.
- **Marker consistency**: `state/scout_dispatch.enabled` agrees with
  `dispatch_enabled`; unknown, symlinked, or mismatched marker state blocks.
- **Scope**: one unambiguous fresh scope (verified within 24h, not past
  `ends_at`) under `cases/<case>/researcher-scope.json` or `scope.json`, or
  supplied via `scope_path`. Source-only scopes are accepted for source-only
  dispatch; active-testing scopes must be `status: active`, cash-payable,
  policy-evidenced, and carry exact `eligible_http_assets`.
- **Active-testing grant**: required when active testing is requested (config
  flag or `allow_active_testing: true` in scope). Validated read-only via
  `security.active_grant` rules against the live blanket file: a valid
  persistent `BLANKET_APPROVAL.json` allows owner-approved persistent grants
  with no expiry; otherwise the legacy expiring path requires `<=72h`
  lifetime. In both cases matching `program_key`/platform, hosts, exact assets,
  methods and rate limits must be covered by a fresh active scope. Preflight
  never creates, edits, or approves a grant.
- **Loopback scope proxy**: configured proxy/egress settings are loopback
  scope-proxy only; the per-case `proxy.sock` exists on disk inside an exclusive
  private directory. Preflight never connects to or health-checks the socket.
- **Warnings**: Bubblewrap availability, operator inbox, and redacted
  livestream settings are reported as warnings where applicable; they do not
  silently enable anything. Remediation text is guidance only and is never
  auto-executed.
- **Authorization acknowledgement**: always reported as a reminder; the
  actual gate is the `acknowledge_authorized_scope=True` argument to
  `enable_live_hunting`.

Reports and audit data never include tokens, auth headers, `.env` values, or
other secrets.

## Readiness guide and remediations

`readiness_guide` and `format_readiness_guide` provide a repeatable, guided
workflow for reaching readiness without enabling anything. Like preflight they
are **read-only and make zero network calls**: they never write files, create
scopes or grants, approve authorization, enable dispatch, connect to the proxy
socket, or contact targets. Each failed or warning check has a bounded,
sanitized, actionable `remediation` string (for example exact
`bounty-hunter live-preflight --workspace ...`, `bounty-hunter doctor ...`,
`bounty-hunter setup ...`, `bounty-hunter live-off ...`, and `chmod 700 ...`
commands plus the expected scope/grant file paths). Preflight reports also
carry ordered JSON-safe `next_steps` (aliased as `guidance`): blockers first,
then warnings, followed by the explicit acknowledgement reminder.
`format_preflight` prints this as a concise "Next steps" section.

The readiness guide returns a JSON-safe dict with:

- `ready`, `status`, and the `preflight` report plus `preflight_summary`;
- `steps` (ordered remediation strings) and structured `next_steps`, ending
  with the explicit enable/acknowledgement reminder;
- `paths` and `paths_checked`: workspace config/state/marker/audit, scope
  candidates, active-testing grant path, persistent blanket approval path
  (`state/active-testing/BLANKET_APPROVAL.json`) and expected proxy socket path;
- `active_testing`, `active_testing_requested`,
  `active_testing_requires_grant` (`grant_required`), reflecting whether active
  testing (explicitly or via the scope/config) requires a valid
  owner-approved grant;
- `owner_approval_reminder` and `acknowledgement_required: true`;
- `persistent_approval_present`, `persistent_approval_valid`,
  `can_create_persistent_approval`, and `one_click_setup_available`, so the
  desktop page can offer one-click setup only when the missing grant is the
  sole blocker and no existing grant/blanket file would be overwritten.

Passing `active_testing=True` evaluates preflight as if active testing were
requested, so source-only scopes or missing/invalid/expired grants surface as
actionable blockers. Explicit `scope_path`/`grant_path` values are carried into
the remediation commands and inspected paths. Remediation text never asks the
operator to fabricate, bypass, or disable a gate, and never includes secrets.
Real-target testing still requires your own written authorization and explicit
owner approval for every target; a ready guide is necessary, not permission by
itself. Enabling remains an explicit `go-live` call with
`--acknowledge-authorized-scope`; `--active-testing` requires either an existing
valid owner-approved grant/blanket file or explicit
`--create-persistent-approval` on a workspace whose only blocker is the missing
grant.

## Enable / status / disable

```sh
# Inspect state and preflight without changing anything
bounty-hunter live-status --workspace "$WS" --json

# Read-only readiness workflow with actionable next steps (no changes)
bounty-hunter live-guide --workspace "$WS"
bounty-hunter live-guide --workspace "$WS" --active-testing --json

# Enable live dispatch only (source-only unless scope/grant allow otherwise)
bounty-hunter go-live --workspace "$WS" --acknowledge-authorized-scope

# Request active testing too (requires active scope + matching valid grant)
bounty-hunter go-live --workspace "$WS" --acknowledge-authorized-scope --active-testing

# One-click active setup: after confirming authorization, create persistent
# BLANKET_APPROVAL.json with safe defaults if no grant exists, then enable
bounty-hunter go-live --workspace "$WS" --acknowledge-authorized-scope \
  --active-testing --unpause-cron --create-persistent-approval

# Optional: explicitly unpause scheduled jobs too (still off unless asked)
bounty-hunter go-live --workspace "$WS" --acknowledge-authorized-scope --unpause-cron

# Revoke: restore safe defaults, remove marker, keep cron paused
bounty-hunter live-off --workspace "$WS"
```


`enable_live_hunting` fails closed (`ok: false`) when:

- `acknowledge_authorized_scope` is not `True`;
- preflight has any blocker;
- active testing is requested but prerequisites (active scope, grant, proxy)
  are not ready;
- the workspace/config/state/marker path is a symlink or otherwise unsafe.

On success it atomically updates the existing config (line-preserving for YAML
where possible, preserving comments/structure), writes a `0600` backup under
`state/autonomy/backups/`, sets/removes the `0600` marker consistently, and
appends an audit record to `state/autonomy/live_enable.json` (`0600`, atomic,
symlink-rejecting). `cron_paused` stays `true` unless `unpause_cron=True` and
dispatch is enabled; the success payload reports `unpause_cron_requested` so
callers can tell whether scheduling was actually unpaused. Any verification
failure rolls the config, marker, and any newly created persistent approval
back. Scopes, legacy per-program grants, and proxies are never created or
changed; only the explicit opt-in one-click path may create
`BLANKET_APPROVAL.json`, and it never overwrites an existing file.

`live_status` returns a compact, JSON-safe summary of config flags/dispatch
gate, marker, preflight readiness/blocker count, a `guidance` summary with the
owner-approval reminder and ordered next steps, and the last audited action
time. It is read-only and performs no network I/O.

## Revocation

`disable_live_hunting` (`live-off`) atomically sets:

```yaml
pipeline:
  dispatch_enabled: false
  allow_active_testing_default: false
  cron_paused: true
```

It removes `state/scout_dispatch.enabled` safely, appends a `disable` audit
record, and is idempotent (`changed: false` when already safe). For immediate
containment, also stop any running per-case scope proxy and revoke active
testing: delete `state/active-testing/BLANKET_APPROVAL.json` (or set
`owner_approved: false`, `revoked: true`, or `revoked_at`) and remove or replace
any per-program grant file and active scope if needed. Persistent grants are
revalidated against the live blanket file on every load/request, so revocation
takes effect without waiting for a grant file to expire. The audit log remains
as a record of opt-in/opt-out.

## What live hunting never does

- Never submits a report autonomously. Public submission still requires
  independent review plus explicit per-report owner approval; a persistent
  blanket approval for live hunting is never a submission approval.
- Never silently creates, edits, or approves an active-testing grant or
  authorization. The only write is the explicit, acknowledged owner one-click
  action that creates `BLANKET_APPROVAL.json` with safe defaults when no grant
  or blanket file exists; read-only preflight/go-live viewing never writes.
- Never bypasses `scope_guard`, the scope proxy, exact asset allowlists, rate
  limits, or the dispatch gate.
- Never performs network I/O during preflight, readiness-guide, or
  audit/status calls, and never auto-executes remediation commands.
- Never weakens fail-closed behavior on missing, stale, ambiguous, paused, or
  non-paying scope.
- Never treats a ready preflight or readiness guide as authorization: explicit
  written authorization/owner approval and `--acknowledge-authorized-scope`
  remain mandatory.
