# Maintenance without Hermes

Use `bounty-maintenance` directly from a terminal, a local timer, Hermes or
your own program. A single call inspects one workspace. No agent, model,
external service, plugin registration or persistent worker is required.
Maintenance cannot dispatch work, contact a target or submit anything.

For a separate installation with no agent modules, use [CyberSnipe standalone](STANDALONE.md).
The two command names use the same maintenance code. The full desktop beta also
includes these maintenance commands alongside the full application; maintenance
itself still never starts agents, contacts targets or submits reports.

## Start with standard Python

On Linux or WSL, run from the project root with Python 3.11–3.14 and SQLite.
The following example uses a fresh temporary workspace and packaged defaults.

```sh
export BOUNTY_WORKSPACE="$(mktemp -d)"
PYTHONPATH=src python3 -S -m bounty_hunter.maintenance status --json
PYTHONPATH=src python3 -S -m bounty_hunter.maintenance schedule --runs 1 --json
PYTHONPATH=src python3 -S -m bounty_hunter.maintenance history --limit 10 --json
```

An installed package provides the shorter executable name used below.
For a source checkout, substitute `PYTHONPATH=src python3 -m bounty_hunter.maintenance`.
The dependency-free YAML reader supports only a subset of YAML. Prefer JSON
for standalone use. See [installation and release checks](RELEASE.md).

An explicit `--workspace` takes precedence over `BOUNTY_WORKSPACE`. Use an
existing directory with a canonical path. No Hermes directory, current
directory or checkout configuration is selected implicitly. Only local
pipeline, routing and platform settings participate in maintenance. The
general application loader still supports its own integration settings.

## Choose a runner

| Need | Suggested integration | Responsibility |
|---|---|---|
| Occasional inspection | Shell or local Python process | Read one JSON result and its exit code |
| A finite series of local checks | Built-in `schedule` | Record samples and prevent overlap between native schedules |
| Recurring checks after reboots | OS timer or existing Hermes job | Start the one-shot command and handle failures |
| Custom administrative application | A fixed argument list invoking the executable | Validate JSON and control access to health data |
| Pull request checks | GitHub Actions on disposable runners | Exercise synthetic fixtures only |

Use [saved plans and tick](STANDALONE.md#save-a-schedule) for persistent
configuration, missed interval reports and restart handling. Use an external
timer to invoke tick. A custom daemon would
also need restart policies, access control and upgrades. The native runner
stays in the foreground and installs no timer or startup entry.

## Scheduled jobs

Native schedules and diagnostic history need POSIX permissions. Use a local
filesystem that supports directory locks. Use one-shot status and checkup
commands for Windows. Set `WORKSPACE` to the trusted directory for the
examples below.

```sh
bounty-maintenance schedule --workspace "$WORKSPACE" --runs 12 --interval 300 --json
bounty-maintenance history --workspace "$WORKSPACE" --limit 12 --json
```

A schedule starts immediately and waits the specified number of seconds
**after** each job before the next one. The default is one status check.
The accepted range is 1–1,440 runs and 60–86,400 seconds. There is no
catch-up queue. Overlapping native schedules for the same workspace fail
with `maintenance_busy`. The lock does not coordinate independent commands
or other applications. Stop with Ctrl+C. No arbitrary command, plugin,
model or configuration-supplied script can be scheduled.

Use `--json` for one flushed JSON object per completed run. Inspect
`operation`, `sequence`, `healthy` and any `error`. The exit code is nonzero
if any run failed. History is recorded for each job, including failed
health or recovery checks. Invalid options or an unavailable history store
can prevent a job from being recorded. A snapshot and its history row are
separate writes. Check the destination before retrying a failed run.

For periodic backups choose an existing owner-only directory outside the
workspace with adequate free space. A backup job needs a healthy current
database and writes a new UTC timestamped file. Each copy is verified
before publication. A backup failure stops subsequent runs.

```sh
bounty-maintenance schedule --workspace "$WORKSPACE" --job backup \
  --backup-dir "$BACKUP_DIR" --runs 2 --interval 3600 --json
bounty-maintenance schedule --workspace "$WORKSPACE" --job checkup \
  --backup "$BACKUP" --max-age-hours 24 --json
```

A backup schedule is limited to 24 runs, at least an hour apart for
multiple runs. Select the precise backup path for a recovery drill.
Scheduled jobs never remove snapshots. The optional `--retain-days N`
applies deletion of old **diagnostic samples only** after each run.
Review `prune --days N` first. Omitting retention preserves the samples.

## Read-only dashboard

```sh
bounty-maintenance dashboard --workspace "$WORKSPACE"
```

Enter a unique password of 20–256 visible ASCII characters without spaces
at the hidden prompt. Open the printed loopback address on the same
computer and use the username `maintenance`. A non-interactive process
can receive `BOUNTY_DASHBOARD_PASSWORD` from a protected environment.
Do not put it in a command argument or a URL. A free port is selected
by default. Use `--port` for a fixed local port. Ctrl+C stops the server.

The server binds only to 127.0.0.1, uses HTTP Basic authentication and
serves a fixed page, stylesheet, font and landscape illustration. It has no write endpoints. HTTP
traffic is unencrypted. Never expose it through a public proxy or port
forward. Use a trusted single-user computer. Closing the browser tab
does not stop the process or clear cached browser credentials.

The dashboard starts in dark mode. Use the sun or moon to switch themes.
Use the sidebar or mobile navigation to jump to a section. Under **Maintenance runs**, expand any row to see a plain-language
outcome, its UTC timestamp and recorded CPU, peak memory and database size.
The result covers the entire run. A restore can succeed even when another
workspace check fails. **Failed** narrows the list to failed runs.
The pass count, median duration, charts and JSON export still cover the
whole bounded selection, including successful runs. Open **Date range** to change
the selection and press Escape to dismiss it. Use a modern browser with
HTML popover support. Motion follows the system reduced-motion setting.

Refresh to read current health. The banner describes the current workspace.
A failed recovery drill appears separately. Without filters the four charts show the last 48
recorded jobs, oldest first. Use From and Through for an inclusive UTC date
range. A filtered view shows at most the latest 500 matching records.
Dark mode and filters live in the page URL and do not modify the workspace.
The dashboard includes free space, diagnostic database size, provider counts
and saved plan status. Export JSON downloads the same selection with aggregate
health, storage and schedule metadata. It omits backup paths, billing, approval
counts, pending notification counts and raw settings. Keep exported operational
metrics private. Each has its own vertical range. Health
reads measure diagnostic CPU time and process peak RSS where available.
The job duration includes a scheduled backup or restore when requested.
History is newest first. Missing metrics are shown as a dash. The page
includes configuration counts, backup history, diagnostic cleanup totals
and installed versions. For a manual comparison, pass a trusted release
number with `--available-version X.Y.Z`. There are no online update checks.
Never rely on the comparison to establish the authenticity of a release.

## Health and restore checks

Set `WORKSPACE` to a trusted existing workspace. Set `BACKUP` to the specific
private snapshot intended for it. See [verified backups](MAINTENANCE.md#backups-and-migration)
for the separate creation step. Use a new filename for every backup.

```sh
bounty-maintenance status --workspace "$WORKSPACE" --json
bounty-maintenance checkup --workspace "$WORKSPACE" \
  --backup "$BACKUP" --max-age-hours 24 --json
```

The example uses a 24-hour limit. Choose a positive whole number based on
your recovery objective and backup schedule. For a source checkout, replace
the command name with `PYTHONPATH=src .venv/bin/python -m bounty_hunter.maintenance`
from the repository root on Linux.

`status` permits an empty workspace. `checkup` requires a current database
and a recent, independent snapshot. It reads current health, restores the
snapshot to private temporary storage, checks integrity and foreign keys,
reopens the restored file and reads aggregate data. The scratch copy is
removed on normal exit. It never replaces the live database, changes schema,
creates a permanent backup or deletes old backups. SQLite can maintain
sidecars for the live database. Reserve enough private scratch space for
a full copy. Keep temporary storage and backups on trusted filesystems.

### Handling results

Use separate fixed arguments, an explicit absolute executable path and a
bounded timeout appropriate for the largest database. Avoid concurrent
drills on the same workspace. Use the exit code and parse stdout as JSON.
Treat a timeout, failed process, invalid JSON or unknown schema as a failure.
Do not log the command line or forward raw stderr to external services.

For a successful drill require exit code 0, `schema_version == 1`,
`operation == "checkup"`, `healthy == true` and `recovery.state == "verified"`.
Exit code 1 indicates a failed check or unavailable input. Incorrect CLI
usage exits with code 2 and can produce non-JSON output. The initial health
read is timed by `elapsed_ms`. The combined check uses `total_elapsed_ms`.

| Recovery state | Local follow-up |
|---|---|
| `verified` | Check overall health too. A configuration failure still fails the job. |
| `workspace_mismatch` | Select the snapshot and manifest for this workspace. |
| `unverified_origin` | Check the private identity and manifest. Review legacy backups separately. |
| `source_not_current` | Inspect the workspace and migration status. |
| `same_as_live` | Select a separate backup. |
| `stale`, `future_timestamp` | Check backup creation time and clock accuracy. |
| `changed_during_check` | Wait for a completed, stable snapshot. |
| `upgrade_required` | Preserve the original and review the migration procedure. |
| `timed_out` | Inspect storage latency and locks. No partial copy is published. |
| `invalid_or_unavailable` | Check permissions, free space, age limit, standalone format and integrity. |

The drill checks both filesystem modification time and authenticated creation
time. Both must be within the requested age limit and neither can be in the
future. Copying or touching an old snapshot cannot refresh its eligibility.
Protect the [workspace identity](MAINTENANCE.md#backup-identity-and-storage)
separately. A valid manifest cannot prove completeness or protect against a
compromised signing account. Never automatically switch to a restored
database after an alert.

Use a standalone rollback-journal snapshot created by the backup command.
The drill rejects symbolic links, multiple hard links, SQLite sidecars, WAL
headers and group or other access on POSIX. On Windows the operator must
restrict access with filesystem ACLs. POSIX permission bits cannot validate
those ACLs. The history and pruning commands have separate platform assumptions.

## Automation tests

```sh
python -I -S tests/test_portable_maintenance.py
```

This command needs only Python 3.11+ with SQLite. Its fixtures exercise
an empty workspace, an invalid configuration and a temporary restore,
including paths containing spaces and a number sign. The broader Linux
[release checks](RELEASE.md) also exercise corrupted, stale, linked,
changing and older backups. No operational workspace is needed.
