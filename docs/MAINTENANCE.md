# Local maintenance and recovery

Use the `bounty-maintenance` entry point from an installed wheel. From a source
checkout with the locked development environment, substitute
`PYTHONPATH=src .venv/bin/python -m bounty_hunter.maintenance`. Status and recovery use local files only. The optional dashboard
serves aggregate data to an authenticated browser on loopback. No maintenance
command starts agents or contacts providers.
Use a private directory owned by the operator.

For the one-shot `checkup` command, scheduler integration, backup
freshness and recovery states, see [local automation](AUTOMATION.md).

## Health and diagnostics

```sh
bounty-maintenance status --workspace "$WORKSPACE" --json
bounty-maintenance status --workspace "$WORKSPACE" --record
bounty-maintenance prune --workspace "$WORKSPACE" --days 30
```

Set `WORKSPACE` to an existing directory. The default status check uses a
read-only connection to `state/pipeline.db`. SQLite may maintain shared-memory
sidecars for WAL. It never runs migrations. A full integrity check can take
time on a large store. Exit code 0 indicates a current or absent database and
no configuration failures. Exit code 1 indicates an error or required upgrade.
An empty workspace is valid for offline work. It has no configured providers.

JSON schema 1 reports the operation, timestamp, elapsed time, CPU time,
Linux process peak RSS, configuration issue counts, declared provider counts,
database version and integrity, logical database size, notification counts,
approval counts, token totals and total cost. CPU and memory refer to this
diagnostic process. Ledger totals depend on the data already recorded.
No paths, event payloads, credentials or case identifiers appear in this
report. The optional human-readable format uses the same fields.

History is off by default for status. The `--record` option and native
schedules store timestamp, health, job, outcome, diagnostic CPU time, process
peak RSS where available, elapsed time, logical database bytes and pending
count in the private `state/diagnostics.sqlite3` file. Reading legacy history
does not upgrade it. The next write adds the new aggregate columns in one
transaction. Use one writer version at a time. Preserve a copy before that
first write if rolling back to a five-column history writer is necessary.
Diagnostic history is independent of the core database. The default prune preview reports samples
strictly older than 30 days. The operator can pass `--apply` after reviewing
the preview. Each committed deletion records a timestamp and removed count
in the same transaction. Prune never handles approvals, case files, logs,
snapshots or the core database. It performs logical deletion and does not
promise physical erasure. Keep backups private and outside the repository.

## Backups and migration

```sh
bounty-maintenance backup "$WORKSPACE/state/pipeline.db" "$BACKUP_DIR/before.db"
```

Choose an existing private backup directory and an unused filename. Snapshot
creation uses SQLite's backup API, checks integrity and foreign keys, then
publishes a standalone file without overwriting existing paths. POSIX mode
is 0600. On Windows protect the directory and its contents with private ACLs.
The destination filesystem must support hard links.
Between SQLite copy batches, a guard checks for 60 seconds without progress
or 300 seconds total copy time. Integrity checks and the rest of a recovery
drill can extend total elapsed time beyond those limits. The snapshot contains
sensitive application data. It is outside diagnostic retention.

For an upgrade, stop writers, take the snapshot and verify its success before
opening the store with the new code. Schema 1 adds notification attempt counts.
Schema 2 adds revocation and expiry timestamps and protects terminal approval
decisions. Schema 3 adds an immutable material digest and retires outstanding
legacy approvals. The upgrade acquires a write lock, checks the schema again and
commits the ordered changes together. Unsupported or incomplete stores are
refused. Do not run different writer versions against one file.

To restore, stop writers and use the same backup command with the verified
snapshot as source and a **new, empty workspace's** `state/pipeline.db` as
destination. Create that private state directory first. Validate the result
with status. Current backups retire pending approvals in the private copy
and mark it as requiring recovery. Follow [the recovery procedure](ASSURANCE.md#restore-quarantine)
before opening a restored workspace. An older snapshot preserves its schema and needs its matching
release or a writable upgrade. Reconcile any actions since the snapshot
before resuming use. A restore cannot know which approvals were consumed
or revoked after the backup. Never reuse a restored authorization without
checking the current decision independently.

## Configuration and integration boundaries

Maintenance uses the selected workspace and packaged defaults. It ignores
checkout fallback files, integration configuration and Hermes variables.
The general application loader resolves workspace YAML, workspace JSON and checkout YAML
for integration sections. Pipeline settings use only the selected workspace
or packaged defaults unless examples are explicitly selected. Providing both
pipeline JSON and YAML is an error. No example
provider or job configuration is implicitly selected by this loader. Passing
`allow_example_fallback=True` explicitly enables example files for inspection.
Passing False disables packaged fallbacks as well. Keep real provider accounts
and credentials outside the release. Legacy standalone helpers may retain
provider assumptions. They are outside the supported offline release.

Optional provider metadata in the routing configuration has version 1.
Declarations are assertions for local diagnostics. They never select an
adapter, authorize a request or prove connectivity.

```yaml
providers:
  example:
    local: true
    capabilities:
      version: 1
      structured_output: false
      streaming: false
      cancellation: false
      usage_reporting: true
      context_limit: 4096
      data_residency: local
      authentication: none
```

Omitted flags remain unknown. Context limits must be positive integers.
Residency accepts local, remote or unknown. Authentication accepts environment,
managed, none or unknown. Unknown contract fields and inconsistent location
claims are errors. The tests use synthetic declarations and no provider SDK.

## Architecture

Run `python3 tools/inventory.py` to emit JSON for the current tree. It includes
module summaries, entry points, dependency edges, branch counts, size,
possible I/O, directly importing tests, test definition counts and detected
cycles. Static imports can include optional or function-local dependencies.
Dynamic imports, indirect tests and external calls through helpers can be
missed. Keep generated inventories local.

Domain models, approval policy, provider declarations and message types have
an enforced import allowlist. Compatibility imports are lazy. The core store
owns transaction boundaries. Versioned migrations own schema changes.
Recovery uses SQLite independently to avoid upgrades during inspection.
The approval policy enforces the 24-hour maximum even when a caller asks for
a longer interval. Once expiry beyond that maximum is observed and committed,
clock rollback cannot revive the decision. A shorter window also applies at consumption. Use `Store.revoke_approval` to revoke an unused decision.

## Test coverage

| Component | Automated offline checks |
|---|---|
| Imports | Boundary allowlist, import graph, isolated interpreter without site packages |
| Configuration | Explicit example opt-in, invalid limits, provider metadata, redacted parser failures |
| Approval policy | Generated times and bindings, exact boundaries, 256 four-step histories, competing consumers |
| Persistence | Upgrades from versions 0 and 1, failed DDL, process death, lock timeout, nested rollback |
| Maintenance | Private metrics, preview and apply, linked files, backup under WAL, recovery into a new file, backup freshness, interrupted replacement |
| Notifications | Retries, stale claims, interrupted delivery and loopback receipts |
| Release | Manifest, wheel contents, isolated installation, maintenance command |

These checks cover bounded histories and synthetic failure cases. They do
not constitute a formal proof, cross-platform certification, provider
integration testing or a full repository test run.
