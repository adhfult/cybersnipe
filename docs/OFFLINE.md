# Offline development and release checks

Use Python 3.11 or newer and uv 0.13.9 on Linux. The first sync downloads the locked
development tools. No provider credentials or Hermes services are needed.

```sh
uv sync --locked --extra dev --no-install-project
bash tools/check_offline.sh
PYTHONPATH=src .venv/bin/python tools/bench_offline.py
```

The checks exercise synthetic approval, scope, handoff and review fixtures,
notification recovery, release privacy and a loopback-only webhook. They also
build a wheel with the locked build tools, install it without dependencies in
a clean temporary environment and check the safety resources using the
standard-library fallback. They do not run the complete integration suite.

To save a local software bill of materials, build digests and compatibility
results, follow [reviewing a local build](RELEASE.md). The offline checks
require uv's experimental CycloneDX 1.5 export format.

## Configuration and data

The wheel includes the base role contracts and a restrictive pipeline fallback.
Built-in defaults use JSON. Explicit workspace files may still use YAML or JSON.
An empty installation has no provider or target presets. Workspace settings take
precedence. Repository examples require an explicit opt-in. See
[maintenance and recovery](MAINTENANCE.md) for the configuration contract.
For the optional Hermes integration, choose providers locally. The cleaned
templates do not change an existing installation. Review installed profiles
separately if removing historical material from another machine.

Keep local configuration, audit files and databases in a private workspace
outside the checkout. Before upgrading, stop writers and back up the database
with the verified snapshot command. The first writable open upgrades recognized core databases at versions 0,
1, 2 or 3 to schema 4 in one transaction. Schema 4 normalizes cost timestamps
to UTC and records usage without a case in the daily totals. Named cases
still require a valid reference. Back up custom schemas separately and
review custom ledger dependencies before upgrading. Schema 3 retires outstanding
legacy approvals that lack a reviewed material digest. A status check alone
does not migrate data. Newer or incomplete schemas are refused. To revert, restore
the backup with the old software. Avoid mixed versions writing concurrently.

JSONL logs and optional webhooks carry receipt metadata only, plus a bounded
`kind` and numeric `summary` for allowlisted campaign lifecycle events
(`campaign_completed`, `campaign_failed`, `campaign_stopped` and
`campaign_blocked`). Other event kinds, fingerprints and full payloads remain
in the private database. Existing receivers that expect those fields must
handle the smaller format. Redirects fail and leave delivery pending. Each JSONL record is a delivery attempt. Group by event_id to count distinct
events. The attempt number counts claims since migration, including claims
interrupted before logging. The execution_id identifies a lease. Only a
matching lease can acknowledge an event. A failed webhook can result in a
new attempt for the same event. Use event_id for downstream deduplication.
An attempt record alone never proves delivery.

## Release boundary

`bash export_bundle.sh` writes `dist/bounty-pipeline.tar.gz`. This is a
reviewed Python source distribution with offline checks. Machine-specific
integrations, operator profiles, live configuration, credentials, jobs,
local databases and historical notes are outside the bundle. Use the
checkout for optional legacy components. No existing staging tree is deleted.

The explicit allowlist is `release.sha256`. Review the diff of each changed
release file, calculate its digest with `sha256sum path/to/file`, and replace
only the corresponding line. Add a new path only after reviewing it for
private data. Do not generate the list from a live workspace. Treat changes
to the manifest as changes to the trust boundary. Hashes detect byte changes
relative to the reviewed list. The exporter also rejects private
paths, unrecognized binary files and common credential formats. The sole binary exception
is the pinned Geist Latin variable font from `@fontsource-variable/geist` 6.0.1.
Its [SIL Open Font License](../src/bounty_hunter/Geist-OFL.md) ships in both packages.
Manual review is still
necessary for private text added to both source and manifest. Git history is outside the export.

## Performance

The [current measurements and reproduction steps](PERFORMANCE.md) cover startup,
configuration, local audit logging, file handles, memory and the native language
experiments. The benchmark uses temporary databases and no external recipients.
The 100-event flush uses two SELECTs on modern SQLite, down from 102 in the
original trace. SQLite before 3.35 uses a separate SELECT for each attempt
number. The 201 transactions preserve recovery and separate claim and
completion commits.
