# CyberSnipe safeguards and review checkpoints

Open **Safeguards** in the dashboard to inspect the configured dispatch,
scheduler and active testing defaults, dashboard credential source and
checkpoint status. Missing or malformed settings show as unknown. The
panel describes local declarations. It cannot observe external workers,
prove isolation, authorize a program or approve a report.

The examples below use the standalone command. The full installation uses
`bounty-maintenance` with the same arguments. Set `BOUNTY_WORKSPACE` to a
trusted, canonical, private local directory. Leave jobs paused. Stop writers
before taking checkpoints across the configuration files and the database.

## Preview and dispatch checks

In the full Python CLI, `tick --dry-run` and `run --dry-run` skip workspace
locks, migrations, dead-worker recovery, notification delivery and providers.
An empty workspace stays empty. A closed database is read as immutable.
If committed changes remain in the WAL, the preview reads a private
temporary copy of the database and WAL. Allow space on encrypted temporary
storage. A changing, incompatible or quarantined database fails the preview.
The queue shows eligibility at read time. No actions have been approved.

An absent marker means off. The CLI requires agreement between
`pipeline.dispatch_enabled` and the bounded regular file
`state/scout_dispatch.enabled`. Missing declarations, malformed or linked
markers and disagreements block the CLI and fail the health check.
In the desktop app, saving the dispatch gate writes `pipeline.dispatch_enabled`
and the marker consistently and verifies both, surfacing failures instead of
reporting success. With dispatch off, ordinary tick and run requests also use preview mode.
The checkpoint includes the marker state. A change requires review and
reconciliation requires verified disabled dispatch. Previously recorded
checkpoints with no marker remain comparable. The CLI gate is evaluated
at launch. Stop existing workers and independent legacy Hermes jobs separately.

## Review decisions and settings

On POSIX, a read-only preview returns a digest of the current snapshot and the
latest chain head. An uninitialized or changed chain returns exit code 1.
An unpinned comparison reports local consistency only and exits with code 1.

```sh
workspace-care audit --json
```

Review the actual settings and decisions through trusted local records.
A digest alone does not explain an edit. For the first checkpoint, use
`empty` only when you know this is a new workspace. Set `SNAPSHOT` to the
reviewed snapshot value. Keep the resulting head outside the workspace
in an independently protected record with the time, reviewer and reason.

```sh
workspace-care audit --record --expect empty --accept "$SNAPSHOT" --json
workspace-care audit --expect "$TRUSTED_HEAD" --json
workspace-care dashboard --audit-head "$TRUSTED_HEAD"
```

A later authorized change requires both the previous externally retained
head and the newly reviewed snapshot. Keep the returned replacement head.
Restart a pinned dashboard with the new head after accepting an update.

```sh
workspace-care audit --record --expect "$TRUSTED_HEAD" --accept "$NEW_SNAPSHOT" --json
```

A mismatch can indicate a stale pin, rollback or rewrite. Preserve the files
and investigate. Never replace a trusted head with a value copied from an
untrusted workspace. Damaged, linked, over-permissive or oversized logs are
rejected. Checkpoints are append-only through this CLI. The log is private
and limited to 8 MiB. Archive it with the matching external heads before
capacity is exhausted. No automatic deletion or reset is provided.

The three digest groups are local configuration (both JSON and YAML in the
five supported sections), decisions (approval fields, material digests, recipients and associated scope
and payment metadata), and the saved schedule (including backup destinations,
excluding routine due-time updates). Each local config file is limited to
8 MiB for this check. Rows store group digests, time, sequence, format and
the preceding digest. They exclude raw values. Treat digests as sensitive.
This is periodic comparison. It misses edits reverted between checkpoints,
does not cover private evidence files, and does not grant authorization.

## Dashboard credential lifecycle

The default hidden prompt needs no keyring. On Linux desktops with an
unlocked Secret Service session and the trusted system helper at
`/usr/bin/secret-tool`, the following commands manage a separate password
for this canonical workspace path. Omitting `--apply` previews the action.

```sh
workspace-care credential set --apply
workspace-care dashboard --keyring
```

Use a unique password with 20–256 visible ASCII characters and no spaces.
The set command can replace an existing entry. To rotate, stop every running
dashboard, close the authenticated browser session, then run these commands.

```sh
workspace-care credential rotate --apply
workspace-care dashboard --keyring
```

To retire the credential, stop the dashboard and run
`workspace-care credential forget --apply` before moving the workspace.
Setting, rotating or forgetting changes a workspace generation marker.
Every current-version dashboard rejects further requests after a generation
change. Use `workspace-care credential terminate --apply` to invalidate access
without modifying the keyring. Stop the listener separately and close the
browser. A response already in flight can finish. Legacy listeners still
require a manual shutdown. The
explicit keyring option fails closed when lookup fails. It never falls back
to an environment variable. This integration manages only the local dashboard.
Model provider credentials and external sessions require separate rotation
and revocation at the issuer. Never put passwords in command arguments.

## Owner review

Use the full application from a trusted operator account. Keep automated
tasks paused and keep workspace write access private. An owner label records
a local decision. It cannot authenticate someone sharing your OS account.
The full desktop beta packages the full application and the same approval
requirements; passing CLI arguments to its launcher runs the `bounty-hunter`
CLI, while no arguments or `--gui` opens the local dashboard. Public submission
remains manual and approval-gated.

1. Inspect the final report, reproduction notes, evidence, independent review,
   any configured second opinions and intended recipient. Check the program rules separately.
2. Run `bounty-hunter approve --workspace "$BOUNTY_WORKSPACE" --case-id "$CASE" --finding-id "$FINDING"`.
   The preview lists the recipient, filenames, hashes and effective time limits.
   Treat the preview as confidential. Include every attachment under the
   finding directory. Links are refused. Only the two generated receipts
   are excluded there. Never attach a receipt or an unlisted file.
3. After reviewing that exact manifest, repeat the same command with
   `--accept "$MATERIAL_HASH"`. A changed digest requires a new preview.
   Existing cases and programs must already match. SQLite records the decision.
   The private JSON receipt is required for comparison and cannot independently
   grant permission. A failed export retires the decision.
4. Use `bounty-hunter verify --kind submit --case-dir "$CASE_DIR" --finding-dir "$FINDING_DIR"`
   for a local check. Public disclosure remains manual. Compare the final
   destination and bytes again before any manual transfer. A local check
   cannot observe a subsequent upload. Inconsistent or stale records require
   new review. Never edit a receipt to clear an error.

Policy accepts positive fractional hours up to 24. The preview includes all
three effective limits. A changed policy invalidates the previous digest.
Multiple files are read separately. Stop concurrent edits during review.

## Restore quarantine

Use an encrypted volume and stop all writers. Verify the backup against a
separately retained digest. Restore into a **new** private workspace using
the maintenance backup command. Keep the original intact. Schema 3 copies
retire unused approvals and block operational database opens. A successful
drill verifies structural readability, origin and freshness relative to the
workspace identity. It cannot establish that every write survived. A raw copy
or restoration command alone does not authenticate the source. Keep the
independent digest and trusted head available for disaster recovery.

Reconcile decisions, queued notifications and policy changes against your
external records. Keep dispatch and active testing disabled and scheduling
paused. Restore the trusted checkpoint chain and check its external head.
If it differs, investigate before proceeding. After reviewing the changes,
record the accepted state using the previous external head and the current
snapshot as described above. Save the new head separately. Use the new
head and the reviewed snapshot to acknowledge the recovery on POSIX.

```sh
workspace-care audit --expect "$NEW_HEAD" --json
workspace-care reconcile --expect "$NEW_HEAD" --accept "$SNAPSHOT" --json
workspace-care status --json
```

Reconciliation removes only the hold. It never restores a decision, starts
a job or transmits data. Earlier schemas and arbitrary filesystem copies lack
this marker. Upgrade those in isolation, take a new schema 4 backup and
follow the same review procedure. No local file can prove its own freshness.

## Privacy and incident handling

| Data | Default handling | Owner action |
|---|---|---|
| Credentials | OS keyring or launch input | Revoke locally and rotate at each issuer after exposure |
| Cases, evidence and approvals | Private workspace | Keep only for the approved program and legal retention window |
| Backup copies | Private database and manifest without encryption | Encrypt and expire pairs together. Keep the identity separately protected |
| Delivery attempts | Receipt metadata plus allowlisted campaign kind/summary only | Rotate private logs and review receiver retention before enabling a webhook |
| Diagnostics | Local aggregates | Preview pruning with `workspace-care prune --days 30` and add `--apply` after review |
| Checkpoints | Local digest chain | Store accepted heads independently, preserve through incident review |

Provider location counts are declarations. Review provider contracts before
disclosing any material. No automatic deletion of evidence or backups occurs.

Use a dedicated OS account. Dashboard mode checks cover the workspace,
state directory and database. They cannot inspect ACLs, encryption, provider
retention or the identity behind a local reviewer label. Confirm these
independently before relying on separation of duties.
