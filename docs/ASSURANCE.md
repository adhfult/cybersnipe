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

## Review decisions and settings

On POSIX, a read-only preview returns a digest of the current snapshot and the
latest chain head. An uninitialized or changed chain returns exit code 1.
An unpinned comparison can report local consistency only.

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
five supported sections), decisions (approval fields and associated scope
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
Rotation and removal cannot invalidate an already running process. The
explicit keyring option fails closed when lookup fails. It never falls back
to an environment variable. This integration manages only the local dashboard.
Model provider credentials and external sessions require separate rotation
and revocation at the issuer. Never put passwords in command arguments.
