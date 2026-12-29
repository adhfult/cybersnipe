# CyberSnipe standalone maintenance

The standalone edition of CyberSnipe is a local maintenance tool for health reports, private backups,
restore drills and diagnostic history. It needs Python 3.11–3.14 with SQLite.
The separate wheel contains no agents, platform adapters, model clients,
writable operational store or operational schema upgrades. It has no runtime
package dependencies. Use JSON configuration for predictable standalone parsing.

The project uses the same reviewed source files for both CLIs. The separate
wheel installs the `workspace_care` Python namespace and `workspace-care`
command. In the [maintenance instructions](AUTOMATION.md) substitute
`workspace-care` for `bounty-maintenance`. Neither executable needs Hermes.

## Share a private beta

The portable demo runs the standalone dashboard in a fresh temporary workspace.
It needs Python 3.11–3.14 with SQLite. It uses neither pip nor an existing
installation. Keep the ZIP, test data and feedback private.

### Prepare the download

On Linux, use the [locked development environment](OFFLINE.md) and OpenSSH
with SSH signing support. Choose a new output name for every build.

```sh
.venv/bin/python -m tools.prepare_review --beta dist/CyberSnipe-0.4.2-beta.1.zip
```

The command checks the release manifest, compares two builds, exercises a
fresh install, checks the portable launcher and prints the ZIP SHA-256.
The package version stays 0.4.2. The beta label identifies the distribution.
Omit `--beta` to produce the original technical review kit without launchers.

Share only this ZIP through a recipient-restricted download. Send the printed
digest through a separate trusted channel. An expiring link limits future
downloads. It cannot revoke an extracted copy. A disposable signer covers
the wheel and the review manifest, including the launchers and guide.
The bundled public key alone cannot establish who sent the ZIP. This build
has no production authorization. See [review instructions](REVIEW.md).

### Try the demo

1. Compare the ZIP digest before extracting any files. On Windows use
   `Get-FileHash .\CyberSnipe-0.4.2-beta.1.zip`, on macOS use
   `shasum -a 256 CyberSnipe-0.4.2-beta.1.zip` and on Linux use
   `sha256sum CyberSnipe-0.4.2-beta.1.zip`. Stop if the digest differs.
2. Extract to a new private folder. Open `START HERE.html` for offline
   instructions and feedback prompts. Use `Start Windows.cmd` on Windows,
   `Start.command` on macOS or `sh Start.command` from the folder on Linux.
   Respect system security warnings. Do not run as administrator.
3. Choose a private session password at the hidden prompt. Use 20–256
   visible ASCII characters without spaces. Visit the printed loopback
   address in a private window on the same machine. Sign in as `maintenance`.
   Leave the terminal open. Never forward the port.
4. Check the theme switch, filtering and Safeguards. The operational
   database will be absent. POSIX systems record one real status sample
   on startup. Native Windows omits private history.
5. Press Ctrl+C in the terminal to discard temporary data. Close the private
   window. Forced shutdown can leave temporary files. To remove the demo,
   delete its extracted folder, ZIP and any exports you saved. Use a fresh
   folder for each update. The launcher never checks for updates online.

For a local check without signing in, run `sh Start.command --check` or
`py -3 -I -S -B launch.py --check` on Windows. A successful check prints
the version, wheel digest prefix, platform, Python version and result.
No diagnostic data is sent automatically. This check confirms that the
packaged dashboard can bind locally. It does not test browser login.

## Build and install

Use a trusted checkout on Linux and the [locked development environment](OFFLINE.md).
Choose an unused output directory.

```sh
python3 -I tools/review_lock.py
uv sync --locked --extra dev --no-install-project
.venv/bin/python -m tools.build_admin --output dist/standalone
(cd dist/standalone && sha256sum --strict -c SHA256SUMS)
```

The build checks the source manifest, extracts only allowlisted maintenance
modules, and builds twice with a fixed timestamp. It compares the wheel
bytes, checks packaged files and exercises installation, reinstallation,
saved configuration and uninstallation in a temporary environment.

For a local build you trust, choose a new private environment outside
the workspace. For a downloaded release first verify its signature as
described below. Python must already be installed. Set `CARE_ENV` to
the new environment path, `WHEEL` to the absolute path of the verified
wheel and `BOUNTY_WORKSPACE` to an existing private data directory.

```sh
python3 -m venv "$CARE_ENV"
"$CARE_ENV/bin/python" -m pip install --no-index --no-deps "$WHEEL"
"$CARE_ENV/bin/workspace-care" doctor --json
"$CARE_ENV/bin/workspace-care" status --json
```

On native Windows, use `py -3.12 -m venv "$env:CARE_ENV"` and the
`Scripts\python.exe` and `Scripts\workspace-care.exe` executables inside
that directory. Set variables with PowerShell's `$env:` syntax. The
doctor report checks available APIs. It cannot establish filesystem
permissions or hard-link support for a particular destination.

Linux is the tested installation platform. WSL should use its Linux
filesystem. Portable CI smoke tests cover the CLI, SQLite and a loopback
bind on macOS and Windows. Native scheduling and private history require
POSIX file permissions. Windows users can run one-shot checks and must
secure backups and workspace directories using ACLs.

## Save a schedule

Use the installed command on your PATH. Configuration defaults to a
preview. Interactive mode uses a terminal. It requests confirmation
before saving when `--apply` is present. Replacing an existing plan also
requires `--replace`. Configuration never installs an OS timer.

```sh
workspace-care configure --interactive --apply
workspace-care tick --dry-run --json
workspace-care tick --json
workspace-care history --limit 12 --json
```

For noninteractive use, first preview the intended settings.

```sh
workspace-care configure --job status --interval 900 --retain-days 30 --json
workspace-care configure --job status --interval 900 --retain-days 30 --apply --json
```

The saved plan lives in `state/maintenance-plan.json` with mode 0600.
Treat it as private because backup paths can be present. Keep the
workspace owner-controlled. Job choices are `status`, `backup` and
`checkup`. Backup and checkup plans require the same arguments as their
[foreground equivalents](AUTOMATION.md#scheduled-jobs) and absolute paths.
Saved backup plans require at least 3,600 seconds between attempts.
A retention setting authorizes deletion of diagnostic samples older than
the selected number of days. Omit it for manual retention. No snapshot is
automatically deleted.

Call `tick` periodically with your existing local scheduler. One invocation
runs at most one due job. The interval starts when a job is claimed.
A private file replacement records the claim before work starts. Interrupted
work is marked uncertain, and the same interval is never replayed. Check
backup destinations manually after interruption. A new due interval can run
normally. A tick before the next due time returns `ran=false`. A late tick
reports missed intervals and skips the backlog. The dashboard shows missed
intervals while overdue. Alerts are local to the CLI and dashboard.

`schedule --dry-run` previews a finite foreground schedule. Both runners
accept `--max-db-mib` for the main file size and `--min-free-mib` for a
free-space reserve. These preflight checks use file sizes and available
space on the relevant volumes. They do not impose OS quotas or account
for every concurrent change. A resource failure records `resource_limit`
when storage permits. Stop a foreground command with Ctrl+C. To stop saved
jobs, stop invoking `tick`.

## Upgrades, rollback and removal

Keep application environments separate from data. Stop writers, preserve
the plan and diagnostic database privately, and create a verified operational
snapshot before changing versions. Install each candidate into a new
environment. Check `doctor`, `status`, `tick --dry-run` and a
[restore drill](MAINTENANCE.md#backups-and-migration) before redirecting a
timer. To roll back, point the timer to the previous environment and
restore its compatible private state if needed. Never run old and new
writers concurrently. The standalone edition does not downgrade the core schema.

```sh
"$CARE_ENV/bin/python" -m pip uninstall workspace-care
```

Uninstallation leaves operator data, snapshots and schedule files intact.

## Signing and verification

The local build is unsigned. Only an authorized maintainer should sign
after reviewing the candidate, the license and the [release policy](RELEASE.md).
In the standalone output directory, an authorized signer can use
`ssh-keygen -Y sign -f "$RELEASE_KEY" -n workspace-care-release SHA256SUMS`.
Never include the signing key in the repository or bundle.

Recipients need an independently trusted verifier, signers file and
release identity. Require the exact expected version. This command
authenticates the signed checksums and checks the single named wheel
without installing or executing it.

```sh
python3 -I tools/verify_review.py "$REVIEW_DIR" --admin-version 0.4.2 \
  --signers "$TRUSTED_SIGNERS" --identity "$RELEASE_SIGNER"
```

The verifier expects the wheel, `SHA256SUMS` and `SHA256SUMS.sig` in
`REVIEW_DIR`. Never infer approval from an unsigned checksum or an
untrusted signing key. The full application uses a different namespace.

For private review checkpoints and optional Linux dashboard password storage,
see [Safeguards](ASSURANCE.md). The [offline test kit](REVIEW.md) exercises
signature verification and fresh-environment installation using a disposable key.
