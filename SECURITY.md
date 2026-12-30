# Security policy

## Report a vulnerability privately

This policy covers vulnerabilities in CyberSnipe itself, its distributions
and its handling of workspace data. If the problem belongs to another
organization, use that organization's authorized disclosure channel.

**Do not post vulnerability details, real evidence or credentials in public.**

1. Open the [Security tab](https://github.com/adhfult/cybersnipe/security).
   If **Report a vulnerability** is available, use that private form.
2. If the button is absent, contact a maintainer through a verified private
   channel. If you have no private contact, use a blank
   [issue](https://github.com/adhfult/cybersnipe/issues/new) only to ask
   for a private reporting channel. This request and your username will be
   public. Do not identify the affected feature, severity or reproduction.
3. Once a private channel is established, send the version or commit,
   operating system, affected component, expected and observed behavior,
   impact and a minimal reproduction using synthetic data. Include Python
   version and build type if relevant. Coordinate disclosure privately.

Omit personal paths, account identifiers, credentials, third-party data and
live cases. Never attach a whole workspace, database, backup or environment
file. If a credential was exposed, revoke it immediately.

## Versions and response

| Version | What to report |
| --- | --- |
| Current beta and main branch | Report suspected vulnerabilities with the exact build or commit. |
| Older builds and forks | Identify the affected version and whether the current upstream code is affected, if known. |

The project has no guaranteed response deadline, backport schedule or
supported release lifetime. A passing CI run or disposable test signature
does not establish independent review or production signing.

## Data boundaries

Local case comparisons use the values supplied by the user. External
integrations may send data to a provider. Check what is enabled before using
sensitive material. Workspace credentials can be stored in a local `.env`
file. Protect that file with OS access controls. Preview diagnostic exports
and redact identifiers, paths and private content before sharing.

## If private data entered a build

Stop distributing the affected files. Revoke or rotate exposed credentials
and check access logs. Identify shared copies, caches and historical commits
separately. Removing a file from the working tree cannot recall those copies.
Review the manifest and rebuild from a clean, trusted checkout. Verify the
result against a separately trusted digest if one is available.

## Trust boundaries

- Treat the checkout, manifest, build tools and package cache as trusted
  inputs. Never execute the build or test scripts of an untrusted archive.
- Keep private configuration, snapshots, state and reports outside source
  control. Use synthetic fixtures in tests. A database backup may contain all
  the sensitive data of the original workspace.
- Review allowlist changes alongside source changes. The privacy check looks
  for common tokens, private keys, credentials, personal addresses, phone
  numbers and home paths. It can miss encoded values and unrecognized formats.
  It can also reject harmless examples. Review a rejection locally without
  copying the matched value into a public issue.
- Keep dispatch disabled and scheduled work paused. A passing offline check
  grants no authorization for external activity or submission.

See [release checks](docs/RELEASE.md) and [backup and recovery](docs/MAINTENANCE.md).

## Local audit and release boundaries

Run `python3 -m tools.privacy_audit` from a trusted full checkout to count
possible findings without printing matches, paths or identities. The current
scan checks tracked and nonignored untracked files. The historical scan
reads unique reachable blobs and commit messages from local Git refs.
It does not enumerate identities in commit headers, ignored files,
unreachable objects, remote caches or other clones. One category is counted
per flagged file or object. Code references, synthetic test data and API
paths can match the heuristics. A clean report cannot prove absence of
private data.

The ordinary working tree and Git object database are outside the source
export. Deleting personal references from the working tree leaves historical
versions in Git. Treat commits, forks and CI logs in a public repository as public. Review
history separately before distributing a checkout. Do not distribute a copy of
the Git directory with the package.

The standalone wheel has a separate signing namespace. Follow the
[CyberSnipe standalone verification procedure](docs/STANDALONE.md#signing-and-verification)
with trusted tools before installing a downloaded release.

## CyberSnipe assurance

Read the [threat model](docs/THREAT_MODEL.md), [checkpoint and credential
guide](docs/ASSURANCE.md) and [independent review checklist](docs/REVIEW.md).
For a local test kit, build from the reviewed development environment with
`.venv/bin/python -m tools.prepare_review dist/CyberSnipe-TEST.zip`.
The temporary signer is discarded. Keep test and production trust separate.

## Incident response

The workspace owner coordinates containment. Stop writers, keep dispatch
paused, terminate local dashboard access and revoke affected credentials.
Retain encrypted evidence and independently recorded checkpoint heads.
Identify affected versions, recipients, providers and backup copies. Use
a private reporting channel and follow applicable notification deadlines.
Rebuild from verified sources. Reconcile restored data using the
[recovery guide](docs/ASSURANCE.md#restore-quarantine), review new credentials
and record who authorized resumption. Keep unresolved decisions blocked.

## Repository credential checks

Use Gitleaks 8.30.1 from its official release. Verify the archive against
the published SHA-256 for your platform before installation. The Linux
x86-64 workflow pins its archive digest. On a trusted checkout, install
the scanner on PATH and check existing hooks before enabling the local
hook. The following commands assume the default Git hooks directory.

```sh
bash tools/scan_git.sh history
bash tools/test_scan_git.sh
hooks=$(git rev-parse --git-path hooks)
test ! -e "$hooks/pre-commit" && install -m 755 .githooks/pre-commit "$hooks/pre-commit"
```

If a hook already exists, add the staged scan to it without replacing
other checks. Local hooks are per clone and can be skipped. CI scans
reachable history including merges on pull requests, main pushes and
Mondays at 05:17 UTC. This can block a merge after a push. It cannot
prevent credentials from reaching GitHub. Rotate any exposed value
immediately, even if it has since been removed.

Run `python3 -m tools.privacy_audit --check-current` for a separate
checkout review. Raw counts stay visible for reviewed documentation examples,
synthetic test files and the exact README gallery images. A change of file bytes, path or category
requires a new review. These records grant no exemptions to Gitleaks or
the release exporter. Without the flag the audit also reports historical
patterns, including old fixtures and Python variable assignments, for
manual review. Neither tool establishes that every possible secret is absent.
