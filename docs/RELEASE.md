# Reviewing a local build

Use a trusted checkout on Linux. The candidate package version is 0.4.2.
This procedure creates local evidence and publishes nothing.

For the separate, dependency-free maintenance wheel, see
[CyberSnipe standalone](STANDALONE.md). The commands below cover the full application.

## Run one environment

Use CPython 3.11 through 3.14 and uv 0.13.9, the version used here. The first
sync may download packages. Choose a fresh directory for each report.

```sh
uv sync --locked --extra dev --no-install-project
bash tools/check_offline.sh --output dist/review
(cd dist/review && sha256sum -c SHA256SUMS)
```

Omit `--output dist/review` for a disposable check. To repeat only the build
checks after setting up the environment, use `.venv/bin/python -m tools.release_audit`.
The full command also checks the lock and runs the [selected tests](MAINTENANCE.md#test-coverage).
A failed command exits nonzero. A partial output directory without verified
checksums is incomplete.

| Evidence | How to interpret it |
|---|---|
| `build-metadata.json` | Python, SQLite, uv and build tool versions, manifest and lock hashes, artifact sizes and digests |
| `sbom.cdx.json` | CycloneDX 1.5 software bill of materials for the lock across all extras and platforms |
| `SHA256SUMS` | Digests of the two reports for later comparison |

The inventory covers 75 third-party package versions and 2,024 distributions.
An individual environment installs only its applicable dependencies. The check
compares distribution URLs and SHA-256 values with the lock. It does not
download or inspect all 2,024 files. uv's experimental CycloneDX exporter
provides the graph. The check validates reference integrity and removes
the random serial number and timestamp. It does not independently resolve
the graph or check advisories.

The [license review](locked-licenses.json) is keyed by exact package and version.
The source field distinguishes PyPI license expressions, normalized legacy
license fields, classifiers and license text in hash-verified wheels. The
Python metadata for tokenizers 0.23.3 declares only the Apache Software
License classifier. Keep that label until the binding's exact terms have
been verified. Check the project's collective contributor attribution in
[LICENSE](../LICENSE) and third-party notice obligations before publication.
On a dependency change, inspect the new release metadata and any bundled
licenses before replacing the corresponding notes. Unmatched versions fail.

## Desktop beta

The full desktop beta is built separately from the review reports. On a Linux
x86-64 build machine, use host Python 3.12 or 3.13 in a build virtual
environment with Pillow, fonttools, Brotli, zstd, GNU tar and curl.
`tools/build_native.py` extracts the Go toolchain pinned in
`standalone/native/runtimes.json`, so no host Go installation is required.
Windows builds use `go-winres` to set the CyberSnipe icon and description
on the launcher and its private copy of the CPython GUI host. The host keeps
its original filename, Python version, manifest and copyright. Task Manager’s
Details tab still identifies the interpreter as `pythonw.exe`.
Scene art falls back to PIL when `rsvg-convert` is unavailable.

```sh
python3 -m tools.build_native --cache ../desktop-cache --fetch --output dist/desktop-full
(cd dist/desktop-full && sha256sum -c SHA256SUMS)
python3 -m tools.smoke_desktop dist/desktop-full
python3 -m tools.smoke_desktop dist/desktop-full --execute-linux
```

`tools/smoke_desktop.py` validates the checksum manifest, deterministic
`build-metadata.json`, architecture headers and embedded payloads without
network access or executing binaries. `--execute-linux` additionally extracts
the verified Linux archive into a private temporary home and runs the packaged
`--self-test` and `--help`. Detached signing and verification with
`tools/desktop_release.py` are described in
[STANDALONE.md](STANDALONE.md#rebuild-the-five-downloads); checksums alone are
not publisher authentication.

`--fetch` also fetches the pinned Lightpanda binaries and license for
Linux/macOS targets and the pinned Chromium Headless Shell archive for Windows
targets listed in `standalone/native/runtimes.json`; offline rebuilds from
populated cache files need those files too. Windows builds have no Lightpanda
asset because there is no official Windows release; both Windows x64 and ARM64
targets use the pinned win64 Chromium Headless Shell archive (ARM64 via
Windows emulation).

The output directory must contain `CyberSnipe-Beta-Windows-x64.exe`,
`CyberSnipe-Beta-Windows-ARM64.exe`, `CyberSnipe-Beta-Mac-Intel.zip`,
`CyberSnipe-Beta-Mac-Apple-Silicon.zip`, `CyberSnipe-Beta-Linux-x64.tar.gz`
and `SHA256SUMS`. Linux x64 and macOS Intel/Apple Silicon builds bundle the
pinned Lightpanda 1.0.11 runtime at `bin/lightpanda` (AGPL-3.0; source
<https://github.com/lightpanda-io/browser/tree/1.0.11>, license text in
[Lightpanda.md](licenses/Lightpanda.md)) plus `notices/Lightpanda.txt`.
Windows x64 and ARM64 builds bundle Chromium Headless Shell 159.0.8154.112
from Chrome for Testing at
`browser/chrome-headless-shell/chrome-headless-shell.exe` (BSD-3-Clause with
third-party notices; short attribution in
[ChromiumHeadlessShell.md](licenses/ChromiumHeadlessShell.md), full license and
notices in `notices/ChromiumHeadlessShell.txt`; Windows ARM64 uses the x64
build via Windows emulation). The
launcher opens the local case/health dashboard with no
arguments or `--gui`, runs the GUI self-test with `--self-test`, and passes any
other arguments to the full `bounty-hunter` CLI. Desktop smoke tests cover the
dashboard, sample case workflow and packaged CLI. Network access, credentials,
full Chromium/Edge, OS sandboxes and other external tools are operator-supplied
and not bundled; live integrations and submissions are not exercised by desktop
smoke tests. Public submission remains approval-gated and never autonomous. On
Windows the launcher attaches to the parent console for CLI commands when one
is available; use WSL, Linux or macOS for an interactive terminal if needed.
See the [desktop beta](STANDALONE.md#desktop-beta).

## Check compatibility

Cache the four interpreters and locked development dependencies once. The
following preparation uses disposable environments and leaves `.venv` intact.

```sh
(
  set -eu
  cache=$(mktemp -d)
  trap 'rm -rf "$cache"' EXIT
  for py in 3.11 3.12 3.13 3.14
  do
    UV_PROJECT_ENVIRONMENT="$cache/$py" uv sync --locked --extra dev --no-install-project --python "$py"
  done
)
.venv/bin/python -m tools.compatibility --output dist/matrix
(cd dist/matrix && sha256sum -c SHA256SUMS)
```

Each run copies the reviewed files to a new temporary directory, recreates a
locked development environment offline, runs the selected checks and records
the actual versions and hashes in `compatibility.json`. A missing interpreter
or package cache entry fails the run. No result is inferred for other operating
systems, CPU architectures, live services or optional integrations.

### Linux verification

On Linux x86-64 with SQLite 3.53.1, the selected tests and installation
checks passed on CPython 3.11.18, 3.12.14, 3.13.18 and 3.14.10.
The archive, wheel and inventory digests matched across these four runs.
The selected suite also passed locally on Linux with CPython 3.13.5 and
SQLite 3.46.1. Windows, WSL and macOS have not been tested locally.

## What to review

1. Inspect every changed path and its contents before updating the corresponding
   digest in `release.sha256`. Follow the [source export procedure](OFFLINE.md#release-boundary).
   Check for private identifiers manually, even if the automated check passes.
2. Check that each source archive contains the exact reviewed files and the
   manifest. Each wheel builds in a new directory from the approved package,
   project definition, README and license. A fixed build timestamp makes
   comparison possible. The audit requires byte equality for two builds on
   the same toolchain. Different environments can produce different digests.
3. The audit checks wheel filenames, package bytes, identity, console scripts,
   license and every RECORD hash and size. It installs one verified wheel in
   a temporary environment without dependencies, then checks the restrictive
   defaults, role resources and maintenance status outside the checkout.
   Temporary archives and wheels are discarded.
4. Keep evidence tied to the manifest digest. Checksums provide no publisher
   authentication. Signing, distribution, full integration tests and recovery
   with actual historical installations require separate review.

See [security reporting](../SECURITY.md) and the [changelog](../CHANGELOG.md).

## Release policy for maintainers

The project is pre-1.0. These are proposed release rules for the next
maintainer review. They create no support commitment or automatic release.

- Use patch releases for compatible fixes and minor releases for new commands,
  migration requirements or incompatible behavior. Call out breaking changes
  and rollback steps explicitly. Keep CLI JSON schema numbers independent of
  both the package version and the database schema. Incompatible report
  changes require a new schema number.
- Target the current pre-1.0 line on Linux x86-64 with CPython 3.11 through
  3.14. Recheck the actual versions at release time. Desktop smoke tests cover
  the dashboard, sample case workflow and packaged CLI; live integrations
  require operator-supplied credentials and external tools. No previous minor
  line or operating system gains support automatically from this matrix.
- Review dependencies at least monthly and before any release. Check upstream
  advisories for the exact locked versions, proposed version changes, install
  sources, license terms and transitive changes. Record review decisions,
  unresolved issues and owners. Keep the lock, license notes, hashes and
  release evidence together. A clean dependency inventory alone does not
  establish that known vulnerabilities are absent.
- Review the full checkout's workflow independently of the source allowlist.
  Pin external actions by commit and review the SHA-256 pin of the uv wheel.
  Require the offline suite, portable smoke tests, backup migration fixtures
  and two identical builds before approval. If a platform is unavailable,
  explicitly document that coverage gap before making a support claim.
- Keep release authorization, signing keys and publication outside CI. A
  designated maintainer reviews the candidate and signs only after approval.
  If the signing identity or provenance is in doubt, stop distribution and
  use the [security response procedure](../SECURITY.md).

### CI scope

The full checkout contains `.github/workflows/maintenance.yml`. It uses
read-only permissions, disposable hosted runners, pinned actions and synthetic
fixtures. Setup downloads the interpreter and locked tools where needed.

| Trigger | Jobs run | Coverage |
| --- | ---: | --- |
| Pull request | 4 | Credential scan, Linux offline tests and Windows recovery smoke test on Python 3.13, plus the required aggregate check |
| Push to main | 4 | Credential scan, Linux offline tests and Windows recovery smoke test on Python 3.13, plus the required aggregate check |
| Monday schedule | 1 | Credential scan of the checkout and reachable history, including merges |
| Manual run or push of a `v*` tag | 14 | Credential scan, Linux release verification, macOS and Windows recovery tests on Python 3.11 through 3.14, plus the aggregate check |

The credential scan also tests detection with a staged fixture and runs on
every trigger. On a PR or push to main, `bash tools/check_offline.sh
--tests-only` runs the Linux tests without building the maintenance wheel or
running the final release audit. **CyberSnipe release checks** requires all
three prerequisite jobs to succeed on pull requests, pushes to main, manual
runs and tags. A green single-version check alone is insufficient for
promotion. Before releasing, run **Actions → Offline maintenance → Run
workflow** on the candidate revision or verify its version tag run. Confirm
that the full matrix passed on that exact commit. These checks neither publish
artifacts nor use operator credentials.

### Detached approval signatures

On a trusted release workstation, an authorized maintainer can use OpenSSH
to sign the exact `SHA256SUMS` produced in a fresh review directory. This
covers the inventory and metadata, which records the manifest digest and
the candidate artifact hashes. Store the private key outside the repository.
Choose the release signer identity and distribute the trusted allowed-signers
file independently of the release. Reserve the namespace below for this
project. This command requires a separate release decision.

```sh
ssh-keygen -Y sign -f "$RELEASE_KEY" -n bounty-hunter-release SHA256SUMS
```

Verify in the review directory using a trusted OpenSSH installation and an
up-to-date allowed-signers file. Verify before running any candidate code.

```sh
set -eu
ssh-keygen -Y verify -f "$TRUSTED_SIGNERS" -I "$RELEASE_SIGNER" \
  -n bounty-hunter-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum --strict -c SHA256SUMS
```

Compare the candidate filenames, sizes, artifact hashes, lock and manifest
digests to the authenticated metadata. Verify the manifest against the
source files and reject additional files. A signature on the report alone
cannot verify a different download. Never use a trust file supplied only
by the download itself. Remove compromised identities from the trust file,
review prior releases and reissue evidence after a fresh review.

## Independent verification and installation

Use a trusted copy of the checkout to run the tools. Before dependency
installation on Linux, CI and the local compatibility runner check the
locked project version, registry, distribution hosts, SHA-256 format,
license coverage and wheel license evidence.

```sh
python3 -I tools/review_lock.py
```

The classifier-only count is an explicit review item. The check does not
resolve licenses, download distributions, query advisory feeds or authorize
publication. Review changes to the checker and workflow as trusted code.

To verify signed reports with OpenSSH, use an independently trusted copy
of the verifier, a signers file provisioned outside the candidate release
and an identity chosen by the operator.

```sh
python3 -I tools/verify_review.py "$REVIEW_DIR" \
  --signers "$TRUSTED_SIGNERS" --identity "$RELEASE_SIGNER" \
  --artifacts "$CANDIDATE_DIR"
```

The review directory must contain `SHA256SUMS`, its detached signature,
`build-metadata.json` and `sbom.cdx.json`. The optional artifact directory
must contain both the named source archive and the wheel. Omitting
`--artifacts` verifies the reports only and returns `artifacts_verified`
equal to zero. Verify the independently trusted signer and expected release
version. The verifier does not extract, execute or install candidate files.
Normal offline checks discard temporary builds and never sign a release.

For an isolated maintenance installation from an authenticated wheel
on Linux, set `WHEEL` to its full path and `MAINTENANCE_ENV` to a new private directory.

```sh
uv venv --offline --python 3.12 "$MAINTENANCE_ENV"
uv pip install --offline --no-deps --python "$MAINTENANCE_ENV"/bin/python "$WHEEL"
"$MAINTENANCE_ENV"/bin/bounty-maintenance status --workspace "$WORKSPACE" --json
```

Use an already installed interpreter and a trusted workspace. This installs
the wheel without optional clients or the normal application dependencies.
Only standalone maintenance is tested in this mode. Prefer JSON configuration
with the standard library. For the full development environment use the
locked sync earlier in this guide.

For WSL, run the portable smoke test from a Linux-native filesystem inside
the distribution. The Linux checks require POSIX permissions, hard links,
directory locking and procfs. A Windows-mounted directory can differ from
a native Linux filesystem. On native Windows and macOS, use
`python -I -S tests/test_portable_maintenance.py` with Python 3.11 or newer.
The portable checks also bind and close the loopback dashboard on a temporary
port. No remote runner was launched as part of the local verification.

## Candidate promotion gates

The 0.4.2 artifacts are local review candidates. Use a new version for any
published replacement. Production signing requires an independently
provisioned key and the release namespace. Disposable keys sign only the
test namespace. Verify the candidate source manifest and lock digests,
wheel checksum and version against a separate trusted record.

For a new installation, after the complete matrix passes, activate the rules in
`.github/main-ruleset.json` through GitHub repository settings or the
repository rulesets API. Inspect existing rules first. Require a pull
request, resolution of conversations and the aggregate CyberSnipe release
checks job. Block deletion and non-fast-forward pushes. The single-maintainer
template sets zero extra approvals. Require one independent approval once
a second reviewer is available. Review security-sensitive changes separately.
Enable vulnerability alerts and secret scanning where available. Dependabot
proposes weekly updates. Review the lock, hashes and license inventory before
accepting a dependency change.

Linux CPython 3.11–3.14 is the full offline release-check target. macOS and
Windows jobs cover portable maintenance smoke tests only; the full desktop beta
is cross-built on Linux and requires per-target smoke tests before
distribution. Checkpoints and reconciliation require POSIX. Secret Service
requires Linux. Do not promote a build without a clean platform matrix, a
separately verified publisher signature and independent review of the exact
artifact and source revision.
Record the reviewer, date, unresolved risks and release decision privately.
