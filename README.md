<p align="center">
  <img src=".github/assets/logo.png" width="96" height="96" alt="CyberSnipe blue bird">
</p>

<h1 align="center">CyberSnipe</h1>

<p align="center">
  <strong>A desktop and command-line workspace for authorized bug bounty research and evidence review.</strong>
</p>
<p align="center">
  <a href="https://github.com/adhfult/cybersnipe/actions/workflows/maintenance.yml"><img src="https://github.com/adhfult/cybersnipe/actions/workflows/maintenance.yml/badge.svg?event=pull_request" alt="Offline maintenance on pull requests"></a>
  <a href="#beta-status"><img src="https://img.shields.io/badge/desktop-beta-7959df" alt="Desktop beta"></a>
  <a href="docs/OFFLINE.md"><img src="https://img.shields.io/badge/Python-3.11%2B-3776ab" alt="Python 3.11 or newer"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-28795c" alt="MIT or Apache 2.0"></a>
</p>
<p align="center">
  <a href="#try-a-case">Try a case</a> ·
  <a href="#desktop-tour">Desktop tour</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

> [!NOTE]
> **CyberSnipe is in beta.** The source code is public. The desktop testing group
> is invite-only. Features and file formats may change, so use sample data
> and back up existing workspaces before upgrading.

<p align="center">
  <img src=".github/assets/welcome.png" width="900" alt="CyberSnipe welcome screen with a private workspace folder selector and Create workspace button">
</p>

CyberSnipe keeps the question, the evidence and the review decision together.
Use it to track an authorized research project, compare observations with a
baseline and hand a draft to another reviewer. **Public submission requires
independent review and explicit owner approval for each report.**

## Beta status

The current source is the **0.4.2 candidate**. Desktop builds target Windows
x64 and ARM64, macOS Intel and Apple silicon, and Linux x64. Check
[GitHub Releases](https://github.com/adhfult/cybersnipe/releases) for published
builds and their verification instructions. GitHub's automatic source archives
contain source code. If there is no release for your system, you can still try
the offline example below from a trusted checkout.

> **Upgrading an existing workspace?** Back up your database before opening it.
> Schema 3 retires outstanding legacy approvals. Keep each backup with its
> manifest and protect its identity separately. Read the
> [recovery guide](docs/ASSURANCE.md#restore-quarantine) first.

## Try a case

A retention policy calls for **30 days**. An export shows **45 days**.
The owner and review status match. What needs attention?

In the desktop beta, choose a private workspace folder, then open **Cases →
Try examples → Compare pending**. Select **Retention review**. The difference
is 15 extra days of storage. Open **History** to see the comparison, then
**Save all cases** to keep the results. This exercise uses fictional data
and needs no API keys, model, external service or target.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/review.png">
    <img src=".github/assets/review-light.png" width="900" alt="Retention review shows 45 days observed against 30 expected, with two matching fields and a draft awaiting review">
  </picture>
</p>

### From a source checkout

With Python 3.11 or newer, run these commands from the repository root in a
POSIX shell. Use a fresh filename for the example.

```sh
PYTHONPATH=src python3 -m bounty_hunter.case_cli sample -o example.json
PYTHONPATH=src python3 -m bounty_hunter.case_cli check example.json --json
```

Look for `"summary": {"In review": 1}`. The check reads the saved case without
submitting anything. Open `example.json` in **Cases** to inspect the same
values. Keep files containing your own observations outside the repository.

<details>
<summary>Already have the desktop launcher or Python package?</summary>

Use the path to your launcher in place of `CyberSnipe`. In a Python installation
with the console entry point, replace `CyberSnipe cases` with `cybersnipe-cases`.

```sh
CyberSnipe cases sample -o example.json
CyberSnipe cases check example.json --json
```

See [case commands and exit codes](docs/STANDALONE.md#compare-from-the-terminal)
for filters, templates and history.

</details>

## Desktop tour

| Page | What you can do |
| --- | --- |
| **Setup** | Choose a workspace and review provider, model and policy settings. A fresh desktop workspace starts with no provider selected. |
| **Autonomy** | See campaign status, recent tasks, activity and spending. Check the reason when work is blocked. |
| **Findings** | Inspect evidence and review decisions before a report goes to its owner. |
| **Cases** | Compare flat JSON or text files, filter cases by tag or state and save the history with the project. |
| **Health** | Review local diagnostics and preview what an export will contain. |
| **About & Feedback** | Find the build version and prepare a sanitized problem report. |

<details>
<summary>See the file comparison screen</summary>

<p align="center">
  <img src=".github/assets/cases.png" width="900" alt="Cases offers a file chooser for expected and observed values, built-in examples and equivalent terminal commands">
</p>

For a small comparison, put `email alerts = On` in one text file and
`email alerts = Off` in a second file. Choose **Compare files** or **Choose files**
and select the expected file first. Review the difference before drafting a note.

</details>

## Trust and privacy

- **Only work within written authorization.** Missing, stale or ambiguous scope
  should block activity. Stop if actual behavior differs from the approved scope.
- **Choose what leaves your computer.** Case comparisons are local. Configured
  external services can receive data and incur costs. Review their terms before use.
- **Protect the workspace.** Credentials, case files, snapshots, diagnostics
  and backups can contain sensitive information. Keep them out of Git and issues.

## Documentation

| I want to… | Start here |
| --- | --- |
| Understand the desktop beta | [Desktop controls](docs/STANDALONE.md#desktop-controls) · [Case workflow](docs/STANDALONE.md#offline-case-workflow-details) |
| Check or recover a workspace | [Health and diagnostics](docs/MAINTENANCE.md#health-and-diagnostics) · [Backups and migration](docs/MAINTENANCE.md#backups-and-migration) |
| Assess the security model | [Threat model](docs/THREAT_MODEL.md) · [Owner review](docs/ASSURANCE.md#owner-review) · [Independent review](docs/REVIEW.md) |
| Verify a build | [Release checks](docs/RELEASE.md) · [Changelog](CHANGELOG.md) |
| Work on the project | [Contributing](CONTRIBUTING.md) · [Offline development](docs/OFFLINE.md) |

Invited testers can use the private feedback tracker shared with their invitation.
For public feedback, [open an issue](https://github.com/adhfult/cybersnipe/issues/new/choose)
with a fictional example. For a suspected vulnerability or a leak, follow the
[security policy](SECURITY.md) before sharing details.

## License

You may choose the [MIT License](https://github.com/adhfult/cybersnipe/blob/main/LICENSE-MIT)
or [Apache License 2.0](https://github.com/adhfult/cybersnipe/blob/main/LICENSE-APACHE)
for CyberSnipe's original work. The [combined notice](LICENSE) preserves the
original MIT attribution and includes both texts. See
[third-party notices](docs/THIRD_PARTY_NOTICES.md) for the separate licenses
of bundled software, fonts and dependencies.
