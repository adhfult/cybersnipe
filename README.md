<p align="center">
  <img src=".github/assets/logo.png" width="96" height="96" alt="CyberSnipe blue bird">
</p>

<h1 align="center">CyberSnipe</h1>

<p align="center">
  <strong>A desktop and command-line workspace for authorized security research and evidence review.</strong>
</p>
<p align="center">
  <a href="https://github.com/adhfult/cybersnipe/actions/workflows/maintenance.yml"><img src="https://github.com/adhfult/cybersnipe/actions/workflows/maintenance.yml/badge.svg?event=pull_request" alt="Offline maintenance on pull requests"></a>
  <a href="#beta-status"><img src="https://img.shields.io/badge/desktop-beta-7959df" alt="Desktop beta"></a>
  <a href="docs/OFFLINE.md"><img src="https://img.shields.io/badge/Python-3.11%2B-3776ab" alt="Python 3.11 or newer"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-28795c" alt="MIT or Apache 2.0"></a>
</p>
<p align="center">
  <a href="#beta-status">Beta access</a> ·
  <a href="#quick-start">First comparison</a> ·
  <a href="#desktop-tour">Desktop tour</a> ·
  <a href="#trust-and-privacy">Privacy</a> ·
  <a href="#feedback">Feedback</a> ·
  <a href="#documentation">Documentation</a>
</p>

**Desktop beta by invitation** · [Availability and upgrade notes](#beta-status)
· [Upcoming changes and known limitations](docs/RELEASE_NOTES.md)

## What CyberSnipe does

CyberSnipe is a self-hosted workspace for people who review bug-bounty
findings. It includes an automated research engine and tools for reviewing
evidence locally. **Public submission requires independent review and your
explicit approval for each report.**

- **Compare evidence offline.** See the expected and observed values side by
  side, explain a discrepancy and save the comparison history.
- **Know what you share.** Hide the workspace during a demonstration and
  inspect the exact contents of a problem report before you copy or save it.
- **Keep work recoverable.** Check local health, verify a backup and
  rehearse a restore before you need one.

<p align="center">
  <img src=".github/assets/welcome.png" width="900" alt="Welcome screen with a private workspace folder selector and Create workspace button">
</p>

## Beta status

**The source is public. Desktop testing is by invitation.** The current
source is the **0.4.2 candidate**. There are no public desktop installers
for this candidate. Invited testers should use their invitation for availability
and support. GitHub source archives contain source code only.

Use fictional data while testing. Features and file formats can change.
Back up existing workspaces before upgrading. Schema 3 retires outstanding
legacy approvals. Keep each backup with its manifest and protect its identity
separately. Read the [recovery guide](docs/ASSURANCE.md#restore-quarantine) first.

## Quick start

### Desktop beta

If you have a test build, choose a new private workspace. Open **Cases**,
select **Try examples**, then **Compare pending**. In **Retention review**,
check why 45 days differs from the expected 30. Choose **Save all cases**,
pick a new filename, then **Open** that file and check **History**.
No API key, model or external account
is needed for this exercise.

Use **Commands** (**Menu** in the compact sidebar) or **Ctrl+K** on Windows
and Linux, **Cmd+K** on macOS. Search for **Appearance**, **Privacy** or
**Diagnostics**. The [desktop guide](docs/STANDALONE.md#desktop-controls)
covers keyboard shortcuts and display settings.

**Screen readers** · The Linux source build with AccessKit passed AT-SPI
checks for named controls, roles and focus on six views. Spoken output,
packaged builds, NVDA and VoiceOver remain unverified. See the
[accessibility results](docs/DESKTOP_ACCESSIBILITY.md) and
[keyboard-driven terminal views](docs/TERMINAL.md).

### Try an offline case

The `cases` CLI compares local text or flat JSON files. With Python 3.11 or
later, try this example from the repository root in a POSIX shell. Use a new
filename if `example.json` already exists.

```sh
PYTHONPATH=src python3 -m bounty_hunter.case_cli sample -o example.json
PYTHONPATH=src python3 -m bounty_hunter.case_cli check example.json --json
```

Look for `"summary": {"In review": 1}`. The check reads the saved case without
submitting anything. Keep files containing your own observations outside the
repository.

For a read-only interactive tour, run
`PYTHONPATH=src python3 -m bounty_hunter.case_cli browse --demo`.
Type `1` for the retention example, `/backup` to filter or `q` to quit.

## Desktop tour

| Page | What you can do |
| --- | --- |
| **Setup** | Choose a workspace and configure providers, models, roles, platforms, rules and discovery lanes. A fresh desktop workspace starts with no provider selected. |
| **Autonomy** | Start or stop an autonomous campaign, watch live activity, and inspect task, finding and spending metrics. Check why work is blocked. |
| **Findings** | Inspect evidence, review decisions and report drafts before anything goes to a program owner. |
| **Cases** | Compare local files, save history and [recover or move a project](docs/CASE_RECOVERY.md). |
| **Health** | Review diagnostics, [chart monthly spending and compare invoices](docs/STATEMENTS.md). |
| **Maintenance** | Check workspace health, backups and restore drills, and optionally open the loopback maintenance dashboard. |
| **About & Feedback** | Review, edit, copy or save a local problem report. Diagnostics are optional. |

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/review.png">
    <img src=".github/assets/review-light.png" width="900" alt="Retention review shows 45 days observed against 30 expected, with two matching fields and a draft awaiting review">
  </picture>
</p>

## Trust and privacy

- **Review local storage.** Open **About & Feedback → Privacy & storage**
  to see diagnostic history, interruption checking and case recovery settings.
  Keep exported statements and portable backups private. Both use plain text.
- **Check the evidence.** Review the [desktop measurements](docs/DESKTOP_PERFORMANCE.md)
  and [screen-reader checks](docs/DESKTOP_ACCESSIBILITY.md). Installed-build
  reader testing and independent sign-off are still open.
- **Hide the workspace before screen sharing.** Press **Ctrl+Shift+P**
  (**Cmd+Shift+P** on macOS) in the main window. Confirm the privacy banner
  is visible. Only the fictional comparison is shown. Other applications,
  notifications and the clipboard are outside this protection. Background work
  continues.
- **Only work within written authorization.** Missing, stale or ambiguous scope
  blocks activity. Stop if actual behavior differs from the approved scope.
- **Choose what leaves your computer.** Local case comparisons and maintenance
  are local. Configured model providers, intel feeds, platform APIs and browser
  sessions can receive data and incur costs. Review their terms before use.
- **Protect the workspace.** Credentials, case files, snapshots, diagnostics
  and backups can contain sensitive information. Keep them out of Git and
  issues. CyberSnipe never packages credentials or live targets.
- **Maintenance is separate and read-only where documented.** Maintenance
  commands and the loopback dashboard cannot dispatch work, contact targets or
  submit reports.

## Feedback

In **About & Feedback → Feedback**, describe the problem with fictional data.
Choose **Preview** to review your answers. Diagnostics are optional.
**Copy** puts the preview on your clipboard. **Save feedback** creates a
plain-text JSON file. Neither action submits an issue.

- **Invited testers** can use the private feedback link in their invitation.
  Other testers with access can read the issue.
- **Public feedback** goes in the [bug form](https://github.com/adhfult/cybersnipe/issues/new?template=bug_report.yml).
  The app opens a blank form and leaves the decision to paste and submit to you.
- **Security or privacy concerns** belong in the [private reporting process](SECURITY.md).
  Never post credentials, logs, real cases or identifying screenshots.

## Documentation

| I want to… | Start here |
| --- | --- |
| Set up a workspace and providers | [Setup guide](docs/SETUP.md) · [Desktop and standalone](docs/STANDALONE.md) |
| Understand the autonomous pipeline | [Pipeline contract](PIPELINE.md) · [Architecture](docs/ARCHITECTURE.md) · [Autonomy harness](docs/AUTONOMY.md) · [Research playbook](docs/RESEARCH_PLAYBOOK.md) |
| Enable and run live hunting safely | [Live hunting opt-in](docs/LIVE_HUNTING.md) · [Field-trial protocol](docs/FIELD_TRIAL.md) · [Advanced testing](docs/ADVANCED_TESTING.md) |
| Configure automation and schedules | [Local automation](docs/AUTOMATION.md) |
| Check or recover a workspace | [Health and diagnostics](docs/MAINTENANCE.md#health-and-diagnostics) · [Backups and migration](docs/MAINTENANCE.md#backups-and-migration) |
| Assess the security model | [Threat model](docs/THREAT_MODEL.md) · [Owner review](docs/ASSURANCE.md#owner-review) · [Independent review](docs/REVIEW.md) |
| Verify a build or develop offline | [Release checks](docs/RELEASE.md) · [Offline development](docs/OFFLINE.md) · [Changelog](CHANGELOG.md) |
| Evaluate the desktop beta | [Measurements and limits](docs/DESKTOP_PERFORMANCE.md) · [Accessibility](docs/DESKTOP_ACCESSIBILITY.md) · [First-session study](docs/BETA_STUDY.md) |
| Browse local cases or workspace health | [Interactive terminal](docs/TERMINAL.md) |
| Contribute | [Contributing](CONTRIBUTING.md) |

## License

You may choose the [MIT License](https://github.com/adhfult/cybersnipe/blob/main/LICENSE-MIT)
or [Apache License 2.0](https://github.com/adhfult/cybersnipe/blob/main/LICENSE-APACHE)
for CyberSnipe's original work. The [combined notice](LICENSE) preserves the
original MIT attribution and includes both texts. See
[third-party notices](docs/THIRD_PARTY_NOTICES.md) for the separate licenses
of bundled software, fonts and dependencies.
