<p align="center">
  <img src=".github/assets/logo.png" width="96" height="96" alt="CyberSnipe blue bird">
</p>

<h1 align="center">CyberSnipe</h1>

<p align="center">
  <strong>Fail-closed autonomous bug-bounty research, discovery and evidence review for the desktop and command line.</strong>
</p>
<p align="center">
  <a href="https://github.com/adhfult/cybersnipe/actions/workflows/maintenance.yml"><img src="https://github.com/adhfult/cybersnipe/actions/workflows/maintenance.yml/badge.svg?event=pull_request" alt="Offline maintenance on pull requests"></a>
  <a href="#beta-status"><img src="https://img.shields.io/badge/desktop-beta-7959df" alt="Desktop beta"></a>
  <a href="docs/OFFLINE.md"><img src="https://img.shields.io/badge/Python-3.11%2B-3776ab" alt="Python 3.11 or newer"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-28795c" alt="MIT or Apache 2.0"></a>
</p>
<p align="center">
  <a href="#what-cybersnipe-does">What it does</a> ·
  <a href="#autonomous-campaign">Autonomous campaign</a> ·
  <a href="#pipeline-and-research-lanes">Research pipeline</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#safety-model">Safety</a> ·
  <a href="#documentation">Documentation</a>
</p>

> [!NOTE]
> **CyberSnipe is in beta.** The source code is public. The desktop testing group
> is invite-only. Features and file formats may change, so use sample data
> and back up existing workspaces before upgrading.

<p align="center">
  <img src=".github/assets/welcome.png" width="900" alt="CyberSnipe welcome screen with a private workspace folder selector and Create workspace button">
</p>

CyberSnipe is a self-hosted, multi-platform bug-bounty research engine with a
desktop app and full CLI. It syncs authorized public programs, watches Day-0
scope changes, mines pinned source repositories and passive intelligence,
ranks promising leads, runs a multi-role AI research pipeline inside isolated
sandboxes, verifies findings with reproducible evidence and independent
cross-family review, and prepares platform-native report drafts.

**Public report submission is never autonomous.** Every report requires
independent review and explicit, per-report owner approval. CyberSnipe is
designed for authorized, cash-paying bug-bounty programs only and fails closed
when scope, payability, evidence or approval is missing, stale or ambiguous.

## What CyberSnipe does

- **Multi-platform program sync and scope intelligence.** Adapters cover
  HackerOne, Bugcrowd, Intigriti, YesWeHack, Huntr, Immunefi, HackenProof and
  direct vendor programs, with community mirrors and public sources. Day-0
  scope diffs surface newly added or changed assets before they are widely
  picked over.
- **Autonomous research and discovery lanes.** A campaign loop can run
  Day-0 scope-diff sniper, verified source-asset recon, cached AST/secret
  sweeps, diff-enriched fix-bypass mining and optional JavaScript/Wayback
  mining. Leads are qualified, scored and ranked in a `LeadQueue` with
  per-cycle caps, cooldowns and pinned-ref enforcement.
- **Multi-role AI pipeline.** Scout, lead analyst, planner, researcher,
  fixer, report writer, independent reviewer, second-opinion reviewers and
  submitter-draft stages coordinate through a SQLite board and strict lineage.
  Model routing supports cloud and OpenAI-compatible providers, per-role
  models, cost caps and circuit breakers; no local model or server is required.
- **Evidence-first verification.** Findings must survive payability and
  policy-quote checks, scope freshness, duplicate searches, reproducible PoC
  evidence, independent cross-family review and, when a patch is available,
  mechanical before/after fix tests.
- **Sandboxed execution and scoped egress.** Workers run in Bubblewrap
  sandboxes with an empty network namespace. The only outbound path is a
  host-side Unix-socket scope proxy, with browser CDP interception as a second
  layer. Lightpanda is bundled on Linux and macOS desktop builds; Chromium
  Headless Shell is bundled on Windows desktop builds.
- **Desktop workflow and CLI.** The desktop app provides workspace onboarding,
  Setup for providers/keys/roles/rules, Autonomy Start/Stop with live activity
  and metrics, Findings, Health, Maintenance and an offline case-review
  workspace. The same launcher runs the full CLI for automation and servers.
- **Local maintenance and privacy.** Diagnostics, verified backups, restore
  drills and a read-only loopback maintenance dashboard work without agents or
  external services. Secrets live only in the workspace `.env` (mode `0600`)
  or environment variables, never in YAML or packaged builds.

## Beta status

The current source is the **0.4.2 candidate**. Desktop builds target Windows
x64 and ARM64, macOS Intel and Apple silicon, and Linux x64. Check
[GitHub Releases](https://github.com/adhfult/cybersnipe/releases) for published
builds and verification instructions. GitHub's automatic source archives
contain source code. If there is no release for your system, use the source
checkout quick start below.

> **Upgrading an existing workspace?** Back up your database before opening it.
> Schema 3 retires outstanding legacy approvals. Keep each backup with its
> manifest and protect its identity separately. Read the
> [recovery guide](docs/ASSURANCE.md#restore-quarantine) first.

## Autonomous campaign

The desktop **Autonomy** page and `campaign` CLI share one fail-closed campaign
engine. A cycle:

1. Syncs enabled program catalogs and computes Day-0 scope diffs.
2. Runs enabled discovery lanes against qualified, cash-paying, in-scope
   programs and pinned source assets.
3. Qualifies and ranks leads in `LeadQueue` using lane priority, payability,
   fixability, freshness and cooldown rules.
4. Enqueues cases and tasks and drains the orchestrator through the research
   pipeline.
5. Records tasks, findings, evidence, review state, costs and activity for
   inspection in the desktop app or CLI.

Live dispatch is off by default. Starting an autonomous campaign requires an
explicit operator opt-in:

```sh
./CyberSnipe campaign --workspace ~/bounty-workspace --once
./CyberSnipe campaign-status --workspace ~/bounty-workspace --json
./CyberSnipe campaign --workspace ~/bounty-workspace --enable
./CyberSnipe campaign --workspace ~/bounty-workspace --disable
```

`--enable` (or the desktop **Start** confirmation) writes
`pipeline.dispatch_enabled: true` and the consistent
`state/scout_dispatch.enabled` marker; a missing, malformed or disagreeing
marker blocks the CLI. Safe defaults remain `dispatch_enabled: false`,
`cron_paused: true` and `allow_active_testing_default: false`. Discovery lanes
and caps are configured in `config/pipeline.yaml`; source assets require exact
pinned refs (tag/commit) via `discovery.pinned_refs`, and unpinned source
assets fail closed. Public report submission is never autonomous.

### Pipeline and research lanes

| Stage or lane | What it does |
| --- | --- |
| **Scope sync and payability** | Refreshes multi-platform catalogs, enforces fresh (`<= 24h`) scope, screens for cash-paying programs and accepted payout currencies, and verifies policy quotes. |
| **Day-0 scope diff** | Detects newly added or changed assets and turns them into high-priority leads. |
| **Source-asset recon** | Researches verified, pinned source repositories and scores fixability before deeper work. |
| **AST and secret sweep** | Runs cached AST/secret analysis across supported languages to surface reachable sinks and suspicious patterns. |
| **Fix-bypass miner** | Enriches diffs from security fixes to look for incomplete patches and adjacent vulnerable paths. |
| **JS/Wayback mining** | Optional passive discovery for historical routes, endpoints and exposed client-side clues. Off by default. |
| **Scout** | Reads public catalogs and policies only; never contacts target assets; produces validated handoff and scope packets. |
| **Lead analyst and planner** | Traces reachability, guards and callers, then builds SHA-cached plans and ordered `checklist.json` hypotheses. |
| **Researcher** | Works inside a sandbox with evidence-scaled budgets, watchdog stagnation limits and strict scope-checked egress; settles `NO FINDING` quickly and pivots branches. |
| **Fixer** | Produces minimal patches and before/after tests, proving unfixed fails and patched passes offline when a source repository is fixable. |
| **Report writer** | Runs duplicate searches across platform feeds, GitHub Advisories/Issues/PRs and OSV.dev, then writes platform-native drafts. |
| **Independent reviewer** | Reproduces the finding in a read-only case sandbox, excludes the researcher's model family, rechecks scope and duplicates, and records a review decision. |
| **Second opinion** | Optional. When unassigned, it is skipped after the reviewer PASS. When assigned, runs parallel adversarial checks and fails closed on errors, dissent or fewer than two distinct non-reviewer model families agreeing. |
| **Submitter (owner-gated)** | Defaults to inspect-and-draft only. Any public submission needs fresh verified cash/scope, complete evidence packet, fresh independent review, a valid second opinion when `second_opinion` is assigned and a single-use `scope_hash`-bound owner approval. |

Supporting modules include passive intel adapters (`crtsh`, `github_gitlab`,
`nvd_epss`, `osv`, `wayback`, `sourcify_defillama`), discovery helpers
(`advisory_miner`, `exposure_scanner`, `lead_queue`) and platform duplicate
search. Optional external tools such as `semgrep`, `ast-grep`, `nuclei`,
`ffuf`, `gitleaks`, `katana`, `httpx`, `slither`, `foundry` and `ripgrep` are
used only when installed and configured.

### Safety model

- **Fail closed.** Missing, stale, ambiguous, paused or non-paying scope blocks
  work. Denials are stops, never prompts to route around a guard.
- **Scope and authorization.** Every active request must pass fresh scope
  validation, exact origins/path prefixes, exclusions, rate limits and, for
  active testing, an explicit per-program grant. `CONNECT` is restricted and
  browser navigation is intercepted before TLS.
- **Sandboxed by default.** Workers run with an empty network namespace,
  read-only toolchains and no direct network access. The host-side `0600`
  Unix-socket scope proxy injects safe-harbor headers and repository tokens
  without exposing secrets inside the sandbox.
- **No dangerous testing.** No denial of service, auth bypass, guessed
  credentials, unnecessary data access, destructive testing, CAPTCHA/anti-bot
  bypass or live blockchain transactions. Web3 testing runs only against
  local forks.
- **Owner approval for submission.** Reports are drafts until a human
  independently reviews the finding and approves that exact report. Approval
  is fresh, single-use and bound to the case, finding and scope hash.
- **Zero findings is acceptable.** The pipeline never fabricates findings,
  evidence, duplicates, policy quotes, reviews or approvals.

## Quick start

### Desktop beta

Download the build for your platform from
[GitHub Releases](https://github.com/adhfult/cybersnipe/releases), verify it
against the published checksum, extract or open it, and create a private
workspace (default `~/bounty-workspace`). Then:

1. Open **Setup** to configure providers, models and roles, platforms and
   rules, and discovery lanes. New workspaces start without providers or role
   assignments, so offline work needs no provider key. **Add provider** includes
   presets for OpenAI, OpenCode, OpenCode Go, RouterPlus and custom
   OpenAI-compatible endpoints. API keys are stored only in the workspace
   `.env` (mode `0600`).
2. Open **Autonomy**, review the safeguards, and choose **Start** to run the
   autonomous campaign. Watch the live activity log, task/finding metrics and
   spending.
3. Review **Findings**, **Health** and **Maintenance** as needed. Public report
   submission still requires explicit per-report approval.

Desktop builds bundle Python, SQLite, Tk, fonts, PyYAML and application code.
Linux x64 and macOS Intel/Apple Silicon builds also bundle Lightpanda 1.0.11;
Windows x64/ARM64 builds bundle Chromium Headless Shell 159.0.8154.112.
External tools, full Chromium/Edge and credentials are operator-supplied.

| Computer | Download | Start |
| --- | --- | --- |
| Windows 10/11, Intel or AMD | `CyberSnipe-Beta-Windows-x64.exe` | Double-click |
| Windows on ARM | `CyberSnipe-Beta-Windows-ARM64.exe` | Double-click |
| macOS 13+, Apple silicon | `CyberSnipe-Beta-Mac-Apple-Silicon.zip` | Extract and open CyberSnipe.app |
| macOS 13+, Intel | `CyberSnipe-Beta-Mac-Intel.zip` | Extract and open CyberSnipe.app |
| Linux x86-64, glibc and X11/XWayland | `CyberSnipe-Beta-Linux-x64.tar.gz` | Extract and open CyberSnipe |

### From a source checkout

With Python 3.11 or newer on Linux, WSL or macOS:

```sh
PYTHONPATH=src python3 -m bounty_hunter.cli setup --workspace ~/bounty-workspace
PYTHONPATH=src python3 -m bounty_hunter.cli doctor --workspace ~/bounty-workspace
PYTHONPATH=src python3 -m bounty_hunter.cli status --json
PYTHONPATH=src python3 -m bounty_hunter.cli campaign --workspace ~/bounty-workspace --once
```

Or use the desktop launcher for the full CLI:

```sh
./CyberSnipe setup --workspace ~/bounty-workspace
./CyberSnipe doctor --workspace ~/bounty-workspace
./CyberSnipe campaign-status --workspace ~/bounty-workspace --json
```

`setup` copies safe config examples into the workspace `config/`
(`pipeline.yaml`, `routing.yaml`, `platforms.yaml`, `harnesses.yaml`,
`sandboxes.yaml`), copies the packaged prompt overlays into
`config/prompts/`, creates `.env.example` with variable names only and
`prompts/`. It never creates `.env`, never overwrites existing files, supports
`--dry-run` and `--json`, writes no secrets, leaves dispatch and active testing
off, and does not create `state/`. The example routing starts with no active
providers or role assignments, so a clean setup needs no provider key and
emits no provider-key warnings. `.env.example` lists only variables referenced
by the workspace's enabled integrations; copy it to a private `.env` (mode
`0600`) and add keys only for providers or integrations you configure, or
enter provider keys in the desktop **Setup** page. Never commit real values.

Configure model providers and per-role models in `config/routing.yaml`.
Credentials are environment variables named by `api_key_env` (for example
`DEEPSEEK_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
`OPENCODE_API_KEY`, `ROUTERPLUS_API_KEY`, `OPENAI_COMPAT_API_KEY`). Provider
and role examples, including optional local `llama.cpp`
(`local_llama_server`), are commented in `config/routing.example.yaml`; they
are used only after you configure them. Unused or optional providers do not
block readiness, and API keys/`api_key_env` are optional for keyless or local
providers. Role assignments are optional, including `second_opinion`. When
`second_opinion` is unassigned it is skipped after the reviewer PASS and does
not block campaigns, so one configured model provider/API key can start a
campaign. When assigned, it requires at least two distinct non-reviewer model
families and fails closed on errors, dissent or insufficient consensus. Use
`prompt show` to preview composed per-role, per-model and per-job prompts.

See the [setup guide](docs/SETUP.md) and
[desktop and standalone guide](docs/STANDALONE.md) for the full workspace
layout, platform setup and automation controls.

### Try an offline case

The desktop **Cases** page and `cases` CLI compare local text or flat JSON
files, track history and review drafts without API keys, models or network
access:

```sh
PYTHONPATH=src python3 -m bounty_hunter.case_cli sample -o example.json
PYTHONPATH=src python3 -m bounty_hunter.case_cli check example.json --json
```

Look for `"summary": {"In review": 1}`. The check reads the saved case without
submitting anything. Keep files containing your own observations outside the
repository.

## Desktop tour

| Page | What you can do |
| --- | --- |
| **Setup** | Choose a workspace and configure providers, models, roles, platforms, rules and discovery lanes. A fresh desktop workspace starts with no provider selected. |
| **Autonomy** | Start or stop an autonomous campaign, watch live activity, and inspect task, finding and spending metrics. Check why work is blocked. |
| **Findings** | Inspect evidence, review decisions and report drafts before anything goes to a program owner. |
| **Cases** | Compare local files, filter cases and save history with the project. |
| **Health** | Review local diagnostics and preview what an export will contain. |
| **Maintenance** | Check workspace health, backups and restore drills, and optionally open the loopback maintenance dashboard. |
| **About & Feedback** | Find the build version and prepare a sanitized local problem report. |

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/review.png">
    <img src=".github/assets/review-light.png" width="900" alt="Retention review shows 45 days observed against 30 expected, with two matching fields and a draft awaiting review">
  </picture>
</p>

## Trust and privacy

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

## Documentation

| I want to… | Start here |
| --- | --- |
| Set up a workspace and providers | [Setup guide](docs/SETUP.md) · [Desktop and standalone](docs/STANDALONE.md) |
| Understand the autonomous pipeline | [Pipeline contract](PIPELINE.md) · [Architecture](docs/ARCHITECTURE.md) · [Research playbook](docs/RESEARCH_PLAYBOOK.md) |
| Configure automation and schedules | [Local automation](docs/AUTOMATION.md) |
| Check or recover a workspace | [Health and diagnostics](docs/MAINTENANCE.md#health-and-diagnostics) · [Backups and migration](docs/MAINTENANCE.md#backups-and-migration) |
| Assess the security model | [Threat model](docs/THREAT_MODEL.md) · [Owner review](docs/ASSURANCE.md#owner-review) · [Independent review](docs/REVIEW.md) |
| Verify a build or develop offline | [Release checks](docs/RELEASE.md) · [Offline development](docs/OFFLINE.md) · [Changelog](CHANGELOG.md) |
| Contribute | [Contributing](CONTRIBUTING.md) |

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
