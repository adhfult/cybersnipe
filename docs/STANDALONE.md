# CyberSnipe desktop beta and standalone maintenance

## Desktop beta

Desktop builds are invite-only during the beta. By default the app opens a
real workspace (default `~/bounty-workspace`; the selected workspace is saved
in `~/.cybersnipe/workspace.json`) with onboarding to create or select one. It
bundles Python, SQLite, Tk, fonts, PyYAML and the full CyberSnipe application
code. Linux x64 and macOS Intel/Apple Silicon desktop builds also bundle the
pinned Lightpanda 1.0.11 browser runtime, while Windows x64 and ARM64 desktop
builds bundle Chromium Headless Shell 159.0.8154.112 (Chrome for Testing;
Windows ARM64 uses the x64 build via Windows emulation). Full Chromium/Edge
remains external. A tester needs
no terminal, Python installation, administrator access, Hermes profile, API key
or local server/AI model to use the local dashboard and sample workflow.

### Desktop controls

**Setup guide** has three short sections covering the workspace, privacy and
desktop tools. Use Tab and Enter to navigate and Escape to close the guide.
Open **Commands** on the welcome screen or sidebar (**Menu** at compact
widths). Type to filter, use the arrow keys to select an item and press
Enter to choose it. Escape returns focus to the previous control. Search
for **shortcuts** to see the keyboard reference.

| Action in the main window | Windows and Linux | macOS |
| --- | --- | --- |
| Search commands | Ctrl+K | Cmd+K |
| Appearance and accessibility | Ctrl+, | Cmd+, |
| Hide workspace | Ctrl+Shift+P | Cmd+Shift+P |
| Setup guide | F1 | F1 |
| Refresh | F5 | F5 |

**Appearance & accessibility** offers three text and control sizes, light
and dark themes, high contrast and reduced motion. Apply saves these choices
locally in `~/.cybersnipe/appearance.json` in a regular desktop session.
The toolbar theme button changes only the current session. Windows and macOS
motion preferences and `CYBERSNIPE_REDUCED_MOTION=1` take precedence. The bird
lands after eight seconds of visible flight across pages. Click the animation
or focus it and press Space or Return to pause, resume or replay it.

**Privacy mode** replaces the main panel with a fictional comparison. Close
other CyberSnipe windows first. Check the privacy banner before sharing.
**Reveal workspace** asks for confirmation and returns to the previous page.
This covers only the main window, leaves background work running and does
not protect other apps, notifications, the clipboard or files. The cover
ends when you close the app. It is a presentation feature, not a screen lock.

The window uses CyberSnipe’s name and icon. On Windows it registers a dedicated
taskbar identity before opening the first window. The bundled Python runtime
can still appear in Task Manager.

### Go-live readiness

Open **Go live** (shield icon in the sidebar, or search Commands for **Open Go
live**) before enabling any live work. The page is read-only until you press
**Enable live hunting**: it explains what an authorized target and scope mean,
then lists the exact blockers, warnings, next steps and local paths checked by
the zero-network readiness guide. Fix every blocker first (fresh verified
paying scope and loopback scope proxy; for active testing, either a current
owner-approved grant under `state/active-testing/` or one-click setup when the
only missing piece is that grant). The owner can also use a persistent blanket
approval at `state/active-testing/BLANKET_APPROVAL.json` that covers future
live targets without re-approval or expiry and is revoked immediately by
deleting the file or marking it not approved/revoked. If active testing has no
grant yet and no other blocker, **Enable live hunting** can create that
persistent approval for you in one explicit step, using safe defaults (GET/HEAD,
0.2 RPS, no expiry) and never overwriting an existing grant or blanket file.

The opt-in selections for active online testing and continuous scheduling
start checked, but live hunting stays **off** until you separately confirm
written authorization and owner approval. **Enable live hunting** is disabled
until that acknowledgement is checked and either the guide is ready for the
selected options or one-click setup is available for the missing grant.
Enabling records a backup and audit entry and updates the same pipeline gates
as `bounty-hunter go-live`; in the explicit active-testing one-click path it
may also create `BLANKET_APPROVAL.json` and roll it back if enabling fails. It
does not change scope files, legacy grants, or proxies, enable autonomy
schedules, or submit reports. **Disable live hunting** restores safe defaults.
Once a valid scope, owner-approved grant and proxy are present, active online
requests run without further per-request approval; all other scope, grant,
proxy and report-submission gates still fail closed. Public report submission
still requires independent review plus explicit per-report owner approval. See
[guided live hunting](LIVE_HUNTING.md) for exact file formats and limits.

### Daily spend

Open **Health → Daily spend** or search Commands for **Daily spend**. The
cards show USD since midnight UTC for this workspace. The breakdown gives
router totals, call counts and the names of currently configured key variables.
Routers sharing a variable appear together under that name. No credential
values are needed. A key rotation or an account shared between workspaces
cannot be reconstructed from this ledger. Use your provider's invoice for
account totals, credits and subscription adjustments.

- A positive recorded amount counts once. It may already include an estimate.
- **~** means the display also used today's configured token prices for
  zero-amount calls. Provider-specific rates take priority over model rates.
  The optional `cached_input` price per million applies to the cached subset
  of input tokens. Otherwise the full input uses the standard rate.
- **+** marks a subtotal with unpriced calls. **Unpriced** means there is no
  positive subtotal to show. A configured local provider with zero recorded
  cost needs no rate. **Unknown** means the ledger could not be read.
- **<$0.01** keeps small charges visible. Open the breakdown for more precision.
  The report reads local data only. It leaves the ledger and spending limits
  unchanged. Refresh Health to update a snapshot.

### Monthly statements, privacy and recovery

Open **Health → Statements** for the [daily chart, provider invoice comparison
and statement exports](STATEMENTS.md). Use **About & Feedback → Privacy &
storage** to review local recording and erasure choices. For interrupted
sessions and moving projects, see [Cases → Recovery](CASE_RECOVERY.md).
Enable recovery before editing. It saves completed case changes only.

### Saving and reporting desktop problems

Unsaved Setup edits survive a refresh, a theme change or a trip to another
tab in the same session. Save each section separately. Saving a section
reliably clears its unsaved-changes indicator. Clearing provider, model or
second-opinion candidate fields removes the corresponding saved assignments.
**Discard edits** clears all pending Setup edits after confirmation. Switching
workspaces or closing the app prompts before discarding unsaved work. A crash
or forced exit can still lose edits held in memory.

**About & Feedback** shows the version, a fingerprint of the desktop UI
files, and the operating system and runtime. **Diagnostics** previews the
exact report before you save it. It contains those details, the theme and
configuration failure and warning counts. A null count is unavailable.
It omits logs, paths, credentials, case data and free-form feedback.

**Feedback** previews the area and your three answers. Use **Edit** to
correct your text. Remove identifying details before sharing. You can
include diagnostics and session measurements by checking the box. The
[measurement guide](DESKTOP_PERFORMANCE.md) explains the fields and optional
interruption check. Copying places the exact preview on the system clipboard.
Saving creates an unencrypted JSON file. Choose a new filename each time.

Invited testers should use their private feedback link. **Open public bug
form** launches a blank GitHub form in your browser without adding any
report content to the URL. Review what you paste before you submit it.
Use the [security policy](../SECURITY.md) for sensitive reports.

### Product workflow

1. If you have an invited beta build, check its version and verification instructions before opening it.
2. On first run, create or select a workspace. The default is
   `~/bounty-workspace`; the preference is persisted in
   `~/.cybersnipe/workspace.json`.
3. Open **Setup** to configure providers, models and roles, platforms and
   rules, and pipeline/discovery lanes, and to enter API keys. **Add provider**
   offers presets for OpenAI, OpenCode, OpenCode Go, RouterPlus and custom
   OpenAI-compatible endpoints (`OPENAI_API_KEY`, `OPENCODE_API_KEY`,
   `ROUTERPLUS_API_KEY`, `OPENAI_COMPAT_API_KEY`). API keys are stored only in
   the workspace `.env` (mode `0600`), never in YAML.
4. Open **Autonomy** and choose **Start** to run an autonomous campaign
   (scope sync, discovery lanes, lead qualification/ranking, case/task enqueue
   and orchestrator drain). **Stop** ends the running campaign loop. Starting
   requires explicit dispatch opt-in; the GUI confirmation writes
   `pipeline.dispatch_enabled: true` and the consistent
   `state/scout_dispatch.enabled` marker.
5. Watch the live activity log, current cycle/phase and task/finding metrics.
   The **Autonomy** progress card also shows the last cycle's counts and errors,
   rejected/skipped lead reasons, and blocked/no-progress notes. Review
   **Findings** and use **Health**, **Cases** and **Maintenance** as needed.
6. Public report submission is never autonomous. Review each finding and give
   explicit per-report owner approval before submission.

### Offline case review

Choose **Cases** in the sidebar. In the offline demo, choose **Open cases** on the home screen. **Home** returns to the tool chooser without closing the project.
This workspace compares values supplied by a tester. It runs locally and does
not make model calls, contact targets or grant approval to submit anything.

- No arguments or `--gui` opens the product workspace GUI (workspace onboarding
  plus the pages below).
- `--self-test` runs the GUI self-test.
- Any other arguments run the full `bounty-hunter` CLI, for example
  `./CyberSnipe --help`, `setup --workspace ~/bounty-workspace`,
  `doctor --workspace ~/bounty-workspace`, `tick --workspace ... --json`,
  `status --json`, `board`, `approve`, `verify`, `prompt show`,
  `notify flush`, `run`, `sync`, `diff`, `campaign` or `campaign-status`.

### Desktop provider defaults

New desktop and CLI workspaces start with no providers, models or assigned
credentials, and `.env.example` lists only variables referenced by active
integrations. Provider and role examples are commented and optional, including
`second_opinion`; the app never requires any provider account, API key,
`api_key_env` value or role assignment to open the desktop, complete setup or
compare offline cases. When `second_opinion` is unassigned it is skipped after
the reviewer PASS, so one configured provider/API key can start a campaign. If you enter an API key without an env var name, Setup
derives one from the provider name. **Add provider** opens on **Custom** with
empty fields.
OpenCode and RouterPlus have existing presets. OpenKodo and Nexus Pro are
marked **name only** and leave connection settings blank. Changing presets
clears any unsaved key in that dialog.

For older workspaces that still match a previously shipped sample (or the
shipped example file exactly), **Setup → Clear sample providers** appears. It
asks for confirmation, keeps the private key file and preserves budgets and
role constraints. It cannot reset customized routing or run while Setup has
unsaved edits.

### Reading desktop diagnostics

**Setup → Review in Health** checks saved settings. Unsaved form edits stay
in memory. Health groups missing job files and legacy sample providers
separately from local work. **Integration details** shows the original counts,
individual file references and unset variable names. A name in that list
does not mean every user needs that account. A missing integration file is
still missing, even when it has no effect on local comparisons.

If the sample providers appear in an older workspace, use **Clear sample
providers** only if you want to remove those exact sample assignments.
Edited settings are never reset automatically. No keys or external job
files are needed for **Cases**. The desktop display does not change validation
or authorize external work.

### GUI pages

- **Setup**: edit providers/models/roles (`config/routing.yaml`), platforms
  and rules (`config/platforms.yaml`), and pipeline/discovery settings
  (`config/pipeline.yaml`). **Add provider** includes presets for OpenAI,
  OpenCode, OpenCode Go, RouterPlus and a custom OpenAI-compatible endpoint
  (with `x-opencode-session` added automatically for OpenCode Go). API keys
  entered here are stored only in the workspace `.env` (mode `0600`) and never
  in YAML.
- **Autonomy**: **Start** and **Stop** the autonomous campaign, view the live
  activity log, and inspect task and finding metrics. While a cycle is running,
  the progress card shows its active cycle and phase; otherwise it shows the
  last cycle's counts and errors. Rejected/skipped lead reasons, failed or
  blocked task details, and blocked/no-progress notes explain why a running
  campaign has not produced new cases or findings. Start requires explicit
  confirmation; Stop ends the active loop and never submits reports. Stopping
  or closing the desktop keeps your saved dispatch gate and
  `state/scout_dispatch.enabled` marker, and a stale `running` state whose
  recorded PID has exited no longer blocks a new Start. Campaign run outcomes
  (completed, failed, stopped and blocked) are also queued through the
  notification outbox. Campaign and status failures show sanitized,
  actionable error details instead of a generic error.
- **Findings**: review finding packets. Public submission still requires
  independent review and explicit per-report owner approval.
- **Health** shows local status and offers a preview of the diagnostic export.
- **Cases**: compare cases, review evidence and export drafts, including the
  three sample cases.
- **Maintenance**: local maintenance status and runs. The **Maintenance page**
  button starts the optional loopback maintenance dashboard described below.

### Offline case workflow details

1. Choose **Guide → Try guided case**. This fictional account has email
   alerts turned off. Choose **Next**, then **Compare** to see the result.
   **New case** starts with blank fields. **Back** keeps your edits.
2. **Open** adds saved cases or projects to the current queue. Reopening one
   file that exactly matches the entire saved list reloads it without duplicates.
   Any unsaved work keeps the original list in place and adds the imported cases.
   **Choose files**
   compares a baseline and an observation file. In an existing queue the
   same action is **Compare files**.
3. When you have multiple cases, search titles, scope and tags or filter by status. **Compare pending**
   handles visible ready cases only. **History** compares consecutive
   snapshots, including missing and extra fields. On the Cases page, use
   **Commands** to search for **Try examples**, **Compare pending**,
   **Show case history**, **Save all cases** or **Open case or project**.
   The list reflects the current selection and filter.
4. Save as a new file before closing. All exports are plaintext. Use only
   sanitized data. Reopening or editing a case always requires fresh review.

| Save action | Contents |
| --- | --- |
| **Save with history** or **Save all cases** | Entire queue, including hidden rows, tags, latest notes and up to 20 comparisons per case. Open it in a fresh session to resume. |
| **Save inputs** | One editable set of inputs and the latest note. Tags and history belong to the project. |
| **Save template** | Expected values only. Choose **New case → Next → Load template** to reuse it. |
| **Export draft** | A local text report after manual review. |
| **Guide → Feedback** | Only the selected area, steps, expected result and actual result. Saved locally for manual sharing. |

Projects support up to 200 cases and 8 MiB per file. Tags are case-insensitive
and limited to 12 per case, up to 32 characters each. **Try examples** loads
three optional cases. [Walk through them](#try-the-case-workflow).

### Compare from the terminal

For paging, keyboard search and read-only history, see
[Browse offline in a terminal](TERMINAL.md).

Use the path to the beta launcher in place of `CyberSnipe`. In a Python
installation of this project, replace `CyberSnipe cases` with `cybersnipe-cases`.

```sh
CyberSnipe cases sample -o example.json
CyberSnipe cases compare expected.txt observed.json --title "Backup drill" --impact "One copy missing" -o drill.json
CyberSnipe cases project example.json drill.json --add-tag demo -o desk.json
CyberSnipe cases check desk.json --tag demo --record checked.json --json --strict
CyberSnipe cases history checked.json --search drill
CyberSnipe cases template drill.json -o baseline.json
```

Use `--search`, `--tag` or `--state` with project, check or history. A project
stores inputs. Use `check --record` to write the selected entries and a new
comparison to another project. Invalid inputs prevent partial saves. Use
`feedback --help` for manual feedback export. Never enter secrets on the
command line or include sensitive values in shared reports.

For example, use `email alerts = On` in expected.txt and `{"email alerts": "Off"}` in observed.json.
The result shows a difference and goes to **In review**. Open drill.json on
the desktop to record a decision. CLI checks never import a review verdict.

| Option | Behavior |
| --- | --- |
| `-o FILE` | Save an editable case from `sample` or `compare`. Existing files are protected. |
| `--json` | Print a results object containing a summary and ordered per-case fields. Includes values. This output is a report, not an editable case. |
| `--strict` | Exit 1 if any field is missing, different or extra. Otherwise valid comparisons exit 0. |
| Invalid input | Exit 2 even in strict mode. Batch checks continue and report each invalid case. |

Use one `name = value` per line or a flat `.json` object of strings, numbers
or booleans. JSON scalars are compared as text. Names ignore case, values
are case-sensitive, and surrounding spaces are trimmed. Duplicate names,
nested objects and nulls are rejected. Use up to 50 entries and 4,096
characters per column. Each input file must be at most 128 KiB.
Missing observations take priority. Differences require an impact statement
before review. Additional fields are shown separately and prevent a match.

Other launcher modes include the default desktop, `--gui`, `--self-test`
and the existing workspace CLI. The desktop **Health** view measures only
its temporary session. It cannot verify an external workspace.

### Set up the CLI and workspace

The same launcher runs the full CLI. On Linux or macOS:

```sh
./CyberSnipe --help
./CyberSnipe setup --workspace ~/bounty-workspace
./CyberSnipe doctor --workspace ~/bounty-workspace
./CyberSnipe status --json
```

The Windows `.exe` takes the same arguments; see the Windows CLI console note
below.

`setup` creates a private workspace from safe examples. It copies
`config/{pipeline,routing,platforms,harnesses,sandboxes}.yaml`, copies the
packaged prompt overlays into `config/prompts/` (`jobs/*.md`,
`families/*.md`), creates `.env.example` (variable names only) and `prompts/`,
and never overwrites existing files. Use `--dry-run` to preview and `--json`
for scripts. It writes no secrets, leaves dispatch and active testing off, and
does not create `state/`.

| Location in the workspace | What it controls |
| --- | --- |
| `config/routing.yaml` | Model providers (`providers`: `type`, `base_url`, `api_key_env`, `family`, `local`), per-role models (`roles`), optional USD `pricing_per_million` rates (per 1M tokens, keyed by `<model>` or `<provider>/<model>`, used when a provider reports $0 cost), cost caps and circuit breakers. Credentials are environment variables named by `api_key_env` (for example `DEEPSEEK_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENCODE_API_KEY`, `ROUTERPLUS_API_KEY`, `OPENAI_COMPAT_API_KEY`); optional local `llama.cpp` (`local_llama_server`) needs no key. No local server, local AI/model or provider key is required for a clean workspace: the example routing starts with no active providers or role assignments, provider examples are commented and used only if the operator configures them, and unused or optional providers do not block readiness. API keys and `api_key_env` are optional for keyless or local providers; role assignments, including `second_opinion`, are optional (skipped after reviewer PASS when unassigned; when assigned, `second_opinion` needs two distinct non-reviewer families and fails closed on errors, dissent or insufficient consensus), and one configured provider/API key can start a campaign when `second_opinion` is unassigned. Commented examples cover OpenAI, Anthropic, Google Gemini, DeepSeek, OpenRouter, OpenCode, OpenCode Go, RouterPlus, custom OpenAI-compatible endpoints and optional local `local_llama_server`; the GUI **Setup** page provides presets and stores API keys only in the workspace `.env` (mode `0600`). Never put secrets in YAML. `prompt show` previews composed prompts. |
| `config/harnesses.yaml` | Execution harnesses (`native` default, `hermes`, `opencode`, `acp_t3`, and `generic_cli` with `command`/`args`) and `mcp_server` tools including `browser_job`. External CLIs and accounts are installed separately and stay disabled unless enabled. |
| `config/sandboxes.yaml` | Sandbox profiles and toolchains (`scout_ro`, `source_*`, `browser_lp`, `reviewer_ro`, `submitter_ro`) and browser engine configuration. |
| `config/platforms.yaml` | Platform adapters and token environment variable names (`H1_API_TOKEN`, `BUGCROWD_API_TOKEN`, `INTIGRITI_PAT`, and others), payability rules and community mirrors. |
| `config/pipeline.yaml` | Autonomy and safety flags, `discovery` lanes and per-cycle caps, jobs and prompt overlays, budgets, `watchdog` thresholds (`max_idle_turns=12` counted once per model turn while identical action loops still stop at 3 repeats), concurrency and notifications. |
| `prompts/` or `config/prompts/` | Prompt overlays. `setup` seeds `config/prompts/` from the packaged overlays without overwriting existing files. |
| `.env.example` | Generated template of environment variable names only for variables referenced by active workspace config (platform, notification and configured providers); `setup` never creates `.env`, and a clean workspace lists no provider keys. Copy it to a private `.env` (mode `0600`) and add only keys you configure. The GUI and direct CLI both load the workspace `.env` (existing environment variables take precedence), and systemd units load `~/bounty-workspace/.env` via `EnvironmentFile`. Never put secrets in YAML or commit real values. |

`doctor` checks the sandbox, tools, RAM budget and configuration, and reports
missing providers or environment variables.

### Autonomous campaign

The GUI **Autonomy** page and the CLI share the same campaign engine:

```sh
./CyberSnipe campaign --workspace ~/bounty-workspace --once
./CyberSnipe campaign --workspace ~/bounty-workspace --interval 60 --max-leads 5
./CyberSnipe campaign-status --workspace ~/bounty-workspace --json
./CyberSnipe campaign --workspace ~/bounty-workspace --enable
./CyberSnipe campaign --workspace ~/bounty-workspace --disable
```

`campaign` accepts `--once`, `--enable` or `--disable`, `--interval N`,
`--fixtures-dir DIR`, `--max-leads N` and `--json`. Each cycle runs scope sync
and enabled discovery lanes (Day-0 scope diff, verified source-asset recon,
cached AST sweep, fix-bypass, and optional advisory/JS lanes), qualifies and
ranks leads in the `LeadQueue`, enqueues cases/tasks and drains the
orchestrator. `campaign-status` reports campaign state and metrics, including
the active cycle/phase and heartbeat while running, plus `last_cycle`,
`last_status`, `last_error` and recent task errors. While a cycle is running the
campaign log and state record its current phase and refresh the heartbeat as the
cycle advances, so a long sync, discovery, drain or finalize step is not silent.

To see why a campaign is running but producing no cases or findings, check the
desktop **Autonomy** progress card for the active phase, the previous/last
cycle counts and errors, rejected/skipped lead reasons, and the blocked or
no-progress notes (for example, no new leads or no qualifying leads). Failed
and blocked tasks show their recorded error reason in the activity/recent-task
area, and `campaign-status --json` plus `state/campaign.log` expose the same
last-cycle, heartbeat and task details from the CLI. A Scout case that selects
no program now reports its blocked reason instead of finishing as a silent
`done`, and stale completed cases no longer keep blocking their target from new
leads.

The campaign is fail-closed and requires explicit dispatch opt-in. `--enable`
(or GUI Start confirmation) writes `pipeline.dispatch_enabled: true` and the
consistent `state/scout_dispatch.enabled` marker; saving the desktop gate
verifies both and surfaces write or verification failures instead of reporting
success. A missing, malformed or disagreeing marker blocks the CLI. The saved
dispatch gate and marker persist when a campaign stops, the desktop campaign
thread exits or the desktop closes; only an explicit disable action turns them
off. Safe defaults remain
`dispatch_enabled: false`, `cron_paused: true` and
`allow_active_testing_default: false`; `--disable` turns dispatch off. Public
report submission is never autonomous and owner approval is always required.

Discovery lanes and caps live in the optional `discovery:` section of
`config/pipeline.yaml` (see `config/pipeline.example.yaml`):
`cycle_interval_seconds`, `max_leads_per_cycle`, `max_repos_per_cycle`,
`cooldown_seconds`, `min_source_fixability`, `lanes` (`day0_scope_diff`,
`scope_recon`, `ast_sweep`, `fix_bypass`, `js_mining`; JS mining is off by
default) and optional `pinned_refs`. Source assets need exact pinned refs
(tag/commit), configured as a map from source asset URL to tag/commit; unpinned
source assets fail closed and are not processed. Unpinned source leads are
rejected during qualification before enqueue with an actionable reason naming
the missing pinned refs, so the rejection is visible in the cycle report and
**Autonomy** page instead of failing silently later.

### Autonomy and safety controls

- `run` starts the orchestrator loop; `tick` runs one queue, reconcile and
  notification pass; `campaign` and `campaign-status` run and inspect the
  autonomous campaign; `sync` and `diff` refresh catalogs and show Day-0 scope
  changes; `status` and `board` inspect work; `approve` and `verify` preview
  and check owner decisions.
- Optional systemd user units in `ops/systemd/` are installed disabled or
  paused. Legacy Hermes cron jobs are also installed paused.
- Safe defaults in `config/pipeline.yaml` are `dispatch_enabled: false`,
  `cron_paused: true` and `allow_active_testing_default: false`. Live dispatch
  and active testing require explicit operator changes and fresh scope and
  grants. Public report submission is never autonomous and always requires
  independent review plus per-report owner approval.
- To enable dispatch intentionally, review the configuration and Safeguards
  checkpoints first, use `campaign --enable` or GUI **Start** confirmation (or
  edit `pipeline.dispatch_enabled`), and keep the
  `state/scout_dispatch.enabled` marker and controls consistent. A missing,
  malformed or disagreeing marker blocks the CLI. On Windows, private
  configuration, state and dispatch marker writes and marker verification use
  hardened file handling. Campaign start and saving Setup rules do not require
  Unix-domain socket support: `scope_proxy` is loaded lazily and fails closed
  with a clear error when Python lacks
  `socketserver.ThreadingUnixStreamServer`, and saving rules persists the
  dispatch gate check/enable state. See
  [preview and dispatch checks](ASSURANCE.md#preview-and-dispatch-checks) and
  [local automation](AUTOMATION.md). Never enable it as part of initial setup.

### Downloads

These filenames describe planned artifacts in `dist/desktop-full/`. They do not indicate public availability.

```text
CyberSnipe-Beta-Windows-x64.exe
CyberSnipe-Beta-Windows-ARM64.exe
CyberSnipe-Beta-Mac-Intel.zip
CyberSnipe-Beta-Mac-Apple-Silicon.zip
CyberSnipe-Beta-Linux-x64.tar.gz
SHA256SUMS
build-metadata.json
```

| Computer | Expected filename | Start |
| --- | --- | --- |
| Windows 10/11, Intel or AMD | `CyberSnipe-Beta-Windows-x64.exe` | Double-click the file |
| Windows on ARM | `CyberSnipe-Beta-Windows-ARM64.exe` | Double-click the file |
| macOS 13+, Apple silicon | `CyberSnipe-Beta-Mac-Apple-Silicon.zip` | Extract in Finder and open CyberSnipe.app |
| macOS 13+, Intel | `CyberSnipe-Beta-Mac-Intel.zip` | Extract in Finder and open CyberSnipe.app |
| Linux x86-64, glibc and X11 or XWayland | `CyberSnipe-Beta-Linux-x64.tar.gz` | Extract with the archive manager and open CyberSnipe |

Use a private computer with enough free temporary space for the runtime
(allow extra space beyond the download for the extracted Python runtime, the
bundled Lightpanda binary on Linux and macOS, or Chromium Headless Shell on
Windows). Keep the original download
separate from personal data.
Verify the downloads against `SHA256SUMS` with
`(cd dist/desktop-full && sha256sum -c SHA256SUMS)` or use the checksum from
the sender. `SHA256SUMS` covers the five artifacts and `build-metadata.json`;
the metadata records the schema and version, each built target's artifact name,
size and SHA-256 digest, and the reviewed `release.sha256`, `uv.lock` and
`standalone/native/runtimes.json` SHA-256 digests. Checksums alone are not
publisher authentication, and this repository ships no production signing key.
If a maintainer signs the release out of band, also require the detached
`SHA256SUMS.sig` and verify it with a separately provisioned, trusted
allowed-signers file that was not supplied inside the download:

```sh
python3 -I tools/desktop_release.py verify dist/desktop-full \
  --signers "$TRUSTED_SIGNERS" --identity "$RELEASE_SIGNER"
```

The verifier checks the OpenSSH signature in the
`cybersnipe-desktop-release` namespace, requires exactly the five full desktop
artifacts plus `build-metadata.json`, and checks every digest, size and regular
non-symlink file without executing binaries, extracting archives or using the
network. These beta builds have no Apple notarization. If the system blocks the
download or launch, stop and report the warning. Leave security controls
enabled. Some Linux hosts restrict running temporary files.

### Full beta capabilities

- `bounty-hunter` CLI: `setup`, `run`, `sync`, `diff`, `tick`, `campaign`,
  `campaign-status`, `verify`, `doctor`, `status`, `board`, `approve`,
  `prompt show` and `notify flush`.
- Autonomous campaign engine: scope sync, discovery lanes with per-cycle caps
  and pinned source refs, `LeadQueue` qualification/ranking, case/task enqueue
  and orchestrator drain, with live cycle/phase heartbeat progress, visible
  rejected/blocked reasons, explicit dispatch opt-in and safe defaults.
- Desktop GUI product workflow: workspace onboarding, **Setup** for
  providers/keys/roles/rules, **Autonomy** Start/Stop with live activity log,
  campaign progress and last-cycle/rejected/blocked details, task/finding
  metrics, and **Findings**, **Health**, **Cases** and **Maintenance** pages.
- Discovery modules: `ast_sweep`, `js_miner`, `exposure_scanner`,
  `advisory_miner`, `scope_diff_sniper` and `lead_queue`.
- Intel adapters: `crtsh`, `github_gitlab`, `nvd_epss`, `osv`, `wayback` and
  `sourcify_defillama`.
- Platform adapters and submission paths. Public submission remains
  approval-gated and is never autonomous.
- Role/LLM pipeline, browser automation, sandboxes, model accounts and harness
  configuration, and reconnaissance/research workflows.
- Vendored PyYAML supports YAML configuration and prompt overlays in the
  isolated runtime. Other optional integrations remain optional or fall back:
  `httpx`/`urllib` fallback, and optional `litellm`, `websockets` and `ruamel`.

The beta preserves fail-closed behavior and approval-gated submissions. It
ships no credentials or live targets. The local case and health dashboard and
the sample workflow remain available by default.

### External requirements and limitations

- Network access for sync, intel feeds and model APIs.
- A workspace created by GUI onboarding or `setup`, with the example configs,
  `.env.example` variable template and `prompts/`.
- API and model credentials configured in the GUI **Setup** page (OpenAI,
  OpenCode, OpenCode Go, RouterPlus or a custom OpenAI-compatible endpoint;
  stored only in the workspace `.env`, mode `0600`) or supplied through
  environment variables referenced by the workspace configuration. The GUI and direct CLI
  load the workspace `.env` (existing environment variables take precedence);
  systemd units load `~/bounty-workspace/.env` via `EnvironmentFile`. `setup`
  creates only `.env.example`, never `.env`; never commit real values.
- Model accounts and keys for LLM-backed roles only when you configure
  providers and assign roles. No local server, local AI/model or provider key
  is required for a clean workspace; the example routing starts unassigned,
  provider examples (including optional `llama.cpp` `local_llama_server`) are
  commented and used only if configured, and unused or optional providers do
  not block readiness. A single configured provider/API key can start a campaign
  when `second_opinion` is unassigned; when `second_opinion` is assigned it
  requires two distinct non-reviewer model families and fails closed on errors,
  dissent or insufficient consensus.
- Pinned refs (tag/commit) in `discovery.pinned_refs` for source assets;
  unpinned source assets fail closed, and unpinned source leads are rejected
  before enqueue with an actionable reason.
- Browser automation on Linux x64 and macOS Intel/Apple Silicon desktop builds
  has Lightpanda 1.0.11 bundled in the extracted runtime at `bin/lightpanda`.
  Windows x64 and ARM64 desktop builds bundle Chromium Headless Shell
  159.0.8154.112 (Chrome for Testing; Windows ARM64 uses the x64 build via
  Windows emulation) at
  `browser/chrome-headless-shell/chrome-headless-shell.exe`. Full Chromium/Edge
  and other external browsers remain operator-supplied.
- External tools such as `semgrep`, `ast-grep`, `nuclei`, `ffuf`, `gitleaks`,
  `katana`, `httpx`, `slither`, `foundry` and `ripgrep`.
- OS sandbox facilities (`bwrap` or containers) for isolated execution.

The beta bundles Python, SQLite, Tk, fonts, PyYAML and application code, plus
the pinned Lightpanda 1.0.11 browser binary on Linux x64 and macOS Intel/Apple
Silicon desktop builds (AGPL-3.0; source
<https://github.com/lightpanda-io/browser/tree/1.0.11>, license text in
[Lightpanda.md](licenses/Lightpanda.md)) and Chromium Headless Shell
159.0.8154.112 on Windows x64 and ARM64 desktop builds (Chrome for Testing;
BSD-3-Clause with third-party notices; short attribution in
[ChromiumHeadlessShell.md](licenses/ChromiumHeadlessShell.md), full notices
packaged as `notices/ChromiumHeadlessShell.txt`; Windows ARM64 uses the x64
build via Windows emulation). It does not bundle full Chromium/Edge, the other
external tools, credentials or live targets.

**Windows CLI console note:** The Windows launcher is a GUI-subsystem binary
using `pythonw.exe` with `-H=windowsgui`. For CLI commands and `--self-test` it
attaches to the parent console when one is available and wires standard input,
output and error; redirected or piped output also works. If it is started
without a console, CLI output has nowhere to appear. Use WSL, Linux or macOS
for an interactive terminal, or redirect output to a file or pipe.

### Try the case workflow

The sample case workflow is available on the **Cases** page.

1. Click **Try examples**, then **Compare pending**. Retention review shows a 30-day expectation
   and a 45-day observation. Backup verification needs evidence. Access
   review matches. The batch skips cases already reviewed.
2. Select **Retention review** and check the evidence. Choose **Request changes**
   to send it back for edits. To keep it, choose **Create draft**, enter a reason and choose
   **Export draft** to save a local text report. The decision records
   one tester’s opinion. It grants no independent or submission approval.
3. Select **Backup verification**, click **Edit** and add `restore = verified`
   on its own line under Observed. Choose **Compare**. Both expected controls should now match.
4. Use **New case** with sanitized examples only. Enter one `name = value`
   per line. Names ignore case. Values match exactly after trimming.
   Extra observations are listed outside the baseline. Missing values
   require evidence and differences require an impact statement.
5. Use **Save inputs** to preserve inputs and the latest note in a new,
   unencrypted JSON file. **Open** starts a fresh comparison and
   review cycle from those inputs. Editing also clears past conclusions.
   Export the draft separately if you want to keep the original decision.

Use **Setup** to configure providers, API keys, roles and rules, and **Setup
guide** for in-app pointers to the workspace config files, provider and model
setup, harnesses and safety defaults. Use **Guide** for local case help.

Choosing **Check session** starts a temporary session check. Use **Run check** to add another
sample. **Export JSON** saves up to 100 recent checks to a new file you
choose. The report includes timestamps, measurements, warning counts and
safeguard settings. No feedback is sent automatically.

### Browser: maintenance page vs browser automation

**Maintenance page** (renamed from **Browser view**) is optional. Only this
button starts the local loopback maintenance dashboard and asks for a session
password. It binds only to `127.0.0.1`; use the username `maintenance` in the
browser. It is not browser automation and not a remote browser. Never forward
its port. Native Windows keeps the desktop run list in memory and does not
write the POSIX browser history. Close the desktop window to stop the server
and discard temporary files. Close the browser window too if used. A forced
shutdown may leave a temporary directory. To remove the app, delete the
download and extracted app. Keep or delete saved exports separately.

Browser automation is a separate CLI and worker feature. The Lightpanda engine
is configured by the `browser_lp` profile in `config/sandboxes.yaml`
(`browser_engine: lightpanda`) and exposed as the `browser_job` tool in
`config/harnesses.yaml`. On Linux x64 and macOS desktop builds, the pinned
Lightpanda 1.0.11 binary is bundled at `bin/lightpanda` in the extracted
runtime. The launcher sets `CYBERSNIPE_BUNDLED_BIN` to the extracted runtime's
`bin` directory and prepends that directory to `PATH`. Binary lookup order is
an explicit path, `CYBERSNIPE_BUNDLED_BIN/lightpanda`,
`~/.local/bin/lightpanda`, then `PATH`. Windows x64 and ARM64 desktop builds
bundle Chromium Headless Shell 159.0.8154.112 (Chrome for Testing; Windows
ARM64 uses the x64 build via Windows emulation) at
`browser/chrome-headless-shell/chrome-headless-shell.exe` in the extracted
runtime, and the launcher sets `CYBERSNIPE_BUNDLED_CHROMIUM` to that path.
When Lightpanda is unavailable (including all Windows builds), `browser_job`
falls back to Chromium, which on Windows is the bundled Chromium Headless Shell.
Full Chromium/Edge remains an on-demand fallback only for visual or parser needs
and is external/operator-supplied. Browser jobs are dual-layer scope-enforced
and fail closed; active testing still requires fresh scope and a grant
(expiring or persistent blanket approval).

### Rebuild the five downloads

On a Linux x86-64 build machine use host Python 3.12 or 3.13 in a build
virtual environment with Pillow, fonttools, Brotli, zstd, GNU tar and curl.
`tools/build_native.py` extracts the Go toolchain pinned in
`standalone/native/runtimes.json`; no host Go installation is required.
Windows builds use `go-winres` to set the CyberSnipe icon and description
on the launcher and its private copy of the CPython GUI host. The host keeps
its original filename, Python version, manifest and copyright. Task Manager’s
Details tab still identifies the interpreter as `pythonw.exe`.
Scene art falls back to PIL when `rsvg-convert` is unavailable. These are build tools only.

```sh
python3 -m tools.build_native --cache ../desktop-cache --fetch --output dist/desktop-full
(cd dist/desktop-full && sha256sum -c SHA256SUMS)
python3 -m tools.smoke_desktop dist/desktop-full
python3 -m tools.smoke_desktop dist/desktop-full --execute-linux
```

Choose a cache outside the checkout for shared builds. `--fetch` also fetches
the pinned Lightpanda binaries and license for Linux/macOS targets and the
pinned Chromium Headless Shell archive for Windows targets listed in
`standalone/native/runtimes.json`; offline rebuilds from populated cache files
need those files too. Windows builds have no Lightpanda asset because there is
no official Windows release; both Windows x64 and ARM64 targets use the pinned
win64 Chromium Headless Shell archive (ARM64 via Windows emulation). A digest
mismatch fails the build.
Use a fresh output folder and optionally select targets with `--target`
(`win64`, `winarm`, `mac`, `macarm`, `linux`). The builder takes application
sources from the release manifest. The output directory must contain the five
`CyberSnipe-Beta-*` artifacts, `build-metadata.json` and `SHA256SUMS`; a signed
release also has `SHA256SUMS.sig`. For a partial `--target` build,
`build-metadata.json` and `SHA256SUMS` contain only the targets built in that
invocation.

Signing is a separate maintainer action on a trusted workstation with a
private key stored outside the repository. None is shipped or created here.
Provision a separate trusted allowed-signers file and distribute the signer
identity and public key out of band; never trust a signers file supplied only
with the download. The signer validates every checksum and metadata record
before signing, refuses an existing signature, and does not print or copy the
key:

```sh
python3 -I tools/desktop_release.py sign dist/desktop-full \
  --key "$RELEASE_KEY" --identity "$RELEASE_SIGNER"
python3 -I tools/desktop_release.py verify dist/desktop-full \
  --signers "$TRUSTED_SIGNERS" --identity "$RELEASE_SIGNER"
```

Verification defaults to the strict full five-artifact release; use
`--allow-subset` only for an intentional partial `--target` build. For
disposable testing only, `--test` (`--test-only`) uses the
`cybersnipe-desktop-test` namespace and identity and must never be used for a
production release. The launcher checks the embedded payload digest before extracting it to a
fresh temporary directory and starting the isolated interpreter.
Bundled licenses, including the Lightpanda AGPL-3.0 notice on Linux and macOS
and the Chromium Headless Shell BSD-3-Clause and third-party notices on
Windows, are available through **Licenses**.

On each target desktop, exercise launch, workspace onboarding, the Setup,
Autonomy, Findings and Maintenance pages, the case and health dashboard, case
creation, review, reopening, repeat checks, both themes, export, browser login
and normal shutdown. Also exercise the packaged CLI (`--help`, `doctor --json`,
`status --json`) where a console is available; on Windows see the CLI console
note above. Running the executable with `--self-test` exercises the GUI
self-test, including batch comparison, review, draft generation, the health
GUI and a temporary diagnostic export, then exits with a status code.
Cross-compilation and checksums alone cannot verify native launch,
platform permission prompts or publisher trust.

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

The standalone Python wheel is a local maintenance tool for health reports, private backups,
restore drills and diagnostic history. It needs Python 3.11–3.14 with SQLite.
The separate wheel contains no agents, platform adapters, model clients,
writable operational store or operational schema upgrades. It has no runtime
package dependencies. Use JSON configuration for predictable standalone parsing.
The desktop beta above packages the full application; the standalone wheel
remains maintenance-only.

The project uses the same reviewed source files for both CLIs. The separate
wheel installs the `workspace_care` Python namespace and `workspace-care`
command. In the [maintenance instructions](AUTOMATION.md) substitute
`workspace-care` for `bounty-maintenance`. Neither executable needs Hermes.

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
