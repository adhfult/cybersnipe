# Complete Setup Guide (Zero to Running)

This guide walks you from a clean machine to a working CyberSnipe installation with Hermes. Pick **one** of the three tracks below based on your OS:

| Track | OS | Sandbox Isolation | Best For |
|---|---|---|---|
| **Track 1** | **Ubuntu Linux** (22.04 / 24.04 / Pi) | Full (`bwrap` + `scope_proxy`) | 24/7 autonomous hunting (best reliability) |
| **Track 2** | **Windows PowerShell + WSL2** *(Recommended on Windows)* | Full (`bwrap` + `scope_proxy`) | Full safety boundaries while controlling everything from PowerShell |
| **Track 3** | **Native Windows PowerShell** (no WSL2) | None (`terminal.backend: local`) | Quick source-only review, offline guards, and supervised runs |

> **Safety reminder:** By default, all cron jobs are installed **paused**, live scout dispatch is **off**, and active target testing is **off** (source-only). Nothing contacts a live target or submits a report automatically.

## Desktop beta / full CLI quick start (no Hermes)

If you are testing the desktop beta or using the full CLI without Hermes
profiles, start with [Desktop beta](STANDALONE.md#desktop-beta). Open the app to
create or select a workspace (default `~/bounty-workspace`; the preference is
persisted in `~/.cybersnipe/workspace.json`). Use the GUI **Setup** page to
configure providers, models and roles, platforms and rules, discovery lanes and
API keys; **Add provider** has presets for OpenAI, OpenCode, OpenCode Go,
RouterPlus and custom OpenAI-compatible endpoints. Keys are stored only in the
workspace `.env` (mode `0600`), never in YAML. No local server, local AI/model
or provider key is required for a clean workspace: the example routing starts
with no active providers or role assignments, so setup needs no provider
account and emits no provider-key warnings. Provider examples in
`config/routing.example.yaml`, including optional local `llama.cpp`
(`local_llama_server`), are commented and used only if the operator configures
them; unused or optional providers do not block readiness. Provider API keys
and `api_key_env` inputs are optional; Setup derives an env var name from the
provider name if you enter a key without one. Role assignments, including
`second_opinion`, are optional. When unassigned, `second_opinion` is skipped
after the reviewer PASS and does not block campaigns, so one configured model
provider/API key can start a campaign. When assigned, it requires two distinct
non-reviewer model families and fails closed on errors, dissent or insufficient
consensus. Use the **Autonomy** page to
**Start** or **Stop** an autonomous campaign
and watch the live activity log, task/finding metrics and **Findings** page.
The Autonomy progress card shows the active cycle/phase while running, the last
cycle's counts and errors, rejected/skipped lead reasons, failed or blocked
task details and blocked/no-progress notes. Public report submission is never
autonomous and always requires explicit per-report owner approval. Before live
work, open the desktop **Go live** page: it explains authorized target/scope,
lists exact blockers from a read-only readiness guide, and requires a separate
written-authorization/owner-approval acknowledgement even though its active
testing and continuous scheduling opt-in boxes start selected. See
[guided live hunting](LIVE_HUNTING.md).

The same launcher runs the full CLI. On Linux/macOS use `./CyberSnipe`; on
Windows from a source checkout use `CyberSnipe.cmd` (or the packaged Windows
launcher). The POSIX launcher uses the repo-local `.venv/bin/python` when
available (else `python3`), sets `PYTHONPATH` to the checkout's `src/`, and
works from any current directory or through a symlink.

```sh
./CyberSnipe setup --workspace ~/bounty-workspace
./CyberSnipe doctor --workspace ~/bounty-workspace
./CyberSnipe status --json
./CyberSnipe campaign --workspace ~/bounty-workspace --once
./CyberSnipe campaign-status --workspace ~/bounty-workspace --json
```

From a source checkout, use
`PYTHONPATH=src python3 -m bounty_hunter.cli setup --workspace ~/bounty-workspace`
or, after an editable `pip install -e .`,
`bounty-hunter setup --workspace ~/bounty-workspace`.

`setup` copies safe config examples into the workspace `config/`
(`pipeline.yaml`, `routing.yaml`, `platforms.yaml`, `harnesses.yaml`,
`sandboxes.yaml`), copies the packaged prompt overlays into
`config/prompts/` (`jobs/*.md`, `families/*.md`), creates `.env.example` with
variable names only and `prompts/`. It never creates `.env`, never overwrites
existing files, supports `--dry-run` and `--json`, writes no secrets, leaves
dispatch and active testing off, and does not create `state/`. The example
routing starts unassigned, so setup needs no provider key, and `.env.example`
lists only variables referenced by the workspace's active configuration. The
workspace `.env` is loaded by the GUI and direct CLI (existing environment
variables take precedence), and systemd units also load it via
`EnvironmentFile`; never commit real values.

On a fresh workspace, `setup` also accepts an optional provider setup preset:
`--preset local-llama|openai|opencode|opencode-go|routerplus|deepseek|openrouter|anthropic|gemini|custom`
with `--model MODEL` and optional `--base-url URL` (required for `custom`).
Cloud/custom presets require `--model`; `local-llama` requires `--model` or
`--discover-local`. Local discovery is explicit opt-in and loopback-only
(`127.0.0.1`, `::1`, or `localhost`, default `http://127.0.0.1:8080/v1`):
non-loopback hosts are refused, failures exit nonzero with an actionable
message and write nothing, and `--discover-local --dry-run` previews without
writing. A preset generates `config/routing.yaml` with one provider and assigns
each role except optional `second_opinion`; cloud presets add only the chosen
provider's environment variable name with an empty value to `.env.example`
(never a secret). Setup never overwrites an existing `config/routing.yaml`: it
reports the preset as not applied, preserves the file, and explains next steps.
Because a single-provider preset uses one model family, the generated reviewer
entry omits `exclude_family_of_role` and setup warns that the reviewer stage
requires independent cross-family review; add a second provider family and
assign it to `reviewer` before relying on review. Without `--preset`, `setup`
keeps the unassigned safe defaults and provider-free `.env.example`.

`doctor` prints `-> fix: ...` next steps for warnings and failures (and includes
a JSON-safe `remediation` string on every check), covering Python, `bwrap`,
browsers (`lightpanda`/`chromium`), optional toolchains (`ast-grep`, `rg`,
`gitleaks`, `semgrep`, `foundry`), RAM budget, workspace/proxy permissions,
`llama.cpp` health, configuration diagnostics, the CLI entrypoint, and prompt
overlays.

Where settings live in the workspace:

- `config/routing.yaml`: model providers and per-role models. Credentials are
  environment variables named by `api_key_env` (for example
  `DEEPSEEK_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
  `OPENCODE_API_KEY`, `ROUTERPLUS_API_KEY`, `OPENAI_COMPAT_API_KEY`); optional
  local `llama.cpp` needs no key. No local server, local AI/model or provider
  key is required for a clean workspace: the example routing starts with no
  active providers or role assignments. `config/routing.example.yaml` includes
  commented provider examples for OpenAI, Anthropic, Google Gemini, DeepSeek,
  OpenRouter, OpenCode, OpenCode Go, RouterPlus, custom OpenAI-compatible
  endpoints and optional `local_llama_server`; examples are used only if the
  operator configures them, and unused or optional providers do not block
  readiness. API keys and `api_key_env` are optional for keyless or local
  providers; role assignments, including `second_opinion`, are also optional
  (skipped after reviewer PASS when unassigned; when assigned, needs two
  distinct non-reviewer families and fails closed on errors, dissent or
  insufficient consensus).
  The GUI **Setup** page provides presets for OpenAI, OpenCode,
  OpenCode Go, RouterPlus and custom OpenAI-compatible endpoints (OpenCode Go
  adds `x-opencode-session` automatically) and writes keys only to the
  workspace `.env` (mode `0600`). Never put secrets in YAML.
- `config/harnesses.yaml`: execution harnesses (`native` default, `hermes`,
  `opencode`, `acp_t3`, `generic_cli`) and `mcp_server` tools including
  `browser_job`. External CLIs and accounts are installed separately and stay
  disabled unless enabled.
- `config/sandboxes.yaml`: sandbox profiles and toolchains, including
  `browser_lp` and browser engine configuration.
- `config/platforms.yaml`: platform adapters, token environment variable
  names (`H1_API_TOKEN`, `BUGCROWD_API_TOKEN`, `INTIGRITI_PAT`), payability
  rules and mirrors.
- `config/pipeline.yaml`: autonomy and safety flags (`dispatch_enabled: false`,
  `cron_paused: true`, `allow_active_testing_default: false`), optional
  `discovery` lanes and per-cycle caps, jobs and prompt overlays, budgets,
  concurrency and notifications.
- `.env.example`: generated template of variable names only for variables
  referenced by the workspace configuration; `setup` never creates `.env`.
  With the unassigned example routing it lists only platform and notification
  variables, not provider keys. Copy it to a private `.env` (mode `0600`) and
  add only the keys you configure. The GUI and direct CLI load the workspace
  `.env` (existing environment variables take precedence), and systemd units in
  `ops/systemd/` load `~/bounty-workspace/.env` via `EnvironmentFile`; never
  commit real values.
- `prompts/` or `config/prompts/`: prompt overlays. `setup` seeds
  `config/prompts/` from the packaged overlays and keeps any existing files;
  add or edit local overlays there or in `prompts/`; `prompt show` previews
  composed prompts.

The desktop **Maintenance page** button starts only the local loopback
maintenance dashboard on `127.0.0.1` with username `maintenance`; it is not
browser automation. Browser automation is separate: Lightpanda configured by
the `browser_lp` sandbox profile and the `browser_job` tool, with an on-demand
Chromium fallback. See [Desktop beta](STANDALONE.md#desktop-beta) for details.

### Autonomous campaign

The autonomous campaign is fail-closed and requires explicit dispatch opt-in:

```sh
# One pass, status, and explicit opt-in/opt-out
./CyberSnipe campaign --workspace ~/bounty-workspace --once
./CyberSnipe campaign-status --workspace ~/bounty-workspace --json
./CyberSnipe campaign --workspace ~/bounty-workspace --enable
./CyberSnipe campaign --workspace ~/bounty-workspace --disable
```

`campaign` runs scope sync and enabled discovery lanes (Day-0 scope diff,
verified source-asset recon, cached AST sweep, fix-bypass and optional
advisory/JS lanes), qualifies and ranks leads in `LeadQueue`, enqueues
cases/tasks and drains the orchestrator. It accepts `--once`, `--enable` or
`--disable`, `--interval N`, `--fixtures-dir DIR`, `--max-leads N` and `--json`.
`--enable` (or GUI **Start** confirmation) writes `pipeline.dispatch_enabled:
true` and the consistent `state/scout_dispatch.enabled` marker; saving the
desktop gate verifies both and surfaces write or verification failures; a
missing, malformed or disagreeing marker blocks the CLI. On native Windows,
campaign start and saving rules work without Unix-domain socket support:
`scope_proxy` is loaded lazily and fails closed if
`socketserver.ThreadingUnixStreamServer` is unavailable, and saving rules
persists the dispatch gate check/enable state. Safe defaults stay
`dispatch_enabled: false`, `cron_paused: true` and
`allow_active_testing_default: false`. Discovery lanes/caps are configured in
the optional `discovery:` section of `config/pipeline.yaml`; source assets
require exact pinned refs (tag/commit) via `pinned_refs` and unpinned assets
fail closed. Unpinned source leads are rejected during qualification before
enqueue with an actionable reason naming the missing pinned refs, so they show
up in the cycle report and **Autonomy** page instead of failing silently later.

While a cycle is running, the campaign log and state record its current phase
and refresh the heartbeat as the cycle advances, and `campaign-status` exposes
the active cycle/phase and heartbeat alongside `last_cycle`, `last_status` and
`last_error`. If a campaign is running but producing no cases or findings, check
the desktop **Autonomy** progress card for the active phase, previous/last cycle
counts and errors, rejected/skipped lead reasons, and blocked/no-progress notes;
failed and blocked tasks list their recorded error reason. From the CLI use
`campaign-status --json` or `state/campaign.log` for the same details. A Scout
case with no selected program now reports its blocked reason instead of ending
as a silent `done`, and stale completed cases no longer keep blocking their
target from new leads. Public report submission is never autonomous and always
requires owner approval.

Tracks 1–3 below are for legacy Hermes profile installs (`profiles/`,
`install.sh`, `sync_profiles.sh`) and keep cron paused and live dispatch off by
default.

---

## Track 1: Ubuntu Linux (Native)

*Legacy Hermes profile install. For the desktop beta or full CLI without Hermes, see [Desktop beta](STANDALONE.md#desktop-beta) above.*

### Step 1 — Install system prerequisites
```bash
sudo apt update
sudo apt install -y bubblewrap git curl python3
```

### Step 2 — (Recommended) Create a dedicated `hermes` service user
Running the pipeline under its own user isolates autonomous workers from your personal home directory:
```bash
sudo useradd -r -m -d /var/lib/hermes -s /bin/bash hermes
sudo loginctl enable-linger hermes
```
*(Skip Step 2 if you prefer to run under your regular Linux user — everything defaults to `$HOME/bounty-workspace` and `$HOME/.hermes`. If you do create `hermes`, run Steps 4–9 as `sudo -u hermes -H bash -l`.)*

### Step 3 — Verify Bubblewrap (`bwrap`) & Ubuntu 24.04 AppArmor fix
Test that unprivileged network namespaces work:
```bash
bwrap --ro-bind / / --unshare-net true
```
- If it exits silently with code `0`, continue to Step 4.
- If it prints **`Operation not permitted`** (standard on **Ubuntu 24.04+** due to AppArmor userns restriction), install this AppArmor profile once:
  ```bash
  sudo tee /etc/apparmor.d/bwrap <<'EOF'
  abi <abi/4.0>,
  include <tunables/global>

  profile bwrap /usr/bin/bwrap flags=(unconfined) {
    userns,
    include if exists <local/bwrap>
  }
  EOF
  sudo systemctl reload apparmor
  bwrap --ro-bind / / --unshare-net true
  ```

### Step 4 — Install Hermes Agent
Install Hermes Agent as the user who will run the pipeline:
```bash
curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash
source ~/.bashrc
hermes --version
```

### Step 5 — Unpack this repo & run the installer
If you downloaded a ZIP from GitHub, unzip it into `~/bounty-workspace` (or `git clone` it there):
```bash
unzip CyberSnipe-main.zip
mv CyberSnipe-main ~/bounty-workspace
cd ~/bounty-workspace
chmod +x install.sh sync_profiles.sh export_bundle.sh

# 1. Dry run first (changes nothing — review what it will do)
./install.sh

# 2. Apply installation (creates profiles, proxy units, bug-bounty board & PAUSED cron jobs)
./install.sh --apply
```

### Step 6 — Connect an AI model provider
You need at least one authenticated provider on Hermes; no local server or local
AI/model is required. Pick whichever you have:

- **Google AI Ultra (OAuth):**
  ```bash
  hermes auth add google-ai-ultra
  ```
- **OpenAI Codex / ChatGPT:**
  ```bash
  hermes auth add openai-codex
  ```
- **Anthropic / Mistral / Alibaba / OpenRouter / OpenCode Go:**
  ```bash
  hermes auth add <provider>
  ```
  *(If you use `opencode-go`, also enable the local header shim in Step 7: `opencode-go-shim.service`.)*
- **OpenAI / OpenCode / RouterPlus / custom OpenAI-compatible endpoints (desktop beta and full CLI):**
  Use the desktop **Setup** page **Add provider** presets or add a provider to
  `config/routing.yaml` and set `OPENAI_API_KEY`, `OPENCODE_API_KEY`,
  `ROUTERPLUS_API_KEY` or `OPENAI_COMPAT_API_KEY` in the workspace `.env`.
  OpenCode Go adds `x-opencode-session` automatically.

Select a provider and model locally for each profile. The templates do not prescribe an account or model.
```bash
hermes auth status
for p in crew bounty bounty-scout bounty-researcher bounty-reviewer bounty-submitter; do
  echo "=== Configuring model for profile: $p ==="
  hermes -p "$p" model
done
```

### Step 7 — Start the scope-enforcing proxies
```bash
systemctl --user daemon-reload
systemctl --user enable --now hermes-scope-proxy.service hermes-researcher-proxy.service

# Optional: ONLY if you use provider: opencode-go
# systemctl --user enable --now opencode-go-shim.service

# Confirm both proxies are active
systemctl --user is-active hermes-scope-proxy.service hermes-researcher-proxy.service
```

### Step 8 — Run the offline test suite & sandbox proof (required before going live)
Use Hermes's own Python venv so the Kanban and sandbox plugin tests run too:
```bash
PY=$(find "${HERMES_ROOT:-$HOME/.hermes}/installs" -maxdepth 4 -path '*/venv/bin/python3' | head -n 1)
cd ~/bounty-workspace

# 1. Full offline unit test suite (touches no live targets or live board)
"$PY" -m unittest discover -s tests -p 'test_*.py'

# 2. Real Bubblewrap + scope-proxy end-to-end proof (offline loopback)
"$PY" scripts/verify_scope_proxy_e2e.py
```
Expect `OK` from the test suite and `UPSTREAM-OK` (authorized) / `403` (out-of-scope & port 22 denied) / `direct_external: 101` (no direct route) from the e2e verifier.

### Step 9 — Start the host Hermes gateway, resume cron jobs & enable dispatch
Modern Hermes runs **one multiplexed host gateway** (from the default profile) that serves `crew` and every `bounty*` profile automatically:
```bash
# Install & start the host gateway (this is what ticks crew's cron scheduler too)
hermes gateway install
hermes gateway status
hermes -p crew cron list

# Resume the core jobs (all deliver to `local` by default)
hermes -p crew cron resume bounty-scope-provision
hermes -p crew cron resume bounty-progress-watch
hermes -p crew cron resume bounty-scout-hourly
hermes -p crew cron resume bounty-hourly-review
hermes -p crew cron resume bounty-finding-alert
```
Check that jobs tick cleanly (`hermes -p crew cron list`), then turn on live dispatch when ready:
```bash
printf 'enabled\n' > ~/bounty-workspace/state/scout_dispatch.enabled
```
*(Without that file, Scout creates cards in `blocked` status — fail closed by design.)*

---

## Track 2: Windows PowerShell + WSL2 Ubuntu (Recommended on Windows)

*Legacy Hermes profile install. For the desktop beta or full CLI without Hermes, see [Desktop beta](STANDALONE.md#desktop-beta) above.*

This keeps **full Linux Bubblewrap + scope-proxy network isolation** while letting you install and control everything from Windows PowerShell.

### Step 1 — Install WSL2 Ubuntu (skip if you already have Ubuntu in WSL2)
Open **PowerShell as Administrator**:
```powershell
wsl --install -d Ubuntu-24.04
```
Reboot if Windows prompts you, then open **Ubuntu 24.04** from the Start menu and finish creating your Linux username and password.

### Step 2 — Enable systemd inside WSL2
Inside your Ubuntu terminal:
```bash
sudo tee /etc/wsl.conf <<'EOF'
[boot]
systemd=true
EOF
```
Then back in **Windows PowerShell**, restart WSL once:
```powershell
wsl --shutdown
```

### Step 3 — Install Linux prerequisites & Hermes inside WSL Ubuntu
Open Ubuntu again and run:
```bash
sudo apt update && sudo apt install -y bubblewrap git curl python3
bwrap --ro-bind / / --unshare-net true   # if "Operation not permitted", apply Track 1 Step 3 AppArmor fix
curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash
source ~/.bashrc
hermes --version
```

### Step 4 — Install the pipeline from Windows PowerShell
Unzip the downloaded GitHub ZIP anywhere on Windows (e.g., `C:\Users\<you>\Downloads\CyberSnipe-main`), open **Windows PowerShell** in that folder, and run:
```powershell
# If PowerShell blocks local scripts, allow them for your user once:
# Set-ExecutionPolicy -Scope CurrentUser RemoteSigned

# 1. Dry-run preview (changes nothing)
.\windows\Install-Windows.ps1

# 2. Copy onto WSL's Linux filesystem (~/bounty-workspace), fix line endings, and install
.\windows\Install-Windows.ps1 -Apply
```
*(Why it copies into WSL `~/bounty-workspace` instead of running in `C:\...`: Unix domain sockets like `proxy.sock` do not work on `/mnt/c`, and Linux ext4 I/O is much faster.)*

### Step 5 — Authenticate your AI model provider
From **Windows PowerShell**, launch Hermes auth inside WSL:
```powershell
wsl -- bash -lc 'export PATH="$HOME/.local/bin:$PATH"; hermes auth status'
# Example: wsl -- bash -lc 'export PATH="$HOME/.local/bin:$PATH"; hermes auth add openai-codex'
# Or switch profile models:
# wsl -- bash -lc 'export PATH="$HOME/.local/bin:$PATH"; hermes -p bounty-scout model'
```

### Step 6 — Start, test, and manage everything from Windows PowerShell
```powershell
# Start scope proxies + crew gateway (add -WithOpenCodeShim if using opencode-go)
.\windows\Bounty-WSL.ps1 -Action Start

# Run the offline unit tests inside WSL
.\windows\Bounty-WSL.ps1 -Action Test

# Check proxies, gateway, and Kanban board counts
.\windows\Bounty-WSL.ps1 -Action Status

# Resume the 5 core cron jobs when ready
.\windows\Bounty-WSL.ps1 -Action ResumeCore

# Enable live dispatch when ready
wsl -- bash -lc "printf 'enabled\n' > ~/bounty-workspace/state/scout_dispatch.enabled"

# Other day-to-day commands:
.\windows\Bounty-WSL.ps1 -Action Cron     # inspect cron schedule & last runs
.\windows\Bounty-WSL.ps1 -Action Board    # view active/blocked/triage cards
.\windows\Bounty-WSL.ps1 -Action Sync     # sync profiles after code edits
.\windows\Bounty-WSL.ps1 -Action Stop     # stop gateway & proxies cleanly
```

### Optional — Keep WSL2 awake while Windows is running
Create or edit `C:\Users\<your-windows-user>\.wslconfig`:
```ini
[wsl2]
vmIdleTimeout=-1
```
Then run `wsl --shutdown` once for it to take effect. *(Note: if Windows itself goes to sleep, WSL pauses until wake; for 24/7 unattended automation, use Track 1 on an always-on Ubuntu machine or Raspberry Pi.)*

---

## Track 3: Native Windows PowerShell + Native Hermes (No WSL2)

*Legacy Hermes profile install. For the desktop beta or full CLI without Hermes, see [Desktop beta](STANDALONE.md#desktop-beta) above.*

> **Security notice:** Native Windows has **no Linux Bubblewrap (`bwrap`)** and **no Unix-socket scope-proxy mount**. Worker profiles run with `terminal.backend: local` (unsandboxed). Use this track **only** for source-only analysis, offline guard/test checks, and supervised manual sessions — use Track 1 or Track 2 for unattended autonomous hunting.

### Step 1 — Install native Windows Hermes & Python 3
In **Windows PowerShell**:
```powershell
iex (irm https://hermes-agent.nousresearch.com/install.ps1)
```
Close and reopen PowerShell, then verify:
```powershell
hermes --version
python --version
```

### Step 2 — Run the native Windows installer
Unzip the repo, open **Windows PowerShell** in that folder, and run:
```powershell
# Preview first
.\windows\Install-NativeWindows.ps1

# Apply installation (profiles set to terminal.backend: local, cron jobs PAUSED)
.\windows\Install-NativeWindows.ps1 -Apply
```

### Step 3 — Authenticate & pick models
```powershell
hermes auth status
# Authenticate your chosen provider (e.g. hermes auth add google-ai-ultra / openai-codex / anthropic)
# Then set the model for each profile:
foreach ($p in @("crew","bounty","bounty-scout","bounty-researcher","bounty-reviewer","bounty-submitter")) {
    hermes -p $p model
}
```

### Step 4 — Verify & run
```powershell
cd "$env:USERPROFILE\bounty-workspace"

# Run standalone offline guard tests
python -m unittest discover -s tests -p "test_scope_guard.py"
python -m unittest discover -s tests -p "test_pipeline_guard.py"

# Check the Kanban board & paused cron jobs
hermes kanban --board bug-bounty stats
hermes -p crew cron list

# Start the host gateway in the foreground (Ctrl+C to stop)
hermes gateway run
```

---

## Day-2 Operations & Troubleshooting

### Checking progress
```bash
hermes kanban --board bug-bounty stats
hermes kanban --board bug-bounty list --status running,ready,blocked,triage
hermes -p crew cron list
python3 ~/bounty-workspace/scripts/bounty_phone_status.py
```

### Emergency stop / pause everything
```bash
# 1. Disable live dispatch immediately (new cards will be created blocked)
rm -f ~/bounty-workspace/state/scout_dispatch.enabled

# 2. Stop the host gateway (halts cron & dispatch)
hermes gateway stop
```

### Syncing after any code edit
Whenever you edit a script in `~/bounty-workspace/` or `sandbox_backend/__init__.py`, **always** run:
```bash
cd ~/bounty-workspace && ./sync_profiles.sh
```
Otherwise `crew` cron continues executing the stale copy inside `~/.hermes/profiles/crew/scripts/`.

### Common errors & quick fixes

| Symptom | Cause | Fix |
|---|---|---|
| `bwrap: Operation not permitted` | Ubuntu 24.04+ AppArmor userns restriction | Add `/etc/apparmor.d/bwrap` (Track 1 Step 3) and `sudo systemctl reload apparmor` |
| `ModuleNotFoundError: No module named 'hermes_cli'` | Running tests with system `python3` instead of Hermes's venv Python | Use `PY=$(find ~/.hermes/installs -maxdepth 4 -path '*/venv/bin/python3' \| head -n 1)` |
| `ModuleNotFoundError` inside cron only | New/edited script not copied into `crew/scripts/` | Run `./sync_profiles.sh` |
| `PermissionError` or socket error on Windows/WSL | Repo running directly from `/mnt/c/...` | Move/install into Linux ext4 (`~/bounty-workspace`) via `.\windows\Install-Windows.ps1 -Apply` |
| PowerShell says `running scripts is disabled` | Default Windows ExecutionPolicy | Run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once |
| Cron jobs show `Overdue — is the scheduler running?` | Host gateway isn't running | Run `hermes gateway install` (or `.\windows\Bounty-WSL.ps1 -Action Start`) |
| `bounty-scout` creates only `blocked` cards | Live dispatch flag not enabled yet (safe default) | After tests pass: `printf 'enabled\n' > ~/bounty-workspace/state/scout_dispatch.enabled` |
