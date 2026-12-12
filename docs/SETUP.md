# Complete Setup Guide (Zero to Running)

This guide walks you from a clean machine to a verified, running Hermes Bug Bounty Hunter. Pick **one** of the three tracks below based on your OS:

| Track | OS | Sandbox Isolation | Best For |
|---|---|---|---|
| **Track 1** | **Ubuntu Linux** (22.04 / 24.04 / Pi) | Full (`bwrap` + `scope_proxy`) | 24/7 autonomous hunting (best reliability) |
| **Track 2** | **Windows PowerShell + WSL2** *(Recommended on Windows)* | Full (`bwrap` + `scope_proxy`) | Full safety boundaries while controlling everything from PowerShell |
| **Track 3** | **Native Windows PowerShell** (no WSL2) | None (`terminal.backend: local`) | Quick source-only review, offline guards, and supervised runs |

> **Safety reminder:** By default, all cron jobs are installed **paused**, live scout dispatch is **off**, and active target testing is **off** (source-only). Nothing contacts a live target or submits a report automatically.

---

## Track 1: Ubuntu Linux (Native)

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
unzip hermes-bounty-hunter-main.zip
mv hermes-bounty-hunter-main ~/bounty-workspace
cd ~/bounty-workspace
chmod +x install.sh sync_profiles.sh export_bundle.sh

# 1. Dry run first (changes nothing — review what it will do)
./install.sh

# 2. Apply installation (creates profiles, proxy units, bug-bounty board & PAUSED cron jobs)
./install.sh --apply
```

### Step 6 — Connect an AI model provider
You need at least one authenticated provider on Hermes. Pick whichever you have:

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

Check your login and pick the model for each profile (if you aren't using the default `opencode-go/deepseek-v4.1-flash`):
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
Unzip the downloaded GitHub ZIP anywhere on Windows (e.g., `C:\Users\<you>\Downloads\hermes-bounty-hunter-main`), open **Windows PowerShell** in that folder, and run:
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
