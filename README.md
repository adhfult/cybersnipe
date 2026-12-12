# Hermes Bug Bounty Hunter

A fail-closed, multi-agent bug-bounty research pipeline built on [Hermes Agent](https://hermes-agent.nousresearch.com), Bubblewrap (`bwrap`) sandboxing, a scope-enforcing Unix-socket egress proxy, and a durable SQLite Kanban board (`bug-bounty`).

> **Safety first:** This pipeline is strictly for **authorized, cash-paying bug bounty programs**. By default, it runs **source-only** with live dispatch **off**, all cron jobs **paused**, and zero direct network access inside worker sandboxes. Report submission is **never autonomous** — every public report requires independent review plus explicit per-report owner approval.

> **New here?** Follow the step-by-step **[Complete Setup Guide (docs/SETUP.md)](docs/SETUP.md)** — covers Ubuntu Linux, Windows PowerShell + WSL2, and Native Windows PowerShell from scratch, plus provider setup and troubleshooting.

---

## How it works

```
  bounty-scout  ──(link)──▶  bounty / bounty-researcher  ──(link)──▶  bounty-reviewer  ──▶  owner approval
  (public H1 dir             (hypothesis-led source                   (independent          (manual submit
   & policy only)             review & local PoCs)                     verification)         only)
```

- **6 isolated Hermes profiles** (`profiles/`):
  - `crew`: coordinator profile running 9 no-agent cron jobs (scouting, scope provisioning, triage sweep, progress watcher, alerts).
  - `bounty-scout`: public HackerOne directory and official policy research only (never contacts target assets).
  - `bounty` & `bounty-researcher`: sandboxed research workers (`bwrap_sandbox` terminal backend, empty network namespace).
  - `bounty-reviewer`: independent verification profile (self-review is refused by `handoff_guard.py`).
  - `bounty-submitter`: packet validation and owner-gated submission checklist (never submits autonomously).
- **Hard network boundary (`sandbox_backend/` + `scripts/scope_proxy.py`):**
  - Workers run inside Bubblewrap with `--unshare-all` (no `--share-net`), `--clearenv`, `--cap-drop ALL`, and `--disable-userns`.
  - The only way out is a host-side Unix socket (`/run/scope-proxy/proxy.sock`) enforced by `scripts/scope_proxy.py`, which checks every host, path prefix, port (`80`/`443` only), rate limit (`<= 1 req/s` default), and 24-hour scope freshness window.
- **Mechanical contract guards (`scripts/`):**
  - `scope_guard.py`: fail-closed scope, redirect-chain, and rate-limit enforcement.
  - `handoff_guard.py`: board binding (`bug-bounty` only), exact lineage, cash-paying gate, and owner approval gate.
  - `pipeline_guard.py`: finding packet, evidence hygiene, duplicate check, and independent review gate.

See [PIPELINE.md](PIPELINE.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full contract.

---

## Quick Start (Ubuntu Linux)

### 1. Prerequisites
Install system packages and [Hermes Agent](https://hermes-agent.nousresearch.com):

```bash
sudo apt update && sudo apt install -y bubblewrap git curl python3
```

**Recommended (dedicated service user for isolation):**
Create a separate `hermes` user so autonomous workers have OS-level separation from your personal files:
```bash
sudo useradd -r -m -d /var/lib/hermes -s /bin/bash hermes
sudo loginctl enable-linger hermes
```
*(You can also run under your regular Linux user; all scripts default to `$HOME/bounty-workspace` and `$HOME/.hermes`.)*

### 2. Ubuntu 24.04+ AppArmor fix for Bubblewrap (`bwrap`)
Ubuntu 24.04 restricts unprivileged user namespaces by default, which blocks `bwrap --unshare-net`. Test it as the user who will run Hermes:
```bash
bwrap --ro-bind / / --unshare-net true
```
If you get `Operation not permitted`, add an AppArmor profile for `bwrap`:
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
```
Re-run `bwrap --ro-bind / / --unshare-net true` to confirm it exits `0`.

### 3. Install the pipeline (dry-run first)
```bash
git clone <your-repo-url> ~/bounty-workspace   # or unzip the downloaded archive here
cd ~/bounty-workspace
chmod +x install.sh sync_profiles.sh export_bundle.sh

# Preview everything first (changes nothing)
./install.sh

# Apply installation (cron jobs are created PAUSED and live dispatch stays OFF)
./install.sh --apply
```

### 4. Configure your AI model provider
The profile templates default to `opencode-go` (`deepseek-v4.1-flash`) with `openai-codex` fallback, but you can switch them to **any** Hermes-supported provider (e.g., Anthropic, OpenAI Codex, Mistral, Alibaba, or Google AI Ultra):

```bash
# Authenticate with your chosen provider(s)
hermes auth status

# Optional: switch models per profile
for p in crew bounty bounty-scout bounty-researcher bounty-reviewer bounty-submitter; do
  hermes -p "$p" model
done
```
*(If you use `opencode-go`, `install.sh` also installs the local `opencode-go-shim.service` on `127.0.0.1:18787` that adds the required `x-opencode-session` header.)*

### 5. Start the proxies & verify offline tests before going live
```bash
# Start the two scope-enforcing proxies
systemctl --user enable --now hermes-scope-proxy.service hermes-researcher-proxy.service
# Optional (only if using opencode-go):
# systemctl --user enable --now opencode-go-shim.service

# Run the offline test suite using Hermes's Python venv
PY=$(find "${HERMES_ROOT:-$HOME/.hermes}/installs" -maxdepth 4 -path '*/venv/bin/python3' | head -n 1)
cd ~/bounty-workspace
"$PY" -m unittest discover -s tests -p 'test_*.py'

# End-to-end Bubblewrap + scope-proxy proof (offline loopback test)
"$PY" scripts/verify_scope_proxy_e2e.py
```

### 6. Start the host Hermes gateway & resume cron jobs
Modern Hermes runs **one multiplexed host gateway** (from the default profile) that serves `crew` and all `bounty*` profiles:
```bash
hermes gateway install
hermes gateway status
hermes -p crew cron list

# Resume the core jobs once tests pass and auth works
hermes -p crew cron resume bounty-scope-provision
hermes -p crew cron resume bounty-progress-watch
hermes -p crew cron resume bounty-scout-hourly
hermes -p crew cron resume bounty-hourly-review
hermes -p crew cron resume bounty-finding-alert
```
Live card dispatch stays **disabled** (`--initial-status blocked`) until you explicitly enable it:
```bash
printf 'enabled\n' > ~/bounty-workspace/state/scout_dispatch.enabled
```

---

## Windows PowerShell (Two Options)

Hermes Agent supports both **WSL2** and **Native Windows PowerShell**, so this repo includes PowerShell installers for both — with an important security distinction:

| Mode | Script | Network & FS Isolation | Best For |
|---|---|---|---|
| **Option A: PowerShell → WSL2 (Recommended)** | `.\windows\Install-Windows.ps1` + `.\windows\Bounty-WSL.ps1` | **Full Bubblewrap (`bwrap --unshare-all`) + Unix-socket `scope_proxy`** | Autonomous hunting on Windows with full safety boundaries intact |
| **Option B: Native Windows PowerShell** | `.\windows\Install-NativeWindows.ps1` | **None (`terminal.backend: local`)** — `bwrap` and Unix-socket bind-mounts are Linux-kernel-only | Source-only review, offline guards/tests, and supervised runs without WSL2 |

### Option A: Windows PowerShell + WSL2 Ubuntu (Recommended)
1. Install WSL2 Ubuntu (once, in Administrator PowerShell) and reboot if prompted:
   ```powershell
   wsl --install -d Ubuntu-24.04
   ```
2. Inside WSL Ubuntu, install `bubblewrap` and Hermes Agent (`curl -fsSL https://hermes-agent.nousresearch.com/install.sh | bash`) and enable systemd in `/etc/wsl.conf` (`[boot]` + `systemd=true`, then `wsl --shutdown`).
3. From **Windows PowerShell** inside the unzipped repo folder:
   ```powershell
   # Preview first (changes nothing)
   .\windows\Install-Windows.ps1

   # Copy onto WSL Linux ext4 (never runs from /mnt/c), normalize line endings, and install
   .\windows\Install-Windows.ps1 -Apply
   ```
4. Control everything day-to-day right from **Windows PowerShell**:
   ```powershell
   .\windows\Bounty-WSL.ps1 -Action Start     # start scope proxies + crew gateway
   .\windows\Bounty-WSL.ps1 -Action Test      # run offline test suite inside WSL
   .\windows\Bounty-WSL.ps1 -Action Status    # check proxies, gateway & board stats
   .\windows\Bounty-WSL.ps1 -Action Cron      # list crew cron jobs
   .\windows\Bounty-WSL.ps1 -Action Stop      # stop gateway & proxies
   ```
   *(WSL2 note: Windows sleeps pause WSL2; for 24/7 unattended automation, set `vmIdleTimeout=-1` in `%UserProfile%\.wslconfig` or run on an always-on Ubuntu machine / Raspberry Pi.)*

### Option B: Native Windows PowerShell + Native Windows Hermes (Source-Only, Unsandboxed)
If you want to run directly with native Windows Hermes (installed via `iex (irm https://hermes-agent.nousresearch.com/install.ps1)`) without WSL2:
```powershell
# Preview first (changes nothing)
.\windows\Install-NativeWindows.ps1

# Install profiles (with terminal.backend: local), crew scripts, bug-bounty board, and paused cron jobs
.\windows\Install-NativeWindows.ps1 -Apply
```
> **Warning:** Native Windows cannot enforce Linux Bubblewrap (`bwrap`) network namespaces or Unix-socket scope proxies. Keep native Windows runs strictly **source-only and supervised**, and use Option A (WSL2) or Ubuntu Linux for unattended autonomous runs.

---

## Keeping profiles in sync after code edits

Whenever you modify any Python script or `sandbox_backend/__init__.py`, run:
```bash
./sync_profiles.sh
```
This copies the flat `bwrap-sandbox` plugin into all 5 worker profiles and syncs all workspace + `scripts/*.py` modules into `profiles/crew/scripts/` so cron never hits `ModuleNotFoundError`.

---

## Project Layout

| Path | Purpose |
|---|---|
| `install.sh` | Portable dry-run/apply installer for Ubuntu & WSL2 |
| `sync_profiles.sh` | Syncs `sandbox_backend/` and all cron scripts into Hermes profiles |
| `export_bundle.sh` | Packages a clean, secret-free tarball (excludes cases/toolchains/secrets) |
| `bounty_scout_tick.py` | Hourly no-agent Scout scheduler & stale-block reaper |
| `bounty_progress_watch.py` | 5-minute watcher (structured blockers, live-surface gate, triage sweep) |
| `dispatch_with_scopes.py` | Per-case scope provisioning, proxy orchestration & Kanban dispatch |
| `bounty_hourly_review.py` | Hourly review-stage promotion check |
| `sandbox_backend/` | Hermes Bubblewrap (`bwrap_sandbox`) terminal plugin (single source of truth) |
| `scripts/` | Scope guard, scope proxy, handoff guard, pipeline guard, triage & e2e verifiers |
| `profiles/` | Clean role configs, `SOUL.md`, and custom bug-bounty skills (no secrets) |
| `ops/` | Systemd user unit templates, proxy launcher scripts, baseline scopes, OpenCode shim |
| `windows/` | PowerShell installers & controller (`Install-Windows.ps1`, `Bounty-WSL.ps1`, `Install-NativeWindows.ps1`) |
| `tests/` | Offline unit test suite (`700+` tests, isolated throwaway Kanban homes) |
| `PIPELINE.md` | Normative Scout → Researcher → Reviewer → Owner-gated Submission contract |
| `docs/SETUP.md` | Complete zero-to-running setup guide (Ubuntu, Windows PowerShell + WSL2, Native Windows) |
| `docs/ARCHITECTURE.md` | Component map, threat model, and commissioning checklist |
