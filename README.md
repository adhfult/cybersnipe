# Hermes Bug Bounty Hunter

A fail-closed, multi-agent bug-bounty research pipeline built on [Hermes Agent](https://hermes-agent.nousresearch.com), Bubblewrap (`bwrap`) sandboxing, a scope-enforcing Unix-socket egress proxy, and a durable SQLite Kanban board (`bug-bounty`).

> **Safety first:** This pipeline is strictly for **authorized, cash-paying bug bounty programs**. By default, it runs **source-only** with live dispatch **off**, all cron jobs **paused**, and zero direct network access inside worker sandboxes. Report submission is **never autonomous** — every public report requires independent review plus explicit per-report owner approval.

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

### 6. Start the `crew` gateway & resume cron jobs
```bash
hermes -p crew gateway install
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

## WSL2 (Ubuntu on Windows) Notes

Everything above works on **WSL2 Ubuntu** with four caveats:
1. **Enable systemd:** Add `[boot]` + `systemd=true` to `/etc/wsl.conf`, then run `wsl --shutdown` in PowerShell and reopen Ubuntu.
2. **Stay on the Linux filesystem:** Put `bounty-workspace` in `~/bounty-workspace` or `/var/lib/hermes/bounty-workspace` — **never** under `/mnt/c` (Unix domain sockets like `proxy.sock` fail on Windows DrvFs).
3. **Always-on automation:** WSL2 sleeps when Windows sleeps or when all terminals close (unless you set `vmIdleTimeout=-1` in `%UserProfile%\.wslconfig`). For 24/7 unattended runs, a dedicated Ubuntu box or Raspberry Pi is much more reliable; WSL2 is ideal for development and supervised runs.
4. **Verify `bwrap`:** WSL2 kernels support network namespaces; run `bwrap --ro-bind / / --unshare-net true` right after installing `bubblewrap`.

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
| `tests/` | Offline unit test suite (`700+` tests, isolated throwaway Kanban homes) |
| `PIPELINE.md` | Normative Scout → Researcher → Reviewer → Owner-gated Submission contract |
| `docs/ARCHITECTURE.md` | Component map, threat model, and commissioning checklist |
