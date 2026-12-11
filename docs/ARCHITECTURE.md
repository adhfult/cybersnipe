# Architecture & Commissioning Guide

## Components

1. **Scheduler & Coordinator (`profiles/crew`)**
   - Runs 9 lightweight `--no-agent` cron scripts (no LLM cost for polling/bookkeeping):
     - `bounty_scout_tick.py` (`0 * * * *`): creates idempotent hourly Scout cards (`bounty-scout:YYYY-MM-DDTHH`), reaps stale infra blocks, relays lead settlements, and invokes `dispatch_with_scopes.py`.
     - `bounty_progress_watch.py` (`*/5 * * * *`): enforces the live-surface gate, drains triage (`scripts/triage_sweep.py`), and emits deduplicated structured submission-blocker alerts using Hermes's cron delivery ledger (`executions.db`).
     - `provision_scopes.py` (`*/2 * * * *`): keeps per-case scope files and proxies ready for running/ready research cards.
     - `bounty_hourly_review.py` (`5 * * * *`): checks completed research packets for independent review promotion.
     - `bounty_phone_status.py` (`30 * * * *`): generates concise plain-language progress digests.
     - `finding_alert.py` (`*/30 * * * *`): silent watchdog that prints one line only when a new `finding/finding.json` appears.
     - `miner_tick.py` (`15 6,18 * * *`): mines advisories for fix-bypass leads.
     - `exposure_tick.py` (`40 */4 * * *`): rotating subdomain exposure check across eligible wildcards.
     - `discovery_pass.py` (`20 6,18 * * *`): periodic program catalog refresh (paused by default).

2. **Worker Isolation (`sandbox_backend/__init__.py`)**
   - Registered as Hermes terminal backend `bwrap_sandbox` on all five worker profiles (`bounty`, `bounty-scout`, `bounty-researcher`, `bounty-reviewer`, `bounty-submitter`).
   - Uses `--unshare-all` (without `--share-net`), `--clearenv`, `--cap-drop ALL`, `--disable-userns`, and `--new-session`.
   - Binds only `/usr` (ro), usr-merge symlinks, a minimal `/etc` allowlist (ld.so + public CA roots), the card's durable host case dir at `/workspace`, and the scope proxy socket dir at `/run/scope-proxy`.
   - Runs a live in-sandbox preflight before returning control to the agent, raising `SandboxIsolationError` if any network route, non-loopback interface, or protected host path is visible.

3. **Network Enforcement (`scripts/scope_proxy.py` + `scripts/scope_client.py`)**
   - Host-side HTTP/HTTPS proxy listening on a `0600` Unix domain socket (`proxy.sock`).
   - Enforces `scope_guard.authorize` on every request (no automatic redirect following), restricts `CONNECT` to ports `80`/`443`, enforces per-host pacing (`RateLimiter`), and logs every decision to `audit.jsonl`.
   - Two baseline systemd user services:
     - `hermes-scope-proxy.service`: Scout read-only directory mode (`hackerone.com`, `github.com`, `api.github.com`, `raw.githubusercontent.com`).
     - `hermes-researcher-proxy.service`: Researcher source-only + build-time package registry mode (`--registry`).
   - `dispatch_with_scopes.py` + `scripts/researcher_proxies.py` also spawn dedicated per-case proxies when multiple research cases run concurrently, preventing cross-program scope overlap.

4. **Optional Model Shim (`ops/bin/opencode_go_shim.py`)**
   - Localhost-only (`127.0.0.1:18787`) HTTP forwarder that injects a persistent `x-opencode-session` header when routing Hermes through `opencode-go`. Not needed if you use another Hermes provider directly.

## Commissioning Checklist (for a new machine)

Run these in order before unpausing cron or creating `state/scout_dispatch.enabled`:
1. Confirm `bwrap --ro-bind / / --unshare-net true` exits `0`.
2. Run `./install.sh --apply` and `./sync_profiles.sh`.
3. Run the offline unit test suite with Hermes's venv Python:
   `"$PY" -m unittest discover -s tests -p 'test_*.py'`.
4. Run `scripts/verify_sandbox_isolation.py` and `scripts/verify_scope_proxy_e2e.py` to confirm zero host credential exposure and 403 refusal on out-of-scope hosts/ports.
5. Verify provider authentication (`hermes auth status`) on each profile.
6. Confirm alert delivery targets (`hermes -p crew cron list`) before resuming jobs.
