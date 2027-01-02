# Architecture & Commissioning Guide (v3)

## Overview

`bounty-hunter` (`src/bounty_hunter/`) is a portable, fail-closed, multi-platform bug-bounty research engine designed to run standalone on stock Python >= 3.11 (`NativeHarness` + SQLite WAL + `bwrap` + `Lightpanda`) while maintaining full compatibility with Hermes Agent profiles (`HermesHarness`, `adapters/hermes_plugin/`, `sandbox_backend/`, `scripts/`).

---

## Subsystem Map

### 1. Core Orchestration & Safety State (`src/bounty_hunter/core/`)
- `models.py`: Canonical dataclasses and enums (`ProgramSummary`, `ProgramDetail`, `ScopeAsset`, `PayabilityVerdict`, `CaseRecord`, `TaskRecord`, `TaskStatus`, `Role`, `Hypothesis`, `StrategyBranch`, `FindingRecord`, `ReviewRecord`, `ApprovalRecord`, `WatchdogEvent`, `BudgetTier`, `CostEntry`, `NotificationEvent`).
- `store.py`: SQLite WAL store enforcing `PRAGMA foreign_keys=ON` and `PRAGMA database_list` dedicated-file binding (`verify_binding`). Stores `programs`, `scope_assets`, `scope_diffs`, `cases`, `tasks`, `task_edges`, `task_events`, `checklists`, `approvals`, `cost_ledger`, and `notifications_outbox`.
- `state_machine.py`: Atomic CAS transitions (`pending -> queued -> provisioning -> ready -> running -> validating -> done|triage|needs_pivot|blocked|failed -> archived`), strict `scout -> researcher -> reviewer -> submitter` lineage enforcement, `synthetic-` inactivity refusal, `pre_dispatch_barrier` / `post_run_barrier`, and `recover_dead_workers()`.
- `payability.py`: Platform-neutral cash-paying, policy-disclaimer, scoped-exclusion (`Elastic` pattern), SLSA vs app-logic, and `accepted_payout_currencies` (`USD`, `EUR`, `GBP`, `USDC`, `USDT`) screening, plus `verify_policy_quote()` for Layer-3 quote verification.
- `checklist.py`: `checklist.json` source of truth with deterministic `ledger.md` rendering, legacy `ledger.md` importer, and context-pruned `pivot_branch()`.
- `budget_scaler.py`: Mechanical evidence-gated time/turn progression (`TIER_0` 7m -> `TIER_1` +15m -> `TIER_2` +35m -> `TIER_3` +30m).
- `watchdog.py`: 3-Layer Watchdog:
  1. Action-loop fingerprint detector (`warn@2`, `kill@3`).
  2. Mechanical stagnation & wall-clock monitor (`max_idle_turns=12`, counted once per model turn; useful non-duplicate tool output counts as progress).
  3. Typed error matrix (`TRANSIENT` capped backoff up to 3; `PERMANENT_POLICY` / `PERMANENT_ENV` = 0 retries).
- `orchestrator.py`: Async event-driven work-stealing loop with `< 1s` next-lead wakeup on `NO FINDING` settlement and `/proc/meminfo` dynamic concurrency governor.
- `notifications.py`: Receipt-acked `inflight` outbox (`delivered` receipts only) and strict canonical submission URL verification.

### 2. Security Boundary & Contract Plane (`src/bounty_hunter/security/`)
- `scope_guard.py`: Fail-closed v2 scope validation (`platform:handle`, `ends_at`, 24h `MAX_SCOPE_AGE`, exact HTTPS origins + path prefixes + `excluded_paths`, `RateLimiter`, `source_hosts` for GitHub/GitLab/Codeberg/Bitbucket, `scope_hash`).
- `scope_proxy.py` & `scope_client.py`: `0600` per-case AF_UNIX proxy with `_relay_body_once` anti-smuggling framing, dynamic multi-platform `directory_hosts`, `registry_guard.py` mode, pinned-repo prefix locks, host-side safe-harbor & auth header injection, and dependency-free in-sandbox `LoopbackRelay`.
- `proxy_manager.py`: Exclusive single-socket-per-directory lifecycle and `<= 96`-byte AF_UNIX SHA-1 path shortening for both `proxy.sock` and `cdp.sock`.
- `active_grant.py`: Two-tier `AUTHORIZATION.json` ceiling + expiring per-program grants (`<platform>__<handle>.json`), plus persistent blanket owner approval (`BLANKET_APPROVAL.json`, no expiry, immediately revocable by deletion/flag/`revoked_at`) whose derived persistent grants are revalidated against the live file on every load/request; expiring fallback is disabled when any blanket file exists. Narrowing-only HTTP methods, `CONNECT` disallowed.
- `fix_guard.py`: Mechanical `fix.patch` + `fix-test/` before/after verification (`unfixed` fails, `patched` passes) + multi-language fixability scoring across Python, Node, Go, Ruby, Rust, Solidity/Foundry, PHP, and Java.
- `contracts.py`: Unified gates for `verify_scout_handoff`, `check_cash`, `check_pipeline`, `check_review` (distinct model family), `check_second_opinion` (`>= 2` distinct non-reviewer families when `second_opinion` is assigned), and `submit_gate` (`scope_hash`-bound single-use owner approval).
- `board_store.py`: Standalone Hermes-schema-compatible SQLite board store used automatically when Hermes `kanban_db` is not installed.

### 3. Sandboxes & Multi-Harness Layer (`src/bounty_hunter/sandboxes/`, `src/bounty_hunter/harnesses/`)
- `sandboxes/bwrap.py`: Standalone Bubblewrap engine with zero Hermes imports (`--unshare-all`, `--unshare-user`, `--disable-userns`, `--die-with-parent`, `--new-session`, `--cap-drop ALL`, `--clearenv`, `PYTHONSAFEPATH=1`, optional `/sandbox/helpers:ro`, netns-identity preflight).
- `sandboxes/profiles.py`, `workspace.py`, `container.py`: Task profiles (`scout_ro`, `source_<lang>`, `web3_foundry`, `browser_lp`, `reviewer_ro` with `/workspace/case:ro` + `/workspace/review:rw`, `submitter_ro`), arch-aware toolchain paths, atomic case workspace staging, and optional rootless Podman/Docker `ContainerSandbox`.
- `harnesses/`: `NativeHarness` (default), `MCPServer` (pure-stdlib JSON-RPC 2.0 confinement boundary), `HermesHarness`, `OpenCodeHarness`, `ACPHarness`, and `GenericCLIHarness`, all wired to live `Watchdog` & `BudgetScaler` telemetry.

### 4. Multi-Platform Adapters, LLM Router, Discovery & Browser
- `platforms/`: `PlatformAdapter` ABC, 8 concrete adapters (`hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `huntr`, `immunefi`, `hackenproof`, `direct_vendor`), community mirror parsers + Day-0 `compute_scope_diffs`, async `DuplicateSearchService` (platform + GHSA + GitHub + OSV.dev), and `ProgramRegistry`.
- `llm/`: `LLMRouter` (generic OpenAI-compat, Anthropic, Gemini, optional LiteLLM, and optional local `llama.cpp` `llama-server`), `CostTracker`, per-`(provider, model)` `CircuitBreaker`, `exclude_families`, and fail-closed `parallel_second_opinion` (skipped after reviewer PASS when `second_opinion` is unassigned). No local server, local AI/model or provider key is required for a clean workspace; the example routing starts unassigned, provider examples (including `local_llama_server`) are commented and used only if configured and run, and unused or optional providers do not block readiness.
- `intel/`, `tools/sdk/`, `discovery/`: Passive intel feeds, optional typed CLI SDKs (`AstGrepSDK` explicitly checking `ast-grep --version` and rejecting `/usr/bin/sg` `newgrp`, `FoundrySDK` local-fork-only, proxy-gated active SDKs with `NucleiSDK` safe allowlist), Day-0 sniper, diff-enriched fix-bypass miner, AST/secret sweeper, JS/Wayback miner, exposure/protocol-depth scanners, and `LeadQueue`.
- `browser/`: Pure-stdlib RFC 6455 AF_UNIX/TCP `CDPClient`, `CDPScopeInterceptor` (`Fetch.requestPaused`), `LightpandaEngine` (`1.0.11` primary; bundled in Linux x64 and macOS desktop builds, operator-supplied on Windows), `LightHttpEngine`, RAM-capped `ChromiumEngine` (also the fallback when Lightpanda is unavailable; Windows x64 and ARM64 desktop builds bundle Chromium Headless Shell 159.0.8154.112, using the x64 build via Windows emulation on ARM64; full Chromium/Edge remains operator-supplied), and `BrowserWorker` / `LightpandaPageObserver`.
- `roles/` & `cli.py`: All 9 pipeline roles (`ScoutRole` -> `SubmitterRole`) + `PipelineRunner` + `bounty-hunter` CLI (`doctor`, `sync`, `diff`, `tick`, `run`, `status`, `board`, `approve`, `verify`).

---

## Commissioning Checklist (for a New Machine)

Run these offline checks before enabling live dispatch (`state/scout_dispatch.enabled`) or starting systemd timers:
1. Confirm `bwrap --ro-bind / / --unshare-net true` exits `0`.
2. Run `PYTHONPATH=src python3 -m bounty_hunter.cli doctor` and resolve any missing core tools or directory permissions (`0700` on proxy runtime dirs).
3. Copy `config/*.example.yaml` to `config/*.yaml`, then add providers and role models in `config/routing.yaml` (or the desktop Setup page) and configure only the API key env vars you use (never commit keys). No local server, local AI/model or provider key is required for a clean workspace: the example routing starts unassigned, API keys/`api_key_env` and role assignments (including `second_opinion`) are optional, and local `llama.cpp` (`local_llama_server`) is used only if you configure and run it.
4. Run `PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py'` and verify 0 failures / 0 errors.
5. Run `python3 -m py_compile *.py scripts/*.py sandbox_backend/*.py ops/bin/*.py adapters/hermes_plugin/*.py tests/*.py src/bounty_hunter/*.py src/bounty_hunter/*/*.py src/bounty_hunter/*/*/*.py`.
6. If using Hermes profiles, run `./install.sh --apply` and `./sync_profiles.sh`, then verify with `scripts/verify_sandbox_isolation.py` and `scripts/verify_scope_proxy_e2e.py`.
