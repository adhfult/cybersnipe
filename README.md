# CyberSnipe

CyberSnipe helps teams organize authorized bug bounty work, keep evidence and
review decisions together, and require owner approval before public reporting.
The full Python application works with multiple agent tools, including Hermes.

## Offline case review in the desktop beta

Choose **Open cases** on the home screen. Use **Guide → Try guided case** for a walkthrough or **Open** to resume
a project. Compare sanitized text or flat JSON files, filter the queue by tag
or status and inspect changes in **History**. **Save project** keeps all cases
and their comparison history. This local workflow is independent of model
providers, network access and the operational workspace.

The same comparison works in a terminal. Replace `CyberSnipe` with the path
to your launcher.

```sh
CyberSnipe cases sample -o example.json
CyberSnipe cases check example.json --json
```

[Case workflow and CLI](docs/STANDALONE.md#desktop-beta) · [Downloads](docs/STANDALONE.md#downloads) · [Workspace setup](docs/SETUP.md)

**0.4.2 candidate** · Keep new backups with their adjacent manifests and protect the workspace identity separately. Back up your database before opening it. Schema 3 retires outstanding legacy approvals. Read the [owner review and recovery guide](docs/ASSURANCE.md) before upgrading.

**Testing the desktop beta?** [Open the desktop beta guide](docs/STANDALONE.md#desktop-beta)
for the distributable full-feature beta. The app opens a real workspace
(default `~/bounty-workspace`, with the preference saved in
`~/.cybersnipe/workspace.json`) and runs without a Python installation. Create
or select a workspace during onboarding, use **Setup** to configure providers,
models/roles, rules and discovery lanes and store API keys only in the
workspace `.env` (mode `0600`), then use **Autonomy** to start an autonomous
campaign and watch activity, task/finding metrics and **Findings**. **Health**,
**Cases** and **Maintenance** pages remain available, including the sample case
workflow. Pass CLI arguments to the same launcher for the full `bounty-hunter`
CLI, including `campaign` and `campaign-status`: discovery, intel and platform
adapters, the role/LLM pipeline, browser automation, sandboxes, model and
harness configuration, and approval-gated submission paths. Live sync, intel
and model calls need network access and your own credentials; full Chromium/Edge,
OS sandboxes and external tools remain operator-supplied. Linux x64 and macOS
Intel/Apple Silicon desktop builds bundle the Lightpanda 1.0.11 browser
runtime, while Windows x64 and ARM64 desktop builds bundle Chromium Headless
Shell 159.0.8154.112 (Chrome for Testing; Windows ARM64 uses the x64 build via
Windows emulation). Public submission is never autonomous.

**Beta setup at a glance:** The GUI workflow is download, open, create or
select a workspace, configure providers/keys/roles/rules in **Setup** (**Add
provider** presets cover OpenAI, OpenCode, OpenCode Go, RouterPlus and custom
OpenAI-compatible endpoints), then
**Start** an autonomous campaign in **Autonomy**; owner approval is still
required for any public submission. The same launcher runs the CLI, for example
`./CyberSnipe setup --workspace ~/bounty-workspace`,
`./CyberSnipe doctor --workspace ~/bounty-workspace`,
`./CyberSnipe campaign --workspace ~/bounty-workspace --once` and
`./CyberSnipe campaign-status --workspace ~/bounty-workspace --json`. `setup`
copies the safe examples into workspace
`config/{pipeline,routing,platforms,harnesses,sandboxes}.yaml`, creates
`.env.example` (variable names only) and `prompts/`, never creates `.env`, and
never overwrites existing files. Configure model providers and per-role models
in `config/routing.yaml` (API keys such as `OPENAI_API_KEY`,
`OPENCODE_API_KEY`, `ROUTERPLUS_API_KEY` and `OPENAI_COMPAT_API_KEY` are
stored only in the workspace `.env`, mode `0600`, or environment variables
named by `api_key_env`; never put secrets in YAML). No local server or local
AI/model is required: the default example routing uses cloud providers, local
`llama.cpp` (`local_llama_server`) is optional and used only if you configure
and run it, and unused or optional providers do not block readiness.
Configure harnesses and external CLIs in `config/harnesses.yaml`,
sandboxes and the browser engine in `config/sandboxes.yaml`, platforms and
token env var names in `config/platforms.yaml`, and autonomy/safety flags plus
optional `discovery` lanes/caps in `config/pipeline.yaml`. The workspace
`.env` is loaded by the GUI and direct CLI (existing environment variables take
precedence); never commit real values. Autonomy is off by default
(`dispatch_enabled: false`, `cron_paused: true`,
`allow_active_testing_default: false`); the campaign is fail-closed and
requires explicit opt-in (`campaign --enable` or GUI confirmation), live
dispatch and active testing require explicit review and fresh scope/grants, and
public submission is never autonomous. The GUI **Maintenance page** button
(formerly **Browser view**) starts only the local loopback maintenance
dashboard; browser automation is a separate Lightpanda 1.0.11 / Chromium
Headless Shell `browser_job` feature configured by the `browser_lp` sandbox
profile (Lightpanda 1.0.11 is bundled on Linux x64 and macOS desktop builds;
Chromium Headless Shell 159.0.8154.112 is bundled on Windows x64 and ARM64
desktop builds, using the x64 build via Windows emulation on ARM64; full
Chromium/Edge remains operator-supplied). The GUI **Setup** page and
**Setup guide** point to these files. See the
[desktop beta guide](docs/STANDALONE.md#desktop-beta) and the
[setup guide](docs/SETUP.md).

**Just want to check a workspace?** The standalone CyberSnipe dashboard shows
local health, maintenance runs and backup checks. It runs without a model
account, Hermes or a connection to a bounty platform. Existing installations
keep the `workspace-care`, `bounty-maintenance` and `bounty-hunter` commands.

[Portable Python beta](docs/STANDALONE.md#share-a-private-beta) · [Standalone dashboard](docs/STANDALONE.md) · [Local automation](docs/AUTOMATION.md) · [Offline development](docs/OFFLINE.md) · [Maintenance and recovery](docs/MAINTENANCE.md) · [Performance and language experiments](docs/PERFORMANCE.md) · [Release checks](docs/RELEASE.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

For a credential-free first check, follow [offline development](docs/OFFLINE.md).
[Standalone maintenance](docs/AUTOMATION.md) includes a foreground scheduler,
a backup recovery drill and a read-only dashboard. The separate `workspace-care` wheel has no runtime dependencies beyond Python and SQLite.
The source bundle includes the Python package and selected offline tests.
The legacy installation instructions and system integrations require the full checkout.

The full application under `src/bounty_hunter/` uses SQLite for state. Its Linux
isolation options include Bubblewrap and a scope proxy on a Unix socket.

> **Safety first:** This pipeline is strictly for **authorized, cash-paying bug bounty programs**. By default, it runs **source-only** with live dispatch **off**, all timers/cron jobs **paused**, and zero direct network access inside worker sandboxes. Report submission is **never autonomous** — every public report requires verified cash eligibility, `fix_guard` verification (when patched), independent review, `>= 2`-family second opinion, and fresh, unconsumed, `scope_hash`-bound per-report owner approval. CAPTCHA/login/2FA walls always fail closed with `submission_only_human_action` and are never bypassed.

> **Hermes / Legacy Setup Guide:** `docs/SETUP.md` in the full checkout covers Ubuntu Linux, WSL2, and Windows installation with Hermes profiles (`profiles/`, `install.sh`, `sync_profiles.sh`).

---

## Core Architecture (v3)

```text
  Multi-Platform Sync (8 adapters, 3-layer free waterfall)
        │
        ▼
  Pre-LLM Discovery (L1 Day-0 Diffs, L2 Fix-Bypass + Caller Context, L3 AST/Semgrep/Secrets/Slither, L4 JS/Wayback, L5 Active Grants)
        │
        ▼
  SQLite WAL Orchestrator (< 1s zero-idle dispatch, /proc/meminfo RAM governor, Tier 0→1→2→3 evidence-scaled budgets, 3-Layer Watchdog)
        │
        ▼
  Fixer (fix_guard before/after proof) → ReportWriter (OSV/GHSA/platform dup check) → Reviewer (ro case, distinct family) → 2nd Opinion (>=2 distinct families) → Owner Approval Gate
```

### Key Capabilities
- **8 Platform Adapters (`src/bounty_hunter/platforms/`):**
  - `hackerone`, `bugcrowd`, `intigriti`, `yeswehack`, `huntr` (AI/ML OSV & MFV), `immunefi` (local Foundry/Anvil fork only, zero live tx), `hackenproof`, and declarative `direct_vendor` (`config/direct_programs/*.yaml`).
  - **Free 3-layer acquisition waterfall:** (1) free public JSON/GraphQL/researcher PATs, (2) free community mirrors (`bounty-targets-data` / Immunefi JSON) for catalog diffing only (never sole cash authorization), (3) `LightpandaPageObserver` fallback with `payability.verify_policy_quote()` anti-hallucination verification against raw rendered text.
  - Canonical `platform:handle` program keys and cross-platform deduplication routing shared repos/origins to the highest-paying verified cash program.
- **Provider-Agnostic Model Routing (`src/bounty_hunter/llm/`):**
  - Configured via `config/routing.yaml` (`config/routing.example.yaml`).
  - **Zero Ollama lock-in:** no local server or local AI/model is required. Local `llama.cpp` (`llama-server` `/v1` + `/health`, `$0.00` cost tracking) is optional and used only if the operator configures and runs it; the default example routing uses cloud providers. OpenAI-compatible APIs (OpenAI, OpenRouter, DeepSeek, Qwen, OpenCode, OpenCode Go with automatic `x-opencode-session`, RouterPlus, custom endpoints, vLLM, LM Studio), direct `AnthropicProvider`, `GeminiProvider`, and optional `LiteLLMProvider` (`[litellm]` extra) are supported, and unused or optional providers do not block readiness. Desktop **Setup** provides presets for OpenAI, OpenCode, OpenCode Go, RouterPlus and custom OpenAI-compatible endpoints.
  - Flexible per-role model assignment, per-`(provider, model)` circuit breakers, hard stage/case/daily USD & token caps, and strict cross-family exclusion (`reviewer.family != researcher.family`; `second_opinion` requires `>= 2` distinct non-reviewer families).
- **Open & Hermes-Compatible Harnesses (`src/bounty_hunter/harnesses/`):**
  - `NativeHarness` (default standalone async tool loop over `LLMRouter` + `bwrap` + live 3-Layer Watchdog + context-pruned branch pivoting), `HermesHarness` + `adapters/hermes_plugin/`, `OpenCodeHarness`, `ACPHarness` (T3 Code & ACP), and `GenericCLIHarness` (Goose/Aider/custom CLIs) confined inside our pure-stdlib `MCPServer`.
- **Dynamic Evidence-Scaled Budgets & 3-Layer Watchdog (`src/bounty_hunter/core/`):**
  - Tier 0 quick screen (`420s` / 12 turns) expands mechanically only on verified evidence: Tier 1 (`+900s` on reachable sink + hypothesis), Tier 2 (`+2100s` on executable PoC signal), Tier 3 (`+1800s` on reliable PoC + completed duplicate check + cash eligibility).
  - Layer 1 rolling action-loop detector (`warn@2`, `kill@3`), Layer 2 mechanical stagnation monitor (`max_idle_turns=6`), Layer 3 typed error matrix (0 retries on permanent policy/env denials), plus concise context-pruned pivoting via `checklist.json` -> `ledger.md`.
- **Browser Plane (`src/bounty_hunter/browser/`):**
  - Pure-stdlib RFC 6455 async CDP client over `AF_UNIX` and `127.0.0.1` TCP.
  - `LightpandaEngine` (`1.0.11` `--unix-socket` primary; bundled in Linux x64 and macOS desktop builds, external on Windows), `LightHttpEngine` (zero-JS fast path), and on-demand RAM-capped `ChromiumEngine` (`Semaphore(1)`, `MemoryMax=650M`, immediate kill on exit; also used as the fallback when Lightpanda is unavailable, with Windows x64 and ARM64 desktop builds bundling Chromium Headless Shell 159.0.8154.112 while full Chromium/Edge remains operator-supplied). Lightpanda is AGPL-3.0; see [docs/licenses/Lightpanda.md](docs/licenses/Lightpanda.md). Chromium Headless Shell is BSD-3-Clause with third-party notices; see [docs/licenses/ChromiumHeadlessShell.md](docs/licenses/ChromiumHeadlessShell.md).
  - Dual-layer scope enforcement: host `scope_proxy` (`0600` AF_UNIX) + CDP `Fetch.requestPaused` header/method/prefix/tracker enforcement + `inspect_and_draft` default.
- **Layered Per-Job & Per-Model Prompt Overlays (`src/bounty_hunter/core/prompts.py`, `config/prompts/`):**
  - Automatically composes prompts in cache-friendly order: base fail-closed role contract → model-family prompt (`config/prompts/families/<family>.md`, e.g. `deepseek.md`, `llama_cpp.md`) → exact model prompt → per-cron/per-job playbook (`config/prompts/jobs/<job>.md` via `--job` or `BOUNTY_JOB_NAME`) → `$BOUNTY_WORKSPACE/prompts/` local overrides. Preview anytime with `bounty-hunter prompt show`.
- **Autonomous Campaign Engine & Desktop Product Workflow:**
  - `campaign` runs scope sync and enabled discovery lanes (Day-0 scope diff, verified source-asset recon, cached AST sweep, fix-bypass, optional advisory/JS lanes) within per-cycle caps, qualifies/ranks leads in `LeadQueue`, enqueues cases/tasks and drains the orchestrator; `campaign-status` reports state and metrics. Source assets require pinned refs (tag/commit) for fail-closed scope.
  - Desktop GUI onboarding/workspace selection (`~/.cybersnipe/workspace.json`), **Setup** for providers/keys/roles/rules, **Autonomy** Start/Stop with live activity log and task/finding metrics, and **Findings**, **Health**, **Cases** and **Maintenance** pages. Campaigns are fail-closed and require explicit dispatch opt-in; safe defaults stay off and public submission always requires owner approval.
- **Unified CLI (`bounty-hunter`) & Portable Ops (`ops/systemd/`):**
  - `setup`, `run`, `sync`, `diff`, `tick`, `campaign`, `campaign-status`, `verify`, `doctor`, `status`, `board`, `approve`, `prompt show`, `notify flush`.
  - Exclusive `flock` locking across `sync`/`tick`/`run`, graceful `SIGTERM`/`SIGINT` proxy reaping, durable `0600` `state/alerts.jsonl` + optional HTTPS webhook delivery, and portable systemd user units in `ops/systemd/`, disabled/paused by default.

---

## Quick Start (Linux / WSL2, Stock Python >= 3.11)

### 1. Prerequisites
```bash
sudo apt update && sudo apt install -y bubblewrap git curl python3 ripgrep
# Verify unprivileged network namespace support (see docs/SETUP.md for Ubuntu 24.04 AppArmor profile)
bwrap --ro-bind / / --unshare-net true
```

### 2. Install & Run `doctor`
```bash
git clone <your-repo-url> ~/bounty-workspace
cd ~/bounty-workspace

# Optional editable install (extras: [litellm], [browser], [hermes], [dev])
python3 -m pip install -e ".[dev]"

# Or run directly from source with stock Python 3.12+
PYTHONPATH=src python3 -m bounty_hunter.cli doctor
```

Create a workspace with the safe example configs, `.env.example` and `prompts/`:
```bash
PYTHONPATH=src python3 -m bounty_hunter.cli setup --workspace ~/bounty-workspace
# Or, after an editable install (or in the desktop beta):
bounty-hunter setup --workspace ~/bounty-workspace
```

Or copy the example configs manually into an existing workspace:
```bash
cp config/pipeline.example.yaml config/pipeline.yaml
cp config/routing.example.yaml config/routing.yaml
cp config/platforms.example.yaml config/platforms.yaml
cp config/harnesses.example.yaml config/harnesses.yaml
cp config/sandboxes.example.yaml config/sandboxes.yaml
```

### 3. Development checks

For the locked, credential-free maintenance suite, use Linux with Python 3.11+ and uv.

```sh
uv sync --locked --extra dev --no-install-project
bash tools/check_offline.sh
```

The commands below cover legacy unittest discovery and syntax checks in a full checkout.
The generated approval tests require pytest and Hypothesis from the development dependencies.
The release bundle includes a selected offline suite. See [test coverage](docs/MAINTENANCE.md#test-coverage).

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p 'test_*.py'
python3 -m py_compile *.py scripts/*.py sandbox_backend/*.py ops/bin/*.py adapters/hermes_plugin/*.py tests/*.py src/bounty_hunter/*.py src/bounty_hunter/*/*.py src/bounty_hunter/*/*/*.py
```

### 4. Legacy Hermes Profile Sync (Full checkout only)
If running with Hermes Agent profiles (`install.sh --apply`), keep worker plugins and `crew` cron scripts synchronized after edits:
```bash
chmod +x install.sh sync_profiles.sh export_bundle.sh
./sync_profiles.sh
```
Keep live card dispatch disabled. The legacy Hermes scheduler has its own
marker-based gate. The full Python CLI also checks the pipeline setting.
A mismatch blocks the CLI and requires review in Safeguards. See the
[preview and recovery rules](docs/ASSURANCE.md).

---

## Project Layout

| Path | Purpose |
|---|---|
| `pyproject.toml` | Core `bounty-hunter` package (`src/` layout, extras `[litellm, browser, hermes, dev]`, `bounty-hunter` CLI) |
| `config/` | Portable example YAML configs (`pipeline`, `routing`, `platforms`, `harnesses`, `sandboxes`, `direct_programs/`) |
| `src/bounty_hunter/core/` | Models, SQLite WAL store (`PRAGMA database_list` bound), atomic FSM, payability, checklist, budget scaler, 3-layer watchdog, orchestrator, receipt-acked outbox |
| `src/bounty_hunter/security/` | Scope guard v2, `scope_proxy`, `scope_client`, `registry_guard`, `active_grant`, `fix_guard`, `contracts`, `proxy_manager`, `board_store` |
| `src/bounty_hunter/llm/` | Normalized types, `LLMRouter` (circuit breakers, family exclusion, `>=2`-family 2nd opinion), `CostTracker`, `llama.cpp`/OpenAI-compat, Anthropic, Gemini, LiteLLM |
| `src/bounty_hunter/platforms/` | 8 platform adapters, community mirrors, Day-0 diffs, async OSV/GHSA/platform duplicate search, `ProgramRegistry` |
| `src/bounty_hunter/intel/` | Passive intel (`osv`, `nvd_epss`, `crtsh`, `wayback`, `github_gitlab`, `sourcify_defillama`, optional BYOK enrichers) |
| `src/bounty_hunter/tools/sdk/` | Optional typed CLI SDKs (`ast-grep` rejecting `/usr/bin/sg`, `semgrep`, `ripgrep`, `gitleaks`, `slither`, local `foundry`, `js_endpoints`, proxy-gated `httpx`/`katana`/`nuclei`/`ffuf`) |
| `src/bounty_hunter/discovery/` | Day-0 sniper, diff-enriched fix-bypass miner, AST & credential-leak sweeper, historical JS miner, exposure scanner, `LeadQueue` |
| `src/bounty_hunter/browser/` | Pure-stdlib RFC 6455 CDP client, `CDPScopeInterceptor`, `LightpandaEngine`, `LightHttpEngine`, RAM-capped `ChromiumEngine`, `BrowserWorker` |
| `src/bounty_hunter/sandboxes/` | Standalone `bwrap.py` (`PYTHONSAFEPATH=1`, `/sandbox/helpers:ro`), task profiles (`reviewer_ro` RO/RW split), `WorkspaceManager`, `ContainerSandbox` |
| `src/bounty_hunter/harnesses/` | `NativeHarness`, `MCPServer`, `HermesHarness`, `OpenCodeHarness`, `ACPHarness`, `GenericCLIHarness` |
| `src/bounty_hunter/roles/` | All 9 pipeline roles, `PipelineRunner`, and neutral Markdown role prompts (`roles/prompts/`) |
| `src/bounty_hunter/cli.py` | Unified CLI (`setup`, `run`, `sync`, `diff`, `tick`, `campaign`, `campaign-status`, `verify`, `doctor`, `status`, `board`, `approve`, `prompt show`, `notify flush`) |
| `adapters/hermes_plugin/` | Thin Hermes `bwrap-sandbox` plugin wrapper delegating to `bounty_hunter.sandboxes.bwrap` |
| `sandbox_backend/` & `scripts/` | Legacy Hermes compatibility shims and cron/guard utilities |
| `ops/systemd/` | Portable systemd user units (`%h`, `BOUNTY_WORKSPACE`, safe-by-default) |
| `tests/` | Full offline unit, contract, mock-HTTP, and real `bwrap` + `lightpanda` E2E test suites |
| `PIPELINE.md` | Normative multi-platform pipeline safety & evidence contract |
| `docs/ARCHITECTURE.md` | Detailed v3 component map, security invariants, and commissioning checklist |
| `docs/SETUP.md` | Step-by-step Hermes & WSL2/Windows installer walkthrough |

## Third-Party Licenses

- **Lightpanda 1.0.11** (bundled in Linux x64 and macOS Intel/Apple Silicon desktop builds): GNU Affero General Public License v3.0. The full license text is included at [docs/licenses/Lightpanda.md](docs/licenses/Lightpanda.md) and packaged as `notices/Lightpanda.txt` (shown in the desktop **Licenses** page). Corresponding source: <https://github.com/lightpanda-io/browser/tree/1.0.11>.
- **Chromium Headless Shell 159.0.8154.112** (bundled in Windows x64 and ARM64 desktop builds from Chrome for Testing; Windows ARM64 uses the x64 build via Windows emulation): BSD-3-Clause license with third-party notices. Short attribution is in [docs/licenses/ChromiumHeadlessShell.md](docs/licenses/ChromiumHeadlessShell.md); the full license and third-party notices from the pinned archive are packaged as `notices/ChromiumHeadlessShell.txt` (shown in the desktop **Licenses** page). Source: <https://github.com/GoogleChromeLabs/chrome-for-testing> and <https://googlechromelabs.github.io/chrome-for-testing/>. Full Chromium/Edge is not bundled.
