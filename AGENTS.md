# AGENTS.md — Hermes Bug Bounty Hunter

## Purpose
Fail-closed, multi-agent bug-bounty research pipeline built on Hermes Agent, Bubblewrap (`bwrap`), a Unix-socket scope proxy, and a dedicated SQLite Kanban board (`bug-bounty`).

## Non-negotiable safety rules
- **Fail closed** on missing, stale, ambiguous, paused, or non-paying scope.
- **Never commit or print secrets**: `.env*`, `auth.json`, `*.key`, `*.pem`, `state/secrets/`, or personal phone/channel IDs.
- **No autonomous submission**: public report submission always requires independent review + explicit per-report owner approval (`PIPELINE.md`).
- **Keep cron & dispatch safe by default**: `install.sh` creates cron jobs `--paused` and leaves `state/scout_dispatch.enabled` absent.
- **Never hardcode user-specific paths** (like `/var/lib/hermes` or a specific Hermes venv hash). Always use `BOUNTY_WORKSPACE`, `HERMES_ROOT`, `HERMES_KANBAN_HOME`, `Path.home()`, and `sys.executable`.

## Key conventions
- `sandbox_backend/__init__.py` is the single source of truth for the Bubblewrap plugin. After editing it or any script in the root or `scripts/`, run `./sync_profiles.sh` so every worker profile and `crew/scripts/` stay in sync.
- Run offline verification before every commit:
  - `python3 -m py_compile *.py scripts/*.py sandbox_backend/*.py ops/bin/*.py tests/*.py`
  - Standalone tests (system Python) or full suite (Hermes venv Python):
    `python3 -m unittest discover -s tests -p 'test_*.py'`
- Never let unit tests touch a live Kanban DB or live target host; tests must use throwaway temp directories and mock/loopback servers.
