#!/usr/bin/env bash
# Scope proxy for the Scout's read-only directory reads. Managed by systemd --user.
set -euo pipefail

WS="${BOUNTY_WORKSPACE:-$HOME/bounty-workspace}"
HERMES_ROOT="${HERMES_ROOT:-$HOME/.hermes}"

# Prefer the Hermes runtime venv python if present; fall back to system python3.
PY="${BOUNTY_PYTHON:-$(find "$HERMES_ROOT/installs" -maxdepth 4 -path '*/venv/bin/python3' 2>/dev/null | head -n 1 || true)}"
PY="${PY:-$(command -v python3)}"

mkdir -p "$WS/state/scout-proxy/run"
chmod 700 "$WS/state/scout-proxy/run"
cd "$WS"

exec "$PY" scripts/scope_proxy.py state/scout-proxy/scope.json \
  --socket state/scout-proxy/run/proxy.sock \
  --directory-host hackerone.com \
  --directory-host www.hackerone.com \
  --directory-host github.com \
  --directory-host api.github.com \
  --directory-host raw.githubusercontent.com \
  --directory-path / \
  --audit state/scout-proxy/audit.jsonl
