#!/usr/bin/env bash
# Scope proxy for the Researcher (source-only + build-time package registries).
# Managed by systemd --user.
set -euo pipefail

WS="${BOUNTY_WORKSPACE:-$HOME/bounty-workspace}"
HERMES_ROOT="${HERMES_ROOT:-$HOME/.hermes}"

# Prefer the Hermes runtime venv python if present; fall back to system python3.
PY="${BOUNTY_PYTHON:-$(find "$HERMES_ROOT/installs" -maxdepth 4 -path '*/venv/bin/python3' 2>/dev/null | head -n 1 || true)}"
PY="${PY:-$(command -v python3)}"

mkdir -p "$WS/state/researcher-proxy/run"
chmod 700 "$WS/state/researcher-proxy/run"
cd "$WS"

exec "$PY" scripts/scope_proxy.py state/researcher-proxy/scope.json \
  --socket state/researcher-proxy/run/proxy.sock \
  --directory-path / \
  --registry \
  --audit state/researcher-proxy/audit.jsonl
