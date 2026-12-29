#!/usr/bin/env bash
# Sync the workspace copies of the sandbox plugin and tick scripts into every worker profile.
#
# The plugin lives FLAT at <profile>/plugins/bwrap-sandbox/__init__.py -- there is no
# sandbox_backend/ subdirectory. Copying to the wrong path silently "succeeds" and the fix never
# loads.
set -euo pipefail

WS="${BOUNTY_WORKSPACE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
HERMES_ROOT="${HERMES_ROOT:-$HOME/.hermes}"
STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}"

PROFILES="bounty bounty-scout bounty-researcher bounty-reviewer bounty-submitter"

fail=0
for p in $PROFILES; do
    plugin_dir="$HERMES_ROOT/profiles/$p/plugins/bwrap-sandbox"
    mkdir -p "$plugin_dir"
    cp "$WS/sandbox_backend/__init__.py" "$plugin_dir/__init__.py"
    if [ -f "$WS/sandbox_backend/plugin.yaml" ]; then
        cp "$WS/sandbox_backend/plugin.yaml" "$plugin_dir/plugin.yaml"
    fi
    if ! cmp -s "$WS/sandbox_backend/__init__.py" "$plugin_dir/__init__.py"; then
        echo "COPY FAILED: $p" >&2
        fail=1
        continue
    fi
    echo "plugin -> $p ok"
done

# The cron runs scripts from the crew profile.
CREW="$HERMES_ROOT/profiles/crew/scripts"
mkdir -p "$CREW"
for f in bounty_scout_tick.py bounty_hourly_review.py dispatch_with_scopes.py bounty_progress_watch.py; do
    if [ ! -f "$WS/$f" ]; then
        echo "MISSING source: $WS/$f" >&2
        fail=1
        continue
    fi
    cp "$WS/$f" "$CREW/$f"
    cmp -s "$WS/$f" "$CREW/$f" && echo "script -> crew/$f ok" || { echo "COPY FAILED: $f" >&2; fail=1; }
done

# Copy EVERY module in scripts/, not a hand-maintained list, so cron never hits ModuleNotFoundError.
for src in "$WS"/scripts/*.py; do
    [ -f "$src" ] || continue
    base=$(basename "$src")
    cp "$src" "$CREW/$base"
    cmp -s "$src" "$CREW/$base" || { echo "COPY FAILED: scripts/$base" >&2; fail=1; }
done
if [ "$fail" = 0 ]; then
    echo "scripts -> crew ok"
fi

# The sandbox tmp dir is a bind source; ensure it exists with owner-only perms.
mkdir -p "$STATE_HOME/hermes-bwrap-sandbox/default/tmp"
chmod 700 "$STATE_HOME/hermes-bwrap-sandbox/default/tmp"

exit $fail
