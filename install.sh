#!/usr/bin/env bash
# Portable installer for CyberSnipe (Ubuntu Linux & WSL2 Ubuntu).
#
# Default is a DRY RUN: prints what would change and writes nothing.
#   ./install.sh                  # dry run
#   ./install.sh --apply          # install into $BOUNTY_WORKSPACE and $HERMES_ROOT
#   ./install.sh --apply --deliver local
#
# Safety defaults:
#   * All crew cron jobs are created PAUSED and delivering to `local`.
#   * Live scout dispatch stays OFF (state/scout_dispatch.enabled is NOT created).
#   * Active target testing stays OFF (source-only baseline scope).
#   * No credentials or API keys are touched or created.
set -euo pipefail

APPLY=0
DELIVER="local"
SKIP_CRON=0
SKIP_SYSTEMD=0

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    --deliver) shift; DELIVER="${1:?--deliver needs a target}" ;;
    --skip-cron) SKIP_CRON=1 ;;
    --skip-systemd) SKIP_SYSTEMD=1 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

# The PowerShell wrapper streams this script from the checkout after stripping CRLF.
REPO="$(cd "$(dirname "${BASH_SOURCE[0]:-./install.sh}")" && pwd)"
WS="${BOUNTY_WORKSPACE:-$HOME/bounty-workspace}"
HERMES_ROOT="${HERMES_ROOT:-$HOME/.hermes}"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
LOCAL_BIN="$HOME/.local/bin"

sec() { printf '\n===== %s =====\n' "$*"; }
die() { echo "ABORT: $*" >&2; exit 1; }

# Escape sed replacement metacharacters in custom workspace paths.
if [ "$APPLY" = 1 ]; then
  WS_REPLACEMENT="$(printf '%s' "$WS" | sed 's/[\\&|]/\\&/g')"
fi

sec "mode"
if [ "$APPLY" = 1 ]; then
  echo "APPLY (workspace=$WS, hermes_root=$HERMES_ROOT, deliver=$DELIVER)"
else
  echo "DRY RUN (no changes; pass --apply to install)"
  echo "Target workspace=$WS, hermes_root=$HERMES_ROOT, deliver=$DELIVER"
fi

sec "prerequisite checks"
for cmd in python3 git bwrap; do
  if command -v "$cmd" >/dev/null 2>&1; then
    echo "ok: $cmd -> $(command -v "$cmd")"
  else
    [ "$APPLY" = 1 ] && die "missing required command: $cmd (on Ubuntu: sudo apt install bubblewrap git python3)" \
                     || echo "MISSING: $cmd (install with: sudo apt install bubblewrap git python3)"
  fi
done

if command -v hermes >/dev/null 2>&1; then
  echo "ok: hermes -> $(command -v hermes)"
elif [ -x "$LOCAL_BIN/hermes" ]; then
  export PATH="$LOCAL_BIN:$PATH"
  echo "ok: hermes -> $LOCAL_BIN/hermes"
else
  [ "$APPLY" = 1 ] && die "missing hermes CLI (install Hermes Agent first: https://hermes-agent.nousresearch.com)" \
                   || echo "MISSING: hermes CLI (install Hermes Agent first)"
fi

if [ "$APPLY" = 1 ]; then
  if bwrap --ro-bind / / --unshare-net true 2>/dev/null; then
    echo "ok: bubblewrap unprivileged network namespace works"
  else
    echo "WARN: bwrap --unshare-net failed."
    echo "      On Ubuntu 24.04+, AppArmor restricts unprivileged user namespaces by default."
    echo "      See README.md ('Ubuntu 24.04 AppArmor fix for bwrap') before running workers."
  fi
fi

sec "workspace setup ($WS)"
if [ "$APPLY" = 1 ]; then
  mkdir -p "$WS/cases" \
           "$WS/state/scout-proxy/run" \
           "$WS/state/researcher-proxy/run" \
           "$WS/state/researcher-proxies"
  chmod 700 "$WS/state/scout-proxy/run" "$WS/state/researcher-proxy/run"

  if [ "$(realpath "$REPO")" != "$(realpath "$WS")" ]; then
    echo "DO:    update pipeline files in $WS, preserving local configuration and extra files"
    cp "$REPO"/*.py "$REPO"/*.md "$REPO"/pyproject.toml "$WS"/
    for dir in src adapters scripts tests sandbox_backend ops; do
      cp -R "$REPO/$dir/." "$WS/$dir"
    done
    cp -Rn "$REPO/config/." "$WS/config"
    for script in "$REPO"/*.sh "$REPO"/ops/*.sh; do
      target="$WS/${script#"$REPO/"}"
      sed 's/\r$//' "$script" > "$target"
      chmod +x "$target"
    done
  else
    echo "ok: running directly inside $WS"
  fi

  # Install proxy run scripts and baseline scopes (never overwrite existing live scopes)
  install -m 0755 "$WS/ops/scout-proxy-run.sh" "$WS/state/scout-proxy/run.sh"
  install -m 0755 "$WS/ops/researcher-proxy-run.sh" "$WS/state/researcher-proxy/run.sh"
  [ -f "$WS/state/scout-proxy/scope.json" ] || \
    cp "$REPO/ops/proxy-scopes/scout-scope.json" "$WS/state/scout-proxy/scope.json"
  [ -f "$WS/state/researcher-proxy/scope.json" ] || \
    cp "$REPO/ops/proxy-scopes/researcher-scope.json" "$WS/state/researcher-proxy/scope.json"
else
  echo "WOULD: create $WS/{cases,state/scout-proxy/run,state/researcher-proxy/run,state/researcher-proxies}"
  echo "WOULD: update pipeline files and proxy run scripts, adding missing configuration and baseline scopes"
  echo "WOULD: retain existing configuration, scopes, and extra workspace files"
fi

sec "profiles & sandbox plugin"
PROFILES=(crew bounty bounty-scout bounty-researcher bounty-reviewer bounty-submitter)
for p in "${PROFILES[@]}"; do
  src="$REPO/profiles/$p"
  dst="$HERMES_ROOT/profiles/$p"
  [ -d "$src" ] || continue
  if [ "$APPLY" = 1 ]; then
    mkdir -p "$dst"
    # Render config.yaml without overwriting an existing customized config unless missing
    if [ -f "$dst/config.yaml" ]; then
      echo "keep:  $dst/config.yaml (already exists; template saved as config.yaml.template)"
      sed "s|__BOUNTY_WORKSPACE__|$WS_REPLACEMENT|g" "$src/config.yaml" > "$dst/config.yaml.template"
    else
      sed "s|__BOUNTY_WORKSPACE__|$WS_REPLACEMENT|g" "$src/config.yaml" > "$dst/config.yaml"
      echo "DO:    write $dst/config.yaml"
    fi
    if [ -f "$src/SOUL.md" ]; then
      cp "$src/SOUL.md" "$dst/SOUL.md"
    fi
    if [ -d "$src/skills" ]; then
      mkdir -p "$dst/skills"
      cp -r "$src/skills"/. "$dst/skills"/
    fi
  else
    echo "WOULD: install profile $p -> $dst (rendering __BOUNTY_WORKSPACE__ -> $WS)"
  fi
done

if [ "$APPLY" = 1 ]; then
  BOUNTY_WORKSPACE="$WS" HERMES_ROOT="$HERMES_ROOT" bash "$WS/sync_profiles.sh"
else
  echo "WOULD: BOUNTY_WORKSPACE=$WS HERMES_ROOT=$HERMES_ROOT bash $WS/sync_profiles.sh"
fi

if [ "$SKIP_SYSTEMD" = 0 ]; then
  sec "systemd user units & optional opencode-go shim"
  if [ "$APPLY" = 1 ]; then
    mkdir -p "$LOCAL_BIN" "$SYSTEMD_USER_DIR"
    install -m 0755 "$REPO/ops/bin/opencode_go_shim.py" "$LOCAL_BIN/opencode_go_shim.py"
    for u in hermes-scope-proxy.service hermes-researcher-proxy.service opencode-go-shim.service; do
      sed "s|__BOUNTY_WORKSPACE__|$WS_REPLACEMENT|g" "$REPO/ops/$u" > "$SYSTEMD_USER_DIR/$u"
      echo "DO:    install $SYSTEMD_USER_DIR/$u"
    done
    if systemctl --user daemon-reload 2>/dev/null; then
      echo "ok: systemd --user daemon reloaded"
    else
      echo "note: systemd --user bus not active in this shell (enable units after logging in or enabling systemd)"
    fi
  else
    echo "WOULD: install $LOCAL_BIN/opencode_go_shim.py"
    echo "WOULD: render systemd user units into $SYSTEMD_USER_DIR"
  fi
fi

sec "kanban board (bug-bounty)"
if [ "$APPLY" = 1 ]; then
  hermes kanban init >/dev/null
  boards="$(hermes kanban boards)" || die "cannot list Kanban boards"
  if grep -qE '(^|[[:space:]])bug-bounty([[:space:]]|$)' <<<"$boards"; then
    echo "have:  kanban board bug-bounty"
  else
    hermes kanban boards create bug-bounty >/dev/null
    echo "DO:    created kanban board bug-bounty"
  fi
else
  echo "WOULD: hermes kanban init && hermes kanban boards create bug-bounty"
fi

if [ "$SKIP_CRON" = 0 ]; then
  sec "crew cron jobs (created PAUSED)"
  if [ "$APPLY" = 1 ]; then
    listing="$(hermes -p crew cron list)" || die "cannot list crew cron jobs"
  fi
  add_job() {
    local name="$1" sched="$2" script="$3"
    if [ "$APPLY" != 1 ]; then
      echo "WOULD: hermes -p crew cron create \"$sched\" --script $script --no-agent --name $name --deliver $DELIVER --paused"
      return
    fi
    if grep -qE "^[[:space:]]*Name:[[:space:]]+$name[[:space:]]*$" <<<"$listing"; then
      echo "have:  cron job $name (left as is)"
      return
    fi
    hermes -p crew cron create "$sched" --script "$script" --no-agent \
      --name "$name" --deliver "$DELIVER" --paused >/dev/null
    echo "DO:    created paused cron job $name ($sched -> $script)"
  }

  add_job bounty-scout-hourly   "0 * * * *"     bounty_scout_tick.py
  add_job bounty-progress-watch "*/5 * * * *"   bounty_progress_watch.py
  add_job bounty-hourly-review  "5 * * * *"     bounty_hourly_review.py
  add_job bounty-phone-status   "30 * * * *"    bounty_phone_status.py
  add_job bounty-scope-provision "*/2 * * * *"  provision_scopes.py
  add_job bounty-finding-alert  "*/30 * * * *"  finding_alert.py
  add_job bounty-fixbypass-miner "15 6,18 * * *" miner_tick.py
  add_job bounty-exposure-scan  "40 */4 * * *"  exposure_tick.py
  add_job bounty-discovery-sweep "20 6,18 * * *" discovery_pass.py
fi

sec "next steps (manual, in order)"
cat <<EOF
1. Configure your model provider & credentials on Hermes (e.g. OpenCode Go, OpenAI Codex,
   Google AI Ultra, Anthropic, etc.):
     hermes auth status
     hermes -p bounty-scout model    # repeat for bounty, bounty-researcher, bounty-reviewer, crew
2. Start the two scope proxies (and opencode-go-shim only if using opencode-go):
     systemctl --user enable --now hermes-scope-proxy.service hermes-researcher-proxy.service
     # optional: systemctl --user enable --now opencode-go-shim.service
3. Verify the offline tests & real Bubblewrap scope-proxy isolation BEFORE enabling live work:
     PY=\$(find "$HERMES_ROOT/installs" -maxdepth 4 -path '*/venv/bin/python3' | head -n 1)
     cd "$WS"
     "\$PY" -m unittest discover -s tests -p 'test_*.py'
     "\$PY" scripts/verify_scope_proxy_e2e.py
4. Install & start the host Hermes gateway (one host gateway serves default, crew, and all
   bounty profiles via multiplexing), then resume only the cron jobs you want:
     hermes gateway install
     hermes gateway status
     hermes -p crew cron list
     hermes -p crew cron resume bounty-scope-provision
     hermes -p crew cron resume bounty-progress-watch
     hermes -p crew cron resume bounty-scout-hourly
5. Live card dispatch is OFF by default (fail closed). Only after verifying offline runs:
     printf 'enabled\n' > "$WS/state/scout_dispatch.enabled"
EOF
