#!/usr/bin/env bash
# Keep staged changes independent of the working tree. Never print matching lines.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
case "${1:-}" in
  staged) options=(--pre-commit --staged) ;;
  history)
    if [[ "$(git rev-parse --is-shallow-repository)" != false ]]; then
      echo 'Full history is required for the repository scan.' >&2
      exit 2
    fi
    options=(--log-opts="--all --full-history --diff-merges=first-parent") ;;
  *) echo 'Usage: bash tools/scan_git.sh staged|history' >&2; exit 2 ;;
esac
if [[ "$(gitleaks version)" != 8.30.1 ]]; then
  echo 'Install Gitleaks 8.30.1 before scanning. See SECURITY.md.' >&2
  exit 2
fi
scratch=$(mktemp -d)
trap 'rm -f "$scratch/default.toml"; rmdir "$scratch"' EXIT
printf '[extend]\nuseDefault = true\n' > "$scratch/default.toml"
gitleaks git --config "$scratch/default.toml" --gitleaks-ignore-path "$scratch" \
  --ignore-gitleaks-allow --no-color --no-banner --redact=100 "${options[@]}" .
