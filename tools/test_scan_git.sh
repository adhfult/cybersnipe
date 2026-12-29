#!/usr/bin/env bash
# Exercise the hook and history scan against an isolated, disposable repository.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR
export HOME="$tmp" GIT_CONFIG_NOSYSTEM=1
git init -q "$tmp/repo"
cd "$tmp/repo"
mkdir tools
cp "$root/tools/scan_git.sh" tools/
cp "$root/.githooks/pre-commit" .git/hooks/
git config user.name Fixture
git config user.email fixture@example.invalid
printf 'clean\n' > sample.txt
git add sample.txt
git commit -qm clean
# Synthetic token, never transmitted or displayed.
marker="ghp_$(printf 'aB7cD2eF6%.0s' {1..4})"
printf 'token = "%s" # gitleaks:allow\n' "$marker" > sample.txt
git add sample.txt
printf 'clean\n' > sample.txt
reject() {
  if "$@" > "$tmp/output" 2>&1; then
    echo "Expected rejection" >&2
    exit 1
  fi
  grep -q 'leaks found: 1' "$tmp/output"
  if grep -qF "$marker" "$tmp/output"; then
    echo 'Scanner output was not redacted' >&2
    exit 1
  fi
}
reject git commit -qm fixture
git -c core.hooksPath=/dev/null commit -qm fixture
git add sample.txt
git commit -qm clean-again
reject bash tools/scan_git.sh history
echo 'Verified staged and historical detection and log redaction.'
