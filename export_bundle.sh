#!/usr/bin/env bash
# Build a portable, secret-free tarball of the bounty pipeline for sharing elsewhere.
#
# Excludes: case artifacts, toolchains, caches, kanban DBs, and all secrets/credentials.
set -euo pipefail

WS="${BOUNTY_WORKSPACE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
OUT="${1:-$WS/dist}"
STAGE="$OUT/bounty-pipeline"

rm -rf "$STAGE"
mkdir -p "$STAGE"

# Code, docs, and helper scripts.
cp "$WS"/*.py "$WS"/*.md "$WS"/*.sh "$WS"/pyproject.toml "$STAGE"/ 2>/dev/null || true
for dir in src config adapters scripts tests sandbox_backend profiles ops docs windows; do
    [ -d "$WS/$dir" ] && cp -r "$WS/$dir" "$STAGE/$dir"
done

# Never ship secrets or bytecode caches.
find "$STAGE" \( -name 'auth.json' -o -name '*.key' -o -name '*.pem' \
                 -o -name '.env*' -o -name '__pycache__' -o -name '*.pyc' \) \
    -exec rm -rf {} +

tar -czf "$OUT/bounty-pipeline.tar.gz" -C "$OUT" bounty-pipeline
echo "bundle: $OUT/bounty-pipeline.tar.gz"
du -sh "$OUT/bounty-pipeline.tar.gz" "$STAGE"
