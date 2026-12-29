#!/usr/bin/env bash
# Compatibility entry point. The allowlist is part of the checkout.
set -euo pipefail
root="${BOUNTY_WORKSPACE:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)}"
exec python3 -I "$root/tools/export_bundle.py" "${1:-$root/dist}"
