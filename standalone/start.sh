#!/bin/sh
set -eu
if ! command -v python3 >/dev/null 2>&1; then
    echo "Install Python 3.11 through 3.14 with SQLite, then try again." >&2
    exit 1
fi
exec python3 -I -S -B "$(dirname "$0")/launch.py" "$@"
