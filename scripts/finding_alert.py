#!/usr/bin/env python3
"""Send one short line when a research card produces an actual finding — nothing else.

Watchdog pattern: silent by default. It looks for `finding/finding.json` artefacts that it has not
reported before, prints one line per new finding, and prints nothing at all otherwise (empty stdout
means the cron job sends no message). Verdicts are ignored deliberately: a negative is the normal
outcome and belongs in the digest, not in a phone notification.

    python3 scripts/finding_alert.py
    python3 scripts/finding_alert.py --reset     # forget what has been reported
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import os
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
CASES = WORKSPACE / 'cases'
SEEN = WORKSPACE / 'state' / 'finding-alert-seen.json'
MAX_AGE_S = 3 * 24 * 3600


def seen_keys(path: Path = SEEN) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}


def save_seen(keys: dict, path: Path = SEEN) -> None:
    try:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(keys, indent=1), encoding='utf-8')
    except OSError:
        pass


def _summary(finding_path: Path) -> str:
    """One readable clause: severity/title from the finding, else the case name."""
    try:
        data = json.loads(finding_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        data = {}
    if isinstance(data, dict):
        title = data.get('title') or data.get('summary') or data.get('name')
        severity = data.get('severity') or (data.get('cvss') or {}).get('severity') if isinstance(
            data.get('cvss'), dict) else data.get('severity')
        if title:
            return f'{severity + " " if severity else ""}{str(title)[:110]}'
    return finding_path.parent.parent.name


def new_findings(cases: Path = CASES, path: Path = SEEN, now: float | None = None) -> list[str]:
    now = now or time.time()
    keys = seen_keys(path)
    lines = []
    for finding in sorted(Path(cases).glob('*/finding/finding.json')):
        try:
            stamp = finding.stat().st_mtime
        except OSError:
            continue
        if now - stamp > MAX_AGE_S:
            continue
        key = str(finding)
        if keys.get(key) == stamp:
            continue
        case = finding.parent.parent.name
        lines.append(f'FINDING in {case}: {_summary(finding)}')
        keys[key] = stamp
    if lines:
        save_seen(keys, path)
    return lines


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--reset', action='store_true')
    args = ap.parse_args(argv)
    if args.reset:
        save_seen({})
        return 0
    lines = new_findings()
    for line in lines:
        print(line)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
