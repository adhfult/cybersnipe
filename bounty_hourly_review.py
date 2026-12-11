#!/usr/bin/env python3
"""Hourly self-review: what did the last run do, and does anything need fixing?

Runs after each Scout tick. It reads the board and case directories, classifies the hour's
outcome, and appends a durable line to state/hourly_review.md. It also prints a short summary so
the cron delivery channel shows it.

It does NOT change code. It records what happened and flags the specific defect when a run fails,
so the next improvement is driven by evidence rather than guesswork.
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

WORKSPACE = Path.home() / 'bounty-workspace'
BOARD = 'bug-bounty'
REVIEW = WORKSPACE / 'state' / 'hourly_review.md'


def kanban(*args: str) -> str:
    try:
        out = subprocess.run(['hermes', 'kanban', '--board', BOARD, *args],
                             capture_output=True, text=True, timeout=120)
        return out.stdout
    except (OSError, subprocess.SubprocessError):
        return ''


def board_rows() -> list[dict]:
    raw = kanban('list', '--json')
    try:
        data = json.loads(raw)
    except ValueError:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict) and isinstance(data.get('tasks'), list):
        return data['tasks']
    return []


def classify(row: dict) -> tuple[str, str]:
    """(kind, detail) for one card."""
    status = row.get('status') or '?'
    title = (row.get('title') or '')[:70]
    path = row.get('workspace_path') or ''
    case = Path(path)

    if status == 'blocked':
        return 'BLOCKED', title
    if status in ('running', 'ready'):
        return 'IN FLIGHT', title
    if status == 'done':
        # A research case that finished without a verdict or a packet leaves nothing a reader can
        # act on: "negative" and "gave up" look identical downstream. Name it, every hour.
        if 'research-' in (row.get('workspace_path') or '') and case.is_dir():
            if not any((case / name).exists() for name in ('verdict.md', 'finding.json',
                                                           'finding/finding.json')):
                return 'DONE (no verdict)', title
        handoff = case / 'handoff.json'
        if handoff.is_file():
            try:
                data = json.loads(handoff.read_text(encoding='utf-8'))
            except (OSError, ValueError):
                data = {}
            if data.get('selected'):
                prog = data['selected'].get('program') or data['selected'].get('handle')
                return 'SELECTED', f'{prog} — {title}'
            reason = (data.get('reason') or '')[:120]
            return 'NO PROGRAM', reason or title
        return 'DONE (no handoff)', title
    return status.upper(), title


def research_state() -> list[str]:
    """One line per research case: how many hypotheses, how many still open."""
    lines = []
    cases = WORKSPACE / 'cases'
    if not cases.is_dir():
        return lines
    sys.path.insert(0, str(WORKSPACE / 'scripts'))
    try:
        import lead_carry
    except ImportError:
        return lines
    for case in sorted((p for p in cases.iterdir()
                        if p.is_dir() and p.name.startswith('research-')),
                       key=lambda p: p.stat().st_mtime, reverse=True)[:6]:
        ledger = case / 'ledger.md'
        if not ledger.is_file():
            continue
        try:
            parsed = lead_carry.parse_ledger(ledger)
            open_items = lead_carry.untested(parsed)
        except Exception:  # noqa: BLE001
            continue
        total = len(parsed.get('hypotheses') or [])
        lines.append(f'  {case.name}: {total} hypotheses, {len(open_items)} open')
    return lines


def main() -> int:
    now = datetime.now(timezone.utc)
    rows = board_rows()
    if not rows:
        print('hourly review: board unreadable, nothing recorded')
        return 0

    # Only the most recent card matters for "what did this hour do".
    recent = sorted(rows, key=lambda r: r.get('created') or '', reverse=True)[:3]
    findings = []
    for row in recent:
        kind, detail = classify(row)
        findings.append(f'- **{kind}** `{row.get("id")}` {detail}')

    research = research_state()
    blocked = [r for r in rows if r.get('status') == 'blocked']

    entry = [f'\n## {now.strftime("%Y-%m-%d %H:%M UTC")}\n']
    entry.extend(findings)
    if research:
        entry.append('\nresearch state:')
        entry.extend(research)
    if blocked:
        entry.append(f'\n{len(blocked)} blocked card(s) on the board.')

    REVIEW.parent.mkdir(parents=True, exist_ok=True)
    with REVIEW.open('a', encoding='utf-8') as fh:
        fh.write('\n'.join(entry) + '\n')

    # Stdout is the delivery channel. Report every defect, not just the newest card's kind: a
    # "DONE (no handoff)" run is the failure that silently stalls the gate, and it used to print
    # nothing at all, so the delivery said "silent (empty output)" and nobody saw it.
    defects = [f'{kind}: {detail}' for kind, detail in
               (classify(row) for row in recent)
               if kind in ('BLOCKED', 'DONE (no handoff)', 'DONE (no verdict)', 'NO PROGRAM', 'FAILED')]
    if blocked:
        defects.append(f'{len(blocked)} blocked card(s): '
                       + ', '.join(r.get('id') or '?' for r in blocked[:5]))
    if defects:
        print('\n'.join(defects))
    return 0


if __name__ == '__main__':
    sys.exit(main())
