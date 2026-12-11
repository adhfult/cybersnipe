#!/usr/bin/env python3
"""Triage stuck research cards: supersede, retire, or escalate — never leave them silent.

Capability blocks are the honest end of a run that could not proceed (no scope grant, an unreadable
sandbox, a policy refusal). Nothing clears them, so they pile up: seven research cards sat blocked
for up to two and a half days, each one invisible in the digest and each one still nominally "work".

The rules, in order:

* **superseded** — a newer card exists for the same case, so this one is dead weight. Archive it.
* **stale** — older than ``MAX_AGE_H`` with no verdict and no packet in its case. Archive it and say
  so; the case directory stays, so nothing is lost but the pretence that it will resume.
* **needs owner** — everything younger, or older but with real evidence in the case. Left blocked,
  and reported once, grouped by reason, so the owner sees one line instead of a board full of squats.

Run: ``python3 scripts/stuck_research.py`` (report) or ``--apply`` (archive what the rules retire).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections import Counter
import os
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
BOARD = 'bug-bounty'
MAX_AGE_H = 72
# A card whose case record forbids the run it needs will never progress on its own: the scope proxy
# refuses every origin because allow_active_testing is false or in_scope is empty. Waiting 72 h for
# a grant that can only be issued by the owner is how seven of these piled up. Retire them sooner.
UNRUNNABLE_AGE_H = 24
EVIDENCE = ('verdict.md', 'finding.json', 'finding/finding.json')


def _kanban(*args, runner=subprocess.run, timeout=120):
    try:
        done = runner(['hermes', 'kanban', '--board', BOARD, *args],
                      capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    try:
        return json.loads(done.stdout or 'null')
    except ValueError:
        return None


def _rows(status, runner=subprocess.run):
    payload = _kanban('list', '--status', status, '--json', runner=runner)
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        return payload.get('tasks') or []
    return []


def _block_reasons(card_ids):
    """{card_id: latest typed block reason} straight from the board database.

    ``list --json`` does not carry the reason, so without this the digest can only say "blocked on a
    capability limit" seven times, which tells the owner nothing about what to decide.
    """
    ids = [c for c in card_ids if isinstance(c, str) and c]
    if not ids:
        return {}
    try:
        import sqlite3
        try:
            import handoff_guard
            path = handoff_guard.dedicated_db_path(BOARD)
        except Exception:  # noqa: BLE001
            path = Path(os.environ.get('HERMES_KANBAN_HOME', str(Path.home() / '.hermes'))) / 'kanban' / 'boards' / BOARD / 'kanban.db'
        con = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
        try:
            marks = ','.join('?' * len(ids))
            rows = con.execute(
                f"SELECT task_id, payload FROM task_events WHERE kind='blocked' AND task_id IN ({marks}) "
                f"ORDER BY id", ids).fetchall()
        finally:
            con.close()
    except Exception:  # noqa: BLE001
        return {}
    out = {}
    for task_id, payload in rows:
        try:
            data = json.loads(payload or '{}')
        except ValueError:
            continue
        reason = str(data.get('reason') or '').strip()
        if reason:
            out[task_id] = reason
    return out


def _open_tasks(runner=subprocess.run):
    """Every non-terminal card, so "a newer card exists" can be judged."""
    out = []
    for status in ('ready', 'running', 'todo', 'scheduled', 'review'):
        out.extend(r for r in _rows(status, runner=runner) if isinstance(r, dict))
    return out


def _scope_forbids(case: Path) -> str:
    """Reason the case's own scope record makes the run impossible, or '' when it does not."""
    try:
        scope = json.loads((case / 'researcher-scope.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return ''
    if scope.get('allow_active_testing') is True:
        return ''
    if scope.get('in_scope'):
        return ''
    if scope.get('source_assets'):
        return ''
    return 'scope record forbids the run (allow_active_testing=false, empty in_scope)'


def classify(card, open_tasks, now=None) -> tuple[str, str]:
    """('superseded'|'stale'|'unrunnable'|'needs-owner', reason) for one blocked research card."""
    now = now or time.time()
    card_id = str(card.get('id') or '')
    workspace = card.get('workspace_path')
    if not isinstance(workspace, str):
        return 'stale', 'no workspace path to verify'
    case = Path(workspace)
    newer = [t for t in open_tasks
             if t.get('workspace_path') == workspace and (t.get('created_at') or 0) > (card.get('created_at') or 0)]
    if newer:
        return 'superseded', f'a newer card exists for this case ({newer[0].get("id")})'
    has_evidence = any((case / name).exists() for name in EVIDENCE)
    try:
        age_h = (now - float(card.get('created_at') or now)) / 3600
    except (TypeError, ValueError):
        age_h = 0.0
    forbids = _scope_forbids(case)
    if forbids and age_h >= UNRUNNABLE_AGE_H and not has_evidence:
        return 'unrunnable', f'{forbids}; {age_h:.0f}h blocked, no worker can change that'
    if age_h >= MAX_AGE_H and not has_evidence:
        return 'stale', f'{age_h:.0f}h blocked with no verdict and no packet'
    reason = str(card.get('last_failure_error') or '').strip()
    return 'needs-owner', (reason[:120] or f'blocked {age_h:.0f}h on a capability limit')


def triage(runner=subprocess.run, apply=False, now=None) -> dict:
    # Every bounty role, not just researchers: a reviewer blocked on "no verdict to review" and a
    # submitters' owner-action card sat untouched for 76 and 33 hours because the filter only
    # matched 'bounty-research'.
    blocked = [r for r in _rows('blocked', runner=runner)
               if isinstance(r, dict) and str(r.get('assignee') or '').startswith('bounty')]
    open_tasks = _open_tasks(runner=runner)
    report = {'superseded': [], 'stale': [], 'unrunnable': [], 'needs-owner': []}
    reasons = _block_reasons([str(c.get('id')) for c in blocked])
    for card in blocked:
        kind, reason = classify(card, open_tasks, now=now)
        if kind == 'needs-owner' and reasons.get(str(card.get('id'))):
            reason = reasons[str(card.get('id'))][:160]
        report[kind].append((card.get('id'), reason))
        if apply and kind in ('superseded', 'stale', 'unrunnable'):
            _kanban('archive', str(card.get('id')), runner=runner)
    return report


def summary(report) -> str:
    bits = []
    for kind in ('superseded', 'stale', 'unrunnable'):
        if report.get(kind):
            bits.append(f'{len(report[kind])} {kind}')
    if report.get('needs-owner'):
        groups = Counter(reason.split(':')[0][:40] for _id, reason in report['needs-owner'])
        top = ', '.join(f'{n}× {why}' for why, n in groups.most_common(3))
        bits.append(f'{len(report["needs-owner"])} need an owner decision ({top})')
    return 'stuck research: ' + ('; '.join(bits) if bits else 'none')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--apply', action='store_true', help='archive superseded and stale cards')
    args = ap.parse_args(argv)
    report = triage(apply=args.apply)
    for kind in ('superseded', 'stale', 'unrunnable', 'needs-owner'):
        for card_id, reason in report.get(kind, []):
            print(f'{kind:11} {card_id}  {reason}')
    print(summary(report))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
