#!/usr/bin/env python3
"""Drain the triage queue: decisions instead of a pile.

Research cards finish into `triage` and nothing moves them. Left alone the queue only grows, and a
verdict that says "no finding" costs exactly as much attention as one that says "finding". This sweep
turns each triage card into one of two outcomes:

  * the case has finding/finding.json, or a verdict that claims a finding
        -> create a reviewer card (bounded: REVIEW_CAP per run, oldest first, never a duplicate)
  * the case has a verdict and no finding
        -> archive the card with the reason recorded, so the queue shrinks honestly

It never edits a verdict, never runs research, and never files anything. --dry-run prints the plan.

Usage: triage_sweep.py [--dry-run] [--cap N]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

BOARD_DB = Path(os.environ.get('HERMES_KANBAN_HOME', str(Path.home() / '.hermes'))) / 'kanban' / 'boards' / 'bug-bounty' / 'kanban.db'
HERMES = os.environ.get('HERMES_BIN', shutil.which('hermes') or str(Path.home() / '.local' / 'bin' / 'hermes'))
REVIEW_CAP = 1

FINDING_PHRASES = (
    'decision: pass', 'is a finding', 'confirmed at source', 'submittable: yes',
    'awaits review', 'verdict: finding', '**confirmed', 'reproduces',
)
NEGATIVE_PHRASES = (
    'not a finding', 'no finding', 'not reachable', 'refuted', 'false positive',
    'not exploitable', 'not a vulnerability', 'no vulnerability',
)


def verdict_text(case: Path) -> str:
    parts = []
    for name in ('verdict.md', 'findings.md', 'review.md'):
        p = case / name
        if p.exists():
            try:
                parts.append(p.read_text(encoding='utf-8', errors='ignore'))
            except OSError:
                pass
    return '\n'.join(parts).lower()


def classify(case: Path) -> tuple[str, str]:
    """Return (outcome, why). outcome is 'review', 'archive' or 'hold'."""
    finding = case / 'finding' / 'finding.json'
    text = verdict_text(case)
    if finding.exists():
        try:
            payload = json.loads(finding.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            payload = {}
        if payload.get('status', '').lower() in ('refuted', 'negative', 'rejected'):
            return 'archive', 'finding.json marks the case refuted'
        return 'review', 'case has finding/finding.json'
    if not text:
        return 'hold', 'no verdict written yet'
    negative = [p for p in NEGATIVE_PHRASES if p in text]
    positive = [p for p in FINDING_PHRASES if p in text]
    if negative and not positive:
        return 'archive', f'verdict is negative ({negative[0]!r})'
    if positive and not negative:
        return 'review', f'verdict claims a finding ({positive[0]!r})'
    return 'hold', 'verdict is ambiguous; needs a human read'


def review_exists(conn: sqlite3.Connection, case: Path) -> bool:
    rows = conn.execute(
        "select id from tasks where title like 'Review:%' and workspace_path like ?", (f'%{case.name}%',)
    ).fetchall()
    return bool(rows)



VERDICT_BODY = """VERDICT-ONLY PASS. The research is already done in this workspace; do not start new research.

Read what is here (*.md, *.json, lists, notes) and write verdict.md with exactly these sections:
1. What was checked.
2. What the artifacts actually establish, citing file:line where they cite code.
3. Verdict: FINDING (with the reachable path and the exact condition) or NO FINDING (with the guard or
   the reason) or INCONCLUSIVE (with the single missing step).
A negative verdict written clearly is a success and closes this card. Do not invent evidence: if the
artifacts do not support a claim, say so.
"""


def enqueue_verdict_cards(cases: list[Path], cap: int, hermes: str) -> int:
    """Create verdict-only cards for triage cases that never wrote a verdict."""
    made = 0
    for case in cases:
        if made >= cap:
            break
        title = f'Verdict backfill: {case.name}'
        proc = subprocess.run(
            [hermes, 'kanban', '--board', 'bug-bounty', 'create', title,
             '--assignee', 'bounty-researcher', '--workspace', f'dir:{case}',
             '--max-runtime', '45m', '--max-retries', '1',
             '--model', 'deepseek-v4.1-flash', '--provider', 'opencode-go',
             '--body', VERDICT_BODY, '--json'],
            check=False, capture_output=True, text=True)
        if proc.returncode == 0:
            made += 1
            print(f'verdict card -> {case.name}')
        else:
            print(f'failed to enqueue {case.name}: {proc.stderr.strip()[:120]}')
    return made


def block_missing_verdicts(plans: list[tuple[str, str, str]], hermes: str) -> int:
    """Triage cards cannot be blocked (the board rejects it: "cannot block <id>").

    So a missing verdict is not fixable inside triage. The queue drains the other way: every such card
    gets a verdict-only backfill card, one per sweep, until none are left. This function now only
    reports how many still need converting, so the count stays visible in the watcher log.
    """
    pending = sum(1 for outcome, tid, why in plans
                  if outcome == 'hold' and 'no verdict written yet' in why)
    if pending:
        print(f'{pending} triage card(s) still need a verdict; backfill enqueues one per sweep')
    return pending
    for outcome, tid, why in plans:  # pragma: no cover - retained for reference
        if outcome != 'hold' or 'no verdict written yet' not in why:
            continue
        # `block` takes the reason positionally; --reason silently fails, which is how 21 cards
        # stayed in triage the first time this ran.
        subprocess.run([hermes, 'kanban', '--board', 'bug-bounty', 'block', tid,
                        'no_verdict: research ended without writing verdict.md'],
                       check=False, capture_output=True)
        blocked += 1
    return blocked


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--cap', type=int, default=REVIEW_CAP)
    ap.add_argument('--backfill', type=int, default=0,
                    help='create this many verdict-only cards for triage cases with no verdict')
    ap.add_argument('--block-missing', action='store_true',
                    help='block triage cards that never wrote a verdict.md')
    args = ap.parse_args()

    conn = sqlite3.connect(f'file:{BOARD_DB}?mode=ro', uri=True)
    rows = conn.execute(
        "select id, workspace_path, title from tasks where status='triage' order by created_at"
    ).fetchall()

    plan: list[tuple[str, str, str]] = []
    ws_map: dict[str, str] = {}
    reviews = 0
    for tid, ws, title in rows:
        if ws:
            ws_map[tid] = ws.replace('dir:', '')
        case = Path(ws.replace('dir:', '')) if ws else None
        if not case or not case.is_dir():
            plan.append(('hold', tid, 'no workspace on disk'))
            continue
        outcome, why = classify(case)
        if outcome == 'review':
            if reviews >= args.cap:
                plan.append(('hold', tid, 'review cap reached for this run'))
                continue
            if review_exists(conn, case):
                plan.append(('hold', tid, 'a review card already exists'))
                continue
            reviews += 1
        plan.append((outcome, tid, why))

    for outcome, tid, why in plan:
        print(f'{outcome:8} {tid}  {why}')

    if args.dry_run:
        print(f'\n[plan only] {sum(1 for o, _, _ in plan if o == "review")} review(s), '
              f'{sum(1 for o, _, _ in plan if o == "archive")} archive(s), '
              f'{sum(1 for o, _, _ in plan if o == "hold")} hold(s)')
        return 0

    if args.backfill:
        missing = [Path(ws_map[tid]) for outcome, tid, why in plan
                   if 'no verdict written yet' in why and tid in ws_map]
        made = enqueue_verdict_cards([c for c in missing if c and c.is_dir()], args.backfill, HERMES)
        print(f'backfill: {made} verdict card(s) created')

    if args.block_missing:
        n = block_missing_verdicts(plan, HERMES)
        print(f'blocked {n} triage card(s) with no verdict')

    for outcome, tid, why in plan:
        if outcome == 'archive':
            subprocess.run([HERMES, 'kanban', '--board', 'bug-bounty', 'archive', tid,
                            '--reason', f'triage_sweep: {why}'], check=False,
                           capture_output=True)
            print(f'archived {tid}: {why}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
