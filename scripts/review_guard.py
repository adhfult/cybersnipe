"""A reviewer must not be able to finish without saying yes or no.

A review card completed at 00:26 having written only ``review_pincheck.json`` -- a sha256
comparison of six files. It did useful work, then marked itself ``done`` without ever judging
distinctness, duplicate risk or severity, and without writing the packet it was asked for. The
board said "reviewed". Nobody reading it could tell.

Cards that reach ``done`` cannot be moved back, so the gate has to sit in front of the next
stage instead: nothing may promote a submitter card for a case that has no review verdict.

A verdict must be newer than the research verdict it judges. A stale ``review.md`` copied from an
earlier run, or one written before the research it comments on, is not a review.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

VERDICT_NAMES = ('review.md', 'review.json')
DECISIONS = ('pass', 'reject')


def _newest(paths):
    newest = None
    for path in paths:
        try:
            stamp = path.stat().st_mtime
        except OSError:
            continue
        if newest is None or stamp > newest[0]:
            newest = (stamp, path)
    return newest


def _research_stamp(case_dir: Path):
    return _newest([p for p in (case_dir / 'verdict.md', case_dir / 'fix.json') if p.exists()])


def read_verdict(case_dir):
    """Return ``(decision, path)`` or ``(None, reason)``. Never raises."""
    case_dir = Path(case_dir)
    if not case_dir.is_dir():
        return None, f'case directory {case_dir} does not exist'
    found = _newest([case_dir / name for name in VERDICT_NAMES if (case_dir / name).exists()])
    if found is None:
        return None, ('no review.md or review.json -- the reviewer finished without recording a '
                      'decision')
    stamp, path = found
    research = _research_stamp(case_dir)
    if research is not None and stamp < research[0]:
        return None, (f'{path.name} predates the research it judges (verdict.md was written '
                      f'{time.ctime(research[0])}), so it is stale')
    try:
        raw = path.read_text(encoding='utf-8', errors='replace')
    except OSError as exc:
        return None, f'{path.name} is unreadable: {exc}'
    if not raw.strip():
        return None, f'{path.name} is empty'
    if path.suffix == '.json':
        try:
            data = json.loads(raw)
        except ValueError as exc:
            return None, f'{path.name} is not valid JSON: {exc}'
        decision = str((data or {}).get('decision', '')).strip().lower()
    else:
        decision = _decision_from_lines(raw)
    for word in DECISIONS:
        if decision.startswith(word):
            return word, path
    return None, (f'{path.name} records no decision -- expected a line reading '
                  f'"DECISION: PASS" or "DECISION: REJECT"')


def _decision_from_lines(raw: str) -> str:
    """The decision word written on a ``DECISION:`` line, in any markdown dressing.

    A real review shipped its verdict as a markdown heading -- ``## DECISION: PASS`` -- and this
    parser read it as "no decision", so a passed review gated its own submission. Headings, bold,
    list bullets and blockquotes are all the same line as far as the gate is concerned.
    """
    lines = [line.strip().lstrip('#>-*+> \t').strip() for line in raw.splitlines()]
    for index, cleaned in enumerate(lines):
        lowered = cleaned.lower()
        if not lowered.startswith('decision'):
            continue
        rest = cleaned[len('decision'):].lstrip(' :*-—–\t').strip()
        if rest:
            word = rest.split()[0].strip('*:.,;').lower()
            if word in DECISIONS:
                return word
            continue
        # ``## Decision`` on one line with the verdict on the next is still one decision.
        for follow in lines[index + 1:index + 3]:
            word = follow.strip('*:.,;').lower()
            if word in DECISIONS:
                return word
    return ''


def verify_or_explain(case_dir, label=None):
    """``(ok, message)`` for gating, in the shape the tick already uses for scout handoffs."""
    decision, detail = read_verdict(case_dir)
    name = label or Path(case_dir).name
    if decision is None:
        return False, f'{name}: {detail}'
    if decision == 'reject':
        return False, f'{name}: reviewer rejected the finding ({Path(str(detail)).name})'
    return True, f'{name}: reviewer passed ({Path(str(detail)).name})'
