#!/usr/bin/env python3
"""Cross-family second opinion on a passed review.

A single reviewer family can pass its own blind spot: the Elastic report passed review and was still
unpayable, and an earlier candidate passed with a PoC that only ran against a hand-built model of the
code. One extra opinion from a *different* family on the candidates that actually matter — the ones
with a PASS — is the cheapest check we have against a wrong pass.

It runs only on PASSed candidates, asks three questions, and writes ``second-opinion.md`` beside the
review. The submitter gate refuses to prepare a packet without a fresh one.

    python3 scripts/second_opinion.py <case_dir>
    python3 scripts/second_opinion.py <case_dir> --check     # exit 0 if fresh, 1 if missing/stale

Models: gpt-6.2-sol (openai-codex) and claude-sonnet-5-5 (anthropic) — deliberately not the family
that wrote the review.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import time
import os
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
sys.path.insert(0, str(WORKSPACE / 'scripts'))
import review_guard  # noqa: E402

# Two opinions from outside the reviewer's family. Claude is listed but currently returns 403
# (free quota exhausted) — the loop keeps the first two that answer and records the failures, so a
# dead provider cannot silently produce a one-opinion "cross-check".
OPINIONS = (
    ('deepseek-v4.1-flash', 'opencode-go'),
    ('gpt-6.2-sol', 'openai-codex'),
)
WANTED = 2
OUT_NAME = 'second-opinion.md'

QUESTIONS = """You are a second reviewer from a different model family. A first reviewer PASSed the
report below for a bug-bounty submission. Your job is to try to break that PASS, not to agree with it.

Answer three things, briefly and concretely:

1. REPRODUCIBLE: does the claim follow from the pinned source and the evidence cited? Name the file
   and line you checked, or the exact gap.
2. IN SCOPE AND PAYABLE: on the asset named, under the program's own scope table as quoted, would
   this pay? If the asset or the bug class is not an eligible row, say so plainly.
3. WHAT YOU WOULD ATTACK: the strongest objection a triager would raise (duplicate, severity,
   model-grade proof, unexecuted hop, policy exclusion), and whether the report already answers it.

Finish with exactly one line: `SECOND OPINION: CONCUR` or `SECOND OPINION: DISSENT`, then one
sentence why. Do not restate the report.

--- REPORT UNDER REVIEW ---
"""


def case_facts(case: Path) -> str:
    """The material a second reviewer needs, clipped so two model calls stay cheap."""
    parts = []
    for rel, limit in (('finding/report.md', 12000), ('review.md', 9000),
                       ('finding/finding.json', 4000), ('finding/dedupe-and-artifact-recheck-20261119.md', 3000)):
        path = case / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding='utf-8', errors='replace')
        except OSError:
            continue
        parts.append(f'### {rel}\n\n{text[:limit]}\n')
    return '\n'.join(parts) or '(no packet files found)'


def _refresh(provider: str, runner=subprocess.run) -> None:
    """Refresh a pooled OAuth credential before using it.

    A stale Anthropic OAuth token surfaces as a misleading 403 "free quota has been exhausted" and
    the call then falls through to an unrelated provider, so the review silently loses its second
    family. Refreshing first is one cheap command and removes that failure mode.
    """
    try:
        runner(['hermes', 'auth', 'refresh', provider], capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.SubprocessError):
        pass


def _ask(model: str, provider: str, prompt: str, runner=subprocess.run, timeout=420):
    """One opinion, or an error string. Never raises."""
    try:
        done = runner(['hermes', '-z', prompt, '-m', model, '--provider', provider],
                      capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return f'({model} failed: {exc})'
    text = (done.stdout or '').strip()
    return text or f'({model} returned nothing; stderr: {(done.stderr or "")[:200]})'


def verdict_line(text: str) -> str:
    for line in (text or '').splitlines():
        up = line.strip().upper()
        if up.startswith('SECOND OPINION:'):
            return line.strip()
    return ''


def write_opinion(case: Path, runner=subprocess.run) -> Path:
    prompt = QUESTIONS + case_facts(case)
    review = case / 'review.md'
    chunks = [f'# Second opinion — {case.name}\n',
              f'Asked of: {", ".join(m for m, _ in OPINIONS)}\n',
              f'Review under test: `{review.name}` '
              f'(sha256 {hashlib.sha256(review.read_bytes()).hexdigest()[:16] if review.is_file() else "n/a"})\n',
              f'Generated: {time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}\n']
    answered = 0
    for model, provider in OPINIONS:
        if answered >= WANTED:
            break
        _refresh(provider, runner=runner)
        answer = _ask(model, provider, prompt, runner=runner)
        ok = bool(answer) and not answer.startswith('(')
        answered += 1 if ok else 0
        chunks.append(f'\n## {model} ({provider}){'' if ok else ' — UNAVAILABLE'}\n\n{answer}\n')
        verdict = verdict_line(answer)
        chunks.append(f'\n**Parsed:** {verdict or "no SECOND OPINION line"}\n')
    out = case / OUT_NAME
    out.write_text('\n'.join(chunks), encoding='utf-8')
    return out


def is_fresh(case: Path) -> tuple[bool, str]:
    """(ok, reason) — a second opinion must exist and be newer than the review it judges."""
    out, review = case / OUT_NAME, case / 'review.md'
    if not review.is_file():
        return False, 'no review.md to second-guess'
    if not out.is_file():
        return False, f'no {OUT_NAME} — run scripts/second_opinion.py on this case'
    if out.stat().st_mtime < review.stat().st_mtime:
        return False, f'{OUT_NAME} predates the review it judges'
    text = out.read_text(encoding='utf-8', errors='replace')
    if 'SECOND OPINION:' not in text.upper():
        return False, f'{OUT_NAME} contains no SECOND OPINION line'
    return True, 'fresh'


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('case_dir')
    ap.add_argument('--check', action='store_true', help='only report freshness; do not call models')
    args = ap.parse_args(argv)
    case = Path(args.case_dir).resolve()
    if not case.is_dir():
        print(f'not a case dir: {case}', file=sys.stderr)
        return 2
    decision, detail = review_guard.read_verdict(case)
    if decision != 'pass':
        print(f'refusing: review decision is {decision!r} ({detail})', file=sys.stderr)
        return 2
    if args.check:
        ok, reason = is_fresh(case)
        print(f'{case.name}: {"ok" if ok else "STALE"} — {reason}')
        return 0 if ok else 1
    out = write_opinion(case)
    ok, reason = is_fresh(case)
    print(f'wrote {out} ({reason})')
    text = out.read_text(encoding='utf-8', errors='replace')
    for line in text.splitlines():
        if line.strip().upper().startswith('SECOND OPINION:'):
            print(line.strip())
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
