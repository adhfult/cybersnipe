#!/usr/bin/env python3
"""Promote a class-sweep hit into one research card — capped, deduped, and only when it can pay.

The sweep alone produced 75 hits in one repo, mostly the same helper seen from different callers, so
auto-queueing everything would rebuild the unrunnable-card pile this pipeline just cleared. The rules
here are deliberately strict:

* score floor — a hit must be strong (weight + authorization context), not merely a pattern match;
* path filter — tooling, CI, boilerplate and test files never become cards;
* eligible repo only — the repo must belong to a program with an active bounty-eligible source row,
  otherwise the card could never pay and would block on the eligibility gate anyway;
* one card per pass, and never the same file:line twice.

    python3 scripts/promote_hits.py --dry-run
    python3 scripts/promote_hits.py --floor 8 --cap 1
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import os
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
STATE = WORKSPACE / 'state'
HITS = STATE / 'class-hits.json'
SOURCE_PROGRAMS = STATE / 'source-programs.json'
PROMOTED = STATE / 'promoted-hits.json'
BOARD = 'bug-bounty'
FLOOR = 8
CAP = 1
# DeepSeek is the fast/cheap quick looker and do-er for initial promoted research cards;
# Gemini 4 Neon owns planning, deep review, fixing, second-opinions, and escalation.
EXECUTORS = (('deepseek-v4.1-flash', 'opencode-go'),)
ROTATION = STATE / 'executor-rotation.json'
# Files that are checks-of-checks: a fail-open in a boilerplate verifier is not a finding.
NEGATIVE_PATH = re.compile(r'(?:^|/)(?:hack|scripts|tools|build|ci|\.github|docs?|examples?|tests?)/'
                           r'|verify_|boilerplate|_test\.|\.test\.|conftest\.py', re.I)


def load(path: Path):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}


def repo_program(repo: str, source_path: Path = SOURCE_PROGRAMS) -> str:
    """Handle of the program whose eligible source assets include this repo, or ''."""
    for program in (load(source_path).get('programs') or []):
        if repo in (program.get('repos') or []):
            return str(program.get('handle') or '')
    return ''


def qualify(hit: dict, floor: int = FLOOR) -> tuple[bool, str]:
    if int(hit.get('score') or 0) < floor:
        return False, f"score {hit.get('score')} below floor {floor}"
    if NEGATIVE_PATH.search(str(hit.get('file') or '')):
        return False, 'tooling/boilerplate/test path'
    if not hit.get('repo'):
        return False, 'no repo'
    return True, 'ok'


def already_promoted(hit: dict, promoted: dict) -> bool:
    key = f'{hit.get("repo")}:{hit.get("file")}:{hit.get("line")}'
    return key in (promoted.get('keys') or {})


def next_executor(state_path: Path = ROTATION) -> tuple[str, str]:
    """Alternate executors per card, persisting the turn so restarts do not repeat one model."""
    turn = 0
    try:
        turn = int(json.loads(Path(state_path).read_text(encoding='utf-8')).get('turn') or 0)
    except (OSError, ValueError, TypeError, AttributeError):
        turn = 0
    model, provider = EXECUTORS[turn % len(EXECUTORS)]
    try:
        Path(state_path).parent.mkdir(parents=True, exist_ok=True)
        Path(state_path).write_text(json.dumps({'turn': turn + 1, 'last': model}), encoding='utf-8')
    except OSError:
        pass
    return model, provider


def card_body(hit: dict, program: str) -> str:
    return f"""SOURCE-ONLY RESEARCH — read code; do not send a request to any {program} host or service, and do not contact the maintainers.

WHY THIS CARD EXISTS
A fail-open class sweep over the repositories inside {program}'s bounty-eligible source assets flagged a
shape that, in another codebase, was a real and payable access-control defect. This card tests whether
the same shape is reachable here. It is a hypothesis from pattern matching, not a finding.

LOCATION
- REPO: {hit.get('repo')}
- FILE:LINE: {hit.get('file')}:{hit.get('line')}
- PATTERN: {hit.get('pattern')} (score {hit.get('score')})
- WHY THE SHAPE MATTERS: {hit.get('why')}

    {hit.get('snippet')}

PROGRAM / ELIGIBILITY
- Program: `{program}` — this repo appears in its ACTIVE, bounty-eligible SOURCE_CODE rows (verified by
  scripts/h1_scope.py; a sweep that counted archived rows once produced false positives, so re-verify:
  `python3 scripts/h1_scope.py eligible {program} --hint {hit.get('repo')}`).
- Duplicate screen before writing anything: `python3 scripts/h1_scope.py duplicates {program} --terms "<two or three words from the code>"`.

WHAT TO DO
1. Read the surrounding function, and every caller of it, at the pinned HEAD of {hit.get('repo')}. Decide what happens when the collection/filter is empty.
2. Answer the security question concretely: does empty mean "deny" or "allow", and who controls the input that makes it empty?
3. If it is reachable by an ordinary user with an ordinary role: write `finding/finding.json` and `finding/report.md` with the exact path, the condition, the observable difference for an attacker, and the smallest local test that demonstrates it (run it, paste the output).
4. If it is not reachable — validation rejects empty input, the caller never passes an empty list, the reader defaults to match-none — write `verdict.md` naming the guard that saves it, with file:line.

A well-argued negative is a successful run. Do not stretch an unreachable condition into a report: if making the input empty requires editing the configuration by hand, that is not an attack.
"""


def promote(hit: dict, program: str, runner=subprocess.run, dry_run: bool = False) -> dict | None:
    stamp = time.strftime('%Y%m%dT%H')
    slug = re.sub(r'[^A-Za-z0-9_.-]+', '-', hit.get('repo') or 'repo').lower()
    case = WORKSPACE / 'cases' / f'research-class-{slug}-{stamp}'
    title = (f"Research: {hit.get('repo')} — {hit.get('pattern')} at "
             f"{Path(str(hit.get('file'))).name}:{hit.get('line')}")
    argv = ['hermes', 'kanban', '--board', BOARD, 'create', title,
            '--assignee', 'bounty-researcher', '--workspace', f'dir:{case}',
            '--max-runtime', '3h', '--max-retries', '3', '--skill', 'sdlc-review']
    model, provider = next_executor()
    argv += ['--model', model, '--provider', provider, '--body', card_body(hit, program), '--json']
    if dry_run:
        print(f'    would create: {title}')
        return {'id': 'dry-run', 'title': title}
    try:
        done = runner(argv, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        print(f'    card creation failed: {(done.stderr or "").strip()[:160]}')
        return None
    try:
        payload = json.loads(done.stdout or '{}')
    except ValueError:
        payload = {}
    return {'id': payload.get('id') or payload.get('task_id') or '?', 'title': title}


def run(floor: int = FLOOR, cap: int = CAP, dry_run: bool = False, runner=subprocess.run,
        hits_path: Path = HITS, promoted_path: Path = PROMOTED) -> list[dict]:
    data = load(hits_path)
    promoted = load(promoted_path)
    keys = dict(promoted.get('keys') or {})
    made = []
    candidates = []
    for result in data.get('results') or []:
        for hit in result.get('top') or []:
            hit.setdefault('repo', result.get('repo'))
            candidates.append(hit)
    candidates.extend(data.get('library') or [])   # hits from earlier windows, best first
    candidates.sort(key=lambda h: int(h.get('score') or 0), reverse=True)
    for hit in candidates:
        if len(made) >= cap:
            break
        ok, why = qualify(hit, floor)
        if not ok:
            continue
        if already_promoted(hit, {'keys': keys}):
            continue
        program = repo_program(str(hit.get('repo') or ''))
        if not program:
            print(f'  skipped {hit.get("repo")} — repo is not in any active eligible source row')
            continue
        created = promote(hit, program, runner=runner, dry_run=dry_run)
        if not created:
            continue
        print(f'  promoted [{hit.get("score")}] {hit.get("pattern")} {hit.get("file")}:{hit.get("line")}')
        made.append({'hit': hit, 'program': program, 'card': created})
        keys[f'{hit.get("repo")}:{hit.get("file")}:{hit.get("line")}'] = {
            'card': created.get('id'), 'at': time.strftime('%Y-%m-%dT%H:%M:%S')}
    if not dry_run and made:
        try:
            promoted_path.write_text(json.dumps({'keys': keys}, indent=1), encoding='utf-8')
        except OSError:
            pass
    return made


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--floor', type=int, default=FLOOR)
    ap.add_argument('--cap', type=int, default=CAP)
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args(argv)
    made = run(floor=args.floor, cap=args.cap, dry_run=args.dry_run)
    if not made:
        print(f'no hit reached the floor ({args.floor}); nothing promoted')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
