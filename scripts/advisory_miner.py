#!/usr/bin/env python3
"""Fix-bypass miner: turn published fixes into candidate research cards.

Why this exists
---------------
In the first five days the pipeline ran 130 researcher cards. 103 of them were blank-surface
probing ("GET/HEAD these hosts") or open-ended code review, and produced nothing. The 14 that
started from a published advisory, a recent security fix, or an explicit authz path produced both
real bugs: the nitro cache bypass (an incomplete fix of GHSA-39r7-wfcx-99xg) and the Elastic DLS
fail-open (a "fail closed" encoding that the DLS query reads as "no restriction").

So the productive unit of work is not "look at this repo", it is:

    a fix landed here -> what did it miss?

This script mines that. For each in-scope repository it reads recent commits, keeps the ones whose
message is security-relevant, and writes a small queue. The tick turns the top entry into a research
card whose body names the commit, the files it touched and the questions to ask — so the researcher
starts from a pointer instead of a blank page.

It runs on the host. It talks to api.github.com only, needs no sandbox, and costs nothing but the
unauthenticated rate limit (60 requests/hour — a handful of repos is fine).

Usage
-----
    python3 scripts/advisory_miner.py                # use state/fix_bypass_repos.json
    python3 scripts/advisory_miner.py --repo elastic/connectors --repo nitrojs/nitro
    python3 scripts/advisory_miner.py --days 21 --limit 3

Writes ``state/fix_bypass_queue.json``:

    {"generated_at": "...", "candidates": [{"repo": ..., "sha": ..., "message": ...,
                                            "url": ..., "program_hint": ..., "consumed": false}]}
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
STATE = WORKSPACE / 'state'
QUEUE = STATE / 'fix_bypass_queue.json'
REPOS_FILE = STATE / 'fix_bypass_repos.json'
ROTATION = STATE / 'miner-rotation.json'
# GitHub's unauthenticated limit is 60 requests/hour and one request per repo is unavoidable. Sweeping
# all 169 eligible repos in a single tick would 403 halfway and look like a broken miner, so each run
# mines a rotating slice and the sweep covers the set over a day.
MAX_REPOS_PER_RUN = 12

# Commit messages that usually accompany a security fix. Deliberately broad: a false positive costs
# one cheap look at a diff, a false negative costs a whole missed bypass class.
SECURITY_WORDS = (
    'security', 'cve', 'ghsa', 'vulnerab', 'authz', 'authoris', 'authoriz', 'access control',
    'permission', 'privilege', 'sanitiz', 'sanitis', 'escape', 'bypass', 'leak', 'expos',
    'restrict', 'validate', 'deny', 'forbid', 'acl', 'dls', 'ssrf', 'xss', 'csrf', 'traversal',
    'injection', 'overflow', 'redact', 'harden', 'mitigat',
)


def fetch(url: str, timeout: int = 20) -> object:
    """GET a URL and return parsed JSON. Raises on failure — callers decide what that means."""
    done = subprocess.run(
        ['curl', '-sS', '--max-time', str(timeout), '-H', 'Accept: application/vnd.github+json', url],
        capture_output=True, text=True, timeout=timeout + 10)
    if done.returncode != 0:
        raise OSError(f'curl failed for {url}: {(done.stderr or "").strip()[:200]}')
    return json.loads(done.stdout or 'null')


# Dependency bumps carry CVE ids in their messages and are not bypass material: reviewing
# "pin dnspython for CVE-2026-128089" wastes a run. The lane is about fixes to the project's own
# logic, so the dependency bots are filtered out before the security words are even considered.
DEPENDENCY_NOISE = re.compile(
    r'^(chore|fix|build)\(deps\)|\bbump\b|\bpin\b.*\bfor cve|dependabot|renovate|'
    r'update (the )?dependenc|upgrade (the )?dependenc', re.I)


def is_security_commit(message: str) -> bool:
    text = ' '.join((message or '').lower().split())
    if DEPENDENCY_NOISE.search(text):
        return False
    return any(word in text for word in SECURITY_WORDS)


def mine_repo(repo: str, days: int, fetcher=fetch, now=None) -> list[dict]:
    """Security-relevant commits in ``repo`` from the last ``days`` days, newest first."""
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=days)).strftime('%Y-%m-%dT%H:%M:%SZ')
    url = (f'https://api.github.com/repos/{repo}/commits'
           f'?since={since}&per_page=60')
    try:
        payload = fetcher(url)
    except (OSError, ValueError):
        return []
    if not isinstance(payload, list):
        return []
    found = []
    for entry in payload:
        commit = entry.get('commit') or {}
        message = (commit.get('message') or '').strip()
        if not message or not is_security_commit(message):
            continue
        found.append({
            'repo': repo,
            'sha': (entry.get('sha') or '')[:12],
            'full_sha': entry.get('sha') or '',
            'date': (commit.get('committer') or {}).get('date') or '',
            'message': message.splitlines()[0][:200],
            'url': entry.get('html_url') or '',
            'program_hint': repo.split('/')[0].lower(),
            'consumed': False,
        })
    return found


def drop_parked(candidates: list[dict], parked: set[str]) -> list[dict]:
    """Remove candidates whose program is parked — a settled program must not keep eating runs."""
    if not parked:
        return candidates
    kept = []
    for c in candidates:
        hint = str(c.get('program_hint') or '').lower()
        repo = str(c.get('repo') or '').lower()
        if hint in parked or any(repo.endswith('/' + p) or repo.startswith(p + '/') for p in parked):
            continue
        kept.append(c)
    return kept


def rotate(repos: list[str], max_repos: int = MAX_REPOS_PER_RUN,
           state_path: Path = ROTATION) -> list[str]:
    """The next slice of repos to mine, advancing a persisted offset so every repo is reached."""
    repos = [r for r in (repos or []) if r]
    if len(repos) <= max_repos:
        return repos
    start = 0
    try:
        start = int(json.loads(Path(state_path).read_text(encoding='utf-8')).get('offset') or 0)
    except (OSError, ValueError, AttributeError, TypeError):
        start = 0
    start %= len(repos)
    picked = [repos[(start + i) % len(repos)] for i in range(max_repos)]
    try:
        Path(state_path).parent.mkdir(parents=True, exist_ok=True)
        Path(state_path).write_text(json.dumps({'offset': (start + max_repos) % len(repos)}),
                                    encoding='utf-8')
    except OSError:
        pass
    return picked


def queue_candidates(repos: list[str], days: int = 14, limit: int = 5,
                     fetcher=fetch, now=None, queue_path: Path = QUEUE,
                     max_repos: int = MAX_REPOS_PER_RUN) -> list[dict]:
    """Mine every repo, merge with the unconsumed tail of the queue, keep ``limit`` newest."""
    existing = []
    try:
        data = json.loads(Path(queue_path).read_text(encoding='utf-8'))
        existing = [c for c in (data.get('candidates') or []) if not c.get('consumed')]
    except (OSError, ValueError, AttributeError):
        existing = []
    fresh = []
    for repo in rotate(repos, max_repos):
        fresh.extend(mine_repo(repo, days, fetcher=fetcher, now=now))
    merged, seen = [], set()
    for item in fresh + existing:
        key = (item.get('repo'), item.get('sha'))
        if key in seen:
            continue
        seen.add(key)
        merged.append(item)
    merged.sort(key=lambda c: c.get('date') or '', reverse=True)
    merged = merged[:limit]
    payload = {
        'generated_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'repos': repos,
        'candidates': merged,
    }
    try:
        Path(queue_path).parent.mkdir(parents=True, exist_ok=True)
        Path(queue_path).write_text(json.dumps(payload, indent=1), encoding='utf-8')
    except OSError:
        pass
    return merged


def repo_list(explicit=None) -> list[str]:
    if explicit:
        return list(explicit)
    try:
        data = json.loads(REPOS_FILE.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return []
    if isinstance(data, dict):
        data = data.get('repos') or []
    return [str(r) for r in data if isinstance(r, str) and '/' in r]


def continuation_block(candidate: dict) -> str:
    """The research-card preamble for one mined commit."""
    return (
        '## FIX-BYPASS CANDIDATE (start here)\n\n'
        f'A security-relevant fix landed in `{candidate.get("repo")}` on {candidate.get("date","")[:10]}:\n\n'
        f'    {candidate.get("message")}\n\n'
        f'Commit `{candidate.get("sha")}` — {candidate.get("url")}\n\n'
        'Work the bypass, not the repo. Read that diff at the pin, then answer, in this order:\n'
        '1. What exactly did the fix check, and what did it assume about the input it validates?\n'
        '2. Name every other path that reaches the same sink without passing through that check '
        '(other connector/handler/caller, alternate encoding, cached or coalesced response, a\n'
        '   second API that returns the same object).\n'
        '3. Decide if any of those is attacker-reachable under this program\'s scope. If yes, build\n'
        '   the smallest local PoC at the pinned commit and record it; if no, write the verdict and\n'
        '   say which assumption held.\n\n'
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', action='append', help='owner/name; repeatable')
    ap.add_argument('--days', type=int, default=14)
    ap.add_argument('--limit', type=int, default=5)
    ap.add_argument('--quiet', action='store_true')
    args = ap.parse_args(argv)
    repos = repo_list(args.repo)
    if not repos:
        print('no repos: pass --repo or write state/fix_bypass_repos.json', file=sys.stderr)
        return 2
    candidates = queue_candidates(repos, days=args.days, limit=args.limit)
    if not args.quiet:
        for c in candidates:
            print(f'{c["date"][:10]} {c["repo"]} {c["sha"]} {c["message"][:90]}')
        print(f'{len(candidates)} candidate(s) queued -> {QUEUE}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
