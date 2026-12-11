#!/usr/bin/env python3
"""Find the HackerOne programs that actually pay for source code, and the repos to mine.

The Elastic lesson generalised: a program can be public, offer bounties, and still be structurally
unpayable for the work we do, because none of its assets is an eligible source-code asset. Instead of
discovering that after a report is written, this enumerates programs and keeps only those with a
SOURCE_CODE row marked ``eligible_for_bounty`` — then writes the repository list the fix-bypass miner
reads, so the lane points at work that can be paid for.

    python3 scripts/source_programs.py --refresh      # full sweep, writes both state files
    python3 scripts/source_programs.py                # reuse the cached sweep (7 days)

Writes ``state/source-programs.json`` (ranked programs + repos) and ``state/fix_bypass_repos.json``
(the miner's input). One GraphQL page returns 100 programs with their scope rows, so a full sweep is
about 64 requests, not one per program.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import h1_scope  # noqa: E402

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
STATE = WORKSPACE / 'state'
OUT = STATE / 'source-programs.json'
MINER_INPUT = STATE / 'fix_bypass_repos.json'
CACHE_TTL_S = 7 * 24 * 3600
PAGE = 100
SCOPE_FIRST = 150
SEVERITY_RANK = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1, 'none': 0}
REPO_PATTERNS = (
    re.compile(r'https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)'),
    re.compile(r'https?://gitlab\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)'),
    re.compile(r'https?://(?:codeberg|bitbucket)\.org/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)'),
)

PAGE_QUERY = '''{
  teams(first: %d, after: %s) {
    pageInfo { hasNextPage endCursor }
    nodes {
      handle offers_bounties submission_state
      structured_scopes(first: %d) {
        edges { node { asset_type eligible_for_bounty asset_identifier max_severity archived_at } }
      }
    }
  }
}'''


def repo_from(identifier: str) -> str:
    """'https://github.com/org/repo' -> 'org/repo'; anything else (wildcards, apps) -> ''."""
    text = str(identifier or '')
    for pattern in REPO_PATTERNS:
        match = pattern.search(text)
        if match:
            owner, name = match.group(1), match.group(2)
            if name in ('*', '') or owner == '*':
                return ''
            return f'{owner}/{name}'
    return ''


def eligible_source(rows) -> list[dict]:
    """Active (not archived) source rows that pay.

    HackerOne keeps retired scope rows visible; Elastic's elasticsearch/kibana/beats/logstash rows are
    all archived since 2023 and pay nothing. Sweeping without this filter produced 46 "paying"
    programs, most of them dead — the sweep must ask for archived_at and drop anything with a date.
    """
    return [r for r in rows
            if str(r.get('asset_type')) == 'SOURCE_CODE'
            and r.get('eligible_for_bounty') is True
            and not r.get('archived_at')]


def score(program: dict) -> tuple:
    sev = max((SEVERITY_RANK.get(str(r.get('max_severity') or 'none').lower(), 0)
               for r in program.get('source_rows') or []), default=0)
    return (sev, len(program.get('repos') or []))


def sweep(pages: int = 70, page_size: int = PAGE, gql=h1_scope.gql) -> list[dict]:
    """Every public program offering bounties that has an eligible source-code asset."""
    out, cursor, scanned, complete = [], None, 0, True
    while scanned < pages:
        scanned += 1
        query = PAGE_QUERY % (page_size, f'"{cursor}"' if cursor else 'null', SCOPE_FIRST)
        try:
            data = gql(query)
        except h1_scope.H1Error as exc:
            print(f'sweep stopped after {scanned - 1} pages: {exc}', file=sys.stderr)
            complete = False
            break
        teams = data.get('teams') or {}
        for node in teams.get('nodes') or []:
            if node.get('offers_bounties') is not True or node.get('submission_state') != 'open':
                continue
            rows = [e.get('node') or {} for e in
                    ((node.get('structured_scopes') or {}).get('edges') or [])]
            src = eligible_source(rows)
            if not src:
                continue
            repos = sorted({r for r in (repo_from(x.get('asset_identifier')) for x in src) if r})
            out.append({'handle': node.get('handle'), 'repos': repos, 'source_rows': src})
        info = teams.get('pageInfo') or {}
        cursor = info.get('endCursor')
        if not info.get('hasNextPage') or not cursor:
            break
    sweep.partial = not complete
    return out


def build(pages: int = 70, gql=h1_scope.gql) -> dict:
    programs = sweep(pages=pages, gql=gql)
    programs.sort(key=score, reverse=True)
    repos = []
    for program in programs:
        for repo in program.get('repos') or []:
            if repo not in repos:
                repos.append(repo)
    return {'fetched_at': time.time(), 'programs': programs, 'repos': repos,
            'complete': not getattr(sweep, 'partial', False)}


def cached(max_age: int = CACHE_TTL_S) -> dict | None:
    try:
        data = json.loads(OUT.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    if time.time() - float(data.get('fetched_at') or 0) > max_age:
        return None
    return data


def publish(data: dict) -> None:
    STATE.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=1), encoding='utf-8')
    MINER_INPUT.write_text(json.dumps({'repos': data.get('repos') or [],
                                       'source': 'source-programs.json',
                                       'fetched_at': data.get('fetched_at')}, indent=1),
                           encoding='utf-8')


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--refresh', action='store_true')
    ap.add_argument('--pages', type=int, default=70)
    ap.add_argument('--show', type=int, default=15)
    ap.add_argument('--tasks', action='store_true', help='print per-program kanban-compatible lines')
    args = ap.parse_args(argv)
    data = None if args.refresh else cached()
    if data is None:
        try:
            data = build(pages=args.pages)
        except h1_scope.H1Error as exc:
            print(f'sweep failed: {exc}', file=sys.stderr)
            return 2
        publish(data)
        print(f'swept: {len(data["programs"])} paying source programs, {len(data["repos"])} repos')
    else:
        print(f'cached sweep from {time.strftime("%Y-%m-%d %H:%M", time.localtime(data["fetched_at"]))}: '
              f'{len(data["programs"])} programs, {len(data["repos"])} repos')
    for program in (data.get('programs') or [])[:args.show]:
        sev, n = score(program)
        top = ', '.join((program.get('repos') or ['(no github/gitlab repo)'])[:3])
        print(f'  sev{sev} {program.get("handle"):22} repos={n:<3} {top}')
    if args.tasks:
        for program in data.get('programs') or []:
            print(f'{program.get("handle")}\t{",".join(program.get("repos") or [])}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
