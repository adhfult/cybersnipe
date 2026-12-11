#!/usr/bin/env python3
"""HackerOne scope, eligibility and duplicate screening — anonymously, from the command line.

Written because the pipeline spent a day answering "does this program pay for this asset?" by
rendering an 83-row page in a browser and reasoning over the text. HackerOne's own GraphQL answers
it directly: each structured scope carries ``eligible_for_bounty`` and ``max_severity``, and the
disclosed reports are searchable without a session. The Cluade-BugHunter bundle proved the anonymous
route works; its scope query is stale (``policy_scopes`` no longer exists on ``Team``), hence this.

Three calls, no credentials, no browser:

    python3 scripts/h1_scope.py program elastic
    python3 scripts/h1_scope.py eligible elastic --hint connectors
    python3 scripts/h1_scope.py duplicates elastic --terms "connectors AND access control"

``eligible`` is the one the payment gate cares about: a source-only case needs a bounty-eligible row
that actually names its code, not a wildcard and not the SLSA supply-chain row.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
import os
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
CACHE = WORKSPACE / 'state' / 'h1-cache'
CACHE_TTL_S = 24 * 3600
GRAPHQL_URL = 'https://hackerone.com/graphql'
HEADERS = {
    'Content-Type': 'application/json',
    'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
    'Origin': 'https://hackerone.com',
    'Referer': 'https://hackerone.com/hacktivity',
}
TIMEOUT = 25
SCOPE_FIELDS = 'asset_type asset_identifier eligible_for_bounty max_severity instruction'
# The SLSA row pays for build/dependency/package integrity. It does not pay for application logic,
# which is what a connector/ACL/handler finding is. Elastic's closed report died on this line.
SUPPLY_ONLY = re.compile(r'slsa|supply chain|dependency confusion|build service|workflow', re.I)
APP_LOGIC_HINT = re.compile(r'connector|app|application|logic|handler|acl|authz|access control|dls', re.I)


class H1Error(RuntimeError):
    """The GraphQL call failed in a way the caller should see, not a crash."""


def gql(query: str, timeout: int = TIMEOUT, retries: int = 3) -> dict:
    """One GraphQL call, retried on transport failures.

    HackerOne resets connections under a sweep of ~60 pages; a single reset used to abort the whole
    discovery run. Backoff is short because the window is small and the call is cheap.
    """
    payload = {}
    last = None
    for attempt in range(max(1, retries)):
        req = urllib.request.Request(GRAPHQL_URL, data=json.dumps({'query': query}).encode(),
                                     headers=HEADERS, method='POST')
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode('utf-8', 'replace'))
            break
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last = exc
            if attempt + 1 < retries:
                time.sleep(2 + 4 * attempt)
    else:
        raise H1Error(f'HackerOne GraphQL request failed: {last}')
    if payload.get('errors'):
        raise H1Error('HackerOne GraphQL error: ' + '; '.join(
            str(e.get('message')) for e in payload['errors'][:3]))
    return payload.get('data') or {}


def _cache_path(handle: str) -> Path:
    return CACHE / f'{re.sub(r"[^a-z0-9_-]+", "-", handle.lower())}.json'


def _cached(handle: str, ttl: int = CACHE_TTL_S) -> dict | None:
    path = _cache_path(handle)
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    if time.time() - float(data.get('fetched_at') or 0) > ttl:
        return None
    return data


def program(handle: str, refresh: bool = False, ttl: int = CACHE_TTL_S) -> dict:
    """{'handle','state','offers_bounties','rows':[...]} for a public program, cached."""
    handle = str(handle or '').strip()
    if not handle:
        raise H1Error('no program handle')
    if not refresh:
        hit = _cached(handle, ttl)
        if hit:
            return hit
    try:
        data = gql('{ team(handle: "%s") { handle state offers_bounties '
                   'structured_scopes(archived: false, first: 200) '
                   '{ edges { node { %s } } } } }' % (handle, SCOPE_FIELDS))
    except H1Error:
        # `instruction` is not guaranteed on every program's schema; retry without it before failing.
        data = gql('{ team(handle: "%s") { handle state offers_bounties '
                   'structured_scopes(archived: false, first: 200) { edges { node '
                   '{ asset_type asset_identifier eligible_for_bounty max_severity } } } } }' % handle)
    team = data.get('team')
    if not team:
        raise H1Error(f'no public program {handle!r} (private programs need HackerOne credentials)')
    rows = [e.get('node') or {} for e in ((team.get('structured_scopes') or {}).get('edges') or [])]
    out = {'handle': team.get('handle') or handle, 'state': team.get('state'),
           'offers_bounties': team.get('offers_bounties'), 'rows': rows,
           'fetched_at': time.time()}
    try:
        CACHE.mkdir(parents=True, exist_ok=True)
        _cache_path(handle).write_text(json.dumps(out, indent=1), encoding='utf-8')
    except OSError:
        pass
    return out


def eligibility(handle: str, hint: str = '', app_logic: bool | None = None,
                refresh: bool = False) -> tuple[bool, str]:
    """(eligible, reason) for a finding about ``hint`` in ``handle``'s program.

    Eligible means: the program offers bounties, and some row both names the asset and is marked
    eligible_for_bounty. A wildcard row does not cover source code. The SLSA supply-chain row covers
    build integrity only, so an application-logic finding is not covered by it even when it is the
    program's only eligible non-host row.
    """
    info = program(handle, refresh=refresh)
    if info.get('offers_bounties') is False:
        return False, f'{handle} does not offer bounties'
    rows = [r for r in info.get('rows') or [] if r.get('eligible_for_bounty') is True]
    if not rows:
        return False, f'{handle} has no bounty-eligible asset row'
    hint = str(hint or '').strip().lower()
    named = [r for r in rows if hint and hint in str(r.get('asset_identifier') or '').lower()]
    if named:
        return True, f'{handle} lists {named[0].get("asset_identifier")!r} as bounty-eligible'
    source_rows = [r for r in rows
                   if re.search(r'source|code|supply|package|github', str(r.get('asset_identifier') or '')
                                + ' ' + str(r.get('asset_type') or ''), re.I)]
    if app_logic is None:
        app_logic = bool(APP_LOGIC_HINT.search(hint))
    if source_rows:
        supply_only = all(SUPPLY_ONLY.search(str(r.get('instruction') or r.get('asset_identifier') or ''))
                          for r in source_rows)
        if supply_only and app_logic:
            return False, (f'{handle} covers source only under its SLSA supply-chain row '
                           f'({source_rows[0].get("asset_identifier")!r}); build/dependency '
                           f'integrity, not application logic')
        return True, f'{handle} covers source via {source_rows[0].get("asset_identifier")!r}'
    kinds = sorted({str(r.get('asset_type')) for r in rows})
    return False, (f'{handle} has no bounty-eligible row naming {hint or "source code"} '
                   f'(eligible rows: {kinds})')


def duplicates(handle: str, terms: str, limit: int = 10) -> dict:
    """Disclosed reports matching every term, AND-ed. Returns {'total': int, 'reports': [...]}.

    Terms must be AND-ed explicitly: a bare space is treated as an OR by the index, which turns
    "elastic connectors" into 1,088 hits and makes every finding look like a duplicate.
    """
    # Every term must be AND-ed with the program filter. Leaving the raw string as-is lets the index
    # OR "team_handle:elastic connectors ..." into a global search, which reported 2 hits for an
    # Elastic query that actually has none.
    raw = str(terms or '').strip()
    # Respect explicit phrases: "access control" stays one term; "dls access" becomes two.
    tokens = [t.strip() for t in (re.split(r'\s+AND\s+', raw) if ' AND ' in f' {raw} ' else raw.split())
              if t.strip()]
    parts = ([f'team_handle:{handle}'] if handle else []) + tokens
    query_string = ' AND '.join(parts)
    data = gql('{ search(index: CompleteHacktivityReportIndex, query_string: "%s", first: %d) '
               '{ total_count nodes { ... on HacktivityDocument { report { title url } '
               'team { handle } severity_rating total_awarded_amount cwe } } } }'
               % (str(query_string).replace('"', '\\"'), max(1, min(int(limit), 50))))
    found = data.get('search') or {}
    reports = []
    for node in found.get('nodes') or []:
        rep = node.get('report') or {}
        reports.append({'title': rep.get('title'), 'url': rep.get('url'),
                        'severity': node.get('severity_rating'),
                        'bounty': node.get('total_awarded_amount'),
                        'cwe': node.get('cwe')})
    return {'total': found.get('total_count'), 'reports': reports}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p1 = sub.add_parser('program'); p1.add_argument('handle'); p1.add_argument('--refresh', action='store_true')
    p2 = sub.add_parser('eligible')
    p2.add_argument('handle'); p2.add_argument('--hint', default='')
    p2.add_argument('--app-logic', dest='app_logic', action='store_true', default=None)
    p3 = sub.add_parser('duplicates')
    p3.add_argument('handle'); p3.add_argument('--terms', required=True); p3.add_argument('--limit', type=int, default=10)
    args = ap.parse_args(argv)
    try:
        if args.cmd == 'program':
            info = program(args.handle, refresh=args.refresh)
            elig = [r for r in info['rows'] if r.get('eligible_for_bounty') is True]
            print(f'{info["handle"]}: state={info["state"]} offers_bounties={info["offers_bounties"]} '
                  f'rows={len(info["rows"])} eligible={len(elig)}')
            for r in info['rows']:
                if r.get('eligible_for_bounty') is True and str(r.get('asset_type')) != 'WILDCARD':
                    print(f'  {r.get("asset_type")} | {str(r.get("asset_identifier"))[:60]} | '
                          f'max={r.get("max_severity")}')
        elif args.cmd == 'eligible':
            ok, why = eligibility(args.handle, hint=args.hint, app_logic=args.app_logic)
            print(f'{"ELIGIBLE" if ok else "NOT ELIGIBLE"}: {why}')
            return 0 if ok else 1
        else:
            res = duplicates(args.handle, args.terms, limit=args.limit)
            print(f'{res["total"]} disclosed report(s) match')
            for r in res['reports']:
                print(f'  {r["severity"] or "-":8} ${r["bounty"] or 0:<6} {str(r["title"])[:70]}')
    except H1Error as exc:
        print(f'error: {exc}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
