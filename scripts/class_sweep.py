#!/usr/bin/env python3
"""Grep the paying repos for fail-open shapes — before spending a model run on any of them.

Fix-following has a poor yield: we read one commit, in a repo whose authors were already looking.
The connector bug was a *shape* — a security filter built from a collection where empty means allow
instead of deny — and shapes are greppable. This sweeps the eligible repos (from source-programs.json)
for those shapes, ranks what it finds, and writes state/class-hits.json. No model spend.

    python3 scripts/class_sweep.py --repos 5 --max-mb 60
    python3 scripts/class_sweep.py --repo owner/name --keep

Design notes that matter on a 4 GB box:
* Smallest repos first. A logic bug in a four-person fintech repo pays the same as one in Kubernetes
  and is far likelier to exist, so size is the sort key, not stars.
* One shallow clone at a time, deleted after scanning unless --keep. Disk is the binding constraint.
* Files are read as bytes, capped, and only source extensions are opened; a binary or a 40 MB
  generated file must not be able to stall the sweep.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
STATE = WORKSPACE / 'state'
SOURCE_PROGRAMS = STATE / 'source-programs.json'
SIZES = STATE / 'repo-sizes.json'
OUT = STATE / 'class-hits.json'
CLONES = WORKSPACE / 'clones'
ROTATION = STATE / 'class-sweep-rotation.json'
# The GitHub API allows 60 unauthenticated calls an hour and one call sizes one repo, so a sweep
# sizes a bounded window and rotates through the list instead of asking for all 121.
SIZE_BUDGET = 40
# Smallest-first alone sends the sweep at utility libraries (klog, gengo, csi-api), which contain no
# authorization code and therefore no fail-open shapes. Name relevance comes first, size second.
INTERESTING_NAME = re.compile(
    r'auth|acl|perm|access|tenant|oauth|session|token|policy|iam|role|gateway|proxy|api|server|'
    r'connector|sync|share|file|storage|export|import|admin', re.I)
# Kubernetes is 45 of the 121 eligible repos and the most heavily audited code on the list: it
# dominated the rotation and produced one falsified candidate in two days. Excluded from selection by
# default (still scannable explicitly with --repo).
DEPRIORITISED_OWNERS = {'kubernetes', 'kubernetes-sigs', 'kubernetes-client'}
# Measured by the 2026-11-26 audit: these either do not fit a 4 GB box or are pure docs/bundles.
# Chainlink alone burned four cards in a day and had to be parked.
MAX_REPO_MB = 400
OVERSIZED_REPOS = {
    'smartcontractkit/chainlink', 'smartcontractkit/external-adapters-js', 'vercel/next.js',
    'nodejs/node', 'backstage/backstage', 'discourse/discourse', 'omacom/omarchy',
    'plaid/plaid-link-ios', 'matomo-org/developer-documentation', 'vercel-labs/skills',
    'vercel-labs/agent-skills', 'ExodusOSS/bytes', 'ExodusOSS/crypto', 'okx/go-wallet-sdk',
}
BORING_NAME = re.compile(r'(?:^|/)(?:klog|gengo|apimachinery|api|kube-openapi|component-base|'
                         r'utils?|common|docs?|examples?|samples?|sdk-?(?:go|java|python|js))$'
                         r'|(?:-api|-apis|-openapi|-proto|-types|\.pb)$', re.I)
MIN_FREE_MB = 700
MAX_FILE_BYTES = 1_500_000

SOURCE_EXT = {'.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.java', '.go', '.rb', '.php',
              '.cs', '.kt', '.scala', '.rs', '.yaml', '.yml', '.json'}
SKIP_DIRS = {'node_modules', 'vendor', 'dist', 'build', 'target', '.git', 'third_party',
             'test', 'tests', 'spec', 'docs', 'examples', 'fixtures', 'generated'}

# Each pattern is a fail-open shape, not a bug. The weight is how strongly the shape implies that an
# empty or missing input turns into "allow"; the context words raise the score when the surrounding
# file is about authorization at all.
PATTERNS = [
    {'id': 'empty-guard-skips-filter', 'weight': 5, 'context': True,
     'why': 'a filter is only applied when the collection is non-empty, so empty falls through to allow',
     'rx': re.compile(r'if\s*\(?\s*(?:[\w.$\[\]\'"]+\.(?:length|size)\s*>\s*0|!\s*[\w.$\[\]"\']+\.(?:length|isEmpty\(\))|len\(\s*[\w.]+\s*\)\s*>\s*0|[\w.$\[\]"\']+\.size\(\)\s*>\s*0)\s*\)?[^{;]*\{?[^\n]{0,80}(?:filter|restrict|deny|must|should|where|query|acl|scope)', re.I)},
    {'id': 'empty-means-allow', 'weight': 6, 'context': True,
     'why': 'an explicit early return of allow/no-op when the identity list is empty',
     'rx': re.compile(r'if\s*\(?\s*(?:len\(\s*[\w.]+\s*\)\s*==\s*0|[\w.$\[\]"\']+\.(?:length|size)\s*===?\s*0|[\w.$\[\]"\']+\.isEmpty\(\)|not\s+[\w.$\[\]"\']+)\s*\)?\s*[:{]?[^\n]*\n[^\n]{0,120}?return\s+(?:true|True|None|null|"allow"|\'allow\'|ALLOW)', re.I)},
    {'id': 'deny-list-not-allow-list', 'weight': 4, 'context': True,
     'why': 'authorization by exclusion: anything not explicitly denied is allowed',
     'rx': re.compile(r'(?:not\s+in\s+deny|!\s*deny(?:List|_list|ed)?\.(?:includes|has)|deny(?:List|_list)?\.(?:includes|has)\s*\()', re.I)},
    {'id': 'default-allow', 'weight': 5, 'context': True,
     'why': 'a default that grants access when the decision value is missing',
     'rx': re.compile(r'(?:can[A-Z]\w*|allowed|authorized|authorised|has[A-Z]\w*|permitted|allowedAccess)\s*(?:\?\?|\|\|)\s*(?:true|True|ALLOW)', re.I)},
    {'id': 'match-all-on-empty', 'weight': 6, 'context': True,
     'why': 'an empty query/filter list becomes match-all, which is the connector bug verbatim',
     'rx': re.compile(r'(?:match_?all|MatchAllDocsQuery|matchAll|queryString\s*=\s*["\']?\*|filter\s*=\s*(?:none|\[\s*\]|None|null)\s*#?\s*(?:allow|all))', re.I)},
    {'id': 'empty-acl-list-set', 'weight': 7, 'context': True,
     'why': 'an access-control list is written from possibly-empty input with no fallback, so the '
            'document stores "nobody" as an empty array (the connector bug)',
     'rx': re.compile(r'set\(\s*(?:\w+\.)?get\(\s*[\w.\[\]\'"]+\s*,\s*\[\s*\]\s*\)\s*\+\s*\w+\s*\)|'
                      r'\[\s*\]\s*\+\s*access_control|access_control\s*=\s*\[\s*\]', re.I)},
    {'id': 'dls-query-empty-passthrough', 'weight': 7, 'context': True,
     'why': 'a document-level-security query is templated with a list that may be empty, and an empty '
            'terms clause means no restriction (the connector bug)',
     'rx': re.compile(r'"(?:access_control|acl|allowed|identities)"\s*:\s*[\w.\[\]]+\s*[,}]', re.I)},
    {'id': 'caught-authz-error', 'weight': 4, 'context': True,
     'why': 'an authorization failure swallowed by a broad except, leaving the request to proceed',
     'rx': re.compile(r'except[^\n]{0,40}(?:Exception|Error)[^\n]{0,10}:\s*\n?\s*(?:pass|return\s+(?:true|True))', re.I)},
]
CONTEXT_RX = re.compile(r'acl|authz|authoriz|authoris|permission|acl_|access_control|role|tenant|scope|visibility|security', re.I)


def free_mb(path: Path = WORKSPACE) -> float:
    usage = shutil.disk_usage(str(path))
    return usage.free / (1024 * 1024)


def repo_size_mb(repo: str, cache_path: Path = SIZES, fetcher=None) -> float:
    """KB size from the GitHub API, cached; transient errors return -1.0 without poisoning cache."""
    cache = {}
    try:
        cache = json.loads(Path(cache_path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        cache = {}
    if repo in cache and float(cache[repo]) >= 0:
        return float(cache[repo])
    url = f'https://api.github.com/repos/{repo}'
    try:
        if fetcher is not None:
            payload = fetcher(url)
        else:
            request = urllib.request.Request(url, headers={'User-Agent': 'bounty-pipeline',
                                                           'Accept': 'application/vnd.github+json'})
            with urllib.request.urlopen(request, timeout=20) as resp:
                payload = json.loads(resp.read().decode('utf-8', 'replace'))
        if not isinstance(payload, dict) or 'size' not in payload:
            return -1.0
        size_kb = payload.get('size') or 0
        megabytes = round(float(size_kb) / 1024, 2)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError, TypeError):
        return -1.0
    # Only cache positive/zero sizes; never persist transient rate-limit (-1.0) failures.
    cache = {k: v for k, v in cache.items() if float(v) >= 0}
    cache[repo] = megabytes
    try:
        Path(cache_path).parent.mkdir(parents=True, exist_ok=True)
        Path(cache_path).write_text(json.dumps(cache, indent=1), encoding='utf-8')
    except OSError:
        pass
    return megabytes


def _window(repos: list[str], budget: int = SIZE_BUDGET, state_path: Path = ROTATION,
            advance: bool = True) -> list[str]:
    if len(repos) <= budget:
        return repos
    try:
        start = int(json.loads(Path(state_path).read_text(encoding='utf-8')).get('offset') or 0)
    except (OSError, ValueError, TypeError, AttributeError):
        start = 0
    start %= len(repos)
    picked = [repos[(start + i) % len(repos)] for i in range(budget)]
    if advance:
        try:
            Path(state_path).write_text(json.dumps({'offset': (start + budget) % len(repos)}),
                                        encoding='utf-8')
        except OSError:
            pass
    return picked


def eligible_repos(path: Path = SOURCE_PROGRAMS) -> list[str]:
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return []
    return list(data.get('repos') or [])


def pick_repos(repos: list[str], limit: int = 5, max_mb: float = 120.0,
               sizer=repo_size_mb, interesting=None, max_per_owner: int = 1) -> list[tuple[str, float]]:
    """Repos worth scanning that fit the budget: small programs first, one repo per owner.

    Kubernetes owns 45 of the 121 eligible repos, so plain size ordering (and even plain round-robin,
    once the size and name filters remove its library repos) fills every window with Kubernetes.
    Repo count is a proxy for how much attention a program has already had: the owner with 3 repos is
    less picked over than the owner with 45, and pays the same.
    """
    rx = interesting or INTERESTING_NAME
    sized = []
    for repo in repos:
        if repo in OVERSIZED_REPOS:
            continue
        if str(repo).split('/')[0].lower() in DEPRIORITISED_OWNERS:
            continue
        if BORING_NAME.search(str(repo).split('/')[-1]):
            continue
        mb = sizer(repo)
        if mb < 0 or mb > max_mb:
            continue
        sized.append((repo, mb))
    groups: dict[str, list[tuple[str, float]]] = {}
    for repo, mb in sized:
        groups.setdefault(str(repo).split('/')[0].lower(), []).append((repo, mb))
    for batch in groups.values():
        batch.sort(key=lambda pair: (0 if rx.search(pair[0]) else 1, pair[1]))
    owners = sorted(groups, key=lambda owner: (len(groups[owner]),
                                               min(mb for _r, mb in groups[owner]), owner))
    picked: list[tuple[str, float]] = []
    for owner in owners:
        for pair in groups[owner][:max_per_owner]:
            if len(picked) >= limit:
                return picked
            picked.append(pair)
    return picked


def iter_files(root: Path):
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith('.')]
        for name in files:
            suffix = Path(name).suffix.lower()
            if suffix not in SOURCE_EXT:
                continue
            path = Path(base) / name
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path


def scan_file(path: Path, rel: str, patterns=PATTERNS) -> list[dict]:
    """Scan in two-line windows.

    The shapes that matter straddle a line break: the guard on one line, the effect on the next
    (`if not ids:` / `return True`). A line-at-a-time regex misses every one of them, which is how a
    "sweep" quietly returns nothing.
    """
    try:
        text = path.read_text(encoding='utf-8', errors='ignore')
    except OSError:
        return []
    if not text:
        return []
    lines = text.splitlines()
    has_context = bool(CONTEXT_RX.search(text))
    hits = []
    for index in range(len(lines)):
        first = lines[index]
        if len(first) > 400:
            continue
        window = first + '\n' + (lines[index + 1] if index + 1 < len(lines) else '')
        for pattern in patterns:
            if pattern['rx'].search(window):
                score = pattern['weight'] + (2 if pattern.get('context') and has_context else 0)
                snippet = (first.strip() + ('  ||  ' + lines[index + 1].strip()
                                            if index + 1 < len(lines) else ''))[:220]
                hits.append({'file': rel, 'line': index + 1, 'pattern': pattern['id'],
                             'score': score, 'why': pattern['why'], 'snippet': snippet})
                break
    return hits


def scan_repo(root: Path, repo: str, patterns=PATTERNS, max_hits: int = 25) -> list[dict]:
    """Structural scan when ast-grep is available, text windows otherwise.

    The text windows remain as the fallback: they found the connector bug before ast-grep existed, so
    losing them on a host without the binary would be a regression, not a cleanup.
    """
    try:
        import sg_scan
        if sg_scan.available():
            structural = sg_scan.scan_repo(Path(root), repo)
            if structural:
                return structural[:max_hits]
    except Exception:  # noqa: BLE001 - a scanner problem must never fail a sweep
        pass
    hits = []
    for path in iter_files(root):
        rel = str(path.relative_to(root))
        hits.extend(scan_file(path, rel, patterns=patterns))
        if len(hits) >= max_hits:
            break
    for hit in hits:
        hit['repo'] = repo
    # Two-line windows report the same site twice (the guard and its effect). Keep the first.
    kept = []
    for hit in sorted(hits, key=lambda h: h['score'], reverse=True):
        if any(k['file'] == hit['file'] and k['pattern'] == hit['pattern']
               and abs(k['line'] - hit['line']) <= 2 for k in kept):
            continue
        kept.append(hit)
    return kept[:max_hits]


def clone(repo: str, dest: Path, timeout: int = 240) -> bool:
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        done = subprocess.run(['git', 'clone', '--depth', '1', '--single-branch', '--quiet',
                               f'https://github.com/{repo}.git', str(dest)],
                              capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0 and (dest / '.git').exists()


MAX_LIBRARY = 200
LIBRARY_TTL_S = 7 * 24 * 3600


def merge_library(previous: dict, fresh: list[dict], now: float | None = None) -> list[dict]:
    """Keep hits from earlier windows so a strong candidate is not lost because rotation moved on."""
    now = now or time.time()
    prev_ts = float(previous.get('fetched_ts') or 0)
    fresh_repos = {r.get('repo') for r in fresh if r.get('repo')}
    kept = []
    # Carry forward both the prior 7-day library and the last window's results.
    for hit in previous.get('library') or []:
        if not isinstance(hit, dict) or hit.get('repo') in fresh_repos:
            continue
        seen_ts = float(hit.get('seen_ts') or prev_ts)
        if now - seen_ts > LIBRARY_TTL_S:
            continue
        kept.append(dict(hit, seen_ts=seen_ts))
    for result in previous.get('results') or []:
        if now - prev_ts > LIBRARY_TTL_S or result.get('repo') in fresh_repos:
            continue
        for hit in result.get('top') or []:
            if isinstance(hit, dict):
                kept.append(dict(hit, seen_ts=float(hit.get('seen_ts') or prev_ts)))
    for result in fresh:
        for hit in result.get('top') or []:
            if isinstance(hit, dict):
                kept.append(dict(hit, seen_ts=now))
    seen, out = set(), []
    for hit in sorted(kept, key=lambda h: int(h.get('score') or 0), reverse=True):
        key = f'{hit.get("repo")}:{hit.get("file")}:{hit.get("line")}'
        if key in seen:
            continue
        seen.add(key)
        out.append(hit)
    return out[:MAX_LIBRARY]


def sweep(repos: list[str], limit: int = 5, max_mb: float = 120.0, keep: bool = False,
          sizer=repo_size_mb, cloner=clone, out: Path = OUT, advance: bool = True) -> dict:
    picked = pick_repos(_window(repos, advance=advance), limit=limit, max_mb=max_mb, sizer=sizer)
    results, skipped = [], []
    for repo, mb in picked:
        if free_mb() < MIN_FREE_MB:
            skipped.append({'repo': repo, 'reason': f'low disk ({free_mb():.0f} MB free)'})
            continue
        dest = CLONES / re.sub(r'[^A-Za-z0-9_.-]+', '__', repo)
        if not cloner(repo, dest):
            skipped.append({'repo': repo, 'reason': 'clone failed'})
            continue
        hits = scan_repo(dest, repo)
        results.append({'repo': repo, 'size_mb': mb, 'hits': len(hits), 'top': hits[:5]})
        if not keep:
            shutil.rmtree(dest, ignore_errors=True)
    previous = {}
    try:
        previous = json.loads(Path(out).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        previous = {}
    results = [{'repo': r['repo'], 'size_mb': r['size_mb'], 'hits': r['hits'], 'top': r['top']}
               for r in results]
    library = merge_library(previous, results)
    payload = {'generated_at': time.strftime('%Y-%m-%dT%H:%M:%S'),
               'fetched_ts': time.time(), 'scanned': len(results),
               'results': results, 'library': library, 'skipped': skipped}
    try:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(json.dumps(payload, indent=1), encoding='utf-8')
    except OSError:
        pass
    return payload


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', action='append', default=[])
    ap.add_argument('--repos', type=int, default=5, help='how many repos to sweep')
    ap.add_argument('--max-mb', type=float, default=60.0)
    ap.add_argument('--keep', action='store_true')
    args = ap.parse_args(argv)
    repos = args.repo or eligible_repos()
    if not repos:
        print('no repos: run scripts/source_programs.py --refresh first', file=sys.stderr)
        return 2
    payload = sweep(repos, limit=args.repos, max_mb=args.max_mb, keep=args.keep)
    print(f'scanned {payload["scanned"]} repo(s); hits: '
          f'{sum(r["hits"] for r in payload["results"])}')
    for result in payload['results']:
        print(f'  {result["repo"]} ({result["size_mb"]} MB) — {result["hits"]} hit(s)')
        for hit in result['top'][:3]:
            print(f'    [{hit["score"]}] {hit["pattern"]} {hit["file"]}:{hit["line"]}')
            print(f'        {hit["snippet"][:120]}')
    for skip in payload['skipped']:
        print(f'  skipped {skip["repo"]}: {skip["reason"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
