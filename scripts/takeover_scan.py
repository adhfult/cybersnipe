#!/usr/bin/env python3
"""Deterministic subdomain-takeover scan across a bounty programme's wildcard scope.

Why this lane: it needs no account, no grant, and no model. A takeover is either real or it is not —
a hostname CNAMEs to a service whose resource no longer exists, and the service hands out an
"unclaimed" page. That is payable in most programmes at low severity, and a low-severity paid bug
counts the same as a hard one when the goal is one payable finding.

Nothing is written to a target: DNS lookups plus plain GETs, throttled, capped, and logged.

    python3 scripts/takeover_scan.py --program gocardless_bbp
    python3 scripts/takeover_scan.py --domain example.com --limit 40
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
STATE = WORKSPACE / 'state'
OUT = STATE / 'takeover-candidates.json'
USER_AGENT = 'Mozilla/5.0 (compatible; bounty-pipeline/1.0)'
THROTTLE_S = 0.4
MAX_HOSTS = 120
TIMEOUT = 12
DOH = 'https://cloudflare-dns.com/dns-query'

# name -> (cname pattern, body markers that mean "this resource is unclaimed")
FINGERPRINTS = [
    ('github-pages', re.compile(r'\.github\.io\.?$', re.I),
     [r"There isn't a GitHub Pages site here", r'For root URLs \(like http://example\.com/\)']),
    ('heroku', re.compile(r'\.herokuapp\.com\.?$', re.I),
     [r'No such app', r'there is no app configured at that hostname']),
    ('s3', re.compile(r'\.s3[.-][a-z0-9-]*\.amazonaws\.com\.?$|\.s3\.amazonaws\.com\.?$', re.I),
     [r'NoSuchBucket', r'The specified bucket does not exist']),
    ('azure', re.compile(r'\.(?:azurewebsites\.net|cloudapp\.azure\.com|trafficmanager\.net|'
                         r'blob\.core\.windows\.net)\.?$', re.I),
     [r'Error 404 - Web app not found', r'The resource you are looking for has been removed']),
    ('cloudfront', re.compile(r'\.cloudfront\.net\.?$', re.I),
     [r'Bad request', r'ERROR: The request could not be satisfied']),
    ('fastly', re.compile(r'\.fastly\.net\.?$', re.I), [r'Fastly error: unknown domain']),
    ('surge', re.compile(r'\.surge\.sh\.?$', re.I), [r'project not found']),
    ('bitbucket', re.compile(r'\.bitbucket\.io\.?$', re.I), [r'Repository not found']),
    ('netlify', re.compile(r'\.netlify\.app\.?$', re.I), [r'Not found - Request ID']),
    ('vercel', re.compile(r'\.vercel\.app\.?$', re.I), [r'DEPLOYMENT_NOT_FOUND']),
    ('unbounce', re.compile(r'\.unbouncepages\.com\.?$', re.I), [r'The requested URL was not found']),
    ('readme', re.compile(r'\.readme\.io\.?$', re.I), [r'Project doesnt exist']),
    ('cargo', re.compile(r'\.cargocollective\.com\.?$', re.I), [r'404 Not Found']),
    ('tumblr', re.compile(r'\.tumblr\.com\.?$', re.I), [r'Whatever you were looking for doesn.t exist']),
    ('shopify', re.compile(r'\.myshopify\.com\.?$', re.I), [r'Sorry, this shop is currently unavailable']),
]


def _http_json(url: str, timeout: int = TIMEOUT) -> dict:
    request = urllib.request.Request(url, headers={'Accept': 'application/dns-json',
                                                   'User-Agent': USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        return json.loads(resp.read().decode('utf-8', 'replace'))


def cname_chain(host: str, depth: int = 5) -> list[str]:
    """CNAME targets for a host, following the chain, via DNS-over-HTTPS (no dig on this box)."""
    chain, current = [], host
    for _ in range(depth):
        try:
            data = _http_json(f'{DOH}?name={current}&type=CNAME')
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            break
        answers = [a for a in (data.get('Answer') or []) if a.get('type') == 5]
        if not answers:
            break
        target = str(answers[-1].get('data') or '').rstrip('.')
        if not target or target in chain:
            break
        chain.append(target)
        current = target
    return chain


def fingerprint(cname: str):
    for name, pattern, markers in FINGERPRINTS:
        if pattern.search(cname):
            return name, markers
    return None, None


def http_probe(host: str) -> tuple[int, str]:
    for scheme in ('https', 'http'):
        try:
            request = urllib.request.Request(f'{scheme}://{host}/', headers={'User-Agent': USER_AGENT})
            with urllib.request.urlopen(request, timeout=TIMEOUT) as resp:
                return resp.status, resp.read(6000).decode('utf-8', 'replace')
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, (exc.read(6000) or b'').decode('utf-8', 'replace')
            except OSError:
                return exc.code, ''
        except (urllib.error.URLError, TimeoutError, OSError):
            continue
    return 0, ''


def subdomains(domain: str, limit: int = MAX_HOSTS) -> list[str]:
    """Passive enumeration from crt.sh certificate transparency."""
    url = f'https://crt.sh/?q=%25.{domain}&output=json'
    try:
        rows = _http_json(url, timeout=40)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return []
    names = set()
    for row in rows if isinstance(rows, list) else []:
        for name in str(row.get('name_value') or '').splitlines():
            name = name.strip().lower().lstrip('*.')
            if name.endswith(domain) and '@' not in name and ' ' not in name:
                names.add(name)
    return sorted(names)[:limit]


def check(host: str) -> dict | None:
    """A candidate only when a fingerprint CNAME resolves to an unclaimed service page."""
    chain = cname_chain(host)
    for target in chain:
        service, markers = fingerprint(target)
        if not service:
            continue
        status, body = http_probe(host)
        for marker in markers:
            if re.search(marker, body, re.I):
                return {'host': host, 'cname': target, 'service': service, 'status': status,
                        'evidence': re.search(marker, body, re.I).group(0)[:120]}
        return {'host': host, 'cname': target, 'service': service, 'status': status,
                'evidence': '', 'unverified': True}
    return None


def scan(domain: str, limit: int = MAX_HOSTS, hosts: list[str] | None = None) -> dict:
    targets = hosts or subdomains(domain, limit=limit)
    candidates, checked = [], 0
    for host in targets:
        checked += 1
        try:
            found = check(host)
        except Exception:  # noqa: BLE001 - one bad host must not stop the scan
            found = None
        if found:
            candidates.append(found)
        time.sleep(THROTTLE_S)
    return {'domain': domain, 'checked': checked, 'candidates': candidates,
            'scanned_at': time.strftime('%Y-%m-%dT%H:%M:%S')}


def domains_for(program: str) -> list[str]:
    sys.path.insert(0, str(Path(__file__).parent))
    import h1_scope
    info = h1_scope.program(program)
    out = []
    for row in info.get('rows') or []:
        ident = str(row.get('asset_identifier') or '')
        if str(row.get('asset_type')).upper() == 'WILDCARD' and row.get('eligible_for_bounty') is True:
            out.append(ident.replace('*.', '').strip().lstrip('*').strip('.'))
    return sorted({d for d in out if d})


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--program', default='')
    ap.add_argument('--domain', default='')
    ap.add_argument('--limit', type=int, default=MAX_HOSTS)
    args = ap.parse_args(argv)
    domains = [args.domain] if args.domain else (domains_for(args.program) if args.program else [])
    if not domains:
        print('need --domain or --program with wildcard scope', file=sys.stderr)
        return 2
    results = []
    for domain in domains[:5]:
        result = scan(domain, limit=args.limit)
        results.append(result)
        print(f'{domain}: checked {result["checked"]}, candidates {len(result["candidates"])}')
        for cand in result['candidates']:
            tag = 'UNVERIFIED' if cand.get('unverified') else 'DANGLING'
            print(f'  {tag} {cand["host"]} -> {cand["cname"]} ({cand["service"]}, HTTP {cand["status"]})')
            if cand.get('evidence'):
                print(f'      "{cand["evidence"]}"')
    try:
        STATE.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps({'scanned_at': time.strftime('%Y-%m-%dT%H:%M:%S'),
                                   'results': results}, indent=1), encoding='utf-8')
    except OSError:
        pass
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
