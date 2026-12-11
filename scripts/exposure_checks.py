#!/usr/bin/env python3
"""Two deterministic, unauthenticated exposure checks: CORS-with-credentials and OAuth redirect_uri.

Both are binary: the response either reflects an attacker origin with credentials allowed, or it
does not; the authorize endpoint either redirects to a foreign origin, or it does not. No model, no
account, no grant — the same property that makes the takeover lane usable on this box.

    python3 scripts/exposure_checks.py --host app.example.com
    python3 scripts/exposure_checks.py --domain example.com

A candidate here is a lead, not a report: CORS needs a credentialed read to matter, and an OAuth
redirect needs a client_id that a real user would have.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

USER_AGENT = 'Mozilla/5.0 (compatible; bounty-pipeline/1.0)'
EVIL = 'https://evil.example'
TIMEOUT = 12
THROTTLE_S = 0.3
API_PATHS = ('/', '/api', '/api/v1', '/v1', '/graphql', '/api/graphql')
AUTH_PATHS = ('/oauth/authorize', '/oauth2/authorize', '/authorize', '/connect/authorize',
              '/oauth/authorize/', '/auth/authorize')


def _request(url: str, headers: dict, follow: bool = False) -> tuple[int, dict, str]:
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # noqa: D401
            return None

    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(NoRedirect)
    request = urllib.request.Request(url, headers={'User-Agent': USER_AGENT, **headers})
    try:
        with opener.open(request, timeout=TIMEOUT) as resp:
            body = resp.read(4000).decode('utf-8', 'replace')
            return resp.status, dict(resp.headers), body
    except urllib.error.HTTPError as exc:
        try:
            body = (exc.read(4000) or b'').decode('utf-8', 'replace')
        except OSError:
            body = ''
        return exc.code, dict(exc.headers or {}), body
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, {}, ''


def cors_check(url: str) -> dict | None:
    """Candidate only when the response reflects our origin AND allows credentials."""
    origin = EVIL
    status, headers, _body = _request(url, {'Origin': origin, 'Accept': '*/*'})
    if not status:
        return None
    lower = {k.lower(): v for k, v in headers.items()}
    acao = lower.get('access-control-allow-origin', '')
    acac = lower.get('access-control-allow-credentials', '').lower()
    if acao.strip() in (origin, '*') and acac == 'true':
        return {'kind': 'cors-credentials', 'url': url, 'status': status,
                'allow_origin': acao, 'allow_credentials': acac,
                'note': 'reflects an attacker origin with credentials; needs a credentialed read to pay'}
    if acao.strip() == origin:
        return {'kind': 'cors-reflect', 'url': url, 'status': status, 'allow_origin': acao,
                'allow_credentials': acac, 'unverified': True}
    return None


def oauth_check(base: str) -> dict | None:
    """Candidate when an authorize endpoint redirects straight to a foreign redirect_uri."""
    for path in AUTH_PATHS:
        query = urllib.parse.urlencode({
            'client_id': 'bounty-pipeline-probe', 'response_type': 'code',
            'redirect_uri': f'{EVIL}/cb', 'scope': 'openid profile', 'state': 'probe'})
        status, headers, body = _request(f'{base.rstrip("/")}{path}?{query}', {'Accept': 'text/html'})
        if not status:
            continue
        lower = {k.lower(): v for k, v in headers.items()}
        location = lower.get('location', '')
        if location.startswith(EVIL):
            return {'kind': 'oauth-redirect-uri', 'url': f'{base}{path}', 'status': status,
                    'location': location,
                    'note': 'authorize endpoint bounced to a foreign redirect_uri without a real client'}
        if re.search(r'redirect_uri', body, re.I) and status >= 400:
            continue   # validated and rejected: the healthy answer
    return None


def scan_host(host: str) -> list[dict]:
    findings = []
    base = f'https://{host}'
    for path in API_PATHS:
        hit = cors_check(f'{base}{path}')
        if hit:
            findings.append(hit)
            if not hit.get('unverified'):
                break
        time.sleep(THROTTLE_S)
    oauth = oauth_check(base)
    if oauth:
        findings.append(oauth)
    return findings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--host', default='')
    ap.add_argument('--domain', default='')
    ap.add_argument('--limit', type=int, default=12)
    args = ap.parse_args(argv)
    hosts = [args.host] if args.host else []
    if args.domain:
        sys.path.insert(0, str(__import__('pathlib').Path(__file__).parent))
        import takeover_scan
        hosts.extend(takeover_scan.subdomains(args.domain, limit=args.limit))
    hosts = [h for h in dict.fromkeys(hosts) if h]
    if not hosts:
        print('need --host or --domain', file=sys.stderr)
        return 2
    total = 0
    for host in hosts:
        found = scan_host(host)
        total += len(found)
        for hit in found:
            tag = 'UNVERIFIED' if hit.get('unverified') else 'CANDIDATE'
            print(f'{tag} {hit["kind"]} {hit["url"]} (HTTP {hit["status"]})')
            if hit.get('location'):
                print(f'    -> {hit["location"][:100]}')
    print(f'{len(hosts)} host(s) checked, {total} finding(s)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
