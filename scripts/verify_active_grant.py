"""Prove a granted scope is accepted by the real guards and actually authorizes a request.

Unit tests cover the grant rules and the scope shape. This checks the two integration points that
matter: ``scope_guard.validate_scope`` must accept the derived active scope (otherwise the proxy
refuses to start), and the proxy must allow the granted asset while still refusing everything
else, including a different path on the same host.
"""
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'scripts'))
import active_testing_grant
import researcher_scope
import scope_guard
import scope_proxy

NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

HANDOFF = {
    'idempotency_key': 'scout:synthetic',
    'selected': {
        'program': 'synthetic',
        'url': 'https://hackerone.com/synthetic',
        'cash_paying': True,
        'bounty_eligible': True,
        'source_repository': 'https://github.com/example/app',
        'source_ref': 'v1.0.0',
    },
    'reason': 'synthetic selection',
    'verified_at': '2026-01-01T11:00:00Z',
}

GRANT = {
    'program': 'synthetic',
    'owner_approved': True,
    'policy_evidence': 'In scope: https://app.example.test. Testing is permitted on these assets.',
    'granted_at': '2026-01-01T10:00:00Z',
    'expires_at': '2026-01-01T14:00:00Z',
    'in_scope': ['app.example.test'],
    'eligible_http_assets': [
        {'origin': 'https://app.example.test', 'paths': ['/api/'],
         'excluded_paths': ['/api/admin/'], 'bounty_eligible': True},
    ],
    'rate_limits': {'requests_per_second': 0.2},
}

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp) / 'state' / 'active-testing'
    d.mkdir(parents=True)
    (d / 'synthetic.json').write_text(json.dumps(GRANT), encoding='utf-8')

    g = active_testing_grant.load_grant('synthetic', workspace=tmp, now=NOW)
    print('grant loaded:', g['program'], '->', g['eligible_http_assets'][0]['origin'])

    scope = researcher_scope.derive_researcher_scope(HANDOFF, now=NOW, grant=g)
    print('allow_active_testing:', scope['allow_active_testing'])
    print('in_scope:', scope['in_scope'])

    # 1. The real validator must accept it, or the proxy would refuse to start.
    try:
        scope_guard.validate_scope(scope)
        print('scope_guard.validate_scope: OK')
    except Exception as exc:
        print('scope_guard.validate_scope: FAILED ->', exc)
        raise SystemExit(1)

    proxy = scope_proxy.ScopeProxy(scope, now=NOW)

    cases = [
        ('granted asset', 'https://app.example.test/api/items', 'GET'),
        ('excluded subpath', 'https://app.example.test/api/admin/users', 'GET'),
        ('wrong path', 'https://app.example.test/other', 'GET'),
        ('wrong host', 'https://evil.example.test/api/items', 'GET'),
        ('granted asset, POST', 'https://app.example.test/api/items', 'POST'),
    ]
    print()
    for name, url, method in cases:
        try:
            host = proxy.authorize_request(url, method)
            print(f'  {name:22} ALLOW ({host})')
        except scope_proxy.ProxyDenied:
            print(f'  {name:22} DENY')
