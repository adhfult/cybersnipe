"""End-to-end check of the autonomous grant path.

Scout picks a program -> handoff carries exact in-scope assets and a policy quote -> the standing
authorization turns that into a per-program grant -> researcher scope becomes active -> the proxy
allows exactly those assets and nothing else.

Also checks the failure directions: no authorization means source-only, and a handoff that cannot
quote policy or name exact assets means source-only even when authorization exists.
"""
import json
import shutil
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

AUTHORIZATION = {
    'owner_approved': True,
    'created_at': '2026-01-01T00:00:00Z',
    'expires_at': '2026-02-01T00:00:00Z',
    'allowed_programs': None,
    'max_grant_hours': 4,
    'max_requests_per_second': 0.2,
    'default_methods': ['GET', 'HEAD'],
    'require_policy_evidence': True,
}

HANDOFF = {
    'idempotency_key': 'scout:synthetic',
    'selected': {
        'program': 'synthetic',
        'url': 'https://hackerone.com/synthetic',
        'cash_paying': True,
        'bounty_eligible': True,
        'source_repository': 'https://github.com/example/app',
        'source_ref': 'v1.0.0',
        'active_testing_evidence': 'In scope: https://app.example.test. Testing is permitted.',
        'in_scope_assets': [
            {'origin': 'https://app.example.test', 'paths': ['/api/'],
             'excluded_paths': ['/api/admin/'], 'methods': ['GET', 'HEAD'],
             'bounty_eligible': True, 'quote': 'In scope: https://app.example.test'},
        ],
    },
    'reason': 'synthetic selection',
    'verified_at': '2026-01-01T11:00:00Z',
}


def setup(tmp, authorization=AUTHORIZATION):
    d = Path(tmp) / 'state' / 'active-testing'
    d.mkdir(parents=True, exist_ok=True)
    if authorization is not None:
        (d / 'AUTHORIZATION.json').write_text(json.dumps(authorization), encoding='utf-8')
    return Path(tmp)


print('=== 1. authorized: grant derived, scope active, proxy scoped ===')
tmp = setup(tempfile.mkdtemp())
try:
    g = active_testing_grant.ensure_grant_for('synthetic', HANDOFF, workspace=tmp, now=NOW)
    print('grant derived:', bool(g), '| in_scope:', g['in_scope'] if g else None)
    print('grant expires:', g['expires_at'] if g else None)
    print('persisted:', (tmp / 'state' / 'active-testing' / 'synthetic.json').is_file())

    case = tmp / 'cases' / 'research-synthetic'
    path = researcher_scope.write_researcher_scope(case, HANDOFF, now=NOW, workspace=tmp)
    scope = json.loads(path.read_text(encoding='utf-8'))
    print('allow_active_testing:', scope['allow_active_testing'])
    scope_guard.validate_scope(scope)

    proxy = scope_proxy.ScopeProxy(scope, now=NOW)
    for name, url, method in [
        ('granted GET', 'https://app.example.test/api/items', 'GET'),
        ('excluded subpath', 'https://app.example.test/api/admin/users', 'GET'),
        ('wrong host', 'https://evil.example.test/api/items', 'GET'),
        ('POST (not granted)', 'https://app.example.test/api/items', 'POST'),
        ('github source', 'https://raw.githubusercontent.com/example/app/v1.0.0/README.md', 'GET'),
    ]:
        try:
            print(f'   {name:22} ALLOW')
            proxy.authorize_request(url, method)
        except scope_proxy.ProxyDenied as exc:
            print(f'   {name:22} DENY ({str(exc)[:52]})')
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print()
print('=== 2. no authorization: stays source-only ===')
tmp = setup(tempfile.mkdtemp(), authorization=None)
try:
    g = active_testing_grant.ensure_grant_for('synthetic', HANDOFF, workspace=tmp, now=NOW)
    print('grant derived:', bool(g), '(expected False)')
    case = tmp / 'cases' / 'research-synthetic'
    scope = json.loads(researcher_scope.write_researcher_scope(
        case, HANDOFF, now=NOW, workspace=tmp).read_text(encoding='utf-8'))
    print('allow_active_testing:', scope['allow_active_testing'], '(expected False)')
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print()
print('=== 3. authorized but handoff has no exact assets ===')
tmp = setup(tempfile.mkdtemp())
try:
    h = json.loads(json.dumps(HANDOFF))
    h['selected'].pop('in_scope_assets')
    g = active_testing_grant.ensure_grant_for('synthetic', h, workspace=tmp, now=NOW)
    print('grant derived:', bool(g), '(expected False)')
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print()
print('=== 4. authorized but no policy quote ===')
tmp = setup(tempfile.mkdtemp())
try:
    h = json.loads(json.dumps(HANDOFF))
    h['selected'].pop('active_testing_evidence')
    h['selected'].pop('cash_evidence', None)
    g = active_testing_grant.ensure_grant_for('synthetic', h, workspace=tmp, now=NOW)
    print('grant derived:', bool(g), '(expected False)')
finally:
    shutil.rmtree(tmp, ignore_errors=True)
