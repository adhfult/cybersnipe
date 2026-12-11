"""Tests for owner-granted active testing.

This is the one place the pipeline can be authorized to send real requests to a third party, so
the tests that matter most are the ones asserting it stays OFF: no grant, expired grant, grant
for another program, wildcard asset, non-https origin, missing policy quote. Each of those must
leave the researcher scope exactly as it was -- source-only.
"""
import datetime
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import active_testing_grant as grant_mod  # noqa: E402
import researcher_scope  # noqa: E402

NOW = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)


def handoff(program='example', **overrides):
    base = {
        'idempotency_key': 'scout:test',
        'selected': {
            'program': program,
            'url': f'https://hackerone.com/{program}',
            'cash_paying': True,
            'bounty_eligible': True,
            'research_case_dir': '/w/cases/research-example',
            'source_repository': 'https://github.com/example/app',
            'source_ref': 'v1.0.0',
        },
        'reason': 'selected',
        'verified_at': '2026-01-01T11:00:00Z',
    }
    base['selected'].update(overrides.pop('selected', {}))
    base.update(overrides)
    return base


def grant_doc(program='example', **overrides):
    base = {
        'program': program,
        'owner_approved': True,
        'policy_evidence': 'In scope: https://app.example.test. Testing is permitted.',
        'granted_at': '2026-01-01T10:00:00Z',
        'expires_at': '2026-01-01T14:00:00Z',
        'in_scope': ['app.example.test'],
        'eligible_http_assets': [
            {'origin': 'https://app.example.test', 'paths': ['/api/'],
             'excluded_paths': ['/api/admin/'], 'bounty_eligible': True},
        ],
        'rate_limits': {'requests_per_second': 0.2},
        'notes': 'owner grant for one program',
    }
    base.update(overrides)
    return base


def write_grant(tmp, doc, name=None):
    d = Path(tmp) / 'state' / 'active-testing'
    d.mkdir(parents=True, exist_ok=True)
    (d / f'{(name or doc.get("program") or "x").lower()}.json').write_text(
        json.dumps(doc), encoding='utf-8')


class GrantValidationTests(unittest.TestCase):
    def test_valid_grant_loads(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc())
            g = grant_mod.load_grant('example', workspace=tmp, now=NOW)
        self.assertEqual(g['program'], 'example')
        self.assertEqual(g['in_scope'], ['app.example.test'])
        self.assertEqual(g['eligible_http_assets'][0]['origin'], 'https://app.example.test')

    def test_missing_grant_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_expired_grant_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc(expires_at='2026-01-01T11:00:00Z'))
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_grant_for_another_program_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc(program='other'), name='example')
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_missing_owner_approval_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = grant_doc()
            doc.pop('owner_approved')
            write_grant(tmp, doc)
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_owner_approved_must_be_true(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc(owner_approved='yes'))
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_missing_policy_evidence_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc(policy_evidence=''))
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_http_origin_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = grant_doc()
            doc['eligible_http_assets'][0]['origin'] = 'http://app.example.test'
            write_grant(tmp, doc)
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_wildcard_origin_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = grant_doc()
            doc['eligible_http_assets'][0]['origin'] = 'https://*.example.test'
            write_grant(tmp, doc)
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_origin_with_path_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = grant_doc()
            doc['eligible_http_assets'][0]['origin'] = 'https://app.example.test/api'
            write_grant(tmp, doc)
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_origin_with_port_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = grant_doc()
            doc['eligible_http_assets'][0]['origin'] = 'https://app.example.test:8443'
            write_grant(tmp, doc)
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_lifetime_cap_is_enforced(self):
        # A grant may not be a standing permission.
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc(granted_at='2026-01-01T00:00:00Z',
                                       expires_at='2026-01-20T00:00:00Z'))
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_grant_dated_in_the_future_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc(granted_at='2026-01-02T00:00:00Z',
                                       expires_at='2026-01-02T04:00:00Z'))
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_empty_assets_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc(eligible_http_assets=[]))
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_no_bounty_eligible_asset_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = grant_doc()
            doc['eligible_http_assets'][0]['bounty_eligible'] = False
            write_grant(tmp, doc)
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_has_grant_never_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(grant_mod.has_grant('example', workspace=tmp, now=NOW))
            write_grant(tmp, grant_doc())
            self.assertTrue(grant_mod.has_grant('example', workspace=tmp, now=NOW))


class MethodTests(unittest.TestCase):
    """A live third party is not a sandbox: reads by default, writes only when named."""

    def test_default_methods_are_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc())
            g = grant_mod.load_grant('example', workspace=tmp, now=NOW)
        self.assertEqual(g['eligible_http_assets'][0]['methods'], ['GET', 'HEAD'])

    def test_explicit_mutating_method_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = grant_doc()
            doc['eligible_http_assets'][0]['methods'] = ['GET', 'POST']
            write_grant(tmp, doc)
            g = grant_mod.load_grant('example', workspace=tmp, now=NOW)
        self.assertEqual(g['eligible_http_assets'][0]['methods'], ['GET', 'POST'])

    def test_connect_is_never_allowed(self):
        # A tunnel hides the path, so the per-request scope check would stop applying.
        with tempfile.TemporaryDirectory() as tmp:
            doc = grant_doc()
            doc['eligible_http_assets'][0]['methods'] = ['CONNECT']
            write_grant(tmp, doc)
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)

    def test_unknown_method_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            doc = grant_doc()
            doc['eligible_http_assets'][0]['methods'] = ['TRACE']
            write_grant(tmp, doc)
            with self.assertRaises(grant_mod.GrantError):
                grant_mod.load_grant('example', workspace=tmp, now=NOW)


class ScopeIntegrationTests(unittest.TestCase):
    def test_scope_is_source_only_without_a_grant(self):
        s = researcher_scope.derive_researcher_scope(handoff(), now=NOW)
        self.assertFalse(s['allow_active_testing'])
        self.assertEqual(s['in_scope'], [])
        self.assertNotIn('eligible_http_assets', s)

    def test_scope_is_active_with_a_grant(self):
        s = researcher_scope.derive_researcher_scope(
            handoff(), now=NOW, grant=grant_mod.load_grant(
                'example', workspace=self._ws(), now=NOW))
        self.assertTrue(s['allow_active_testing'])
        self.assertEqual(s['in_scope'], ['app.example.test'])
        self.assertEqual(s['eligible_http_assets'][0]['paths'], ['/api/'])

    def test_grant_for_another_program_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc(program='other'))
            g = grant_mod.load_grant('other', workspace=tmp, now=NOW)
        with self.assertRaises(researcher_scope.ScopeDerivationError):
            researcher_scope.derive_researcher_scope(handoff('example'), now=NOW, grant=g)

    def test_write_picks_up_a_grant_from_the_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_grant(tmp, grant_doc())
            case = Path(tmp) / 'cases' / 'research-example'
            path = researcher_scope.write_researcher_scope(
                case, handoff(), now=NOW, workspace=Path(tmp))
            written = json.loads(path.read_text(encoding='utf-8'))
        self.assertTrue(written['allow_active_testing'])
        self.assertEqual(written['in_scope'], ['app.example.test'])

    def test_write_stays_source_only_with_no_grant(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-example'
            path = researcher_scope.write_researcher_scope(
                case, handoff(), now=NOW, workspace=Path(tmp))
            written = json.loads(path.read_text(encoding='utf-8'))
        self.assertFalse(written['allow_active_testing'])
        self.assertEqual(written['in_scope'], [])

    def _ws(self):
        tmp = tempfile.mkdtemp()
        write_grant(tmp, grant_doc())
        self.addCleanup(lambda: __import__('shutil').rmtree(tmp, ignore_errors=True))
        return tmp


class AuthorizationTests(unittest.TestCase):
    """The standing authorization is the owner's consent. It must be explicit and bounded."""

    def _ws(self, auth=None, handoff_doc=None):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__('shutil').rmtree(tmp, ignore_errors=True))
        d = Path(tmp) / 'state' / 'active-testing'
        d.mkdir(parents=True, exist_ok=True)
        if auth is not None:
            (d / 'AUTHORIZATION.json').write_text(json.dumps(auth), encoding='utf-8')
        return Path(tmp)

    def auth_doc(self, **overrides):
        base = {
            'owner_approved': True,
            'created_at': '2026-01-01T00:00:00Z',
            'expires_at': '2026-02-01T00:00:00Z',
            'allowed_programs': None,
            'max_grant_hours': 4,
            'max_requests_per_second': 0.2,
            'default_methods': ['GET', 'HEAD'],
            'require_policy_evidence': True,
        }
        base.update(overrides)
        return base

    def handoff(self, **sel):
        base = {
            'idempotency_key': 'scout:test',
            'selected': {
                'program': 'example',
                'url': 'https://hackerone.com/example',
                'cash_paying': True,
                'bounty_eligible': True,
                'source_repository': 'https://github.com/example/app',
                'source_ref': 'v1.0.0',
                'active_testing_evidence': 'In scope: https://app.example.test. Testing is permitted.',
                'in_scope_assets': [
                    {'origin': 'https://app.example.test', 'paths': ['/api/'],
                     'bounty_eligible': True,
                     'quote': 'In scope: https://app.example.test'},
                ],
            },
            'reason': 'selected',
            'verified_at': '2026-01-01T11:00:00Z',
        }
        base['selected'].update(sel)
        return base

    def test_authorization_loads(self):
        ws = self._ws(self.auth_doc())
        a = grant_mod.load_authorization(workspace=ws, now=NOW)
        self.assertTrue(a['owner_approved'])
        self.assertEqual(a['max_grant_hours'], 4.0)
        self.assertEqual(a['default_methods'], ['GET', 'HEAD'])

    def test_missing_authorization_raises(self):
        ws = self._ws(None)
        with self.assertRaises(grant_mod.GrantError):
            grant_mod.load_authorization(workspace=ws, now=NOW)

    def test_expired_authorization_raises(self):
        ws = self._ws(self.auth_doc(created_at='2025-01-01T00:00:00Z',
                                    expires_at='2025-02-01T00:00:00Z'))
        with self.assertRaises(grant_mod.GrantError):
            grant_mod.load_authorization(workspace=ws, now=NOW)

    def test_authorization_needs_owner_approval(self):
        ws = self._ws(self.auth_doc(owner_approved=False))
        with self.assertRaises(grant_mod.GrantError):
            grant_mod.load_authorization(workspace=ws, now=NOW)

    def test_rate_limit_cannot_exceed_one_per_second(self):
        ws = self._ws(self.auth_doc(max_requests_per_second=100))
        with self.assertRaises(grant_mod.GrantError):
            grant_mod.load_authorization(workspace=ws, now=NOW)

    def test_default_methods_cannot_include_connect(self):
        ws = self._ws(self.auth_doc(default_methods=['GET', 'CONNECT']))
        with self.assertRaises(grant_mod.GrantError):
            grant_mod.load_authorization(workspace=ws, now=NOW)

    def test_grant_is_derived_when_authorized(self):
        ws = self._ws(self.auth_doc())
        g = grant_mod.ensure_grant_for('example', self.handoff(), workspace=ws, now=NOW)
        self.assertIsNotNone(g)
        self.assertEqual(g['in_scope'], ['app.example.test'])
        self.assertTrue((ws / 'state' / 'active-testing' / 'example.json').is_file())

    def test_grant_lifetime_is_capped_by_authorization(self):
        ws = self._ws(self.auth_doc(max_grant_hours=2))
        g = grant_mod.ensure_grant_for('example', self.handoff(), workspace=ws, now=NOW)
        granted = datetime.datetime.fromisoformat(g['granted_at'])
        expires = datetime.datetime.fromisoformat(g['expires_at'])
        self.assertEqual(expires - granted, datetime.timedelta(hours=2))

    def test_no_authorization_means_no_grant(self):
        ws = self._ws(None)
        self.assertIsNone(grant_mod.ensure_grant_for('example', self.handoff(), workspace=ws, now=NOW))

    def test_handoff_without_assets_means_no_grant(self):
        ws = self._ws(self.auth_doc())
        h = self.handoff()
        h['selected'].pop('in_scope_assets')
        self.assertIsNone(grant_mod.ensure_grant_for('example', h, workspace=ws, now=NOW))

    def test_handoff_without_policy_quote_means_no_grant(self):
        ws = self._ws(self.auth_doc())
        h = self.handoff()
        h['selected'].pop('active_testing_evidence')
        self.assertIsNone(grant_mod.ensure_grant_for('example', h, workspace=ws, now=NOW))

    def test_allowlist_is_enforced(self):
        ws = self._ws(self.auth_doc(allowed_programs=['other']))
        self.assertIsNone(grant_mod.ensure_grant_for('example', self.handoff(), workspace=ws, now=NOW))

    def test_scout_cannot_widen_methods_beyond_authorization(self):
        ws = self._ws(self.auth_doc(default_methods=['GET', 'HEAD']))
        h = self.handoff()
        h['selected']['in_scope_assets'][0]['methods'] = ['GET', 'DELETE']
        self.assertIsNone(grant_mod.ensure_grant_for('example', h, workspace=ws, now=NOW))

    def test_non_cash_program_is_never_granted(self):
        ws = self._ws(self.auth_doc())
        h = self.handoff(cash_paying=False)
        self.assertIsNone(grant_mod.ensure_grant_for('example', h, workspace=ws, now=NOW))

    def test_existing_grant_wins_over_derivation(self):
        ws = self._ws(self.auth_doc())
        write_grant(ws, grant_doc(), name='example')
        g = grant_mod.ensure_grant_for('example', self.handoff(), workspace=ws, now=NOW)
        # The pre-existing grant's path set differs from the handoff's, so this proves reuse.
        self.assertEqual(g['eligible_http_assets'][0]['paths'], ['/api/'])
        self.assertEqual(datetime.datetime.fromisoformat(g['expires_at']),
                         datetime.datetime.fromisoformat(grant_doc()['expires_at']))


if __name__ == '__main__':
    unittest.main()
