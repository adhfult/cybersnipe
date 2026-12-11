"""Tests for automatic researcher scope derivation.

The researcher's scope is derived from the Scout's handoff, not chosen by the model. The rules
that matter: it is ALWAYS source-only (never active testing), source assets must be pinned to a
ref, and a handoff with no selection yields no scope at all.
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))

spec = importlib.util.spec_from_file_location('researcher_scope', ROOT / 'scripts' / 'researcher_scope.py')
researcher_scope = importlib.util.module_from_spec(spec)
spec.loader.exec_module(researcher_scope)


def handoff(**overrides):
    data = {
        'idempotency_key': 'scout:scout-2026-11-14T19',
        'verified_at': '2026-11-14T19:30:00Z',
        'selected': {
            'program': 'Vercel',
            'url': 'https://hackerone.com/vercel',
            'cash_paying': True,
            'bounty_eligible': True,
            'policy_url': 'https://hackerone.com/vercel/policy_scopes',
            'source_assets': [
                {'url': 'https://github.com/vercel/next.js', 'ref': 'v14.2.0'},
            ],
        },
    }
    data.update(overrides)
    return data


class DerivationTests(unittest.TestCase):
    def test_a_valid_handoff_yields_a_source_only_scope(self):
        scope = researcher_scope.derive_researcher_scope(handoff())
        self.assertFalse(scope['allow_active_testing'])
        self.assertEqual(scope['in_scope'], [])
        self.assertEqual(scope['program_name'], 'Vercel')
        self.assertEqual(scope['verified_at'], '2026-11-14T19:30:00Z')
        self.assertEqual(len(scope['source_assets']), 1)
        self.assertEqual(scope['source_assets'][0]['ref'], 'v14.2.0')

    def test_active_testing_is_never_granted(self):
        # There is no parameter to change this: a researcher scope is always source-only.
        scope = researcher_scope.derive_researcher_scope(handoff())
        self.assertIs(scope['allow_active_testing'], False)
        self.assertEqual(scope['in_scope'], [])
        self.assertEqual(scope['status'], 'inactive')

    def test_the_derived_scope_passes_the_real_validator(self):
        # The derived object must be acceptable to scope_guard, or the proxy will refuse to start.
        scope_guard = importlib.util.module_from_spec(
            importlib.util.spec_from_file_location('scope_guard', ROOT / 'scripts' / 'scope_guard.py'))
        importlib.util.spec_from_file_location(
            'scope_guard', ROOT / 'scripts' / 'scope_guard.py').loader.exec_module(scope_guard)
        scope_guard.validate_scope(researcher_scope.derive_researcher_scope(handoff()))

    def test_zero_findings_yields_no_scope(self):
        with self.assertRaises(researcher_scope.ScopeDerivationError):
            researcher_scope.derive_researcher_scope(
                {'idempotency_key': 'scout:x', 'selected': None, 'reason': 'nothing'})

    def test_non_cash_program_is_refused(self):
        data = handoff()
        data['selected']['cash_paying'] = False
        with self.assertRaises(researcher_scope.ScopeDerivationError) as ctx:
            researcher_scope.derive_researcher_scope(data)
        self.assertIn('cash', str(ctx.exception))

    def test_bounty_ineligible_program_is_refused(self):
        data = handoff()
        data['selected']['bounty_eligible'] = False
        with self.assertRaises(researcher_scope.ScopeDerivationError):
            researcher_scope.derive_researcher_scope(data)

    def test_unpinned_source_asset_is_refused(self):
        # An unpinned URL is a moving target: the researcher could not say what it read.
        for ref in (None, '', '   '):
            with self.subTest(ref=ref):
                data = handoff()
                data['selected']['source_assets'] = [{'url': 'https://github.com/x/y', 'ref': ref}]
                with self.assertRaises(researcher_scope.ScopeDerivationError):
                    researcher_scope.derive_researcher_scope(data)

    def test_non_https_source_asset_is_refused(self):
        data = handoff()
        data['selected']['source_assets'] = [{'url': 'http://github.com/x/y', 'ref': 'v1'}]
        with self.assertRaises(researcher_scope.ScopeDerivationError):
            researcher_scope.derive_researcher_scope(data)

    def test_missing_verified_at_is_refused(self):
        # Without a timestamp the 24-hour freshness rule cannot apply to the researcher.
        data = handoff()
        del data['verified_at']
        with self.assertRaises(researcher_scope.ScopeDerivationError):
            researcher_scope.derive_researcher_scope(data)

    def test_policy_url_defaults_to_the_program_page(self):
        data = handoff()
        del data['selected']['policy_url']
        scope = researcher_scope.derive_researcher_scope(data)
        self.assertTrue(scope['policy_url'].startswith('https://hackerone.com/vercel'))

    def test_rate_limits_are_tighter_than_the_scout(self):
        scope = researcher_scope.derive_researcher_scope(handoff())
        self.assertLessEqual(scope['rate_limits']['requests_per_second'], 0.5)
        # Only keys scope_guard accepts. "concurrent_requests" made min_interval raise, so the
        # proxy silently fell back to a 1s interval instead of the intended 5s.
        self.assertEqual(set(scope['rate_limits']), {'requests_per_second'})
        # scope_guard rejects any key outside its rate vocabulary, which is why emitting
        # concurrent_requests silently broke the pacing.
        spec = importlib.util.spec_from_file_location('scope_guard', ROOT / 'scripts' / 'scope_guard.py')
        sg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sg)
        with self.assertRaises(ValueError):
            sg.min_interval(dict(scope, rate_limits={'concurrent_requests': 1}))

    def test_source_hosts_come_from_pinned_assets_and_program_pages(self):
        # The researcher proxy allowlists exactly these hosts: the pinned source plus the pages
        # it must read. Nothing else, so an arbitrary host stays denied.
        scope_guard = importlib.util.module_from_spec(
            importlib.util.spec_from_file_location('scope_guard', ROOT / 'scripts' / 'scope_guard.py'))
        importlib.util.spec_from_file_location(
            'scope_guard', ROOT / 'scripts' / 'scope_guard.py').loader.exec_module(scope_guard)
        scope = researcher_scope.derive_researcher_scope(handoff())
        hosts = scope_guard.source_hosts(scope)
        self.assertIn('github.com', hosts)
        self.assertIn('hackerone.com', hosts)
        # The duplicate search the contract requires needs the read-only API, so it is allowed
        # alongside a pinned github.com asset -- but nothing else is.
        self.assertIn('api.github.com', hosts)
        # The raw host serves the same pinned file as text instead of ~200KB of blob HTML.
        self.assertIn('raw.githubusercontent.com', hosts)
        self.assertNotIn('evil.test', hosts)
        self.assertNotIn('codeload.github.com', hosts)
        self.assertNotIn('gist.github.com', hosts)

    def test_source_repository_fallback_is_pinned(self):
        # When the handoff names a repository instead of pinning assets, the repository is still
        # pinned to a ref -- an unpinned source is a moving target.
        data = handoff()
        del data['selected']['source_assets']
        data['selected']['source_repository'] = 'https://github.com/elastic/elasticsearch'
        data['selected']['source_ref'] = 'v8.15.0'
        scope = researcher_scope.derive_researcher_scope(data)
        self.assertEqual(scope['source_assets'][0]['url'],
                         'https://github.com/elastic/elasticsearch')
        self.assertEqual(scope['source_assets'][0]['ref'], 'v8.15.0')

    def test_source_repository_without_a_ref_defaults_to_head(self):
        data = handoff()
        del data['selected']['source_assets']
        data['selected']['source_repository'] = 'https://github.com/x/y'
        scope = researcher_scope.derive_researcher_scope(data)
        self.assertEqual(scope['source_assets'][0]['ref'], 'HEAD')

    def test_a_non_https_source_repository_is_ignored(self):
        data = handoff()
        del data['selected']['source_assets']
        data['selected']['source_repository'] = 'http://github.com/x/y'
        scope = researcher_scope.derive_researcher_scope(data)
        self.assertEqual(scope['source_assets'], [])

    def test_write_and_cli(self):
        with tempfile.TemporaryDirectory() as temp:
            case = Path(temp)
            (case / 'handoff.json').write_text(json.dumps(handoff()), encoding='utf-8')
            self.assertEqual(researcher_scope.main([temp]), 0)
            written = json.loads((case / 'researcher-scope.json').read_text())
            self.assertFalse(written['allow_active_testing'])

    def test_cli_fails_without_a_handoff(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(researcher_scope.main([temp]), 1)


class SiblingScopeTimestampTests(unittest.TestCase):
    """The freshness stamp lives in scope.json beside the handoff, per the card contract.

    A real Scout run wrote verified_at into scope.json only and the researcher got no scope at
    all, so the whole chain stalled. Both locations are legitimate; neither is optional.
    """

    def _write_case(self, tmp, handoff_data, scope_data):
        case = Path(tmp) / 'scout-2026-11-14T23'
        case.mkdir()
        (case / 'handoff.json').write_text(json.dumps(handoff_data), encoding='utf-8')
        if scope_data is not None:
            (case / 'scope.json').write_text(json.dumps(scope_data), encoding='utf-8')
        return case

    def test_verified_at_read_from_sibling_scope(self):
        data = handoff()
        del data['verified_at']
        with tempfile.TemporaryDirectory() as tmp:
            case = self._write_case(tmp, data, {'verified_at': '2026-11-14T23:55:46Z'})
            scope = researcher_scope.derive_researcher_scope(
                data, scope=researcher_scope._read_sibling_scope(case))
        self.assertEqual(scope['verified_at'], '2026-11-14T23:55:46Z')

    def test_newer_handoff_stamp_wins_over_older_sibling(self):
        # Precedence is by recency, not by source: the handoff here (2026-11-14) is newer than
        # the sibling scope (2020), so it is the one that describes the last verification.
        data = handoff()
        with tempfile.TemporaryDirectory() as tmp:
            case = self._write_case(tmp, data, {'verified_at': '2020-01-01T00:00:00Z'})
            scope = researcher_scope.derive_researcher_scope(
                data, scope=researcher_scope._read_sibling_scope(case))
        self.assertEqual(scope['verified_at'], '2026-11-14T19:30:00Z')

    def test_no_stamp_anywhere_is_still_refused(self):
        data = handoff()
        del data['verified_at']
        with tempfile.TemporaryDirectory() as tmp:
            case = self._write_case(tmp, data, {'program': 'vercel'})
            with self.assertRaises(researcher_scope.ScopeDerivationError):
                researcher_scope.derive_researcher_scope(
                    data, scope=researcher_scope._read_sibling_scope(case))

    def test_write_researcher_scope_reads_sibling_scope_from_disk(self):
        data = handoff()
        del data['verified_at']
        with tempfile.TemporaryDirectory() as tmp:
            case = self._write_case(tmp, data, {'verified_at': '2026-11-14T23:55:46Z'})
            path = researcher_scope.write_researcher_scope(case, data)
            written = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(written['verified_at'], '2026-11-14T23:55:46Z')
        self.assertFalse(written['allow_active_testing'])
        self.assertEqual(written['in_scope'], [])

    def test_unparseable_sibling_scope_does_not_crash(self):
        data = handoff()
        del data['verified_at']
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'scout-x'
            case.mkdir()
            (case / 'scope.json').write_text('{not json', encoding='utf-8')
            self.assertIsNone(researcher_scope._read_sibling_scope(case))
            with self.assertRaises(researcher_scope.ScopeDerivationError):
                researcher_scope.write_researcher_scope(case, data)

    def test_republish_never_moves_verified_at_backwards(self):
        """A re-publish from an older handoff must keep a newer same-origin verification.

        Observed on a live card: the hourly publisher re-derived the scope from the newest
        handoff naming that research directory, which was a day old, and overwrote a
        same-day ``verified_at``. Every request was then refused as stale.
        """
        data = handoff()
        data['verified_at'] = '2026-11-14T19:30:00Z'
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'research-x'
            case.mkdir()
            (case / 'researcher-scope.json').write_text(json.dumps({
                'verified_at': '2026-11-15T04:21:22Z',
                'allow_active_testing': False,
                'in_scope': [],
            }), encoding='utf-8')
            path = researcher_scope.write_researcher_scope(case, data)
            written = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(written['verified_at'], '2026-11-15T04:21:22Z')

    def test_republish_takes_the_handoff_stamp_when_it_is_newer(self):
        """The guard must not pin an old case stamp when the handoff is the fresher record."""
        data = handoff()
        data['verified_at'] = '2026-11-16T09:00:00Z'
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'research-y'
            case.mkdir()
            (case / 'researcher-scope.json').write_text(json.dumps({
                'verified_at': '2026-11-15T04:21:22Z',
            }), encoding='utf-8')
            path = researcher_scope.write_researcher_scope(case, data)
            written = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(written['verified_at'], '2026-11-16T09:00:00Z')

    def test_freshest_scope_ignores_unparseable_candidates(self):
        winner = researcher_scope._freshest_scope(
            {'verified_at': 'not-a-time'}, {'verified_at': '2026-11-15T04:21:22Z'}, None)
        self.assertEqual(winner['verified_at'], '2026-11-15T04:21:22Z')
        self.assertIsNone(researcher_scope._freshest_scope(None, {'verified_at': ''}))


if __name__ == '__main__':
    unittest.main()
