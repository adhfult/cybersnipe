import copy
import datetime
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import scope_guard as guard
from test_scope_guard import NOW, scope


class ExactScopeTests(unittest.TestCase):
    def setUp(self):
        self.s = scope()
        self.s.update(cash_paying=True, policy_evidence='official archived policy',
                      eligible_http_assets=[dict(origin='https://example.test', paths=['/api/'],
                                                 excluded_paths=['/api/admin/'], bounty_eligible=True)])

    def test_missing_cash_and_exact_assets_denied(self):
        fresh = scope()
        for absent in ('cash_paying', 'policy_evidence', 'eligible_http_assets'):
            fresh.pop(absent, None)
            self.assertNotIn(absent, fresh)
        with self.assertRaises(ValueError): guard.authorize(fresh, 'https://example.test/', now=NOW)
        for key, val in [('cash_paying', False), ('cash_paying', 1), ('eligible_http_assets', []),
                         ('policy_evidence', '')]:
            s = copy.deepcopy(self.s); s[key] = val
            with self.subTest(key=key), self.assertRaises(ValueError):
                guard.authorize(s, 'https://example.test/api/read', now=NOW)

    def test_exact_origin_and_path(self):
        self.assertEqual(guard.authorize(self.s, 'https://example.test/api/read', now=NOW), 'example.test')
        for url in ('http://example.test/api/read', 'https://example.test:444/api/read',
                    'https://www.example.test/api/read', 'https://example.test/apix/',
                    'https://example.test/api/admin/secret', 'https://example.test/api/%2e%2e/private',
                    'https://example.test/api/../private', 'https://example.test/api//read',
                    'https://example.test/api/\\secret',
                    'https://example.test/api/read#fragment', 'https://example.test/api/\nread'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                guard.authorize(self.s, url, now=NOW)

    def test_query_strings_are_allowed_but_bounded(self):
        # Most web findings live in a parameter, so a query must be reachable. It cannot move the
        # request: host and path are still validated from u.path, and the proxy forwards the query
        # verbatim to that same origin. Only the length is capped.
        for url in ('https://example.test/api/read?x=1',
                    'https://example.test/api/read?id=42&next=/home',
                    'https://example.test/api/read?q=a%20b'):
            with self.subTest(url=url):
                self.assertEqual(guard.authorize(self.s, url, now=NOW), 'example.test')
        too_long = 'https://example.test/api/read?x=' + 'a' * (guard.MAX_QUERY_LEN + 1)
        with self.assertRaises(ValueError):
            guard.authorize(self.s, too_long, now=NOW)

    def test_a_query_cannot_smuggle_another_destination(self):
        # Allowing a query must not become a way to reach a host the scope never named. A parameter
        # that merely *holds* another URL is not egress by itself: the request still goes to the
        # named origin, and following a redirect needs a second request, which is authorized
        # separately against the same scope.
        self.assertEqual(guard.authorize(
            self.s, 'https://example.test/api/read?next=https://evil.test/', now=NOW), 'example.test')
        with self.assertRaises(ValueError):
            guard.authorize(self.s, 'https://evil.test/api/read?x=1', now=NOW)

    def test_explicit_asset_eligibility(self):
        self.s['eligible_http_assets'][0]['bounty_eligible'] = False
        with self.assertRaises(ValueError): guard.authorize(self.s, 'https://example.test/api/read', now=NOW)

    def test_nonfinite_rate_denied(self):
        self.s['rate_limits'] = {'requests_per_second': float('inf')}
        with self.assertRaises(ValueError): guard.min_interval(self.s, now=NOW)
        with self.assertRaises(ValueError): guard.RateLimiter(float('inf'))
