import copy
import datetime
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('scope_guard', Path(__file__).parents[1] / 'scripts' / 'scope_guard.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

# Fixed clock: 12h after the fixture's verified_at, so freshness is deterministic
# instead of depending on the wall clock when the suite runs.
NOW = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)


def scope():
    return dict(status='active', allow_active_testing=True, program_name='Example',
                program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example/policy',
                verified_at='2026-01-01T00:00:00Z', in_scope=['example.test', '*.example.test'],
                out_of_scope=['private.example.test', '*.private.example.test'], rate_limits={},
                notes='Synthetic test only', source_assets=[], cash_paying=True, cash_bounty_verified=True,
                policy_evidence='synthetic policy',
                eligible_http_assets=[dict(origin='https://example.test', paths=['/'], excluded_paths=[],
                                           bounty_eligible=True),
                                      dict(origin='https://www.example.test', paths=['/'], excluded_paths=[],
                                           bounty_eligible=True),
                                      dict(origin='https://a.example.test', paths=['/'], excluded_paths=[],
                                           bounty_eligible=True)])


class ScopeTests(unittest.TestCase):
    def test_redirect_chain_every_hop_authorized(self):
        ok = ['https://example.test/', 'https://www.example.test/x']
        self.assertEqual(guard.authorize_chain(scope(), ok, now=NOW), ['example.test', 'www.example.test'])
        for chain in (ok + ['https://evil.test/'], ['https://evil.test/'] + ok,
                      ok + ['https://private.example.test/'], ok + ['http://169.254.169.254/'],
                      ok + ['https://www.example.test@evil.test/']):
            with self.subTest(chain=chain), self.assertRaises(ValueError):
                guard.authorize_chain(scope(), chain, now=NOW)
        for bad in ([], (), 'https://example.test/', None, ['https://example.test/'] * 12):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                guard.authorize_chain(scope(), bad, now=NOW)

    def test_min_interval_defaults_and_published_limits(self):
        s = scope()
        self.assertEqual(guard.min_interval(s, now=NOW), 1.0)
        # A published limit is a ceiling that is honoured exactly, including above 1 req/s.
        # Clamping to 1.0 made `requests_per_second: 5` silently mean 1, so raising a limit
        # appeared to do nothing.
        s['rate_limits'] = {'requests_per_second': 5}
        self.assertEqual(guard.min_interval(s, now=NOW), 0.2)
        s['rate_limits'] = {'requests_per_second': 100000}  # typo guard: hard floor holds
        self.assertEqual(guard.min_interval(s, now=NOW), guard.MIN_INTERVAL)
        s['rate_limits'] = {'requests_per_second': 0.25}
        self.assertEqual(guard.min_interval(s, now=NOW), 4.0)
        s['rate_limits'] = {'min_interval_seconds': 3, 'requests_per_second': 0.5}
        self.assertEqual(guard.min_interval(s, now=NOW), 3.0)
        for bad in ('10 per minute', {'burst': 1}, {'requests_per_second': 0}, {'requests_per_second': -1},
                    {'requests_per_second': True}, {'requests_per_second': 'fast'},
                    {'requests_per_second': float('nan')}, ['x'], 5):
            s['rate_limits'] = bad
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                guard.min_interval(s, now=NOW)

    def test_authorize_rejects_uninterpretable_rate_policy(self):
        for limits in ('5 per minute', {'unknown_limit': 1}, {'requests_per_second': float('inf')}):
            s = scope(); s['rate_limits'] = limits
            with self.subTest(limits=limits), self.assertRaises(ValueError):
                guard.authorize(s, 'https://example.test/path')

    def test_rate_limiter_paces_per_host_without_bursts(self):
        t, slept = [100.0], []
        def sleep(n): slept.append(n); t[0] += n
        limiter = guard.RateLimiter(2.0, clock=lambda: t[0], sleep=sleep)
        self.assertEqual(limiter.wait('a.example.test'), 0)  # first request immediate
        self.assertEqual(limiter.wait('a.example.test'), 2.0)  # second waits a full interval
        self.assertEqual(limiter.wait('a.example.test'), 2.0)
        self.assertEqual(limiter.wait('b.example.test'), 0)  # other host independent
        t[0] += 10  # idle time earns no burst credit
        self.assertEqual(limiter.wait('a.example.test'), 0)
        self.assertEqual(limiter.wait('a.example.test'), 2.0)
        # A published limit faster than 1 req/s is honoured; only the hard safety floor refuses.
        self.assertEqual(guard.RateLimiter(0.5).interval, 0.5)
        with self.assertRaises(ValueError): guard.RateLimiter(guard.MIN_INTERVAL / 2)
        with self.assertRaises(ValueError): guard.RateLimiter(0)

    def test_exact_and_wildcard(self):
        self.assertEqual(guard.authorize(scope(), 'https://example.test/path', now=NOW), 'example.test')
        self.assertEqual(guard.authorize(scope(), 'https://a.example.test/', now=NOW), 'a.example.test')

    def test_wildcard_does_not_match_apex(self):
        s = scope(); s['in_scope'] = ['*.example.test']
        with self.assertRaises(ValueError): guard.authorize(s, 'https://example.test', now=NOW)

    def test_exclusions_override_wildcard(self):
        for url in ('https://private.example.test', 'https://a.private.example.test'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                guard.authorize(scope(), url, now=NOW)

    def test_unlisted_redirect_is_denied(self):
        self.assertEqual(guard.authorize(scope(), 'https://example.test', now=NOW), 'example.test')
        with self.assertRaises(ValueError): guard.authorize(scope(), 'https://other.test', now=NOW)

    def test_inactive_and_source_only_denied(self):
        for s in (dict(scope(), status='inactive'), dict(scope(), in_scope=[], allow_active_testing=False)):
            with self.assertRaises(ValueError): guard.authorize(s, 'https://example.test', now=NOW)

    def test_malformed_scope_denied(self):
        for change in ({'in_scope': 'example.test'}, {'in_scope': ['https://example.test']},
                       {'out_of_scope': [None]}, {'allow_active_testing': 1}, {'status': 'unknown'},
                       {'source_assets': ['https://example.test']}):
            s = copy.deepcopy(scope()); s.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                guard.authorize(s, 'https://example.test', now=NOW)

    def test_bad_destination_denied(self):
        for url in ('https://example.test@evil.test', 'https://example.test.evil.test',
                    'file:///example.test', 'https://example.test:99999', 'https://example.test./'):
            with self.subTest(url=url), self.assertRaises(ValueError):
                guard.authorize(scope(), url, now=NOW)

    def test_excluded_path_with_semicolon_parameters_is_denied(self):
        s = scope()
        s['eligible_http_assets'][0]['excluded_paths'] = ['/api/admin/']
        for path in ('/api/admin;v=1/secret', '/api/;v=1/admin/secret'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                guard.authorize(s, 'https://example.test' + path, now=NOW)

    def test_missing_required_fields_denied(self):
        s = scope(); del s['verified_at']
        with self.assertRaises(ValueError): guard.authorize(s, 'https://example.test', now=NOW)


class ScopeFreshnessTests(unittest.TestCase):
    """The 24-hour timestamp gate on scope.verified_at, enforced at authorize()."""

    def authorize(self, s=None, now=NOW, max_age=guard.MAX_SCOPE_AGE):
        return guard.authorize(s or scope(), 'https://example.test/path', now=now, max_age=max_age)

    def test_default_window_is_24_hours(self):
        self.assertEqual(guard.MAX_SCOPE_AGE, datetime.timedelta(hours=24))

    def test_fresh_scope_is_authorized(self):
        self.assertEqual(self.authorize(), 'example.test')

    def test_boundary_is_inclusive_at_exactly_24h(self):
        # Exactly 24h old is still fresh; one microsecond more is stale.
        self.assertEqual(self.authorize(now=NOW + datetime.timedelta(hours=12)), 'example.test')
        with self.assertRaises(ValueError):
            self.authorize(now=NOW + datetime.timedelta(hours=12, microseconds=1))

    def test_stale_scope_denies(self):
        for age in (datetime.timedelta(hours=24, seconds=1), datetime.timedelta(days=2),
                    datetime.timedelta(days=300)):
            with self.subTest(age=age), self.assertRaises(ValueError) as ctx:
                self.authorize(now=NOW + age)
            self.assertIn('stale', str(ctx.exception))

    def test_future_verification_denies(self):
        # The fixture is verified at 00:00Z, so any clock before that sees a future stamp.
        for now in (datetime.datetime(2025, 12, 31, 23, 59, 59, tzinfo=datetime.timezone.utc),
                    datetime.datetime(2025, 12, 31, tzinfo=datetime.timezone.utc)):
            with self.subTest(now=now), self.assertRaises(ValueError) as ctx:
                self.authorize(now=now)
            self.assertIn('future', str(ctx.exception))

    def test_unparseable_naive_or_missing_timestamp_denies(self):
        for stamp in ('yesterday', '2026-01-01T00:00:00', '', '   ', '2026-13-01T00:00:00Z',
                      None, 0, 20260101, [], {}):
            s = scope(); s['verified_at'] = stamp
            with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                self.authorize(s)
        s = scope(); del s['verified_at']
        with self.assertRaises(ValueError):
            self.authorize(s)

    def test_equivalent_timezones_are_accepted(self):
        # 2025-12-31T19:00:00-05:00 is the same instant as 2026-01-01T00:00:00Z.
        s = scope(); s['verified_at'] = '2025-12-31T19:00:00-05:00'
        self.assertEqual(self.authorize(s), 'example.test')

    def test_owner_may_tighten_the_window(self):
        s = scope(); s['verified_at'] = '2026-01-01T00:00:00Z'
        with self.assertRaises(ValueError):
            self.authorize(s, now=NOW, max_age=datetime.timedelta(hours=6))  # 12h old, 6h window

    def test_chain_and_rate_policy_share_the_gate(self):
        stale = scope(); stale['verified_at'] = '2025-12-01T00:00:00Z'
        with self.assertRaises(ValueError):
            guard.authorize_chain(stale, ['https://example.test/'], now=NOW)
        with self.assertRaises(ValueError):
            guard.min_interval(stale, now=NOW)

    def test_check_fresh_returns_the_parsed_instant(self):
        self.assertEqual(guard.check_fresh(scope(), now=NOW), datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))

    def test_cli_accepts_a_pinned_clock_and_denies_stale_scopes(self):
        import contextlib, io, json, tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'scope.json'
            path.write_text(json.dumps(scope()), encoding='utf-8')
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = guard.main([str(path), 'https://example.test/path', '--now', '2026-01-01T12:00:00Z'])
            self.assertEqual((code, err.getvalue()), (0, ''), err.getvalue())
            self.assertIn('authorized: example.test', out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err := io.StringIO()):
                code = guard.main([str(path), 'https://example.test/path', '--now', '2026-01-03T00:00:00Z'])
            self.assertEqual(code, 1)
            self.assertIn('stale', err.getvalue())


if __name__ == '__main__': unittest.main()
