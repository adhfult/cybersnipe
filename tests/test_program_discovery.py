"""Tests for deterministic program discovery and cash screening.

The bug this guards against: ``offers_bounties`` is not evidence of payment. Nextcloud reports
``true`` while its policy suspends the paid program outright. A Scout trusting the flag researches
a program that cannot pay.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))

import program_discovery as pd  # noqa: E402


def record(**overrides):
    base = {
        'handle': 'acme',
        'submission_state': 'open',
        'offers_bounties': True,
        'resolved_report_count': 100,
        'rejecting_submissions': False,
        'policy': 'We pay bounties for valid reports.',
        'profile': {'name': 'Acme'},
    }
    base.update(overrides)
    return base


class ScreenProgramTests(unittest.TestCase):

    def test_open_cash_paying_program_passes(self):
        ok, reason = pd.screen_program(record())
        self.assertTrue(ok, reason)

    def test_nextcloud_style_lie_is_rejected(self):
        # The real policy text. offers_bounties is true; the program pays nothing.
        policy = ('## No monetary bounties\n\nPlease note that Nextcloud does not offer monetary '
                  'bounties for security reports submitted through this program.\n\nDue to the '
                  'large amount of AI-generated illegitimate reports, we have *temporarily '
                  'suspended* our paid bounty program and no financial rewards will be awarded.')
        ok, reason = pd.screen_program(record(handle='nextcloud', policy=policy))
        self.assertFalse(ok)
        self.assertIn('disclaims cash', reason)

    def test_paused_program_is_rejected(self):
        ok, reason = pd.screen_program(record(submission_state='paused'))
        self.assertFalse(ok)
        self.assertIn('not open', reason)

    def test_disabled_program_is_rejected(self):
        ok, _ = pd.screen_program(record(submission_state='disabled'))
        self.assertFalse(ok)

    def test_non_paying_program_is_rejected(self):
        ok, reason = pd.screen_program(record(offers_bounties=False))
        self.assertFalse(ok)
        self.assertIn('offers_bounties=false', reason)

    def test_rejecting_submissions_is_rejected(self):
        ok, _ = pd.screen_program(record(rejecting_submissions=True))
        self.assertFalse(ok)

    def test_never_resolved_is_rejected(self):
        ok, reason = pd.screen_program(record(resolved_report_count=0))
        self.assertFalse(ok)
        self.assertIn('resolved_report_count', reason)

    def test_recognition_only_is_rejected(self):
        for phrase in ('Recognition-only program.', 'This is a swag-only program.',
                       'Points-only rewards.', 'We do not pay for reports.',
                       'No payout is offered.'):
            ok, _ = pd.screen_program(record(policy=phrase))
            self.assertFalse(ok, f'{phrase!r} should be rejected')

    def test_asset_scoped_exclusion_does_not_disqualify_the_program(self):
        # Basecamp's real text: Fizzy is excluded, the program still pays for everything else.
        policy = ('**Note**: Fizzy is not eligible for bounties as it\'s a free app.\n'
                  'Bounties range from USD $100 to $10,000.')
        ok, reason = pd.screen_program(record(handle='basecamp', policy=policy))
        self.assertTrue(ok, reason)

    def test_malformed_record_is_rejected_not_crashed(self):
        for bad in (None, 'x', 42, []):
            ok, _ = pd.screen_program(bad)
            self.assertFalse(ok)

    def test_empty_policy_still_requires_the_flag(self):
        ok, _ = pd.screen_program(record(policy=''))
        self.assertTrue(ok)
        ok, _ = pd.screen_program(record(policy='', offers_bounties=False))
        self.assertFalse(ok)


class SeverityCeilingTests(unittest.TestCase):

    def test_code_only_downgrade_is_detected(self):
        policy = ('Code-only vulnerabilities without proof of exploitation in production '
                  'environments will typically be assessed at a lower severity level')
        self.assertIsNotNone(pd.severity_ceiling(record(policy=policy)))

    def test_no_downgrade_returns_none(self):
        self.assertIsNone(pd.severity_ceiling(record(policy='We pay $100 to $10,000.')))

    def test_ranking_prefers_no_downgrade_over_more_history(self):
        # 8x8 has more resolved reports but downgrades code-only work.
        downgraded = record(handle='8x8', resolved_report_count=1353,
                            policy='Code-only findings assessed at a lower severity level. '
                                   'github.com/jitsi/jitsi-meet')
        clean = record(handle='basecamp', resolved_report_count=631,
                       policy='Bounties range from USD $100 to $10,000. github.com/basecamp/bc3-api')
        ranked = pd.ranked_candidates([downgraded, clean])
        self.assertEqual(ranked[0]['handle'], 'basecamp')

    def test_ranking_prefers_paying_over_source(self):
        # Reversed deliberately. Source-only preference produced 15 runs, 25 hypotheses, 0
        # confirmations. A program that demonstrably pays now outranks one that merely has a repo,
        # because the repo was never the thing that paid. The count is kept below
        # SATURATION_REPORTS so this tests the pays-over-source claim and not saturation.
        with_source = record(handle='a', policy='github.com/x/y We pay.')
        pays_more = record(handle='b', resolved_report_count=500, policy='We pay.')
        ranked = pd.ranked_candidates([with_source, pays_more])
        self.assertEqual(ranked[0]['handle'], 'b')

    def test_ranking_still_prefers_source_when_money_is_equal(self):
        # Source is the weakest signal, not a discarded one: with payout and history equal, a
        # repo the researcher can read is still the better target.
        with_source = record(handle='a', policy='github.com/x/y We pay.')
        no_source = record(handle='b', policy='We pay.')
        ranked = pd.ranked_candidates([no_source, with_source])
        self.assertEqual(ranked[0]['handle'], 'a')

    def test_ranking_excludes_ineligible(self):
        ranked = pd.ranked_candidates([record(handle='ok'), record(handle='no', offers_bounties=False)])
        self.assertEqual([r['handle'] for r in ranked], ['ok'])


class SitemapTests(unittest.TestCase):

    def test_handles_are_extracted(self):
        xml = ('<?xml version="1.0"?><urlset>'
               '<url><loc>https://hackerone.com/vercel</loc></url>'
               '<url><loc>https://hackerone.com/8x8-bounty</loc></url>'
               '</urlset>')
        self.assertEqual(pd.parse_sitemap(xml), ['vercel', '8x8-bounty'])

    def test_non_program_pages_are_skipped(self):
        xml = ('<?xml version="1.0"?><urlset>'
               '<url><loc>https://hackerone.com/directory</loc></url>'
               '<url><loc>https://hackerone.com/hacktivity</loc></url>'
               '<url><loc>https://hackerone.com/vercel</loc></url>'
               '</urlset>')
        self.assertEqual(pd.parse_sitemap(xml), ['vercel'])

    def test_deep_paths_are_not_handles(self):
        xml = ('<?xml version="1.0"?><urlset>'
               '<url><loc>https://hackerone.com/vercel/reports/123</loc></url>'
               '</urlset>')
        self.assertEqual(pd.parse_sitemap(xml), [])

    def test_malformed_xml_falls_back_to_regex(self):
        xml = '<urlset><url><loc>https://hackerone.com/vercel</loc></url>'  # truncated
        self.assertEqual(pd.parse_sitemap(xml), ['vercel'])

    def test_www_is_accepted(self):
        xml = '<urlset><url><loc>https://www.hackerone.com/acme</loc></url></urlset>'
        self.assertEqual(pd.parse_sitemap(xml), ['acme'])


class EnumerateTests(unittest.TestCase):

    def test_shard_failure_is_reported_not_swallowed(self):
        def fetch(url):
            if 'first=b' in url:
                raise OSError('boom')
            return '<urlset><url><loc>https://hackerone.com/acme</loc></url></urlset>'

        handles, errors = pd.enumerate_handles(fetch, letters='ab')
        self.assertEqual(handles, ['acme'])
        self.assertEqual(len(errors), 1)
        self.assertIn('b:', errors[0])

    def test_duplicates_across_shards_are_deduped(self):
        def fetch(url):
            return '<urlset><url><loc>https://hackerone.com/acme</loc></url></urlset>'

        handles, _ = pd.enumerate_handles(fetch, letters='abc')
        self.assertEqual(handles, ['acme'])

    def test_empty_shard_is_reported(self):
        def fetch(url):
            return '<urlset></urlset>'

        handles, errors = pd.enumerate_handles(fetch, letters='a')
        self.assertEqual(handles, [])
        self.assertTrue(errors)


class ScreenHandlesTests(unittest.TestCase):

    def test_fetch_failure_is_recorded_with_reason(self):
        import json

        def fetch(url):
            if 'bad' in url:
                raise OSError('nope')
            return json.dumps(record(handle='good'))

        eligible, rejected = pd.screen_handles(['good', 'bad'], fetch)
        self.assertEqual(len(eligible), 1)
        self.assertEqual(rejected[0]['handle'], 'bad')
        self.assertIn('fetch/parse failed', rejected[0]['reason'])

    def test_limit_bounds_the_sweep(self):
        import json
        calls = []

        def fetch(url):
            calls.append(url)
            return json.dumps(record())

        pd.screen_handles(['a', 'b', 'c'], fetch, limit=2)
        self.assertEqual(len(calls), 2)


if __name__ == '__main__':
    unittest.main()

def _programs(cache):
    """Cache entries that are real programs, excluding bookkeeping keys like __cursor__."""
    return {k: v for k, v in cache.items() if not k.startswith('__')}


class IncrementalCacheTests(unittest.TestCase):
    """A full sweep is ~13 hours at the enforced 1 rps floor, so screening must be incremental.

    An hourly tick that re-screens from the start never reaches the end of the directory.
    """

    def _fetch_factory(self, records):
        import json
        calls = []

        def fetch(url):
            handle = url.split('/')[-1].split('?')[0]
            calls.append(handle)
            if handle not in records:
                raise OSError('unknown')
            return json.dumps(records[handle])
        return fetch, calls

    def test_batch_is_bounded(self):
        records = {f'p{i}': record(handle=f'p{i}') for i in range(10)}
        fetch, calls = self._fetch_factory(records)
        cache = {}
        done = pd.screen_batch(list(records), fetch, cache, batch=3)
        self.assertEqual(done, 3)
        self.assertEqual(len(_programs(cache)), 3)

    def test_cached_handles_are_not_refetched(self):
        records = {f'p{i}': record(handle=f'p{i}') for i in range(6)}
        fetch, calls = self._fetch_factory(records)
        cache = {}
        pd.screen_batch(list(records), fetch, cache, batch=3)
        first = len(calls)
        pd.screen_batch(list(records), fetch, cache, batch=3)
        # The second batch must fetch only the three not already cached.
        self.assertEqual(len(calls) - first, 3)
        self.assertEqual(len(_programs(cache)), 6)

    def test_repeated_ticks_make_progress(self):
        records = {f'p{i}': record(handle=f'p{i}') for i in range(9)}
        fetch, _ = self._fetch_factory(records)
        cache = {}
        for _ in range(3):
            pd.screen_batch(list(records), fetch, cache, batch=3)
        self.assertEqual(len(_programs(cache)), 9)

    def test_fetch_failure_is_cached_not_retried_forever(self):
        fetch, calls = self._fetch_factory({})
        cache = {}
        pd.screen_batch(['bad'], fetch, cache, batch=5)
        self.assertIn('bad', cache)
        self.assertFalse(cache['bad']['eligible'])
        before = len(calls)
        pd.screen_batch(['bad'], fetch, cache, batch=5)
        self.assertEqual(len(calls), before, 'a cached failure must not be refetched')

    def test_shortlist_from_cache_ranks_correctly(self):
        cache = {
            'downgraded': {'eligible': True, 'resolved_report_count': 5000,
                           'source_repos': ['a/b'], 'code_only_downgrade': 'code-only'},
            'clean': {'eligible': True, 'resolved_report_count': 100,
                      'source_repos': ['c/d'], 'code_only_downgrade': None},
            'broke': {'eligible': False, 'reason': 'offers_bounties=false'},
        }
        rows = pd.shortlist_from_cache(cache)
        self.assertEqual([r['handle'] for r in rows], ['clean', 'downgraded'])

    def test_corrupt_cache_yields_empty_dict(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cache.json'
            path.write_text('{not json', encoding='utf-8')
            self.assertEqual(pd.load_cache(path), {})

    def test_missing_cache_yields_empty_dict(self):
        self.assertEqual(pd.load_cache('/nonexistent/cache.json'), {})

    def test_cache_roundtrips(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'cache.json'
            pd.save_cache(path, {'a': {'eligible': True}})
            self.assertEqual(pd.load_cache(path), {'a': {'eligible': True}})

class MaxPayoutTests(unittest.TestCase):

    def test_largest_dollar_figure_is_extracted(self):
        self.assertEqual(pd.max_payout(record(
            policy='Bounties range from USD $100 to $10,000.')), 10000)

    def test_commas_are_handled(self):
        self.assertEqual(pd.max_payout(record(policy='Up to $200,000 for RCE.')), 200000)

    def test_no_amount_is_zero(self):
        self.assertEqual(pd.max_payout(record(policy='We pay for valid bugs.')), 0)

    def test_ranking_prefers_higher_payout_between_comparable_programs(self):
        low = record(handle='low', policy='$500 max. github.com/a/b')
        high = record(handle='high', policy='$10,000 max. github.com/c/d')
        ranked = pd.ranked_candidates([low, high])
        self.assertEqual(ranked[0]['handle'], 'high')

    def test_downgrade_still_outranks_payout(self):
        # A big payout that marks source-only work down is a worse bet than a clean smaller one.
        downgraded = record(handle='big', policy='$200,000. Code-only assessed at a lower severity level. github.com/a/b')
        clean = record(handle='small', policy='$1,000. github.com/c/d')
        ranked = pd.ranked_candidates([downgraded, clean])
        self.assertEqual(ranked[0]['handle'], 'small')

class AlphabetRoundRobinTests(unittest.TestCase):
    """Screening must sample across the alphabet, not walk it.

    The directory is 304k handles and 25k start with "a", so a positional walk spends ~42
    hourly ticks inside "a" and never reaches programs like basecamp or 8x8.
    """

    def test_batch_spans_multiple_letters(self):
        import json
        handles = ['apple', 'apricot', 'banana', 'berry', 'cherry', 'date']

        def fetch(url):
            h = url.split('/')[-1].split('?')[0]
            return json.dumps(record(handle=h))

        cache = {}
        pd.screen_batch(handles, fetch, cache, batch=3)
        screened = {k for k in cache if not k.startswith('__')}
        letters = {h[0] for h in screened}
        self.assertEqual(len(letters), 3, f'expected 3 letters, got {letters}')

    def test_repeated_ticks_cover_everything(self):
        import json
        handles = [f'a{i}' for i in range(5)] + [f'b{i}' for i in range(5)] + [f'c{i}' for i in range(5)]

        def fetch(url):
            return json.dumps(record())

        cache = {}
        for _ in range(10):
            pd.screen_batch(handles, fetch, cache, batch=3)
        self.assertEqual(len(_programs(cache)), 15)

    def test_cursor_key_is_not_a_program(self):
        cache = {'__cursor__': {'offsets': {'a': 3}}, 'acme': {'eligible': True, 'resolved_report_count': 1}}
        rows = pd.shortlist_from_cache(cache)
        self.assertEqual([r['handle'] for r in rows], ['acme'])

    def test_nothing_left_returns_zero(self):
        import json
        handles = ['a', 'b']

        def fetch(url):
            return json.dumps(record())

        cache = {}
        pd.screen_batch(handles, fetch, cache, batch=10)
        self.assertEqual(pd.screen_batch(handles, fetch, cache, batch=10), 0)

class SuspendedBountyTests(unittest.TestCase):
    """A program can keep offers_bounties=true while announcing payment is on hold.

    Discourse does exactly that: "Discourse has suspended bounties while we process our backlog".
    The flag said true, the screen passed it, and it ranked as a $2,048 target that cannot pay.
    A broad "suspend" match is wrong too -- policies routinely say "do not suspend accounts".
    """

    def test_discourse_suspension_is_rejected(self):
        policy = ('## Bounty Suspension\nAs of February 9, 2026 ... Discourse has suspended '
                  'bounties while we process our backlog.')
        ok, reason = pd.screen_program(record(handle='discourse', policy=policy))
        self.assertFalse(ok)
        self.assertIn('disclaims cash', reason)

    def test_temporarily_paused_program_is_rejected(self):
        policy = 'You may have noticed that we temporarily paused our program and are only offering $50.'
        ok, _ = pd.screen_program(record(handle='floqast', policy=policy))
        self.assertFalse(ok)

    def test_account_suspension_is_not_a_bounty_suspension(self):
        for policy in (
            'Suspended/banned/deleted accounts taking actions they still have permissions for',
            'such Program terms may be modified, suspended, canceled or terminated by K Health',
            'the portal may be suspended. - All available functionality may be tested',
            'Do not lock, suspend, or try to gain extra privileges on the accounts',
        ):
            ok, reason = pd.screen_program(record(policy=policy))
            self.assertTrue(ok, f'{policy[:50]!r} should not disqualify the program: {reason}')

    def test_program_that_still_pays_is_eligible(self):
        ok, _ = pd.screen_program(record(policy='Bounties range from USD $100 to $10,000.'))
        self.assertTrue(ok)

