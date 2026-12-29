"""Tests for the live-surface ranking objective.

The pipeline's history is the spec here: fifteen source-only runs produced 25 hypotheses and zero
confirmations. Ranking must therefore prefer a program a run can actually test over one it can
only read, and must never fabricate the signal when it is unknown.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import program_discovery  # noqa: E402


def record(handle, policy, **overrides):
    base = dict(
        handle=handle, submission_state='open', offers_bounties=True,
        resolved_report_count=100, policy=policy,
    )
    base.update(overrides)
    return base


LIVE_POLICY = (
    "In scope: https://app.example.test and https://api.example.test. "
    "Testing is permitted on these assets. Source: https://github.com/example/app"
)
SOURCE_ONLY_POLICY = (
    "We accept reports for our open-source projects. "
    "Source: https://github.com/example/app"
)


class LiveSurfaceTests(unittest.TestCase):
    def test_policy_naming_a_web_asset_is_live(self):
        self.assertTrue(program_discovery.has_live_surface(LIVE_POLICY))

    def test_policy_naming_only_a_repo_is_not_live(self):
        self.assertFalse(program_discovery.has_live_surface(SOURCE_ONLY_POLICY))

    def test_empty_policy_is_not_live(self):
        self.assertFalse(program_discovery.has_live_surface(''))
        self.assertFalse(program_discovery.has_live_surface(None))

    def test_scope_language_without_a_web_asset_is_not_live(self):
        # "in scope" alone, naming only a repo, must not count: there is nothing to send to.
        policy = "In scope: https://github.com/example/app"
        self.assertFalse(program_discovery.has_live_surface(policy))

    def test_web_asset_without_scope_language_is_not_live(self):
        # A marketing URL in a policy is not authorization to test it.
        policy = "Visit https://example.test for details. Source: https://github.com/example/app"
        self.assertFalse(program_discovery.has_live_surface(policy))

    def test_bootable_stack_is_unknown_not_guessed(self):
        # A repo name carries no language; guessing would fabricate a ranking signal.
        self.assertIsNone(program_discovery.bootable_stack(['example/app']))
        self.assertIsNone(program_discovery.bootable_stack([]))


class RankingOrderTests(unittest.TestCase):
    def test_live_surface_outranks_source_only(self):
        ranked = program_discovery.ranked_candidates([
            record('sourceonly', SOURCE_ONLY_POLICY),
            record('live', LIVE_POLICY),
        ])
        self.assertEqual([r['handle'] for r in ranked], ['live', 'sourceonly'])

    def test_ranking_is_stable_when_signal_is_absent(self):
        cache = {handle: {'eligible': True} for handle in ('b', 'a')}
        ranked = program_discovery.shortlist_from_cache(cache)
        self.assertEqual([row['handle'] for row in ranked], ['b', 'a'])
        self.assertEqual([row['has_live_surface'] for row in ranked], [None, None])

    def test_ineligible_programs_are_still_screened_out(self):
        ranked = program_discovery.ranked_candidates([
            record('live', LIVE_POLICY),
            record('closed', LIVE_POLICY, submission_state='closed'),
            record('nobounty', LIVE_POLICY, offers_bounties=False),
        ])
        self.assertEqual([r['handle'] for r in ranked], ['live'])

    def test_live_signal_is_recorded_at_screen_time(self):
        payload = ('{"submission_state":"open","offers_bounties":true,'
                   '"resolved_report_count":50,"policy":"' + LIVE_POLICY.replace('"', '\\"') + '"}')
        entry = program_discovery._screen_one('live', lambda url: payload)
        self.assertTrue(entry['eligible'])
        self.assertTrue(entry['has_live_surface'])
        self.assertIn('bootable_stack', entry)


if __name__ == '__main__':
    unittest.main()
