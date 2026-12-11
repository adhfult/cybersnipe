"""The hourly cycles must aim at programs that actually pay.

The objective is "where findings pay", not "biggest program", and not "has a source repo". Two
mistakes had to go:

* Source presence was deciding what got worked, but the owner takes source-only and live findings
  alike, so it must not rank above money at all.
* Payout history was compared as a bare boolean, so a program with one resolved report tied with a
  program that had two thousand. Worse, ranking purely by count puts AT&T (10,536), Twilio (3,110)
  and AmazonVRP (2,752) on top -- saturated programs where one slow autonomous run is very
  unlikely to find anything still unclaimed.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import program_discovery as pd


def row(count=100, live=True, downgrade=None, payout=0, **kw):
    base = {'handle': 'x', 'resolved_report_count': count, 'has_live_surface': live,
            'code_only_downgrade': downgrade, 'max_payout': payout}
    base.update(kw)
    return base


class PayoutRankTests(unittest.TestCase):
    def test_more_report_history_ranks_higher_within_a_band(self):
        self.assertGreater(pd.payout_rank(row(500)), pd.payout_rank(row(200)))

    def test_no_history_ranks_below_any_history(self):
        self.assertGreater(pd.payout_rank(row(1)), pd.payout_rank(row(0)))

    def test_thin_history_ranks_below_established(self):
        self.assertGreater(pd.payout_rank(row(150)), pd.payout_rank(row(5)))

    def test_saturation_is_demoted_below_unsaturated(self):
        # 5,000 resolved reports means picked over, not attractive.
        self.assertGreater(pd.payout_rank(row(800)), pd.payout_rank(row(5000)))

    def test_saturated_giant_does_not_beat_healthy_mid_size(self):
        self.assertGreater(pd.payout_rank(row(600)), pd.payout_rank(row(10536)))

    def test_live_surface_breaks_ties(self):
        self.assertGreater(pd.payout_rank(row(500, live=True)), pd.payout_rank(row(500, live=False)))

    def test_code_only_downgrade_breaks_ties(self):
        self.assertGreater(pd.payout_rank(row(500, downgrade=None)),
                           pd.payout_rank(row(500, downgrade='code-only reports')))

    def test_source_never_outweighs_paying(self):
        # Source is a last-resort tiebreak, never a reason to work a program that does not pay.
        pays = row(500, has_source=False, source_repos=[])
        no_history = row(0, has_source=True, source_repos=['a/b'])
        self.assertGreater(pd.payout_rank(pays), pd.payout_rank(no_history))

    def test_source_breaks_an_exact_tie(self):
        self.assertGreater(pd.payout_rank(row(500, has_source=True)),
                           pd.payout_rank(row(500, has_source=False)))

    def test_paying_any_history_beats_none_regardless_of_surface(self):
        self.assertGreater(pd.payout_rank(row(50, live=False)), pd.payout_rank(row(0, live=True)))

    def test_rank_is_a_tuple_of_comparable_elements(self):
        key = pd.payout_rank(row(500))
        self.assertIsInstance(key, tuple)
        self.assertEqual(len(key), 7)


class ShortlistOrderingTests(unittest.TestCase):
    def test_shortlist_puts_paying_unsaturated_program_first(self):
        cache = {
            '__cursor__': {'page': 1},
            'saturated': {'eligible': True, 'resolved_report_count': 9000,
                          'has_live_surface': True, 'code_only_downgrade': None,
                          'max_payout': 0, 'source_repos': ['a/b'], 'payout_confidence': 'flag'},
            'healthy': {'eligible': True, 'resolved_report_count': 600,
                        'has_live_surface': True, 'code_only_downgrade': None,
                        'max_payout': 0, 'source_repos': [], 'payout_confidence': 'flag'},
            'unpaid': {'eligible': True, 'resolved_report_count': 0,
                       'has_live_surface': True, 'code_only_downgrade': None,
                       'max_payout': 0, 'source_repos': ['a/b'], 'payout_confidence': 'flag'},
        }
        rows = pd.shortlist_from_cache(cache)
        self.assertEqual([r['handle'] for r in rows][:3], ['healthy', 'saturated', 'unpaid'])

    def test_bookkeeping_keys_are_skipped(self):
        rows = pd.shortlist_from_cache({'__cursor__': {'page': 2}})
        self.assertEqual(rows, [])


class RepeatGuardTests(unittest.TestCase):
    """A stable ranking re-selects the same program every hour.

    Vercel topped the payout ranking and absorbed twelve consecutive ticks, each studying a
    different repository for zero findings. Reordering is not enough: the Scout simply picked a
    demoted program and justified it with a fresh repo. So untouched programs sort first and
    over-cap programs are removed from the shortlist entirely, returning when the window rolls.
    """

    def cache(self):
        base = {'eligible': True, 'code_only_downgrade': None, 'max_payout': 0,
                'payout_confidence': 'flag', 'has_live_surface': True, 'source_repos': []}
        hot = dict(base, resolved_report_count=1200)   # below SATURATION_REPORTS on purpose
        warm = dict(base, resolved_report_count=900)
        cold = dict(base, resolved_report_count=40)
        return {'vercel': hot, 'snapchat': warm, 'basecamp': cold}

    def handles(self, recent):
        return [r['handle'] for r in pd.shortlist_from_cache(self.cache(), recent=recent)]

    def test_over_cap_program_is_removed(self):
        self.assertNotIn('vercel', self.handles({'vercel': pd.MAX_RESEARCH_PER_PROGRAM}))

    def test_under_cap_program_survives(self):
        self.assertIn('vercel', self.handles({'vercel': pd.MAX_RESEARCH_PER_PROGRAM - 1}))

    def test_untouched_programs_sort_first(self):
        # Prefer something new, but a lightly-used program is still available.
        self.assertEqual(self.handles({'snapchat': 1})[0], 'vercel')

    def test_a_set_of_handles_means_over_cap(self):
        self.assertNotIn('vercel', self.handles({'vercel'}))

    def test_matching_is_case_insensitive(self):
        self.assertNotIn('vercel', self.handles({'VERCEL': pd.MAX_RESEARCH_PER_PROGRAM}))

    def test_no_recent_means_pure_ranking(self):
        self.assertEqual(self.handles(set())[0], 'vercel')

    def test_cap_is_enforced_above_one(self):
        # The cap must actually be a cap: MAX-1 runs kept a program last time and it was re-picked.
        self.assertGreater(pd.MAX_RESEARCH_PER_PROGRAM, 1)

    def test_exhausted_cap_falls_back_rather_than_idling(self):
        # A tick that selects nothing is worse than revisiting the best program.
        self.assertTrue(self.handles({'vercel': 9, 'snapchat': 9, 'basecamp': 9}))



if __name__ == '__main__':
    unittest.main()
