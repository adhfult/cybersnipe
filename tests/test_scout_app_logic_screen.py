"""Tests for the Scout's source-payability screen.

The cash screen answers "does this program pay". It cannot answer "does it pay for an
application-logic finding in this program's own source", and the Elastic case is what that gap
costs: a reviewed finding on a paying program, closed unpayable because the product rows left scope
and the only remaining source row is SLSA build integrity. The states are pinned here, including
the two ways a two-state screen would lie: calling an unnamed-source program payable, and calling
it impossible.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
import bounty_scout_tick as tick


def program(handle='acme', offers=True, rows=None):
    return {'handle': handle, 'offers_bounties': offers, 'rows': rows if rows is not None else []}


def row(identifier, asset_type='SOURCE_CODE', instruction=''):
    return {'asset_identifier': identifier, 'asset_type': asset_type,
            'eligible_for_bounty': True, 'instruction': instruction}


class ClassifyTests(unittest.TestCase):
    def test_supply_only_cannot_pay_for_logic(self):
        info = program('elastic', rows=[
            row('*.elastic.co', 'WILDCARD'),
            row('Software Supply Chain', 'OTHER',
                'SLSA build integrity: Github Workflows, dependency confusion'),
        ])
        state, why = tick.classify_source_payability(info)
        self.assertEqual(state, tick.SOURCE_SUPPLY_ONLY)
        self.assertIn('not application logic', why)

    def test_named_source_row_is_covered(self):
        info = program('acme', rows=[row('github.com/acme/api')])
        state, why = tick.classify_source_payability(info)
        self.assertEqual(state, tick.SOURCE_COVERED)
        self.assertIn('covers source', why)

    def test_wildcard_only_program_is_unproven_not_impossible(self):
        info = program('acme', rows=[row('*.acme.com', 'WILDCARD')])
        state, _ = tick.classify_source_payability(info)
        self.assertEqual(state, tick.SOURCE_NOT_NAMED)

    def test_no_bounties_or_no_eligible_rows_is_not_paying(self):
        self.assertEqual(tick.classify_source_payability(program(offers=False))[0],
                         tick.SOURCE_NOT_PAYING)
        self.assertEqual(tick.classify_source_payability(program(rows=[]))[0],
                         tick.SOURCE_NOT_PAYING)


class VerdictCacheTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.ws = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_verdict_is_recorded_and_reused(self):
        calls = []

        def lookup(handle):
            calls.append(handle)
            return tick.SOURCE_COVERED, 'covers source via github/acme/api'

        first = tick.app_logic_verdicts(['acme'], workspace=self.ws, lookup=lookup)
        self.assertEqual(first['acme']['state'], tick.SOURCE_COVERED)

        second = tick.app_logic_verdicts(['acme'], workspace=self.ws, lookup=lookup)
        self.assertEqual(second['acme']['state'], tick.SOURCE_COVERED)
        self.assertEqual(len(calls), 1, 'a cached verdict must not be re-queried inside the TTL')

        cache = json.loads((self.ws / 'state' / 'app-logic-eligibility.json').read_text())
        self.assertEqual(cache['acme']['state'], tick.SOURCE_COVERED)
        self.assertIn('checked_at', cache['acme'])

    def test_expired_verdict_is_requeried(self):
        calls = []

        def lookup(handle):
            calls.append(handle)
            return tick.SOURCE_NOT_NAMED, 'no source row'

        tick.app_logic_verdicts(['acme'], workspace=self.ws, lookup=lookup, ttl=0)
        tick.app_logic_verdicts(['acme'], workspace=self.ws, lookup=lookup, ttl=0)
        self.assertEqual(len(calls), 2)

    def test_failed_lookup_is_unverified_and_not_cached(self):
        def lookup(handle):
            raise RuntimeError('graphql unavailable')

        out = tick.app_logic_verdicts(['acme'], workspace=self.ws, lookup=lookup)
        self.assertEqual(out['acme']['state'], tick.SOURCE_UNVERIFIED)
        self.assertIn('screen error', out['acme']['reason'])
        self.assertFalse((self.ws / 'state' / 'app-logic-eligibility.json').exists(),
                         'a failure must not be written as a verdict')

    def test_unknown_state_is_coerced_to_unverified(self):
        outc = tick.app_logic_verdicts(['acme'], workspace=self.ws,
                                       lookup=lambda h: ('something-else', 'x'))
        self.assertEqual(outc['acme']['state'], tick.SOURCE_UNVERIFIED)


class AnnotateTests(unittest.TestCase):
    def test_states_map_to_three_valued_flag_and_order_is_kept(self):
        ranked = [{'handle': 'a'}, {'handle': 'b'}, {'handle': 'c'}, {'handle': 'd'}]
        verdicts = {'a': {'state': tick.SOURCE_COVERED, 'reason': 'ok'},
                    'b': {'state': tick.SOURCE_SUPPLY_ONLY, 'reason': 'slsa only'},
                    'c': {'state': tick.SOURCE_NOT_NAMED, 'reason': 'wildcards'}}
        out = tick.annotate_app_logic(ranked, verdicts)
        self.assertEqual([r['handle'] for r in out], ['a', 'b', 'c', 'd'])
        self.assertIs(out[0]['app_logic_source_eligible'], True)
        self.assertIs(out[1]['app_logic_source_eligible'], False)
        self.assertIsNone(out[2]['app_logic_source_eligible'], 'unproven is not a pass')
        self.assertIsNone(out[3]['app_logic_source_eligible'], 'unscreened is not a pass')
        self.assertEqual(out[3]['source_payability'], tick.SOURCE_UNVERIFIED)


class ContractTests(unittest.TestCase):
    def test_scout_body_names_the_supply_only_case(self):
        body = tick.BODY
        self.assertIn('source_payability', body)
        self.assertIn('"supply-only"', body)
        self.assertIn('never a pass', body)


if __name__ == '__main__':
    unittest.main()
