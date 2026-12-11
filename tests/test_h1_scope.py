"""Tests for the anonymous HackerOne client (scope, eligibility, duplicate search).

The two failure modes this guards: a duplicate query that silently drops the program filter (which
turned "no such report" into two unrelated hits) and an eligibility answer that treats a wildcard or
the SLSA supply-chain row as covering application logic.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import h1_scope as h1

ROWS_SLSA = [
    {'asset_type': 'WILDCARD', 'asset_identifier': '*.elastic.co', 'eligible_for_bounty': True},
    {'asset_type': 'OTHER', 'asset_identifier': 'Software Supply Chain',
     'eligible_for_bounty': True, 'instruction': 'SLSA: build workflows, dependency confusion'},
    {'asset_type': 'OTHER', 'asset_identifier': 'Other', 'eligible_for_bounty': False},
]


def team_reply(rows, offers=True):
    return {'team': {'handle': 'x', 'state': 'public_mode', 'offers_bounties': offers,
                     'structured_scopes': {'edges': [{'node': r} for r in rows]}}}


class EligibilityTests(unittest.TestCase):
    def _with(self, rows, offers=True):
        return mock.patch.object(h1, 'gql', return_value=team_reply(rows, offers))

    def test_wildcard_does_not_cover_source(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(h1, 'CACHE', Path(tmp)), \
             mock.patch.object(h1, '_cache_path', lambda h: Path(tmp) / 'c.json'), \
             self._with(ROWS_SLSA):
            ok, why = h1.eligibility('x', hint='connectors', app_logic=True)
            self.assertFalse(ok)
            self.assertIn('SLSA', why)

    def test_a_named_row_is_eligible(self):
        rows = ROWS_SLSA + [{'asset_type': 'SOURCE_CODE', 'asset_identifier': 'x/connectors',
                             'eligible_for_bounty': True}]
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(h1, 'CACHE', Path(tmp)), \
             mock.patch.object(h1, '_cache_path', lambda h: Path(tmp) / 'c.json'), \
             self._with(rows):
            ok, why = h1.eligibility('x', hint='connectors')
            self.assertTrue(ok)
            self.assertIn('x/connectors', why)

    def test_no_eligible_rows(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(h1, 'CACHE', Path(tmp)), \
             mock.patch.object(h1, '_cache_path', lambda h: Path(tmp) / 'c.json'), \
             self._with([{'asset_type': 'OTHER', 'asset_identifier': 'Other', 'eligible_for_bounty': False}]):
            ok, why = h1.eligibility('x', hint='anything')
            self.assertFalse(ok)
            self.assertIn('no bounty-eligible', why)

    def test_no_bounties_offered(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(h1, 'CACHE', Path(tmp)), \
             mock.patch.object(h1, '_cache_path', lambda h: Path(tmp) / 'c.json'), \
             self._with(ROWS_SLSA, offers=False):
            ok, why = h1.eligibility('x')
            self.assertFalse(ok)
            self.assertIn('does not offer bounties', why)

    def test_cache_avoids_a_second_call(self):
        with tempfile.TemporaryDirectory() as tmp, \
             mock.patch.object(h1, 'CACHE', Path(tmp)), \
             mock.patch.object(h1, '_cache_path', lambda h: Path(tmp) / 'x.json'):
            with self._with(ROWS_SLSA) as g:
                h1.program('x')
                h1.program('x')
                self.assertEqual(g.call_count, 1)


class DuplicateTests(unittest.TestCase):
    def _capture(self, rows=3):
        seen = {}

        def fake(query, timeout=25):
            seen['q'] = query
            return {'search': {'total_count': rows, 'nodes': []}}
        return seen, mock.patch.object(h1, 'gql', side_effect=fake)

    def test_terms_are_anded_with_the_program(self):
        seen, patcher = self._capture()
        with patcher:
            h1.duplicates('elastic', 'connectors AND access control')
        self.assertIn('team_handle:elastic AND connectors AND access control', seen['q'])

    def test_spaces_without_and_are_still_anded(self):
        seen, patcher = self._capture()
        with patcher:
            h1.duplicates('elastic', 'sharepoint dls')
        self.assertIn('team_handle:elastic AND sharepoint AND dls', seen['q'])

    def test_union_needs_an_inline_fragment(self):
        seen, patcher = self._capture()
        with patcher:
            h1.duplicates('elastic', 'x')
        self.assertIn('... on HacktivityDocument', seen['q'])


if __name__ == '__main__':
    unittest.main()
