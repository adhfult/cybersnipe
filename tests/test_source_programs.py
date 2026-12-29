"""Tests for the paying-source discovery sweep.

The point of the sweep is the Elastic lesson: filter programs by whether an eligible SOURCE_CODE
asset exists, not by whether the program is public or offers bounties at all.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import source_programs as sp


def page(nodes, more=False, cursor='c1'):
    return {'teams': {'pageInfo': {'hasNextPage': more, 'endCursor': cursor},
                      'nodes': nodes}}


def node(handle, rows, offers=True, state='open'):
    return {'handle': handle, 'offers_bounties': offers, 'submission_state': state,
            'structured_scopes': {'edges': [{'node': r} for r in rows]}}


SRC = {'asset_type': 'SOURCE_CODE', 'eligible_for_bounty': True,
       'asset_identifier': 'https://github.com/gitlab-org/gitlab', 'max_severity': 'critical'}
HOST = {'asset_type': 'URL', 'eligible_for_bounty': True,
        'asset_identifier': 'https://gitlab.com', 'max_severity': 'critical'}
SRC_INELIGIBLE = {'asset_type': 'SOURCE_CODE', 'eligible_for_bounty': False,
                  'asset_identifier': 'https://github.com/x/y', 'max_severity': 'high'}


class RepoTests(unittest.TestCase):
    def test_github_and_gitlab_urls(self):
        self.assertEqual(sp.repo_from('https://github.com/gitlab-org/gitlab'), 'gitlab-org/gitlab')
        self.assertEqual(sp.repo_from('https://gitlab.com/a/b'), 'a/b')

    def test_wildcards_and_non_repos_are_dropped(self):
        self.assertEqual(sp.repo_from('https://github.com/Shopify/*'), '')
        self.assertEqual(sp.repo_from('Snaps Development Packages'), '')
        self.assertEqual(sp.repo_from('https://example.com/a/b'), '')


class SweepTests(unittest.TestCase):
    def test_keeps_only_programs_with_eligible_source_rows(self):
        pages = [page([node('gitlab', [HOST, SRC]), node('hostonly', [HOST]),
                       node('ineligible', [SRC_INELIGIBLE])])]
        out = sp.sweep(pages=5, gql=lambda q: pages.pop(0))
        self.assertEqual([p['handle'] for p in out], ['gitlab'])
        self.assertEqual(out[0]['repos'], ['gitlab-org/gitlab'])

    def test_no_bounty_or_closed_programs_are_skipped(self):
        pages = [page([node('nobounty', [SRC], offers=False), node('closed', [SRC], state='paused'),
                       node('good', [SRC])])]
        out = sp.sweep(pages=5, gql=lambda q: pages.pop(0))
        self.assertEqual([p['handle'] for p in out], ['good'])

    def test_pagination_follows_the_cursor(self):
        seen = []

        def gql(query):
            seen.append(query)
            if len(seen) == 1:
                return page([node('a', [SRC])], more=True, cursor='CUR')
            return page([node('b', [SRC])], more=False)

        out = sp.sweep(pages=5, gql=gql)
        self.assertEqual([p['handle'] for p in out], ['a', 'b'])
        self.assertIn('"CUR"', seen[1])

    def test_ranking_prefers_severity_then_repo_count(self):
        crit_many = {'handle': 'x', 'source_rows': [dict(SRC)], 'repos': ['a/b', 'a/c']}
        crit_one = {'handle': 'y', 'source_rows': [dict(SRC)], 'repos': ['a/d']}
        low = {'handle': 'z', 'source_rows': [dict(SRC, max_severity='low')], 'repos': ['a/e', 'a/f', 'a/g']}
        ranked = sorted([low, crit_one, crit_many], key=sp.score, reverse=True)
        self.assertEqual([p['handle'] for p in ranked], ['x', 'y', 'z'])

    def test_build_dedupes_repos(self):
        pages = [page([node('one', [SRC]), node('two', [SRC])])]
        data = sp.build(pages=3, gql=lambda q: pages.pop(0))
        self.assertEqual(data['repos'], ['gitlab-org/gitlab'])


class PageBudgetTests(unittest.TestCase):
    def test_pages_counts_requests_not_programs(self):
        calls = []

        def gql(query):
            calls.append(query)
            return page([node(f'h{len(calls)}-{i}', [SRC]) for i in range(2)], more=True, cursor=f'c{len(calls)}')

        self.assertEqual(len(sp.sweep(pages=3, page_size=100, gql=gql)), 6)
        self.assertEqual(len(calls), 3)   # three pages, not three programs


class ArchivedRowTests(unittest.TestCase):
    def test_archived_source_rows_do_not_count(self):
        archived = dict(SRC, archived_at='2023-07-04T22:46:34.148Z')
        self.assertEqual(sp.eligible_source([archived]), [])
        self.assertEqual(sp.eligible_source([dict(SRC, archived_at=None)]), [dict(SRC, archived_at=None)])


if __name__ == '__main__':
    unittest.main()
