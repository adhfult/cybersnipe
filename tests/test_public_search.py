"""GitHub API search must be reachable; everything else about the pin restriction stays.

`_pinned_repo_prefixes` builds `/owner/repo/` and `/repos/owner/repo`, so an
`api.github.com/search/...` path could never match. Every code and issue search was therefore
denied by construction, which quietly made duplicate research impossible: runs recorded
"duplicate search INCOMPLETE" and treated the capability as missing.

Search reads public index data. It is not access to a pinned repository and it grants nothing
against a target asset, so it is exempt from the pin restriction -- GET only, with the existing
query-inertness checks still applied. These tests pin both halves: search opens, and the
restriction still bites everywhere it should.
"""
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import scope_proxy

NOW = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
PINNED = 'smartcontractkit/chainlink'


def scope(repo=PINNED):
    return {
        'status': 'inactive', 'allow_active_testing': False, 'program_name': 'chainlink',
        'program_url': 'https://hackerone.com/chainlink',
        'policy_url': 'https://hackerone.com/chainlink',
        'verified_at': '2026-01-01T11:00:00Z',
        'in_scope': [], 'out_of_scope': [],
        'rate_limits': {'requests_per_second': 0.2}, 'notes': 'synthetic',
        'source_assets': [{'url': f'https://github.com/{repo}', 'ref': 'v2.72.0'}],
    }


def proxy_for(s):
    return scope_proxy.ScopeProxy(
        s, now=NOW, directory_hosts=scope_proxy._directory_hosts(s, None),
        directory_paths=['/'])


def allowed(p, url, method='GET'):
    try:
        p.authorize_request(url, method)
        return True
    except scope_proxy.ProxyDenied:
        return False


class GitHubSearchTests(unittest.TestCase):
    def setUp(self):
        self.p = proxy_for(scope())

    def test_issue_search_is_allowed(self):
        self.assertTrue(allowed(
            self.p, 'https://api.github.com/search/issues?q=repo:smartcontractkit/chainlink+resume'))

    def test_code_search_is_allowed(self):
        self.assertTrue(allowed(
            self.p, 'https://api.github.com/search/code?q=resume+repo:smartcontractkit/chainlink'))

    def test_search_post_is_refused(self):
        self.assertFalse(allowed(self.p, 'https://api.github.com/search/issues', 'POST'))

    def test_search_on_another_host_is_still_refused(self):
        self.assertFalse(allowed(self.p, 'https://evil.test/search/issues?q=x'))

    def test_search_query_cannot_smuggle_a_destination(self):
        self.assertFalse(allowed(
            self.p, 'https://api.github.com/search/issues?q=http://evil.test/x'))

    def test_pinned_repo_api_still_allowed(self):
        self.assertTrue(allowed(
            self.p, 'https://api.github.com/repos/smartcontractkit/chainlink/contents/core/web/router.go'))

    def test_unrelated_repo_api_still_refused(self):
        self.assertFalse(allowed(
            self.p, 'https://api.github.com/repos/evil/other/contents/x'))

    def test_unrelated_raw_repo_still_refused(self):
        self.assertFalse(allowed(
            self.p, 'https://raw.githubusercontent.com/evil/other/v1/x.go'))

    def test_target_asset_still_refused(self):
        self.assertFalse(allowed(self.p, 'https://chain.link/api/secret'))
        self.assertFalse(allowed(self.p, 'https://smartcontractkit.github.io/x'))

    def test_no_pinned_assets_means_no_search_host(self):
        # With nothing pinned, api.github.com is not a directory host at all, so search is
        # refused at the host check. That is correct rather than a gap: duplicate search is only
        # meaningful against a repository the scope actually names, and a scope with no source
        # asset has no such repository.
        s = scope()
        s['source_assets'] = []
        p = proxy_for(s)
        self.assertFalse(allowed(p, 'https://api.github.com/search/issues?q=x'))


if __name__ == '__main__':
    unittest.main()
