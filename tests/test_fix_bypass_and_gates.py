"""Tests for the fix-bypass miner and the two new dispatch gates.

The miner exists because the productive lane was "a fix landed here — what did it miss?": the four
cards that started from an advisory or a recent security fix produced both real findings, while 103
blank-surface or open-ended cards produced none. The gates exist because two finished reports turned
out to be unpayable after the work was done: one for an asset that is not an in-scope row, one for a
lane that cannot reach a paying bug.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1]))
sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import advisory_miner as am
import dispatch_with_scopes as dws


class MinerTests(unittest.TestCase):
    def test_security_word_detection(self):
        self.assertTrue(am.is_security_commit('fix(security): tighten ACL check'))
        self.assertTrue(am.is_security_commit('GHSA-1234: bypass of the cache fix'))
        self.assertFalse(am.is_security_commit('chore(deps): bump lodash'))

    def test_mine_repo_keeps_only_security_commits(self):
        payload = [
            {'sha': 'a' * 40, 'html_url': 'u1',
             'commit': {'message': 'fix: deny empty ACL', 'committer': {'date': '2026-11-18T00:00:00Z'}}},
            {'sha': 'b' * 40, 'html_url': 'u2',
             'commit': {'message': 'docs: typo', 'committer': {'date': '2026-11-18T00:00:00Z'}}},
        ]
        got = am.mine_repo('o/r', 14, fetcher=lambda url: payload)
        self.assertEqual([c['sha'] for c in got], ['a' * 12])
        self.assertEqual(got[0]['repo'], 'o/r')

    def test_a_broken_fetch_is_not_an_exception(self):
        def boom(url):
            raise OSError('no network')
        self.assertEqual(am.mine_repo('o/r', 14, fetcher=boom), [])

    def test_queue_keeps_unconsumed_tail_and_dedupes(self):
        with tempfile.TemporaryDirectory() as tmp:
            queue = Path(tmp) / 'q.json'
            queue.write_text(json.dumps({'candidates': [
                {'repo': 'o/r', 'sha': 'b' * 12, 'date': '2026-11-17T00:00:00Z', 'consumed': False}]}))
            fresh = [{'repo': 'o/r', 'sha': 'b' * 40, 'date': '2026-11-17T00:00:00Z'},
                     {'repo': 'o/r', 'sha': 'c' * 40, 'date': '2026-11-18T00:00:00Z'}]
            with mock.patch.object(am, 'mine_repo', return_value=[
                    {'repo': c['repo'], 'sha': c['sha'][:12], 'date': c['date'], 'consumed': False}
                    for c in fresh]):
                out = am.queue_candidates(['o/r'], queue_path=queue)
            self.assertEqual(len(out), 2)                    # deduped, not 3
            self.assertEqual(out[0]['sha'], 'c' * 12)        # newest first

    def test_continuation_block_names_the_commit(self):
        block = am.continuation_block({'repo': 'o/r', 'sha': 'abc123', 'url': 'u',
                                       'date': '2026-11-18T00:00:00Z', 'message': 'fix: x'})
        self.assertIn('abc123', block)
        self.assertIn('work the bypass', block.lower())


class ParkedFilterTests(unittest.TestCase):
    def test_parked_programs_are_dropped(self):
        cands = [{'repo': 'elastic/connectors', 'program_hint': 'elastic'},
                 {'repo': 'nitrojs/nitro', 'program_hint': 'nitro'}]
        kept = am.drop_parked(cands, {'elastic'})
        self.assertEqual([c['program_hint'] for c in kept], ['nitro'])

    def test_no_parked_list_keeps_everything(self):
        cands = [{'repo': 'a/b', 'program_hint': 'a'}]
        self.assertEqual(am.drop_parked(cands, set()), cands)


class GateTests(unittest.TestCase):
    def _mirror(self, tmp, handle, in_scope):
        path = Path(tmp) / 'mirror.json'
        path.write_text(json.dumps([{'handle': handle, 'targets': {'in_scope': in_scope}}]))
        return path

    def test_source_case_without_a_source_row_is_gated(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-acme-thing-20260101T00'
            case.mkdir(parents=True)
            (case / 'researcher-scope.json').write_text(json.dumps(
                {'source_assets': [{'url': 'https://github.com/acme/x', 'ref': 'v1'}]}))
            mirror = self._mirror(tmp, 'acme', [{'asset_type': 'WILDCARD',
                                                 'asset_identifier': '*.acme.com'}])
            cards = [{'id': 't_1', 'workspace_path': str(case), 'title': 'Research acme source'}]
            with mock.patch.object(dws, 'rows_for', side_effect=lambda s: cards if s == 'ready' else []), \
                 mock.patch.object(dws, 'H1_MIRROR', mirror), \
                 mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(dws.block_unlisted_assets(), ['t_1'])
            self.assertTrue(run.called)

    def test_live_case_is_covered_by_a_wildcard_row(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-acme-live-20260101T00'
            case.mkdir(parents=True)
            (case / 'researcher-scope.json').write_text(json.dumps({'in_scope': ['https://x.acme.com']}))
            mirror = self._mirror(tmp, 'acme', [{'asset_type': 'WILDCARD',
                                                 'asset_identifier': '*.acme.com'}])
            cards = [{'id': 't_2', 'workspace_path': str(case), 'title': 'Research acme hosts'}]
            with mock.patch.object(dws, 'rows_for', side_effect=lambda s: cards if s == 'ready' else []), \
                 mock.patch.object(dws, 'H1_MIRROR', mirror), \
                 mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(dws.block_unlisted_assets(), [])
            run.assert_not_called()

    def test_source_case_with_source_code_row_is_not_gated(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-acme-thing-20260101T00'
            case.mkdir(parents=True)
            (case / 'researcher-scope.json').write_text(json.dumps(
                {'source_assets': [{'url': 'https://github.com/acme/x', 'ref': 'HEAD'}]}))
            mirror = self._mirror(tmp, 'acme', [{'asset_type': 'SOURCE_CODE',
                                                 'asset_identifier': 'https://github.com/acme/x',
                                                 'eligible_for_bounty': True}])
            cards = [{'id': 't_sc', 'workspace_path': str(case), 'title': 'Research acme source'}]
            with mock.patch.object(dws, 'rows_for', side_effect=lambda s: cards if s == 'ready' else []), \
                 mock.patch.object(dws, 'H1_MIRROR', mirror), \
                 mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(dws.block_unlisted_assets(), [])
            run.assert_not_called()

    def test_retired_live_surface_lane_is_gated_without_a_grant(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-acme-live-20260101T00'
            case.mkdir(parents=True)
            (case / 'researcher-scope.json').write_text(json.dumps({'allow_active_testing': False}))
            cards = [{'id': 't_3', 'workspace_path': str(case),
                      'title': 'Research: unauthenticated GET/HEAD on www.acme.com'}]
            with mock.patch.object(dws, 'rows_for', side_effect=lambda s: cards if s == 'ready' else []), \
                 mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(dws.block_retired_live_surface(), ['t_3'])
            self.assertTrue(run.called)

    def test_expired_empty_or_readonly_active_grant_is_gated(self):
        with tempfile.TemporaryDirectory() as tmp:
            for idx, scope in enumerate([
                {'allow_active_testing': True, 'in_scope': [], 'eligible_http_assets': []},
                {'allow_active_testing': True, 'in_scope': ['www.acme.com'], 'grant_expires_at': '2020-01-01T00:00:00Z'},
                {'allow_active_testing': True, 'in_scope': ['www.acme.com'],
                 'grant_expires_at': '2099-01-01T00:00:00Z',
                 'eligible_http_assets': [{'origin': 'https://www.acme.com', 'methods': ['GET', 'HEAD']}]},
            ]):
                case = Path(tmp) / 'cases' / f'research-acme-live{idx}-20260101T00'
                case.mkdir(parents=True)
                (case / 'researcher-scope.json').write_text(json.dumps(scope))
                cards = [{'id': f't_g{idx}', 'workspace_path': str(case),
                          'title': 'Research: unauthenticated GET/HEAD on www.acme.com'}]
                with mock.patch.object(dws, 'rows_for', side_effect=lambda s: cards if s == 'ready' else []), \
                     mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                    self.assertEqual(dws.block_retired_live_surface(), [f't_g{idx}'])
                self.assertTrue(run.called)

    def test_granted_active_testing_is_not_gated(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-acme-live-20260101T00'
            case.mkdir(parents=True)
            (case / 'researcher-scope.json').write_text(json.dumps({
                'allow_active_testing': True,
                'authenticated_session': True,
                'grant_expires_at': '2099-01-01T00:00:00Z',
                'in_scope': ['www.acme.com'],
                'eligible_http_assets': [{'origin': 'https://www.acme.com', 'methods': ['GET', 'POST']}],
            }))
            cards = [{'id': 't_4', 'workspace_path': str(case),
                      'title': 'Research: live surface on www.acme.com'}]
            with mock.patch.object(dws, 'rows_for', side_effect=lambda s: cards if s == 'ready' else []), \
                 mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(dws.block_retired_live_surface(), [])
            run.assert_not_called()


class RotationTests(unittest.TestCase):
    def test_slice_advances_and_wraps(self):
        import tempfile, json as _j
        from pathlib import Path as _P
        show = ['r%d' % i for i in range(7)]
        with tempfile.TemporaryDirectory() as tmp:
            st = _P(tmp) / 'rot.json'
            first = am.rotate(show, max_repos=3, state_path=st)
            second = am.rotate(show, max_repos=3, state_path=st)
            third = am.rotate(show, max_repos=3, state_path=st)
            self.assertEqual(first, ['r0', 'r1', 'r2'])
            self.assertEqual(second, ['r3', 'r4', 'r5'])
            self.assertEqual(third[0], 'r6')          # wraps around
            self.assertEqual(_j.loads(st.read_text())['offset'], 2)

    def test_small_list_is_returned_whole(self):
        self.assertEqual(am.rotate(['a', 'b'], max_repos=12), ['a', 'b'])


if __name__ == '__main__':
    unittest.main()
