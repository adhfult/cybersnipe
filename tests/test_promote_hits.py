"""Tests for turning a sweep hit into a research card.

Three ways this goes wrong: promoting noise (a boilerplate verifier), promoting into a program that
cannot pay, and re-promoting the same line every six hours. Each is pinned.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import promote_hits as ph


def hit(score=9, file='src/authz/acl.py', line=42, repo='acme/api', pattern='empty-means-allow'):
    return {'repo': repo, 'score': score, 'file': file, 'line': line, 'pattern': pattern,
            'why': 'empty falls through to allow', 'snippet': 'if not ids:  ||  return True'}


class QualifyTests(unittest.TestCase):
    def test_floor_blocks_weak_hits(self):
        ok, why = ph.qualify(hit(score=6), floor=8)
        self.assertFalse(ok)
        self.assertIn('below floor', why)

    def test_tooling_and_test_paths_never_promote(self):
        for path in ('hack/verify_boilerplate.py', 'scripts/regen.py', 'tests/test_acl.py',
                     '.github/workflows/x.py'):
            self.assertFalse(ph.qualify(hit(file=path), floor=8)[0], path)

    def test_real_runtime_path_passes(self):
        self.assertTrue(ph.qualify(hit(file='app/connectors/x/datasource.py'), floor=8)[0])


class ProgramLookupTests(unittest.TestCase):
    def test_repo_maps_to_its_program(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'sp.json'
            path.write_text(json.dumps({'programs': [
                {'handle': 'vercel', 'repos': ['nuxt/nuxt']},
                {'handle': 'acme', 'repos': ['acme/api']}]}))
            self.assertEqual(ph.repo_program('acme/api', path), 'acme')
            self.assertEqual(ph.repo_program('nobody/repo', path), '')


class RunTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(ph, 'next_executor', return_value=ph.EXECUTORS[0]))

    def _env(self, tmp, hits, promoted=None):
        hitsp = Path(tmp) / 'hits.json'
        hitsp.write_text(json.dumps({'results': [{'repo': 'acme/api', 'hits': len(hits), 'top': hits}]}))
        pro = Path(tmp) / 'promoted.json'
        if promoted:
            pro.write_text(json.dumps(promoted))
        return hitsp, pro

    def test_one_card_per_pass_and_dedupe_persisted(self):
        calls = []

        def runner(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, json.dumps({'id': 't_new'}), '')

        with tempfile.TemporaryDirectory() as tmp:
            hitsp, pro = self._env(tmp, [hit(score=9), hit(score=9, line=43)])
            with mock.patch.object(ph, 'repo_program', lambda repo, *a: 'acme'):
                made = ph.run(floor=8, cap=1, runner=runner, hits_path=hitsp, promoted_path=pro)
                self.assertEqual(len(made), 1)
                made2 = ph.run(floor=8, cap=1, runner=runner, hits_path=hitsp, promoted_path=pro)
            self.assertEqual(len(made2), 1)          # next pass promotes the other line, one per pass
            self.assertEqual([made[0]['hit']['line'], made2[0]['hit']['line']], [42, 43])
            keys = json.loads(pro.read_text())['keys']
            self.assertEqual(set(keys), {'acme/api:src/authz/acl.py:42', 'acme/api:src/authz/acl.py:43'})
            self.assertEqual({v['card'] for v in keys.values()}, {'t_new'})
            self.assertTrue(any('--skill' in c and 'sdlc-review' in c for c in calls))

    def test_same_line_is_never_promoted_twice(self):
        calls = []

        def runner(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, json.dumps({'id': 't_x'}), '')

        with tempfile.TemporaryDirectory() as tmp:
            key = 'acme/api:src/authz/acl.py:42'
            hitsp, pro = self._env(tmp, [hit()],
                                       promoted={'keys': {key: {'card': 't_old'}}})
            with mock.patch.object(ph, 'repo_program', lambda repo, *a: 'acme'):
                made = ph.run(floor=8, cap=1, runner=runner, hits_path=hitsp, promoted_path=pro)
            self.assertEqual(made, [])
            self.assertEqual(calls, [])

    def test_unpayable_repo_is_skipped(self):
        calls = []

        def runner(argv, **kwargs):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, '{}', '')

        with tempfile.TemporaryDirectory() as tmp:
            hitsp, pro = self._env(tmp, [hit()])
            with mock.patch.object(ph, 'repo_program', lambda repo, *a: ''):
                made = ph.run(floor=8, cap=1, runner=runner, hits_path=hitsp, promoted_path=pro)
            self.assertEqual(made, [])
            self.assertEqual(calls, [])


class ExecutorRotationTests(unittest.TestCase):
    def test_executors_default_to_deepseek_and_persist(self):
        with tempfile.TemporaryDirectory() as tmp:
            st = Path(tmp) / 'r.json'
            a = ph.next_executor(st)
            self.assertEqual(json.loads(st.read_text())['turn'], 1)
            b = ph.next_executor(st)
            self.assertEqual(json.loads(st.read_text())['turn'], 2)
        self.assertEqual(a, ('deepseek-v4.1-flash', 'opencode-go'))
        self.assertEqual(b, ('deepseek-v4.1-flash', 'opencode-go'))


if __name__ == '__main__':
    unittest.main()
