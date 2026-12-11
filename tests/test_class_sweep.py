"""Tests for the fail-open class sweep.

The sweep exists to find bug shapes cheaply, so the risks are a pattern that never fires, a pattern
that fires on everything, and a sweep that eats the disk it runs on. Each is pinned here.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import class_sweep as cs


def write(tmp, name, text):
    path = Path(tmp) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')
    return path


class PatternTests(unittest.TestCase):
    def hits(self, text, name='acl.py'):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(tmp, name, text)
            return cs.scan_file(path, name)

    def test_filter_only_applied_when_non_empty(self):
        hits = self.hits('def f(acl):\n    if len(acl) > 0:\n        filter = build(acl)  # acl\n')
        self.assertTrue(any(h['pattern'] == 'empty-guard-skips-filter' for h in hits))

    def test_empty_identity_list_returns_allow(self):
        hits = self.hits('def can_view(identities):\n    if not identities:\n        return True  # acl allow\n')
        self.assertTrue(hits)

    def test_default_allow_on_missing_decision(self):
        hits = self.hits('const canEdit = user.permission?.canEdit ?? true; // role check\n')
        self.assertTrue(any(h['pattern'] == 'default-allow' for h in hits))

    def test_swallowed_authorization_error(self):
        hits = self.hits('try:\n    check_acl(u)\nexcept Exception:\n    pass  # authz\n')
        self.assertTrue(any(h['pattern'] == 'caught-authz-error' for h in hits))

    def test_safe_code_does_not_fire(self):
        hits = self.hits('def f(acl):\n    if not acl:\n        return False\n    return any(acl)\n')
        self.assertEqual([h['pattern'] for h in hits], [])

    def test_context_raises_the_score(self):
        with_ctx = self.hits('// acl permission tenant\nconst ok = flags.allowed ?? true;\n')
        without = self.hits('// drawing code\nconst ok = flags.allowed ?? true;\n')
        self.assertGreater(with_ctx[0]['score'], without[0]['score'])


class FileWalkingTests(unittest.TestCase):
    def test_skips_vendor_test_and_binary_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, 'node_modules/x/acl.js', 'const ok = a ?? true;')
            write(tmp, 'tests/acl.js', 'const ok = a ?? true;')
            write(tmp, 'src/acl.js', 'const ok = a ?? true;')
            write(tmp, 'src/blob.bin', 'const ok = a ?? true;')
            names = [str(p.relative_to(tmp)) for p in cs.iter_files(Path(tmp))]
        self.assertEqual(names, ['src/acl.js'])

    def test_oversized_files_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(tmp, 'src/big.js', 'x' * (cs.MAX_FILE_BYTES + 10))
            self.assertEqual(list(cs.iter_files(Path(tmp))), [])
            self.assertTrue(path.exists())


class SelectionTests(unittest.TestCase):
    def test_smallest_repos_win_and_budget_applies(self):
        sizes = {'big/repo': 900.0, 'tiny/repo': 3.0, 'mid/repo': 20.0, 'gone/repo': -1.0}
        picked = cs.pick_repos(list(sizes), limit=2, max_mb=60, sizer=sizes.get)
        self.assertEqual(picked, [('tiny/repo', 3.0), ('mid/repo', 20.0)])

    def test_sweep_records_hits_and_deletes_clones(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'clone'

            def cloner(repo, dest):
                write(dest, 'src/acl.py', 'if not ids:\n    return True  # acl\n')
                return True

            out = Path(tmp) / 'hits.json'
            with mock.patch.object(cs, 'free_mb', return_value=5000.0):
                payload = cs.sweep(['a/b'], limit=1, sizer=lambda r: 5.0, cloner=cloner, out=out)
            self.assertEqual(payload['scanned'], 1)
            self.assertEqual(payload['results'][0]['hits'], 1)
            self.assertEqual(json.loads(out.read_text())['results'][0]['repo'], 'a/b')
            self.assertFalse((cs.CLONES / 'a__b').exists())

    def test_low_disk_skips_without_cloning(self):
        def cloner(repo, dest):
            raise AssertionError('must not clone on low disk')

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(cs, 'free_mb', return_value=cs.MIN_FREE_MB - 1):
                payload = cs.sweep(['a/b'], limit=1, sizer=lambda r: 5.0, cloner=cloner,
                                   out=Path(tmp) / 'h.json')
        self.assertEqual(payload['scanned'], 0)
        self.assertIn('low disk', payload['skipped'][0]['reason'])


if __name__ == '__main__':
    unittest.main()


class RelevanceTests(unittest.TestCase):
    def test_authz_names_beat_tiny_utilities(self):
        sizes = {'k8s/klog': 0.9, 'k8s/apimachinery': 1.0, 'acme/payments-auth': 30.0,
                 'beta/file-sync': 12.0}
        picked = cs.pick_repos(list(sizes), limit=2, max_mb=60, sizer=sizes.get)
        self.assertEqual([r for r, _ in picked], ['beta/file-sync', 'acme/payments-auth'])

    def test_boring_library_names_are_skipped(self):
        sizes = {'k8s/klog': 0.9, 'k8s/gengo': 1.0}
        self.assertEqual(cs.pick_repos(list(sizes), limit=2, sizer=sizes.get), [])


class KnownBugCalibrationTests(unittest.TestCase):
    """The sweep must fire on the one fail-open we have fully analysed, or its negatives are worthless."""

    def hits(self, text, name='acl.py'):
        with tempfile.TemporaryDirectory() as tmp:
            path = write(tmp, name, text)
            return cs.scan_file(path, name)

    def test_empty_acl_list_written_without_fallback(self):
        text = ('def _decorate(document, access_control):\n'
                '    document["_allow_access_control"] = list(\n'
                '        set(document.get("_allow_access_control", []) + access_control)\n'
                '    )\n')
        hits = self.hits(text)
        self.assertTrue(any(h['pattern'] == 'empty-acl-list-set' for h in hits), hits)

    def test_dls_template_passes_a_list_through(self):
        text = ('return {"query": {"template": {"params": {"access_control": filtered}, '
                '"source": DLS_QUERY}}}\n')
        hits = self.hits(text)
        self.assertTrue(any(h['pattern'] == 'dls-query-empty-passthrough' for h in hits), hits)


class InterleaveTests(unittest.TestCase):
    def test_one_program_cannot_fill_the_window(self):
        import importlib
        dp = importlib.import_module('discovery_pass')
        programs = [{'handle': 'k8s', 'repos': ['k8s/a', 'k8s/b', 'k8s/c']},
                    {'handle': 'acme', 'repos': ['acme/x']}]
        self.assertEqual(dp.interleave(programs), ['k8s/a', 'acme/x', 'k8s/b', 'k8s/c'])


class LibraryTests(unittest.TestCase):
    def test_earlier_hits_survive_a_new_window(self):
        prev = {'fetched_ts': __import__('time').time() - 60,
                'results': [{'repo': 'old/repo', 'top': [{'repo': 'old/repo', 'file': 'a.py',
                                                          'line': 1, 'score': 9}]}]}
        fresh = [{'repo': 'new/repo', 'top': [{'repo': 'new/repo', 'file': 'b.py', 'line': 2, 'score': 8}]}]
        merged = cs.merge_library(prev, fresh)
        self.assertEqual({h['repo'] for h in merged}, {'old/repo', 'new/repo'})
        self.assertEqual(merged[0]['score'], 9)     # best first

    def test_library_survives_two_clean_windows(self):
        now = __import__('time').time()
        win1 = {'fetched_ts': now - 120,
                'results': [{'repo': 'old/repo', 'top': [{'repo': 'old/repo', 'file': 'a.py',
                                                          'line': 1, 'score': 9}]}]}
        lib1 = cs.merge_library(win1, [{'repo': 'clean1/repo', 'top': []}], now=now - 60)
        win2 = {'fetched_ts': now - 60, 'results': [{'repo': 'clean1/repo', 'top': []}], 'library': lib1}
        lib2 = cs.merge_library(win2, [{'repo': 'clean2/repo', 'top': []}], now=now)
        self.assertEqual([h['repo'] for h in lib2], ['old/repo'])

    def test_repo_size_mb_does_not_cache_negative_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            cp = Path(tmp) / 'sizes.json'
            cp.write_text(json.dumps({'bad/repo': -1.0, 'good/repo': 4.5}))
            self.assertEqual(cs.repo_size_mb('good/repo', cache_path=cp), 4.5)

            def fail(_url):
                raise OSError('HTTP 403 rate limit')

            self.assertEqual(cs.repo_size_mb('bad/repo', cache_path=cp, fetcher=fail), -1.0)
            self.assertEqual(cs.repo_size_mb('bad/repo', cache_path=cp, fetcher=lambda _u: {'size': 2048}), 2.0)
            saved = json.loads(cp.read_text())
            self.assertEqual(saved['bad/repo'], 2.0)
            self.assertTrue(all(v >= 0 for v in saved.values()))


class OwnerWeightingTests(unittest.TestCase):
    def test_small_programs_get_the_slots(self):
        sizes = {f'kubernetes/r{i}': 2.0 + i for i in range(10)}
        sizes.update({'acme/payments-auth': 30.0, 'circle-bbp/arc-node': 25.0, 'plaid/link-service': 20.0})
        picked = cs.pick_repos(list(sizes), limit=3, max_mb=60, sizer=sizes.get)
        owners = [r.split('/')[0] for r, _ in picked]
        self.assertNotIn('kubernetes', owners)
        self.assertEqual(len(picked), 3)

    def test_one_repo_per_owner_by_default(self):
        sizes = {'k/c1': 1.0, 'k/c2': 1.0, 'k/c3': 1.0}
        picked = cs.pick_repos(list(sizes), limit=3, max_mb=60, sizer=sizes.get, max_per_owner=1)
        self.assertEqual(len(picked), 1)


class StructuralScanTests(unittest.TestCase):
    def test_structural_scan_is_preferred_when_available(self):
        import sg_scan
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, 'src/acl.py', 'if not ids:\n    return True\n')
            with mock.patch.object(sg_scan, 'available', return_value='/usr/bin/ast-grep'), \
                 mock.patch.object(sg_scan, 'scan_repo',
                                   return_value=[{'file': 'src/acl.py', 'line': 1, 'pattern': 'x',
                                                  'score': 9, 'snippet': '', 'why': '', 'repo': 'a/b'}]):
                hits = cs.scan_repo(Path(tmp), 'a/b')
        self.assertEqual([h['pattern'] for h in hits], ['x'])

    def test_regex_fallback_when_grep_is_missing(self):
        import sg_scan
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, 'src/acl.py', 'if not ids:\n    return True  # acl\n')
            with mock.patch.object(sg_scan, 'available', return_value=''):
                hits = cs.scan_repo(Path(tmp), 'a/b')
        self.assertTrue(any(h['pattern'] == 'empty-means-allow' for h in hits), hits)


class BinaryResolutionTests(unittest.TestCase):
    def test_util_linux_sg_is_never_accepted(self):
        import sg_scan
        with mock.patch.object(sg_scan.subprocess, 'run') as run:
            run.return_value = mock.Mock(returncode=0, stdout='util-linux 2.41.5\n', stderr='')
            with mock.patch('pathlib.Path.exists', return_value=True):
                self.assertEqual(sg_scan.available(), '')


class OversizedRepoTests(unittest.TestCase):
    def test_oversized_and_docs_repos_are_never_selected(self):
        sizes = {'smartcontractkit/chainlink': 1050.0, 'acme/auth-service': 12.0}
        picked = cs.pick_repos(list(sizes), limit=2, max_mb=400, sizer=sizes.get)
        self.assertEqual([r for r, _ in picked], ['acme/auth-service'])
