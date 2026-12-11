"""Tests for fixability assessment.

The case that motivated this: a Next.js run found a real SSRF and could not fix it, because the
guard lived in a prebuilt vendor bundle. That outcome is predictable from the tree shape.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))

import fixability as fx  # noqa: E402


class GeneratedDetectionTests(unittest.TestCase):

    def test_compiled_directory_is_generated(self):
        self.assertTrue(fx.is_generated('packages/next/src/compiled/@vercel/og/index.node.js'))

    def test_dist_and_vendor_are_generated(self):
        for path in ('dist/app.js', 'vendor/lib.go', 'node_modules/x/index.js',
                     'third_party/zlib.c', 'externals/foo/bar.php', 'build/out.js'):
            self.assertTrue(fx.is_generated(path), path)

    def test_minified_and_maps_are_generated(self):
        for path in ('static/app.min.js', 'static/app.js.map', 'proto/x.pb.go', 'x_pb2.py'):
            self.assertTrue(fx.is_generated(path), path)

    def test_normal_source_is_not_generated(self):
        for path in ('src/auth/session.py', 'lib/router.ts', 'pkg/server/handler.go',
                     'app/models/user.rb'):
            self.assertFalse(fx.is_generated(path), path)


class FixabilityScoreTests(unittest.TestCase):

    def test_python_repo_is_fixable(self):
        result = fx.assess_fixability([
            'src/auth.py', 'src/session.py', 'src/views.py', 'tests/test_auth.py'])
        self.assertGreaterEqual(result['score'], 0.9)
        self.assertEqual(result['buildable'], ['python'])
        self.assertEqual(result['reasons'], [])

    def test_go_repo_is_fixable(self):
        result = fx.assess_fixability(['cmd/main.go', 'pkg/auth/auth.go', 'internal/x/y.go'])
        self.assertEqual(result['buildable'], ['go'])
        self.assertGreater(result['score'], 0.9)

    def test_vendor_bundle_repo_scores_low(self):
        # The Next.js shape: the interesting code is a compiled vendor bundle.
        result = fx.assess_fixability([
            'packages/next/src/compiled/@vercel/og/index.node.js',
            'packages/next/src/compiled/@vercel/og/index.edge.js',
            'packages/next/src/server/next-server.ts',
        ])
        self.assertEqual(result['generated_files'], 2)
        self.assertEqual(result['fixable_files'], 1)
        self.assertLess(result['score'], 0.6)

    def test_unbuildable_language_is_penalised(self):
        result = fx.assess_fixability(['src/Main.java', 'src/Auth.java'])
        self.assertEqual(result['unbuildable'], ['java'])
        self.assertIn('needs toolchains not installed', ' '.join(result['reasons']))
        self.assertLess(result['score'], 0.5)

    def test_no_source_scores_zero(self):
        result = fx.assess_fixability(['README.md', 'LICENSE'])
        self.assertEqual(result['score'], 0.0)
        self.assertIn('no source files', ' '.join(result['reasons']))

    def test_empty_tree_scores_zero(self):
        result = fx.assess_fixability([])
        self.assertEqual(result['score'], 0.0)

    def test_malformed_paths_are_ignored(self):
        result = fx.assess_fixability([None, '', 42, 'src/ok.py'])
        self.assertEqual(result['fixable_files'], 1)

    def test_mixed_language_reports_both(self):
        result = fx.assess_fixability(['a.py', 'b.go', 'c.java'])
        self.assertEqual(result['buildable'], ['go', 'python'])
        self.assertEqual(result['unbuildable'], ['java'])


class FixabilityNoteTests(unittest.TestCase):

    def test_clean_repo_note_is_positive(self):
        note = fx.fixability_note(fx.assess_fixability(['a.py', 'b.py']))
        self.assertIn('fixable:', note)

    def test_risky_repo_note_names_the_reason(self):
        note = fx.fixability_note(fx.assess_fixability(['dist/a.js'] * 5))
        self.assertIn('fix risk', note)


if __name__ == '__main__':
    unittest.main()
