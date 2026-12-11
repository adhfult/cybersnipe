"""Tests for the fix packet guard.

A finding is not a fix. These tests pin what a fix packet must contain: a real unified diff
against a pinned ref, a regression test that fails before and passes after, and a rationale.
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('fix_guard', ROOT / 'scripts' / 'fix_guard.py')
fix_guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fix_guard)

DIFF = """--- a/pkg/auth/check.go
+++ b/pkg/auth/check.go
@@ -10,7 +10,7 @@ func Authorize(u User) bool {
-    return true
+    return u.Role == "admin"
 }
"""


def write_fix(directory, fix=None, patch=DIFF, tests=True):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    if fix is not None:
        (directory / 'fix.json').write_text(json.dumps(fix), encoding='utf-8')
    if patch is not None:
        (directory / 'fix.patch').write_text(patch, encoding='utf-8')
    if tests:
        test_dir = directory / 'fix-test'
        test_dir.mkdir(exist_ok=True)
        (test_dir / 'auth_test.go').write_text('package auth\n', encoding='utf-8')
    return directory


def good_fix(**overrides):
    data = {
        'finding_id': 'F-001',
        'pinned_ref': 'v1.29.0',
        'files_changed': ['pkg/auth/check.go'],
        'rationale': 'The authorization check returned true unconditionally, so any caller '
                     'passed. Compare the role instead.',
        'test_command': 'go test ./pkg/auth/ -run TestAuthorize',
        'before': {'exit_code': 1, 'output': 'FAIL: TestAuthorize'},
        'after': {'exit_code': 0, 'output': 'PASS: TestAuthorize'},
    }
    data.update(overrides)
    return data


class FixGuardTests(unittest.TestCase):
    def test_a_valid_fix_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            write_fix(temp, good_fix())
            ok, message = fix_guard.verify_or_explain(Path(temp))
            self.assertTrue(ok, message)

    def test_missing_patch_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            write_fix(temp, good_fix(), patch=None)
            ok, message = fix_guard.verify_or_explain(Path(temp))
            self.assertFalse(ok)
            self.assertIn('fix.patch', message)

    def test_patch_that_is_not_a_diff_is_refused(self):
        for patch in ('', 'just some text', '--- a/x\n+++ b/x\n'):  # no hunk header
            with self.subTest(patch=patch[:20]):
                with tempfile.TemporaryDirectory() as temp:
                    write_fix(temp, good_fix(), patch=patch)
                    ok, _ = fix_guard.verify_or_explain(Path(temp))
                    self.assertFalse(ok)

    def test_a_moving_ref_is_refused(self):
        # A fix against master cannot be verified later.
        for ref in ('master', 'main', 'HEAD', 'latest', ''):
            with self.subTest(ref=ref):
                with tempfile.TemporaryDirectory() as temp:
                    write_fix(temp, good_fix(pinned_ref=ref))
                    ok, message = fix_guard.verify_or_explain(Path(temp))
                    self.assertFalse(ok)

    def test_files_changed_must_appear_in_the_patch(self):
        with tempfile.TemporaryDirectory() as temp:
            write_fix(temp, good_fix(files_changed=['pkg/other/file.go']))
            ok, message = fix_guard.verify_or_explain(Path(temp))
            self.assertFalse(ok)
            self.assertIn('does not touch', message)

    def test_absolute_or_escaping_paths_are_refused(self):
        for name in ('/etc/passwd', '../../etc/passwd'):
            with self.subTest(name=name):
                with tempfile.TemporaryDirectory() as temp:
                    write_fix(temp, good_fix(files_changed=[name]))
                    ok, _ = fix_guard.verify_or_explain(Path(temp))
                    self.assertFalse(ok)

    def test_before_must_fail(self):
        # If the regression test already passed before the patch, it does not test the bug.
        with tempfile.TemporaryDirectory() as temp:
            write_fix(temp, good_fix(before={'exit_code': 0, 'output': 'PASS'}))
            ok, message = fix_guard.verify_or_explain(Path(temp))
            self.assertFalse(ok)
            self.assertIn('before', message)

    def test_after_must_pass(self):
        with tempfile.TemporaryDirectory() as temp:
            write_fix(temp, good_fix(after={'exit_code': 1, 'output': 'FAIL'}))
            ok, _ = fix_guard.verify_or_explain(Path(temp))
            self.assertFalse(ok)

    def test_missing_regression_test_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            write_fix(temp, good_fix(), tests=False)
            ok, message = fix_guard.verify_or_explain(Path(temp))
            self.assertFalse(ok)
            self.assertIn('fix-test', message)

    def test_thin_rationale_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            write_fix(temp, good_fix(rationale='fixed it'))
            ok, _ = fix_guard.verify_or_explain(Path(temp))
            self.assertFalse(ok)

    def test_missing_keys_are_named(self):
        with tempfile.TemporaryDirectory() as temp:
            data = good_fix()
            del data['test_command']
            write_fix(temp, data)
            ok, message = fix_guard.verify_or_explain(Path(temp))
            self.assertFalse(ok)
            self.assertIn('test_command', message)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as temp:
            write_fix(temp, good_fix())
            self.assertEqual(fix_guard.main([temp]), 0)
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(fix_guard.main([temp]), 1)


if __name__ == '__main__':
    unittest.main()
