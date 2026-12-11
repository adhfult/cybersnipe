"""Tests for the Scout handoff contract.

The Scout writes prose, which nothing can verify. `handoff.json` is the one machine-readable
artifact the pipeline contract depends on, so these tests pin its rules: at most one program,
cash-paying and bounty-eligible only, a source-only scope beside it, and zero findings allowed
but never silently.
"""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / 'scripts' / 'scout_handoff.py'
sys.path.insert(0, str(ROOT / 'scripts'))

spec = importlib.util.spec_from_file_location('scout_handoff', SCRIPT)
scout_handoff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scout_handoff)

CASE = 'scout-2026-11-14T17'


def write_case(directory, handoff, scope=None):
    """Write a case directory; `handoff=None` omits the file entirely."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    if handoff is not None:
        (directory / 'handoff.json').write_text(json.dumps(handoff), encoding='utf-8')
    if scope is not None:
        (directory / 'scope.json').write_text(json.dumps(scope), encoding='utf-8')
    return directory


def good_handoff(**overrides):
    data = {
        'idempotency_key': f'scout:{CASE}',
        'selected': {
            'program': 'Vercel',
            'url': 'https://hackerone.com/vercel',
            'cash_paying': True,
            'bounty_eligible': True,
        },
        'candidates_considered': ['Vercel', 'Omarchy'],
    }
    data.update(overrides)
    return data


def good_scope(**overrides):
    data = {'allow_active_testing': False, 'in_scope': [], 'verified_at': '2026-11-14T00:00:00Z'}
    data.update(overrides)
    return data


class HandoffContractTests(unittest.TestCase):
    def test_a_valid_handoff_passes(self):
        with tempfile.TemporaryDirectory() as temp:
            write_case(temp, good_handoff(), good_scope())
            data = scout_handoff.verify_handoff(Path(temp), CASE)
            self.assertEqual(data['selected']['program'], 'Vercel')

    def test_zero_findings_is_success(self):
        # The contract is explicit: no qualifying program is success, not failure.
        with tempfile.TemporaryDirectory() as temp:
            handoff = {'idempotency_key': f'scout:{CASE}', 'selected': None,
                       'reason': 'no cash-paying program with a public policy this hour'}
            write_case(temp, handoff, good_scope())
            ok, message = scout_handoff.verify_or_explain(Path(temp), CASE)
            self.assertTrue(ok, message)
            self.assertIn('zero findings', message)

    def test_zero_findings_without_a_reason_is_refused(self):
        for reason in (None, '', '   '):
            with self.subTest(reason=reason):
                with tempfile.TemporaryDirectory() as temp:
                    handoff = {'idempotency_key': f'scout:{CASE}', 'selected': None}
                    if reason is not None:
                        handoff['reason'] = reason
                    write_case(temp, handoff, good_scope())
                    with self.assertRaises(scout_handoff.HandoffError):
                        scout_handoff.verify_handoff(Path(temp), CASE)

    def test_missing_handoff_is_a_failed_run(self):
        # This is the exact failure observed live: the Scout selected Vercel and wrote prose,
        # but left no handoff for the operator to act on.
        with tempfile.TemporaryDirectory() as temp:
            write_case(temp, None, good_scope())
            ok, message = scout_handoff.verify_or_explain(Path(temp), CASE)
            self.assertFalse(ok)
            self.assertIn('no handoff.json', message)

    def test_unreadable_json_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            Path(temp, 'handoff.json').write_text('{not json', encoding='utf-8')
            Path(temp, 'scope.json').write_text(json.dumps(good_scope()), encoding='utf-8')
            with self.assertRaises(scout_handoff.HandoffError):
                scout_handoff.verify_handoff(Path(temp), CASE)

    def test_wrong_idempotency_key_is_refused(self):
        for key in (None, '', 'scout:other-case', 'bounty-scout:2026-11-14T17'):
            with self.subTest(key=key):
                with tempfile.TemporaryDirectory() as temp:
                    write_case(temp, good_handoff(idempotency_key=key), good_scope())
                    with self.assertRaises(scout_handoff.HandoffError):
                        scout_handoff.verify_handoff(Path(temp), CASE)

    def test_non_cash_paying_program_is_refused(self):
        # The whole point of the Scout is cash-paying programs; a non-paying one is not a handoff.
        with tempfile.TemporaryDirectory() as temp:
            handoff = good_handoff()
            handoff['selected']['cash_paying'] = False
            write_case(temp, handoff, good_scope())
            with self.assertRaises(scout_handoff.HandoffError) as ctx:
                scout_handoff.verify_handoff(Path(temp), CASE)
            self.assertIn('cash-paying', str(ctx.exception))

    def test_bounty_ineligible_program_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            handoff = good_handoff()
            handoff['selected']['bounty_eligible'] = False
            write_case(temp, handoff, good_scope())
            with self.assertRaises(scout_handoff.HandoffError):
                scout_handoff.verify_handoff(Path(temp), CASE)

    def test_selected_requires_a_program_name_and_https_url(self):
        for field, bad in (('program', ''), ('program', None), ('url', 'http://x'),
                           ('url', 'hackerone.com/vercel'), ('url', None)):
            with self.subTest(field=field, bad=bad):
                with tempfile.TemporaryDirectory() as temp:
                    handoff = good_handoff()
                    handoff['selected'][field] = bad
                    write_case(temp, handoff, good_scope())
                    with self.assertRaises(scout_handoff.HandoffError):
                        scout_handoff.verify_handoff(Path(temp), CASE)

    def test_missing_scope_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            write_case(temp, good_handoff(), None)
            with self.assertRaises(scout_handoff.HandoffError) as ctx:
                scout_handoff.verify_handoff(Path(temp), CASE)
            self.assertIn('scope.json', str(ctx.exception))

    def test_scope_that_authorizes_active_testing_is_refused(self):
        # A Scout handoff is source-only. If it authorized active testing it would be granting
        # the researcher access the Scout was never allowed to grant.
        with tempfile.TemporaryDirectory() as temp:
            write_case(temp, good_handoff(), good_scope(allow_active_testing=True))
            with self.assertRaises(scout_handoff.HandoffError) as ctx:
                scout_handoff.verify_handoff(Path(temp), CASE)
            self.assertIn('active testing', str(ctx.exception))

    def test_scope_with_pinned_assets_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            write_case(temp, good_handoff(), good_scope(in_scope=['vercel.com']))
            with self.assertRaises(scout_handoff.HandoffError):
                scout_handoff.verify_handoff(Path(temp), CASE)

    def test_scope_without_a_timestamp_is_refused(self):
        for stamp in (None, '', '   ', 123):
            with self.subTest(stamp=stamp):
                with tempfile.TemporaryDirectory() as temp:
                    write_case(temp, good_handoff(), good_scope(verified_at=stamp))
                    with self.assertRaises(scout_handoff.HandoffError):
                        scout_handoff.verify_handoff(Path(temp), CASE)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as temp:
            write_case(temp, good_handoff(), good_scope())
            self.assertEqual(scout_handoff.main([temp, CASE]), 0)
        with tempfile.TemporaryDirectory() as temp:
            write_case(temp, None, good_scope())
            self.assertEqual(scout_handoff.main([temp, CASE]), 1)


if __name__ == '__main__':
    unittest.main()
