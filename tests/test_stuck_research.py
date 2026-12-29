"""Tests for the stuck-research triage.

Seven research cards sat blocked for up to two and a half days with nothing clearing them: not the
reaper (a capability block is never auto-freed, correctly), not the digest, not a human. The rules
here are the missing lifecycle — supersede, retire, or escalate.
"""
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import stuck_research as sr


def card(card_id='t_1', age_h=1, workspace='/w/cases/research-x', created=None):
    return {'id': card_id, 'assignee': 'bounty-researcher', 'workspace_path': workspace,
            'created_at': created if created is not None else time.time() - age_h * 3600,
            'last_failure_error': 'scope proxy refused'}


class ClassifyTests(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.case = Path(tmp) / 'cases' / 'research-x'
        self.case.mkdir(parents=True)

    def test_a_newer_card_supersedes_an_older_one(self):
        old = card('t_old', created=1000.0)
        new = {'id': 't_new', 'assignee': 'bounty-researcher',
               'workspace_path': old['workspace_path'], 'created_at': 2000.0}
        kind, reason = sr.classify(old, [new], now=3000.0)
        self.assertEqual(kind, 'superseded')
        self.assertIn('t_new', reason)

    def test_old_with_no_evidence_is_stale(self):
        kind, reason = sr.classify(card('t_1', age_h=sr.MAX_AGE_H + 1, workspace=str(self.case)), [],
                                   now=time.time())
        self.assertEqual(kind, 'stale')
        self.assertIn('no verdict', reason)

    def test_old_with_a_verdict_is_not_stale(self):
        (self.case / 'verdict.md').write_text('Zero submittable findings.\n')
        kind, _ = sr.classify(card('t_1', age_h=sr.MAX_AGE_H + 1, workspace=str(self.case)), [],
                              now=time.time())
        self.assertEqual(kind, 'needs-owner')

    def test_a_scope_that_forbids_the_run_is_unrunnable(self):
        (self.case / 'researcher-scope.json').write_text(
            '{"allow_active_testing": false, "in_scope": []}')
        kind, reason = sr.classify(
            card('t_1', age_h=sr.UNRUNNABLE_AGE_H + 1, workspace=str(self.case)), [], now=time.time())
        self.assertEqual(kind, 'unrunnable')
        self.assertIn('forbids the run', reason)

    def test_a_scope_with_a_grant_is_not_unrunnable(self):
        (self.case / 'researcher-scope.json').write_text(
            '{"allow_active_testing": true, "in_scope": ["https://x"]}')
        kind, _ = sr.classify(
            card('t_1', age_h=sr.UNRUNNABLE_AGE_H + 1, workspace=str(self.case)), [], now=time.time())
        self.assertEqual(kind, 'needs-owner')

    def test_young_block_waits_for_an_owner(self):
        kind, reason = sr.classify(card('t_1', age_h=2, workspace=str(self.case)), [], now=time.time())
        self.assertEqual(kind, 'needs-owner')
        self.assertIn('scope proxy refused', reason)


class TriageTests(unittest.TestCase):
    def test_apply_archives_only_superseded_and_stale(self):
        old = card('t_old', created=1000.0)
        new = {'id': 't_new', 'assignee': 'bounty-researcher',
               'workspace_path': old['workspace_path'], 'created_at': 2000.0}
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        now = (sr.MAX_AGE_H + 2) * 3600
        young = card('t_young', created=now - 3600, workspace=str(root / 'research-y'))
        stale = card('t_stale', created=3600, workspace=str(root / 'research-stale'))
        calls = []

        def runner(argv, **kwargs):
            calls.append(argv)
            payload = [old, young, stale] if '--status' in argv and 'blocked' in argv else [new]
            import json as _j
            import subprocess as _s
            return _s.CompletedProcess(argv, 0, _j.dumps(payload), '')

        with mock.patch.object(sr, '_block_reasons', return_value={}):
            report = sr.triage(runner=runner, apply=True, now=now)
        self.assertEqual([c[0] for c in report['superseded']], ['t_old'])
        self.assertEqual([c[0] for c in report['stale']], ['t_stale'])
        self.assertEqual([c[0] for c in report['needs-owner']], ['t_young'])
        self.assertCountEqual([c for c in calls if 'archive' in c],
                              [['hermes', 'kanban', '--board', sr.BOARD, 'archive', task]
                               for task in ('t_old', 't_stale')])

    def test_summary_names_the_counts(self):
        text = sr.summary({'superseded': [('t_a', 'x')], 'stale': [], 'needs-owner': [('t_b', 'scope proxy refused: x')]})
        self.assertIn('1 superseded', text)
        self.assertIn('1 need an owner decision', text)


if __name__ == '__main__':
    unittest.main()
