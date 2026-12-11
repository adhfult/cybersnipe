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
    def test_a_newer_card_supersedes_an_older_one(self):
        old = card('t_old', created=1000.0)
        new = {'id': 't_new', 'assignee': 'bounty-researcher',
               'workspace_path': old['workspace_path'], 'created_at': 2000.0}
        kind, reason = sr.classify(old, [new], now=3000.0)
        self.assertEqual(kind, 'superseded')
        self.assertIn('t_new', reason)

    def test_old_with_no_evidence_is_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-x'
            case.mkdir(parents=True)
            kind, reason = sr.classify(card('t_1', age_h=sr.MAX_AGE_H + 1, workspace=str(case)), [],
                                       now=time.time())
            self.assertEqual(kind, 'stale')
            self.assertIn('no verdict', reason)

    def test_old_with_a_verdict_is_not_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-x'
            case.mkdir(parents=True)
            (case / 'verdict.md').write_text('Zero submittable findings.\n')
            kind, _ = sr.classify(card('t_1', age_h=sr.MAX_AGE_H + 1, workspace=str(case)), [],
                                  now=time.time())
            self.assertEqual(kind, 'needs-owner')

    def test_a_scope_that_forbids_the_run_is_unrunnable(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-x'
            case.mkdir(parents=True)
            (case / 'researcher-scope.json').write_text(
                '{"allow_active_testing": false, "in_scope": []}')
            kind, reason = sr.classify(
                card('t_1', age_h=sr.UNRUNNABLE_AGE_H + 1, workspace=str(case)), [], now=time.time())
            self.assertEqual(kind, 'unrunnable')
            self.assertIn('forbids the run', reason)

    def test_a_scope_with_a_grant_is_not_unrunnable(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-x'
            case.mkdir(parents=True)
            (case / 'researcher-scope.json').write_text(
                '{"allow_active_testing": true, "in_scope": ["https://x"]}')
            kind, _ = sr.classify(
                card('t_1', age_h=sr.UNRUNNABLE_AGE_H + 1, workspace=str(case)), [], now=time.time())
            self.assertEqual(kind, 'needs-owner')

    def test_young_block_waits_for_an_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-x'
            case.mkdir(parents=True)
            kind, reason = sr.classify(card('t_1', age_h=2, workspace=str(case)), [], now=time.time())
            self.assertEqual(kind, 'needs-owner')
            self.assertIn('scope proxy refused', reason)


class TriageTests(unittest.TestCase):
    def test_apply_archives_only_superseded_and_stale(self):
        old = card('t_old', created=1000.0)
        new = {'id': 't_new', 'assignee': 'bounty-researcher',
               'workspace_path': old['workspace_path'], 'created_at': 2000.0}
        young = card('t_young', age_h=1, workspace='/w/cases/research-y')
        calls = []

        def runner(argv, **kwargs):
            calls.append(argv)
            payload = [old, young] if '--status' in argv and 'blocked' in argv else [new]
            import json as _j
            import subprocess as _s
            return _s.CompletedProcess(argv, 0, _j.dumps(payload), '')

        report = sr.triage(runner=runner, apply=True, now=3000.0)
        self.assertEqual([c[0] for c in report['superseded']], ['t_old'])
        self.assertIn(['hermes', 'kanban', '--board', sr.BOARD, 'archive', 't_old'], calls)
        self.assertNotIn('t_young', [c[0] for c in report['superseded']])

    def test_summary_names_the_counts(self):
        text = sr.summary({'superseded': [('t_a', 'x')], 'stale': [], 'needs-owner': [('t_b', 'scope proxy refused: x')]})
        self.assertIn('1 superseded', text)
        self.assertIn('1 need an owner decision', text)


if __name__ == '__main__':
    unittest.main()
