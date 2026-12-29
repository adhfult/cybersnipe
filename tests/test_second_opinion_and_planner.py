"""Tests for the second-opinion gate and the planner pass.

Both exist for the same reason: one model family reviewing its own work is how a wrong PASS gets
through. The second opinion is deliberately a different family and only runs on PASSed candidates;
the planner pass is the one expensive model in the loop, so it runs once per mined commit and caches.
"""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1]))
sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import planner_pass as pp
import second_opinion as so
import dispatch_with_scopes as dws


def completed(text, rc=0):
    return subprocess.CompletedProcess(args=['hermes'], returncode=rc, stdout=text, stderr='')


class SecondOpinionTests(unittest.TestCase):
    def _case(self, tmp, review='DECISION: PASS\n'):
        case = Path(tmp) / 'research-x-20260101T00'
        case.mkdir(parents=True)
        (case / 'review.md').write_text(review, encoding='utf-8')
        (case / 'finding').mkdir()
        (case / 'finding' / 'report.md').write_text('# report\nclaim\n', encoding='utf-8')
        return case

    def test_missing_opinion_is_not_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, reason = so.is_fresh(self._case(tmp))
            self.assertFalse(ok)
            self.assertIn('no second-opinion', reason)

    def test_write_then_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = self._case(tmp)
            with mock.patch.object(so, '_refresh'), \
                 mock.patch.object(so, '_ask', return_value='analysis\nSECOND OPINION: CONCUR\nbecause'):
                out = so.write_opinion(case)
            self.assertEqual(out.name, 'second-opinion.md')
            self.assertIn('CONCUR', out.read_text())
            self.assertTrue(so.is_fresh(case)[0])
            (case / 'review.md').write_text('DECISION: PASS\nchanged')
            out.touch()
            ok, reason = so.is_fresh(case)
            self.assertFalse(ok)
            self.assertIn('match', reason)

    def test_opinion_without_verdict_line_is_not_fresh(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = self._case(tmp)
            (case / 'second-opinion.md').write_text('just prose\n', encoding='utf-8')
            ok, reason = so.is_fresh(case)
            self.assertFalse(ok)
            self.assertIn('SECOND OPINION', reason)

    def test_missing_or_dissenting_response_returns_failure(self):
        self.assertEqual(so._ask("stub", "stub", "", runner=mock.Mock(
            return_value=completed("SECOND OPINION: CONCUR", 1))), "")
        for response in ("", "SECOND OPINION: DISSENT", "SECOND OPINION: CONCUR\nSECOND OPINION: CONCUR"):
            with self.subTest(response=response), tempfile.TemporaryDirectory() as tmp, \
                    mock.patch.object(so, "_refresh"), \
                    mock.patch.object(so, "_ask", side_effect=["SECOND OPINION: CONCUR", response]):
                self.assertEqual(so.main([str(self._case(tmp))]), 1)

    def test_refuses_when_the_review_did_not_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = self._case(tmp, review='DECISION: REJECT\n')
            self.assertEqual(so.main([str(case)]), 2)


class PlannerTests(unittest.TestCase):
    def test_plan_is_cached_per_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = []

            def runner(argv, **kwargs):
                calls.append(argv)
                return completed('### H1: x\n- IF: a\n')

            cand = {'repo': 'o/r', 'sha': 'deadbeef1234', 'date': '2026-11-20', 'message': 'fix: x'}
            first = pp.plan_for(cand, runner=runner, plans=Path(tmp))
            second = pp.plan_for(cand, runner=runner, plans=Path(tmp))
            self.assertIn('H1', first)
            self.assertEqual(first, second)
            asks = [c for c in calls if '-z' in c]
            self.assertEqual(len(asks), 1)           # one model call, then cached

    def test_planner_failure_is_not_fatal(self):
        def boom(argv, **kwargs):
            raise OSError('no hermes')

        with tempfile.TemporaryDirectory() as tmp:
            out = pp.plan_for({'repo': 'o/r', 'sha': 'abc'}, runner=boom, plans=Path(tmp))
            self.assertEqual(out, '')

    def test_block_wraps_the_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(pp, 'plan_for', return_value='### H1: y'):
                block = pp.block_for({'repo': 'o/r', 'sha': 'abc'}, plans=Path(tmp))
            self.assertIn('PLANNER HYPOTHESES', block)
            self.assertIn('H1', block)


class EligibilityGateTests(unittest.TestCase):
    def _rows(self, case):
        return [{'id': 't_r', 'assignee': 'bounty-researcher', 'workspace_path': str(case)}]

    def test_ineligible_asset_is_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'research-elastic-x'
            case.mkdir()
            (case / 'researcher-scope.json').write_text('{"source_assets": ["elastic/connectors"]}')
            import h1_scope
            with mock.patch.object(dws, 'rows_for', side_effect=lambda s: self._rows(case) if s == 'ready' else []), \
                 mock.patch.object(dws, '_resolve_program', return_value='elastic'), \
                 mock.patch.object(h1_scope, 'eligibility', return_value=(False, 'SLSA row only')), \
                 mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(dws.block_ineligible_assets_live(), ['t_r'])
            self.assertIn('block', run.call_args.args[0])
            self.assertIn('t_r', run.call_args.args[0])

    def test_network_failure_does_not_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'research-x'
            case.mkdir()
            (case / 'researcher-scope.json').write_text('{"source_assets": ["a/b"]}')
            import h1_scope
            with mock.patch.object(dws, 'rows_for', side_effect=lambda s: self._rows(case) if s == 'ready' else []), \
                 mock.patch.object(dws, '_resolve_program', return_value='x'), \
                 mock.patch.object(h1_scope, 'eligibility', side_effect=h1_scope.H1Error('offline')), \
                 mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(dws.block_ineligible_assets_live(), [])
            run.assert_not_called()


class SecondOpinionGateTests(unittest.TestCase):
    def test_submitter_without_an_opinion_is_gated(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-x-20260101T00'
            case.mkdir(parents=True)
            (case / 'review.md').write_text('DECISION: PASS\n', encoding='utf-8')
            cards = [{'id': 't_s', 'assignee': 'bounty-submitter', 'workspace_path': str(case)}]
            with mock.patch.object(dws, 'rows_for', side_effect=lambda s: cards if s == 'ready' else []), \
                 mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(dws.block_unseconded_submitters(), ['t_s'])
            self.assertIn('block', run.call_args.args[0])
            self.assertIn('t_s', run.call_args.args[0])

    def test_submitter_with_a_fresh_opinion_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-x-20260101T00'
            case.mkdir(parents=True)
            (case / 'review.md').write_text('DECISION: PASS\n', encoding='utf-8')
            with mock.patch.object(so, '_refresh'), mock.patch.object(so, '_ask', return_value='SECOND OPINION: CONCUR'):
                so.write_opinion(case)
            cards = [{'id': 't_s', 'assignee': 'bounty-submitter', 'workspace_path': str(case)}]
            with mock.patch.object(dws, 'rows_for', side_effect=lambda s: cards if s == 'ready' else []), \
                 mock.patch('subprocess.run', return_value=mock.Mock(returncode=0)) as run:
                self.assertEqual(dws.block_unseconded_submitters(), [])
            run.assert_not_called()


class RoleSkillsTests(unittest.TestCase):
    def test_merge_appends_missing_and_keeps_order(self):
        self.assertEqual(dws.merge_skills(['sdlc-review'], ('sdlc-review', 'triage-validation')),
                         ['sdlc-review', 'triage-validation'])
        self.assertEqual(dws.merge_skills('sdlc-review', ('triage-validation',)),
                         ['sdlc-review', 'triage-validation'])
        self.assertEqual(dws.merge_skills('["a", "b"]', ('b', 'c')), ['a', 'b', 'c'])
        self.assertEqual(dws.merge_skills(None, ('x',)), ['x'])

    def test_ensure_role_skills_fills_a_ready_reviewer_card(self):
        import sqlite3, json as _j
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / 'kanban.db'
            con = sqlite3.connect(db)
            con.execute('CREATE TABLE tasks (id TEXT, assignee TEXT, status TEXT, skills TEXT, '
                        'max_runtime_seconds INTEGER)')
            con.execute("INSERT INTO tasks VALUES ('t_r','bounty-reviewer','ready','[\"sdlc-review\"]',NULL)")
            con.execute("INSERT INTO tasks VALUES ('t_s','bounty-submitter','ready',NULL,1800)")
            con.execute("INSERT INTO tasks VALUES ('t_done','bounty-reviewer','done',NULL,NULL)")
            con.commit(); con.close()
            with mock.patch.object(dws, '_board_db', return_value=db):
                changed = dws.ensure_role_skills()
            self.assertIn('t_r', changed)
            self.assertIn('t_s', changed)
            self.assertNotIn('t_done', changed)
            con = sqlite3.connect(db)
            got = dict(con.execute('SELECT id, skills FROM tasks'))
            caps = dict(con.execute('SELECT id, max_runtime_seconds FROM tasks'))
            con.close()
            self.assertEqual(_j.loads(got['t_r']), ['sdlc-review', 'triage-validation'])
            self.assertEqual(_j.loads(got['t_s']), ['evidence-hygiene', 'report-writing'])
            self.assertEqual(caps['t_r'], dws.DEFAULT_ROLE_RUNTIME_S)   # uncapped card gets a bound
            self.assertEqual(caps['t_s'], 1800)                        # existing cap untouched


if __name__ == '__main__':
    unittest.main()
