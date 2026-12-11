"""Offline, isolated-board tests for handoff_guard. No live cards, no target contact."""
import contextlib
import copy
import datetime
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).parents[1]
sys.path.insert(0, str(HERE / 'scripts'))
# The real kanban layer lives in the Hermes installation. Importing it directly
# (rather than through hermes_bootstrap) keeps the suite runnable when the
# installation is read-only: bootstrap takes dependency leases and writes there.
HERMES_AGENT_DIR = os.environ.get('HERMES_AGENT_DIR', str(Path.home() / '.hermes' / 'hermes-agent'))
if HERMES_AGENT_DIR not in sys.path:
    sys.path.insert(0, HERMES_AGENT_DIR)
import handoff_guard as guard  # noqa: E402

NOW = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)
ROOT = guard.SHARED_WORKSPACE
CASE = 'synthetic-case-1'
ASSIGNEES = dict(scout='bounty-scout', researcher='bounty', reviewer='bounty-reviewer')
KANBAN_ENV = ('HERMES_KANBAN_DB', 'HERMES_KANBAN_BOARD', 'HERMES_KANBAN_TASK', 'HERMES_KANBAN_HOME',
              'HERMES_DELEGATED_CHILD_CONTEXT')


def _kanban():
    """Load the managed Hermes kanban layer. A missing layer is a failure, never a skip.

    hermes_bootstrap is deliberately not imported: it takes dependency leases and can
    write under the (possibly read-only) installation, and nothing here needs it.
    """
    try:
        return guard.load_kanban()
    except Exception as exc:  # pragma: no cover - environment dependent
        raise AssertionError(f'Hermes kanban layer unavailable: {exc!r}') from exc


class BoardCase(unittest.TestCase):
    """Each test gets a throwaway HERMES_KANBAN_HOME holding a real `bug-bounty` board.

    The guard connection comes from guard.open_board, the same call main() makes.
    No HERMES_KANBAN_DB pin and no HERMES_KANBAN_BOARD default is set, so the only
    thing that can select the board is the guard's own binding.
    """

    def setUp(self):
        self.kb, self.connect = _kanban()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        saved = {k: os.environ.get(k) for k in KANBAN_ENV}
        self.addCleanup(self._restore_env, saved)
        for key in KANBAN_ENV:
            os.environ.pop(key, None)
        self.home = Path(self.tmp.name) / 'kanban-home'
        os.environ['HERMES_KANBAN_HOME'] = str(self.home)
        self.kb.create_board(guard.DEDICATED_BOARD)
        self.db = self.home / 'kanban' / 'boards' / guard.DEDICATED_BOARD / 'kanban.db'
        self.default_db = self.home / 'kanban.db'
        self.conn = guard.open_board(guard.DEDICATED_BOARD)
        self.addCleanup(self.conn.close)

    def _restore_env(self, saved):
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def workspace(self, case_id=CASE):
        return str(ROOT / 'cases' / case_id)

    def card(self, role, case_id=CASE, status='running', workspace=None, key=None, conn=None,
             assignee=None):
        """Create a role card on a real board, then set its status directly."""
        conn = conn or self.conn
        card_id = self.kb.create_task(
            conn, title=f'{role} {case_id}',
            assignee=assignee or ASSIGNEES[role],
            workspace_kind='dir', workspace_path=workspace or self.workspace(case_id),
            idempotency_key=key or guard.idempotency_key(role, case_id),
            initial_status='running',
        )
        if status != 'running':
            with self.kb.write_txn(conn):
                conn.execute('UPDATE tasks SET status = ? WHERE id = ?', (status, card_id))
        return card_id

    def chain(self, case_id=CASE, statuses=('blocked', 'blocked', 'done'), conn=None, **kwargs):
        conn = conn or self.conn
        scout = self.card('scout', case_id, statuses[0], conn=conn, **kwargs)
        researcher = self.card('researcher', case_id, statuses[1], conn=conn, **kwargs)
        reviewer = self.card('reviewer', case_id, statuses[2], conn=conn, **kwargs)
        self.kb.link_tasks(conn, scout, researcher)
        self.kb.link_tasks(conn, researcher, reviewer)
        return scout, researcher, reviewer

    def status(self, card_id):
        return self.kb.get_task(self.conn, card_id).status

    def set_column(self, card_id, column, value):
        with self.kb.write_txn(self.conn):
            self.conn.execute(f'UPDATE tasks SET {column} = ? WHERE id = ?', (value, card_id))

    def reset_board(self):
        with self.kb.write_txn(self.conn):
            self.conn.execute('DELETE FROM task_links')
            self.conn.execute('DELETE FROM tasks')

    def denied(self, case_id=CASE, author='bounty', conn=None):
        with self.assertRaises(guard.HandoffDenied) as ctx:
            guard.check_handoff(conn or self.conn, case_id, author, now=NOW)
        return str(ctx.exception)

    def seed_default_board(self, case_id=CASE):
        """A complete, valid chain on the *default* board of the same isolated home."""
        default = self.connect(self.default_db)
        self.addCleanup(default.close)
        self.chain(case_id, conn=default)
        return default


class BoardAndWorkspaceTests(unittest.TestCase):
    def test_real_shared_workspace_is_accepted(self):
        requested = Path.home() / 'bounty-workspace'
        self.assertEqual(guard.check_workspace('dir', str(requested)), requested)

    def test_only_dedicated_board_is_accepted(self):
        self.assertEqual(guard.check_board('bug-bounty'), 'bug-bounty')
        for board in ('default', 'bug-bounty-2', '', None, 'Bug-Bounty', '../bug-bounty'):
            with self.subTest(board=board), self.assertRaises(guard.HandoffDenied):
                guard.check_board(board)

    def test_workspace_must_be_absolute_dir_under_root(self):
        self.assertEqual(guard.check_workspace('dir', str(ROOT / 'cases' / 'x')), ROOT / 'cases' / 'x')
        cases = [
            ('scratch', str(ROOT / 'cases' / 'x')),          # ephemeral, deleted on completion
            ('dir', 'cases/x'),                                  # relative
            ('dir', ''),                                         # empty
            ('dir', None),
            ('dir', f'{ROOT}/../escape'),             # dot segment
            ('dir', '/tmp/elsewhere'),                           # outside the shared root
            ('dir', f'{ROOT}-evil'),                  # prefix sibling
            ('worktree', str(ROOT / 'cases' / 'x')),
        ]
        for kind, path in cases:
            with self.subTest(kind=kind, path=path), self.assertRaises(guard.HandoffDenied):
                guard.check_workspace(kind, path)

    def test_role_assignees_are_the_pipeline_profiles(self):
        self.assertEqual(dict(guard.ASSIGNEES), ASSIGNEES)

    def test_loading_kanban_never_runs_hermes_bootstrap(self):
        # hermes_bootstrap takes dependency leases under the installation; a
        # read-only install must still be able to run this suite.
        _kanban()
        self.assertNotIn('hermes_bootstrap', sys.modules)


class IdempotencyTests(unittest.TestCase):
    def test_key_is_stable_and_role_scoped(self):
        self.assertEqual(guard.idempotency_key('scout', CASE), f'scout:{CASE}')
        self.assertEqual(guard.idempotency_key('scout', CASE), guard.idempotency_key('scout', CASE))
        self.assertNotEqual(guard.idempotency_key('scout', CASE), guard.idempotency_key('reviewer', CASE))
        self.assertNotEqual(guard.idempotency_key('scout', CASE), guard.idempotency_key('scout', CASE + '2'))

    def test_unsafe_case_ids_and_roles_deny(self):
        for case_id in ('', ' ', '../x', 'a/b', 'x' * 129, None, 'has space'):
            with self.subTest(case_id=case_id), self.assertRaises(guard.HandoffDenied):
                guard.idempotency_key('scout', case_id)
        with self.assertRaises(guard.HandoffDenied):
            guard.idempotency_key('submitter', CASE)

    def test_stored_key_must_match_derived_key(self):
        self.assertEqual(guard.check_key('scout', CASE, f'scout:{CASE}'), f'scout:{CASE}')
        for key in (f'researcher:{CASE}', f'scout:{CASE}-other', '', None):
            with self.subTest(key=key), self.assertRaises(guard.HandoffDenied):
                guard.check_key('scout', CASE, key)

    def test_parse_key_rejects_unknown_roles(self):
        self.assertEqual(guard.parse_key(f'reviewer:{CASE}'), ('reviewer', CASE))
        for key in ('submitter:x', 'scout', 'scout:', ':x', None):
            with self.subTest(key=key), self.assertRaises(guard.HandoffDenied):
                guard.parse_key(key)


class SyntheticInactivityTests(unittest.TestCase):
    def test_synthetic_detection(self):
        self.assertTrue(guard.is_synthetic('synthetic-case-1'))
        self.assertFalse(guard.is_synthetic('real-case-1'))
        self.assertFalse(guard.is_synthetic(None))

    def test_synthetic_case_with_dispatchable_card_denies(self):
        self.assertTrue(guard.check_inactive_synthetic('synthetic-x', ['blocked', 'done']))
        for statuses in (['ready'], ['running'], ['done', 'ready'], []):
            with self.subTest(statuses=statuses), self.assertRaises(guard.HandoffDenied):
                guard.check_inactive_synthetic('synthetic-x', statuses)

    def test_non_synthetic_case_is_not_governed_here(self):
        self.assertFalse(guard.check_inactive_synthetic('real-x', ['ready']))


class CashEligibilityTests(unittest.TestCase):
    def scope(self, **overrides):
        scope = dict(status='active', allow_active_testing=True, program_name='Synthetic',
                     program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
                     verified_at='2026-01-01T00:00:00Z', in_scope=['*.example.test'],
                     out_of_scope=[], rate_limits={}, notes='synthetic', source_assets=[],
                     cash_paying=True, policy_evidence='synthetic policy', cash_bounty_verified=True,
                     eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                                excluded_paths=[], bounty_eligible=True)])
        scope.update(overrides)
        return scope

    def source_scope(self, **overrides):
        """Source-only: HTTP testing inactive, verified bounty-eligible pinned source assets."""
        source = dict(url='https://github.com/example/project', ref='abc123', bounty_eligible=True)
        values = dict(allow_active_testing=False, in_scope=[], eligible_http_assets=[], source_assets=[source])
        values.update(overrides)
        return self.scope(**values)

    def test_authorized_cash_source_only_scope_passes(self):
        self.assertTrue(guard.check_cash(self.source_scope(), now=NOW))

    def test_source_only_scope_may_omit_the_http_asset_list(self):
        # Nothing is HTTP-testable, so an absent list is the same as an empty one.
        scope = self.source_scope()
        scope.pop('eligible_http_assets')
        self.assertTrue(guard.check_cash(scope, now=NOW))

    def test_source_only_scope_with_several_verified_sources_passes(self):
        sources = [dict(url='https://github.com/example/project', ref='abc123', bounty_eligible=True),
                   dict(url='https://github.com/example/other', ref='def456', bounty_eligible=True)]
        self.assertTrue(guard.check_cash(self.source_scope(source_assets=sources), now=NOW))

    def test_source_only_scope_denies_unverified_or_unpinned_sources(self):
        good = dict(url='https://github.com/example/project', ref='abc123', bounty_eligible=True)
        bad_sources = [
            [],
            [dict(good, bounty_eligible=False)],
            [dict(good, bounty_eligible=None)],
            [dict(good, bounty_eligible='yes')],
            [{k: v for k, v in good.items() if k != 'bounty_eligible'}],
            [dict(good, ref='')],
            [dict(good, ref='  ')],
            [good, dict(good, url='https://github.com/example/other', bounty_eligible=False)],
        ]
        for sources in bad_sources:
            with self.subTest(sources=sources), self.assertRaises(guard.HandoffDenied):
                guard.check_cash(self.source_scope(source_assets=sources))

    def test_source_only_scope_must_not_authorize_http(self):
        asset = dict(origin='https://www.example.test', paths=['/'], excluded_paths=[], bounty_eligible=True)
        for overrides in (dict(in_scope=['*.example.test']), dict(eligible_http_assets=[asset])):
            with self.subTest(overrides=overrides), self.assertRaises(guard.HandoffDenied):
                guard.check_cash(self.source_scope(**overrides))

    def test_source_only_scope_still_needs_the_cash_gates(self):
        for overrides in (dict(cash_paying=False), dict(cash_paying=None), dict(policy_evidence=''),
                          dict(cash_bounty_verified=False), dict(cash_bounty_verified=None),
                          dict(status='inactive'), dict(status='paused')):
            with self.subTest(overrides=overrides), self.assertRaises(guard.HandoffDenied):
                guard.check_cash(self.source_scope(**overrides))
        for missing in ('cash_paying', 'policy_evidence', 'cash_bounty_verified'):
            scope = self.source_scope()
            scope.pop(missing)
            with self.subTest(missing=missing), self.assertRaises(guard.HandoffDenied):
                guard.check_cash(scope)

    def test_verified_cash_scope_passes(self):
        self.assertTrue(guard.check_cash(self.scope(), now=NOW))

    def test_cash_gates_fail_closed(self):
        cases = [
            dict(cash_paying=False), dict(cash_paying=None), dict(cash_paying='yes'),
            dict(policy_evidence=''), dict(policy_evidence=None),
            dict(cash_bounty_verified=False), dict(cash_bounty_verified=None), dict(cash_bounty_verified=1),
            dict(status='inactive'), dict(status='paused'),
            dict(allow_active_testing=False),
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides), self.assertRaises(guard.HandoffDenied):
                guard.check_cash(self.scope(**overrides))
        for missing in ('cash_paying', 'policy_evidence', 'eligible_http_assets', 'cash_bounty_verified'):
            scope = self.scope()
            scope.pop(missing)
            with self.subTest(missing=missing), self.assertRaises(guard.HandoffDenied):
                guard.check_cash(scope)

    def test_asset_without_bounty_eligibility_denies(self):
        scope = self.scope(eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                                      excluded_paths=[], bounty_eligible=False)])
        with self.assertRaises(guard.HandoffDenied):
            guard.check_cash(scope)

    def test_non_object_scope_denies(self):
        for scope in (None, [], 'active'):
            with self.subTest(scope=scope), self.assertRaises(guard.HandoffDenied):
                guard.check_cash(scope)


class CashFreshnessTests(CashEligibilityTests):
    """check_cash also enforces the 24h scope.verified_at window, both scope shapes."""

    def test_fresh_cash_scope_passes_for_both_shapes(self):
        self.assertTrue(guard.check_cash(self.scope(), now=NOW))
        self.assertTrue(guard.check_cash(self.source_scope(), now=NOW))

    def test_stale_verification_denies_for_both_shapes(self):
        for make in (self.scope, self.source_scope):
            for now in (NOW + datetime.timedelta(hours=12, seconds=1), NOW + datetime.timedelta(days=30)):
                with self.subTest(shape=make.__name__, now=now), self.assertRaises(guard.HandoffDenied) as ctx:
                    guard.check_cash(make(), now=now)
                self.assertIn('stale', str(ctx.exception))

    def test_boundary_is_inclusive_at_exactly_24h(self):
        self.assertTrue(guard.check_cash(self.scope(), now=NOW + datetime.timedelta(hours=12)))

    def test_future_verification_denies(self):
        # The fixture is verified at 00:00Z; a clock before that sees a future stamp.
        with self.assertRaises(guard.HandoffDenied) as ctx:
            guard.check_cash(self.scope(), now=datetime.datetime(2025, 12, 31, 23, 0, tzinfo=datetime.timezone.utc))
        self.assertIn('future', str(ctx.exception))

    def test_missing_naive_or_unparseable_verification_denies(self):
        for stamp in (None, '', 'yesterday', '2026-01-01T00:00:00', 12345):
            s = self.scope(); s['verified_at'] = stamp
            with self.subTest(stamp=stamp), self.assertRaises(guard.HandoffDenied):
                guard.check_cash(s, now=NOW)
        s = self.scope(); del s['verified_at']
        with self.assertRaises(guard.HandoffDenied):
            guard.check_cash(s, now=NOW)

    def test_default_clock_refuses_an_old_verification(self):
        # No injected clock: the real current time is far past the fixture's 2026-01-01.
        with self.assertRaises(guard.HandoffDenied) as ctx:
            guard.check_cash(self.scope())
        self.assertIn('stale', str(ctx.exception))

    def test_owner_may_tighten_but_not_loosen(self):
        self.assertTrue(guard.check_cash(self.scope(), now=NOW, max_age=datetime.timedelta(hours=13)))
        with self.assertRaises(guard.HandoffDenied):
            guard.check_cash(self.scope(), now=NOW, max_age=datetime.timedelta(hours=6))

    def test_shared_window_matches_scope_guard(self):
        self.assertEqual(guard.MAX_SCOPE_AGE, guard.scope_guard.MAX_SCOPE_AGE)


class ReviewTests(unittest.TestCase):
    def review(self, **overrides):
        review = dict(case_id=CASE, reviewer='bounty-reviewer', verdict='pass', independent=True,
                      independent_reproduction=True, scope_confirmed=True,
                      duplicate_check_confirmed=True, evidence_confirmed=True,
                      notes='synthetic review', reviewed_at='2026-01-01T06:00:00Z')
        review.update(overrides)
        return review

    def test_independent_passing_review_passes(self):
        self.assertEqual(guard.check_review(self.review(), CASE, 'bounty', now=NOW), 'bounty-reviewer')

    def test_self_review_denies(self):
        with self.assertRaises(guard.HandoffDenied):
            guard.check_review(self.review(reviewer='bounty'), CASE, 'bounty', now=NOW)

    def test_review_gates_fail_closed(self):
        cases = [
            dict(verdict='fail'), dict(verdict=None), dict(independent=False), dict(independent=None),
            dict(case_id='other-case'), dict(reviewer=''), dict(notes=''),
            dict(independent_reproduction=False), dict(scope_confirmed=False),
            dict(duplicate_check_confirmed=False), dict(evidence_confirmed=False),
            dict(reviewed_at='yesterday'), dict(reviewed_at='2026-01-01T06:00:00'), dict(reviewed_at=''),
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides), self.assertRaises(guard.HandoffDenied):
                guard.check_review(self.review(**overrides), CASE, 'bounty', now=NOW)

    def test_stale_and_future_reviews_deny(self):
        with self.assertRaises(guard.HandoffDenied):
            guard.check_review(self.review(reviewed_at='2025-12-30T00:00:00Z'), CASE, 'bounty', now=NOW)
        with self.assertRaises(guard.HandoffDenied):
            guard.check_review(self.review(reviewed_at='2026-01-02T00:00:00Z'), CASE, 'bounty', now=NOW)

    def test_missing_review_denies(self):
        for review in (None, [], 'pass'):
            with self.subTest(review=review), self.assertRaises(guard.HandoffDenied):
                guard.check_review(review, CASE, 'bounty', now=NOW)


class ApprovalTests(unittest.TestCase):
    def approval(self, **overrides):
        approval = dict(approver='owner', case_id=CASE, finding_id='F1', action='submit-public-report',
                        approved=True, approval_id='apr-1', consumed=False, scope_hash='abc',
                        approved_at='2026-01-01T06:00:00Z')
        approval.update(overrides)
        return approval

    def test_specific_owner_approval_passes(self):
        self.assertEqual(guard.check_submission_approval(self.approval(), CASE, 'F1', now=NOW), 'apr-1')

    def test_blanket_or_reused_approval_denies(self):
        cases = [
            dict(approver='agent'), dict(approver=''), dict(case_id='other-case'),
            dict(finding_id='F2'), dict(action='submit-all'), dict(approved=False),
            dict(approved='true'), dict(approval_id=''), dict(consumed=True),
            dict(scope_hash=''), dict(approved_at='2025-01-01T00:00:00Z'),
            dict(approved_at='2026-01-02T00:00:00Z'),
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides), self.assertRaises(guard.HandoffDenied):
                guard.check_submission_approval(self.approval(**overrides), CASE, 'F1', now=NOW)

    def test_missing_approval_denies(self):
        for approval in (None, {}, 'yes'):
            with self.subTest(approval=approval), self.assertRaises(guard.HandoffDenied):
                guard.check_submission_approval(approval, CASE, 'F1', now=NOW)


class BoardBindingTests(BoardCase):
    """`--board bug-bounty` must bind the real connection, not just validate the label."""

    def test_open_board_binds_the_dedicated_board_db(self):
        self.assertEqual(guard.bound_db_path(self.conn), self.db.resolve())
        self.assertNotEqual(guard.bound_db_path(self.conn), self.default_db.resolve())

    def test_ambient_default_board_does_not_leak_into_the_guard(self):
        default = self.seed_default_board()
        os.environ['HERMES_KANBAN_BOARD'] = 'default'
        # Premise: an unbound kanban connection really does land on the default board.
        ambient = self.connect()
        self.addCleanup(ambient.close)
        self.assertEqual(guard.bound_db_path(ambient), self.default_db.resolve())
        self.assertEqual(default.execute('SELECT count(*) FROM tasks').fetchone()[0], 3)
        # The guard's own connection is the dedicated board, which is still empty.
        bound = guard.open_board('bug-bounty')
        self.addCleanup(bound.close)
        self.assertEqual(guard.bound_db_path(bound), self.db.resolve())
        self.assertEqual(bound.execute('SELECT count(*) FROM tasks').fetchone()[0], 0)
        self.assertIn('missing handoff card', self.denied(conn=bound))

    def test_valid_chain_on_another_board_is_refused_as_unbound(self):
        default = self.seed_default_board()
        message = self.denied(conn=default)
        self.assertIn('not bound to the dedicated board', message)

    def test_valid_chain_on_the_dedicated_board_still_passes_with_default_populated(self):
        self.seed_default_board()
        self.chain()
        self.assertEqual(len(guard.check_handoff(self.conn, CASE, 'bounty', now=NOW)), 3)

    def test_env_db_pin_cannot_redirect_a_plain_caller(self):
        self.chain()
        self.seed_default_board('synthetic-other')
        os.environ['HERMES_KANBAN_DB'] = str(self.default_db)
        bound = guard.open_board('bug-bounty')
        self.addCleanup(bound.close)
        self.assertEqual(guard.bound_db_path(bound), self.db.resolve())
        self.assertEqual(len(guard.check_handoff(bound, CASE, 'bounty', now=NOW)), 3)

    def test_worker_pinned_to_another_board_is_denied(self):
        self.seed_default_board()
        os.environ['HERMES_KANBAN_DB'] = str(self.default_db)
        os.environ['HERMES_KANBAN_TASK'] = 't_synthetic'
        # Premise: inside a dispatched worker the pin outranks board=, so the
        # label alone would silently read the default board.
        leaked = self.connect(board='bug-bounty')
        self.addCleanup(leaked.close)
        self.assertEqual(guard.bound_db_path(leaked), self.default_db.resolve())
        with self.assertRaises(guard.HandoffDenied) as ctx:
            guard.open_board('bug-bounty')
        self.assertIn('not bound to the dedicated board', str(ctx.exception))

    def test_descendant_fenced_to_another_board_is_denied(self):
        self.seed_default_board()
        os.environ['HERMES_KANBAN_DB'] = str(self.default_db)
        os.environ['HERMES_DELEGATED_CHILD_CONTEXT'] = str(self.home)
        with self.assertRaises(guard.HandoffDenied):
            guard.open_board('bug-bounty')

    def test_worker_pinned_to_the_dedicated_board_is_accepted(self):
        self.chain()
        os.environ['HERMES_KANBAN_DB'] = str(self.db)
        os.environ['HERMES_KANBAN_TASK'] = 't_synthetic'
        bound = guard.open_board('bug-bounty')
        self.addCleanup(bound.close)
        self.assertEqual(guard.bound_db_path(bound), self.db.resolve())
        self.assertEqual(len(guard.check_handoff(bound, CASE, 'bounty', now=NOW)), 3)

    def test_other_board_labels_are_refused_before_any_connection(self):
        for board in ('default', 'bug-bounty-2', '', None):
            with self.subTest(board=board), self.assertRaises(guard.HandoffDenied):
                guard.open_board(board)

    def test_missing_dedicated_board_is_denied_and_not_created(self):
        empty_home = Path(self.tmp.name) / 'empty-home'
        os.environ['HERMES_KANBAN_HOME'] = str(empty_home)
        with self.assertRaises(guard.HandoffDenied):
            guard.open_board('bug-bounty')
        self.assertFalse((empty_home / 'kanban' / 'boards' / 'bug-bounty').exists())

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = guard.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_main_binds_the_board_flag_to_the_dedicated_board(self):
        self.chain()
        self.seed_default_board('synthetic-default-only')
        os.environ['HERMES_KANBAN_BOARD'] = 'default'
        code, out, err = self.run_main('--board', 'bug-bounty', '--case-id', CASE, '--author', 'bounty')
        self.assertEqual((code, err), (0, ''), err)
        self.assertIn('Handoff checks passed', out)

    def test_main_does_not_read_a_case_that_only_exists_on_the_default_board(self):
        self.seed_default_board('synthetic-default-only')
        os.environ['HERMES_KANBAN_BOARD'] = 'default'
        code, out, err = self.run_main('--board', 'bug-bounty', '--case-id', 'synthetic-default-only',
                                       '--author', 'bounty')
        self.assertEqual(code, 1)
        self.assertIn('DENIED', err)
        self.assertEqual(out, '')

    def test_main_refuses_other_boards(self):
        self.chain()
        code, _, err = self.run_main('--board', 'default', '--case-id', CASE, '--author', 'bounty')
        self.assertEqual(code, 1)
        self.assertIn('DENIED', err)


class IsolatedBoardTests(BoardCase):
    """Real offline boards: durable handoffs, gating, and fail-closed lineage."""

    def test_isolated_db_is_not_the_shared_board(self):
        self.assertTrue(self.db.is_file())
        self.assertTrue(self.db.resolve().is_relative_to(Path(self.tmp.name).resolve()))
        hermes_root = Path(os.environ.get('HERMES_ROOT', str(Path.home() / '.hermes')))
        self.assertNotEqual(self.db, hermes_root / 'kanban' / 'boards' / 'bug-bounty' / 'kanban.db')
        self.assertNotEqual(self.db, hermes_root / 'kanban.db')
        self.assertEqual(self.conn.execute('SELECT count(*) FROM tasks').fetchone()[0], 0)
        self.chain()
        self.assertEqual(self.conn.execute('SELECT count(*) FROM tasks').fetchone()[0], 3)

    def test_complete_chain_passes(self):
        ids = self.chain()
        found = guard.check_handoff(self.conn, CASE, 'bounty', now=NOW)
        self.assertEqual({role: card['id'] for role, card in found.items()},
                         dict(zip(guard.ROLES, ids)))
        for role, card in found.items():
            self.assertEqual(card['workspace_kind'], 'dir')
            self.assertEqual(card['workspace_path'], self.workspace())
            self.assertEqual(card['assignee'], ASSIGNEES[role])

    def test_handoff_is_idempotent_across_retries(self):
        ids = self.chain()
        for role, card_id in zip(guard.ROLES, ids):
            again = self.card(role)
            self.assertEqual(again, card_id, f'{role} retry must reuse its card')
        self.assertEqual(self.conn.execute('SELECT count(*) FROM tasks').fetchone()[0], 3)

    def test_child_is_gated_until_parent_completes(self):
        scout = self.card('scout', status='blocked')
        researcher = self.card('researcher', status='ready')
        self.kb.link_tasks(self.conn, scout, researcher)
        self.assertEqual(self.status(researcher), 'todo')
        self.kb.complete_task(self.conn, scout, summary='synthetic scout handoff')
        self.kb.recompute_ready(self.conn)
        self.assertEqual(self.status(researcher), 'ready')

    # --- assignees ---

    def test_each_role_card_must_carry_its_profile_as_assignee(self):
        wrong = [('scout', 'bounty'), ('scout', 'bounty-reviewer'), ('scout', None), ('scout', ''),
                 ('researcher', 'bounty-researcher'), ('researcher', 'bounty-scout'), ('researcher', None),
                 ('researcher', 'Bounty'),
                 ('reviewer', 'bounty'), ('reviewer', 'bounty-submitter'), ('reviewer', None)]
        for role, assignee in wrong:
            with self.subTest(role=role, assignee=assignee):
                self.reset_board()
                ids = dict(zip(guard.ROLES, self.chain()))
                self.set_column(ids[role], 'assignee', assignee)
                self.assertIn('assignee', self.denied())

    def test_reviewer_card_assigned_to_the_author_is_not_independent(self):
        self.chain()
        message = self.denied(author='bounty-reviewer')
        self.assertIn('independent', message)

    # --- lineage ---

    def test_duplicate_role_card_denies(self):
        self.chain()
        self.card('researcher', key=f'researcher:{CASE}-fork')
        self.assertIn('more than one researcher', self.denied())

    def test_forked_key_does_not_hide_a_duplicate_role(self):
        self.chain()
        self.card('scout', key=f'scout:{CASE}-retry')
        self.assertIn('more than one scout', self.denied())

    def test_fork_linked_into_the_lineage_denies_even_in_another_workspace(self):
        scout, researcher, reviewer = self.chain()
        fork = self.card('researcher', key=f'researcher:{CASE}-retry', status='blocked',
                         workspace=self.workspace('elsewhere'))
        self.kb.link_tasks(self.conn, scout, fork)
        self.assertIn('more than one researcher', self.denied())

    def test_case_id_that_extends_another_case_id_is_a_different_case(self):
        longer = CASE + '-extra'
        self.chain()
        self.chain(longer)
        self.assertEqual(len(guard.check_handoff(self.conn, CASE, 'bounty', now=NOW)), 3)
        self.assertEqual(len(guard.check_handoff(self.conn, longer, 'bounty', now=NOW)), 3)

    def test_unlinked_card_with_a_longer_case_id_elsewhere_is_ignored(self):
        self.chain()
        self.card('scout', key=f'scout:{CASE}-b', workspace=self.workspace(CASE + '-b'), status='blocked')
        self.assertEqual(len(guard.check_handoff(self.conn, CASE, 'bounty', now=NOW)), 3)

    def test_unrelated_case_cards_are_ignored(self):
        self.chain()
        self.card('scout', case_id='other-case', key='scout:other-case')
        self.assertEqual(len(guard.check_handoff(self.conn, CASE, 'bounty', now=NOW)), 3)

    def test_a_full_second_case_does_not_disturb_the_first(self):
        self.chain()
        self.chain('other-case', statuses=('done', 'done', 'done'))
        self.assertEqual(len(guard.check_handoff(self.conn, CASE, 'bounty', now=NOW)), 3)
        self.assertEqual(len(guard.check_handoff(self.conn, 'other-case', 'bounty', now=NOW)), 3)

    def test_missing_role_denies(self):
        self.card('scout', status='blocked')
        self.card('researcher', status='blocked')
        self.assertIn('missing handoff card', self.denied())

    def test_missing_link_denies(self):
        scout, researcher, reviewer = self.chain()
        with self.kb.write_txn(self.conn):
            self.conn.execute('DELETE FROM task_links WHERE parent_id = ? AND child_id = ?',
                              (scout, researcher))
        self.assertIn('parent/child link', self.denied())

    def test_wrong_link_direction_denies(self):
        scout, researcher, reviewer = self.chain()
        with self.kb.write_txn(self.conn):
            self.conn.execute('DELETE FROM task_links')
        self.kb.link_tasks(self.conn, researcher, scout)
        self.kb.link_tasks(self.conn, researcher, reviewer)
        self.assertIn('parent/child link', self.denied())

    def test_parent_from_another_case_denies(self):
        _, researcher, _ = self.chain()
        other_scout, _, _ = self.chain('other-case')
        self.kb.link_tasks(self.conn, other_scout, researcher)
        self.assertIn('unexpected parent', self.denied())

    def test_unrelated_parent_on_scout_denies(self):
        scout, _, _ = self.chain()
        stray = self.kb.create_task(self.conn, title='unrelated card', assignee='someone')
        self.kb.link_tasks(self.conn, stray, scout)
        self.assertIn('unexpected parent', self.denied())

    def test_shortcut_link_from_scout_to_reviewer_denies(self):
        scout, _, reviewer = self.chain()
        self.kb.link_tasks(self.conn, scout, reviewer)
        self.assertIn('unexpected parent', self.denied())

    def test_back_edge_to_scout_denies(self):
        scout, researcher, reviewer = self.chain()
        with self.kb.write_txn(self.conn):  # link_tasks refuses cycles, so write the edge directly
            self.conn.execute('INSERT INTO task_links (parent_id, child_id) VALUES (?, ?)',
                              (reviewer, scout))
        self.assertIn('unexpected parent', self.denied())

    # --- workspace, synthetic, status ---

    def test_scratch_workspace_denies(self):
        scout = self.kb.create_task(self.conn, title='scout', assignee=ASSIGNEES['scout'],
                                    workspace_kind='scratch',
                                    idempotency_key=guard.idempotency_key('scout', CASE),
                                    initial_status='running')
        researcher = self.card('researcher', status='blocked')
        reviewer = self.card('reviewer', status='done')
        self.kb.link_tasks(self.conn, scout, researcher)
        self.kb.link_tasks(self.conn, researcher, reviewer)
        self.assertIn('workspace', self.denied())

    def test_relative_workspace_denies(self):
        scout = self.kb.create_task(self.conn, title='scout', assignee=ASSIGNEES['scout'],
                                    workspace_kind='dir', workspace_path='cases/x',
                                    idempotency_key=guard.idempotency_key('scout', CASE),
                                    initial_status='running')
        researcher = self.card('researcher', status='blocked')
        reviewer = self.card('reviewer', status='done')
        self.kb.link_tasks(self.conn, scout, researcher)
        self.kb.link_tasks(self.conn, researcher, reviewer)
        self.assertIn('absolute', self.denied())

    def test_synthetic_case_must_stay_inactive(self):
        self.chain(statuses=('blocked', 'blocked', 'done'))
        self.assertEqual(len(guard.check_handoff(self.conn, CASE, 'bounty', now=NOW)), 3)

    def test_synthetic_ready_card_denies(self):
        self.chain(statuses=('ready', 'blocked', 'done'))
        self.assertIn('inactive', self.denied())

    def test_reviewer_not_done_denies(self):
        for status in ('blocked', 'review', 'running', 'todo'):
            with self.subTest(status=status):
                self.reset_board()
                self.chain(statuses=('blocked', 'blocked', status))
                self.assertIn('not done', self.denied())

    def test_unknown_case_denies(self):
        self.chain()
        self.assertIn('missing handoff card', self.denied('no-such-case'))

    def test_non_synthetic_case_is_not_forced_inactive(self):
        self.chain(case_id='real-case-1', statuses=('done', 'done', 'done'))
        self.assertEqual(len(guard.check_handoff(self.conn, 'real-case-1', 'bounty', now=NOW)), 3)


class SubmitGateTests(unittest.TestCase):
    """End-to-end submission gate over a synthetic case directory."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.case = Path(self.tmp.name) / 'case'
        self.finding = self.case / 'findings' / 'F1'
        (self.finding / 'evidence').mkdir(parents=True)
        self.scope = dict(status='active', allow_active_testing=True, program_name='Synthetic',
                          program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
                          verified_at='2026-01-01T00:00:00Z', in_scope=['*.example.test'],
                          out_of_scope=['private.example.test'], rate_limits={}, notes='synthetic',
                          source_assets=[], cash_paying=True, policy_evidence='synthetic policy',
                          cash_bounty_verified=True,
                          eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                                     excluded_paths=[], bounty_eligible=True)])
        self.packet = dict(id='F1', title='Synthetic', asset='https://www.example.test/a',
                           scope_entry='*.example.test', summary='synthetic', confirmed_impact='synthetic',
                           reproduction_steps=['synthetic step'], evidence=['evidence/result.txt'],
                           bounty_eligible=True,
                           duplicate_check=dict(status='completed', queries=['synthetic query'],
                                                sources='synthetic source', results='synthetic result'))
        review = dict(finding_id='F1', verdict='pass', independent_reproduction=True, scope_confirmed=True,
                      duplicate_check_confirmed=True, evidence_confirmed=True, notes='synthetic review')
        self.write(self.case / 'scope.json', self.scope)
        self.write(self.finding / 'finding.json', self.packet)
        self.write(self.finding / 'review.json', review)
        for name in ('evidence/result.txt', 'report.md', 'reproduction.md'):
            (self.finding / name).write_text('synthetic data', encoding='utf-8')
        self.review = dict(case_id=CASE, reviewer='bounty-reviewer', verdict='pass', independent=True,
                           independent_reproduction=True, scope_confirmed=True,
                           duplicate_check_confirmed=True, evidence_confirmed=True,
                           notes='synthetic review', reviewed_at='2026-01-01T06:00:00Z')
        self.approval = dict(approver='owner', case_id=CASE, finding_id='F1',
                             action='submit-public-report', approved=True, approval_id='apr-1',
                             consumed=False, scope_hash=guard.scope_hash(self.scope),
                             approved_at='2026-01-01T06:00:00Z')

    def write(self, path, obj):
        path.write_text(json.dumps(obj), encoding='utf-8')

    _UNSET = object()

    def gate(self, review=_UNSET, approval=_UNSET):
        return guard.submit_gate(self.case, self.finding,
                                 self.review if review is self._UNSET else review,
                                 self.approval if approval is self._UNSET else approval,
                                 CASE, 'bounty', now=NOW)

    def test_all_gates_passing_returns_finding_and_approval(self):
        self.assertEqual(self.gate(), ('F1', 'apr-1'))

    def test_source_only_scope_passes_the_whole_gate(self):
        url = 'https://github.com/example/project'
        self.scope.update(allow_active_testing=False, in_scope=[], out_of_scope=[], eligible_http_assets=[],
                          source_assets=[dict(url=url, ref='abc123', bounty_eligible=True)])
        self.packet.update(asset=url, scope_entry=url)
        self.write(self.case / 'scope.json', self.scope)
        self.write(self.finding / 'finding.json', self.packet)
        self.approval['scope_hash'] = guard.scope_hash(self.scope)
        self.assertEqual(self.gate(), ('F1', 'apr-1'))

    def test_missing_owner_approval_blocks_submission(self):
        for approval in (None, {}, dict(self.approval, approver='agent')):
            with self.subTest(approval=approval), self.assertRaises(guard.HandoffDenied):
                self.gate(approval=approval)

    def test_approval_bound_to_stale_scope_denies(self):
        self.scope['verified_at'] = '2026-01-01T01:00:00Z'
        self.write(self.case / 'scope.json', self.scope)
        with self.assertRaises(guard.HandoffDenied):
            self.gate()  # approval.scope_hash no longer matches

    def test_pipeline_guard_denial_blocks_submission(self):
        self.scope['cash_bounty_verified'] = False
        self.write(self.case / 'scope.json', self.scope)
        with self.assertRaises(guard.HandoffDenied):
            self.gate()

    def test_pipeline_guard_blocks_attempted_submission(self):
        self.write(self.finding / 'submission.json', {'status': 'draft', 'attempted_at': '2026-01-01T07:00:00Z'})
        with self.assertRaises(guard.HandoffDenied):
            self.gate()

    def test_self_review_blocks_submission(self):
        with self.assertRaises(guard.HandoffDenied):
            self.gate(review=dict(self.review, reviewer='bounty'))

    def test_scope_hash_is_stable_and_sensitive(self):
        self.assertEqual(guard.scope_hash(self.scope), guard.scope_hash(copy.deepcopy(self.scope)))
        changed = copy.deepcopy(self.scope)
        changed['notes'] = 'different'
        self.assertNotEqual(guard.scope_hash(self.scope), guard.scope_hash(changed))

    def test_stale_scope_blocks_submission_even_with_matching_approval(self):
        # The approval hash still matches, so only the freshness gate can deny.
        self.assertEqual(self.approval['scope_hash'], guard.scope_hash(self.scope))
        with self.assertRaises(guard.HandoffDenied) as ctx:
            guard.submit_gate(self.case, self.finding, self.review, self.approval, CASE, 'bounty',
                              now=NOW + datetime.timedelta(hours=13))
        self.assertIn('stale', str(ctx.exception))

    def test_fresh_scope_passes_the_gate_at_the_24h_boundary(self):
        self.assertEqual(guard.submit_gate(self.case, self.finding, self.review, self.approval, CASE,
                                           'bounty', now=NOW + datetime.timedelta(hours=12)),
                         ('F1', 'apr-1'))


if __name__ == '__main__':
    unittest.main()
