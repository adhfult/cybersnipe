"""Tests for the dispatch wrapper that provisions scope proxies before spawning.

A sandboxed researcher cannot start a host process, so its scope proxy must exist before its
worker runs. A tick-end sync misses a card the Scout created during its own run -- the GitLab run
wrote nine files and then blocked with no egress. Dispatch is the last host-side moment before a
worker starts, so the wrapper guarantees the precondition there.
"""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1]))
import dispatch_with_scopes as dws


def completed(payload, returncode=0, stderr=''):
    return subprocess.CompletedProcess(
        args=['hermes'], returncode=returncode,
        stdout=json.dumps(payload) if not isinstance(payload, str) else payload,
        stderr=stderr)


class ResearchCaseNamesTests(unittest.TestCase):
    def test_picks_only_research_cards(self):
        rows = [
            {'workspace_path': '/w/cases/research-alpha'},
            {'workspace_path': '/w/cases/scout-2026-01-01T00'},
            {'workspace_path': None},
            'not a dict',
        ]
        self.assertEqual(dws.research_case_names(rows), ['research-alpha'])

    def test_empty_board(self):
        self.assertEqual(dws.research_case_names([]), [])


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(dws, 'WORKSPACE', root))
        self.enterContext(mock.patch.object(dws, 'script_handoff', return_value=None))

    def test_publishes_then_starts_a_proxy(self):
        calls = []

        def fake_publish(case_dir, workspace):
            calls.append(('publish', Path(case_dir).name))
            return True, 'ok'

        import bounty_scout_tick as tick
        import researcher_proxies
        with mock.patch.object(tick, 'publish_researcher_scope', side_effect=fake_publish), \
             mock.patch.object(researcher_proxies, 'ensure_proxy',
                               side_effect=lambda c, **k: (calls.append(('proxy', Path(c).name)) or (True, 'ok'))):
            ok, failed = dws.provision(['research-alpha'])
        self.assertEqual((ok, failed), (1, 0))
        self.assertEqual(calls, [('publish', 'research-alpha'), ('proxy', 'research-alpha')])

    def test_a_failed_publish_does_not_start_a_proxy(self):
        import bounty_scout_tick as tick
        import researcher_proxies
        with mock.patch.object(tick, 'publish_researcher_scope', return_value=(False, 'no scope')), \
             mock.patch.object(researcher_proxies, 'ensure_proxy') as ensure:
            ok, failed = dws.provision(['research-alpha'])
        self.assertEqual((ok, failed), (0, 1))
        ensure.assert_not_called()

    def test_a_failed_proxy_is_counted_not_raised(self):
        import bounty_scout_tick as tick
        import researcher_proxies
        with mock.patch.object(tick, 'publish_researcher_scope', return_value=(True, 'ok')), \
             mock.patch.object(researcher_proxies, 'ensure_proxy', return_value=(False, 'bind failed')):
            ok, failed = dws.provision(['research-alpha'])
        self.assertEqual((ok, failed), (0, 1))


class DispatchWrapperTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.object(dws, 'WORKSPACE', root))
        self.enterContext(mock.patch.object(dws, 'H1_MIRROR', root / 'mirror.json'))
        self.enterContext(mock.patch.object(dws, '_board_db', return_value=root / 'board.db'))
        self.board = self.enterContext(mock.patch.object(dws, 'ensure_role_skills'))
        self.provision = self.enterContext(mock.patch.object(dws, 'provision', return_value=(0, 0)))

    def test_dry_run_does_not_dispatch(self):
        with mock.patch.object(dws, 'rows_for') as rows, \
             mock.patch('researcher_proxies.reap_orphans') as reap, \
             mock.patch('subprocess.run') as run:
            self.assertEqual(dws.main(['--dry-run']), 0)
            run.assert_not_called()
            rows.assert_not_called()
            reap.assert_not_called()
            self.board.assert_not_called()
            self.provision.assert_not_called()

    def test_reports_dispatched_ids(self):
        with mock.patch.object(dws, 'rows_for', return_value=[]), \
             mock.patch('researcher_proxies.reap_orphans', return_value=[]), \
             mock.patch('subprocess.run',
                        return_value=completed({'spawned': [{'task_id': 't_a'}]})), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(dws.main([]), 0)
        self.assertIn('dispatched t_a', out.getvalue().splitlines())

    def test_dispatch_failure_returns_nonzero(self):
        with mock.patch.object(dws, 'rows_for', return_value=[]), \
             mock.patch('researcher_proxies.reap_orphans', return_value=[]), \
             mock.patch('subprocess.run', return_value=completed('', returncode=2, stderr='boom')):
            self.assertEqual(dws.main([]), 1)

    def test_never_reaps_a_proxy_for_a_running_case(self):
        # The wrapper must keep the proxies of cards that are actually running, or a live
        # researcher loses egress mid-run.
        running = [{'id': 't_r', 'workspace_path': '/w/cases/research-live'}]
        with mock.patch.object(dws, 'rows_for',
                               side_effect=lambda s: running if s == 'running' else []), \
             mock.patch('researcher_proxies.reap_orphans') as reap, \
             mock.patch('subprocess.run', return_value=completed({'spawned': []})):
            dws.main([])
        kept = reap.call_args[0][0]
        self.assertIn('research-live', kept)


class ReviewMountTests(unittest.TestCase):
    """A reviewer with no case mounted must be gated, not spawned."""

    def _run(self, cards):
        calls = []

        def rows_for(status):
            return cards if status == 'ready' else []

        def run(argv, **kwargs):
            calls.append(argv)
            return completed('')

        with mock.patch.object(dws, 'rows_for', side_effect=rows_for), \
             mock.patch('subprocess.run', side_effect=run):
            gated = dws.block_unmountable_reviews()
        return gated, calls

    def test_gates_a_scratch_reviewer_card(self):
        # The observed failure: a review card created with no --workspace, so the case was never
        # in the sandbox and the reviewer could only report that it could not see it.
        card = {'id': 't_rv', 'assignee': 'bounty-reviewer', 'workspace_kind': 'scratch',
                'workspace_path': '/w/workspaces/t_rv'}
        gated, calls = self._run([card])
        self.assertEqual(gated, ['t_rv'])
        self.assertTrue(any('--kind' in c and 'capability' in c for c in calls))

    def test_gates_a_dir_workspace_that_does_not_exist(self):
        card = {'id': 't_rv', 'assignee': 'bounty-reviewer', 'workspace_kind': 'dir',
                'workspace_path': '/nonexistent/cases/research-chainlink'}
        gated, _ = self._run([card])
        self.assertEqual(gated, ['t_rv'])

    def test_leaves_a_mounted_reviewer_card_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            card = {'id': 't_rv', 'assignee': 'bounty-reviewer', 'workspace_kind': 'dir',
                    'workspace_path': tmp}
            gated, calls = self._run([card])
        self.assertEqual(gated, [])
        self.assertEqual(calls, [])

    def test_ignores_non_reviewer_cards(self):
        card = {'id': 't_rs', 'assignee': 'bounty-researcher', 'workspace_kind': 'scratch',
                'workspace_path': None}
        gated, calls = self._run([card])
        self.assertEqual((gated, calls), ([], []))


class PaymentGateTests(unittest.TestCase):
    """The owner's rule: no work for a program that does not pay."""

    def test_case_name_resolves_to_the_cache_handle(self):
        cache = {'elastic': {}, 'clear': {}, 'ridewithvia': {}}
        self.assertEqual(dws.program_for_case('research-elastic-acl-failopen-20261117T07', cache),
                         'elastic')
        self.assertEqual(dws.program_for_case('research-ridewithvia-20261118T19', cache),
                         'ridewithvia')
        self.assertEqual(dws.program_for_case('scout-2026-01-01T00', cache), '')

    def _run(self, cache, cards):
        import os
        calls = []
        handle = tempfile.NamedTemporaryFile('w', suffix='.json', delete=False)
        json.dump(cache, handle)
        handle.close()
        try:
            with mock.patch.object(dws, 'rows_for',
                                   side_effect=lambda s: cards if s == 'ready' else []), \
                 mock.patch('subprocess.run',
                            side_effect=lambda argv, **k: (calls.append(argv), completed(''))[1]):
                gated = dws.block_nonpaying_work(cache_path=handle.name)
        finally:
            os.unlink(handle.name)
        return gated, calls

    def test_blocks_a_card_for_a_nonpaying_program(self):
        cards = [{'id': 't_1', 'workspace_path': '/w/cases/research-shopify-20260101T00'}]
        gated, calls = self._run(
            {'shopify': {'eligible': False, 'reason': 'shopify: offers_bounties=false'}}, cards)
        self.assertEqual(gated, ['t_1'])
        self.assertTrue(any('--kind' in c for c in calls))

    def test_leaves_a_paying_program_alone(self):
        cards = [{'id': 't_2', 'workspace_path': '/w/cases/research-clear-20260101T00'}]
        gated, calls = self._run({'clear': {'eligible': True, 'reason': 'ok'}}, cards)
        self.assertEqual((gated, calls), ([], []))

    def test_unknown_program_is_not_treated_as_unpaid(self):
        cards = [{'id': 't_3', 'workspace_path': '/w/cases/research-mystery-20260101T00'}]
        gated, _ = self._run({}, cards)
        self.assertEqual(gated, [])

    def test_missing_cache_does_not_block_anything(self):
        cards = [{'id': 't_4', 'workspace_path': '/w/cases/research-clear-20260101T00'}]
        with mock.patch.object(dws, 'rows_for', return_value=cards), \
             mock.patch('subprocess.run') as run:
            self.assertEqual(dws.block_nonpaying_work(cache_path='/nonexistent/cache.json'), [])
        run.assert_not_called()


class ScriptCaseScopeTests(unittest.TestCase):
    """Script-created cases have no handoff.json; they must still get a scope, or they run blind."""

    def test_synthetic_handoff_is_source_only_and_names_an_eligible_repo(self):
        data = {'programs': [{'handle': 'acme', 'repos': ['acme/api', 'acme/web']}]}
        with mock.patch.object(dws, '_resolve_program', return_value='acme'), \
             mock.patch('source_programs.cached', return_value=data):
            handoff = dws.script_handoff('research-acme-thing')
        sel = handoff['selected']
        self.assertEqual(sel['program'], 'acme')
        self.assertTrue(sel['cash_paying'] and sel['bounty_eligible'])
        self.assertEqual([a['url'] for a in sel['source_assets']],
                         ['https://github.com/acme/api', 'https://github.com/acme/web'])
        self.assertEqual(handoff['selected'].get('allow_active_testing'), None)  # never implied

    def test_provision_uses_the_fallback_when_there_is_no_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-acme-thing'
            case.mkdir(parents=True)
            written = {}

            def fake_write(case_dir, handoff, **kwargs):
                written['case'] = Path(case_dir).name
                written['program'] = handoff['selected']['program']
                return Path(case_dir) / 'researcher-scope.json'

            with mock.patch.object(dws, 'WORKSPACE', Path(tmp)), \
                 mock.patch('bounty_scout_tick.publish_researcher_scope',
                            return_value=(False, 'no handoff.json; no researcher scope')), \
                 mock.patch('researcher_scope.write_researcher_scope', side_effect=fake_write), \
                 mock.patch.object(dws, 'script_handoff',
                                   return_value={'selected': {'program': 'acme'}}), \
                 mock.patch('researcher_proxies.ensure_proxy', return_value=(True, 'ok')):
                ok, failed = dws.provision(['research-acme-thing'])
            self.assertEqual((ok, failed), (1, 0))
            self.assertEqual(written, {'case': 'research-acme-thing', 'program': 'acme'})

    def test_a_case_with_no_program_still_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'cases' / 'research-unknown').mkdir(parents=True)
            with mock.patch.object(dws, 'WORKSPACE', Path(tmp)), \
                 mock.patch('bounty_scout_tick.publish_researcher_scope',
                            return_value=(False, 'no handoff.json; no researcher scope')), \
                 mock.patch.object(dws, 'script_handoff', return_value=None):
                ok, failed = dws.provision(['research-unknown'])
            self.assertEqual((ok, failed), (0, 1))

    def test_research_class_case_resolves_program_and_provision_scopes_uses_fallback(self):
        import importlib
        ps = importlib.import_module('provision_scopes')
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp) / 'cases' / 'research-class-better-auth-better-auth-20261125T02'
            case.mkdir(parents=True)
            sp_data = {'programs': [{'handle': 'vercel', 'repos': ['better-auth/better-auth']}]}
            with mock.patch('source_programs.cached', return_value=sp_data):
                self.assertEqual(dws._resolve_program(case.name, handles={'vercel', 'gitlab'}), 'vercel')
                with mock.patch('bounty_scout_tick.publish_researcher_scope',
                                return_value=(False, 'no handoff.json; no researcher scope')), \
                     mock.patch.object(dws, '_mirror_handles', return_value={'vercel', 'gitlab'}):
                    ok, msg = ps.publish_case_scope(case, Path(tmp))
            self.assertTrue(ok, msg)
            scope = json.loads((case / 'researcher-scope.json').read_text())
            self.assertEqual(scope['program_name'], 'vercel')
            self.assertIn('https://github.com/better-auth/better-auth',
                          [a['url'] for a in scope['source_assets']])


class WatcherGateTests(unittest.TestCase):
    def test_watcher_invokes_the_live_surface_gate(self):
        import importlib
        watch = importlib.import_module('bounty_progress_watch')
        with mock.patch('dispatch_with_scopes.block_retired_live_surface',
                        return_value=['t_x']) as gate:
            self.assertEqual(watch.gate_new_live_cards(), ['t_x'])
        self.assertTrue(gate.called)

    def test_a_gate_crash_does_not_kill_the_watcher(self):
        import importlib
        watch = importlib.import_module('bounty_progress_watch')
        with mock.patch('dispatch_with_scopes.block_retired_live_surface',
                        side_effect=RuntimeError('boom')):
            self.assertEqual(watch.gate_new_live_cards(), [])


class LiveGrantShapeTests(unittest.TestCase):
    """Gemini's audit: a GET/HEAD-only grant with no session is a sandbox, not a paid surface.

    The rule lives in _has_live_active_grant: read-only assets without authenticated_session are not a
    grant, so the live-surface gate keeps those cards retired.
    """

    def test_read_only_assets_without_a_session_are_not_a_grant(self):
        scope = {'allow_active_testing': True, 'in_scope': ['https://app.acme.com'],
                 'eligible_http_assets': [{'url': 'https://app.acme.com', 'methods': ['GET', 'HEAD']}]}
        self.assertFalse(dws._has_live_active_grant(scope))

    def test_write_methods_with_a_session_are_a_grant(self):
        scope = {'allow_active_testing': True, 'in_scope': ['https://app.acme.com'],
                 'authenticated_session': True,
                 'eligible_http_assets': [{'url': 'https://app.acme.com',
                                           'methods': ['GET', 'POST', 'DELETE']}]}
        self.assertTrue(dws._has_live_active_grant(scope))


class ScoutReleaseTests(unittest.TestCase):
    def test_monitor_leaves_blocked_cards_alone(self):
        import bounty_progress_watch as watch

        with mock.patch.object(watch, 'gate_new_live_cards'), mock.patch.object(watch, 'sweep_triage'), \
             mock.patch.object(watch, 'run', return_value=0), mock.patch('sqlite3.connect') as connect, \
             mock.patch('subprocess.run') as run, mock.patch('bounty_scout_tick.dispatch_enabled', return_value=True):
            self.assertEqual(watch.main(), 0)
        connect.assert_not_called()
        run.assert_not_called()


if __name__ == '__main__':
    unittest.main()
