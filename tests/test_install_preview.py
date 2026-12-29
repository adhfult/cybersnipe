"""Offline install and board checks using disposable files and fake CLIs."""

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform.startswith('linux'), 'Ubuntu installer requires Linux')
class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = self.home / 'source files'
        self.ws = self.home / 'work & space'
        self.bin = self.home / 'bin'
        self.bin.mkdir()
        self.repo.mkdir()
        self.env = {
            'PATH': f'{self.bin}:/usr/bin:/bin',
            'HOME': str(self.home),
            'BOUNTY_WORKSPACE': str(self.ws),
            'HERMES_ROOT': str(self.home / 'hermes'),
        }
        for name in ('install.sh', 'sync_profiles.sh'):
            shutil.copyfile(ROOT / name, self.repo / name)
        for directory in ('src', 'adapters', 'config', 'scripts', 'tests', 'sandbox_backend', 'ops/proxy-scopes'):
            (self.repo / directory).mkdir(parents=True)
        for name in ('pyproject.toml', 'README.md', 'sandbox_backend/__init__.py', 'scripts/sample.py',
                     'bounty_scout_tick.py', 'bounty_hourly_review.py', 'dispatch_with_scopes.py',
                     'bounty_progress_watch.py', 'config/pipeline.yaml', 'config/example.yaml'):
            (self.repo / name).write_text('fixture')
        for proxy in ('scout', 'researcher'):
            (self.repo / f'ops/{proxy}-proxy-run.sh').write_bytes(b'#!/bin/sh\r\nexit 1\r\n')
            (self.repo / f'ops/proxy-scopes/{proxy}-scope.json').write_text('{}')
        self.command('git', 'exit 1')
        self.command('systemctl', 'exit 1')
        self.command('bwrap', 'echo probe >> "$HOME/calls"')
        self.command('hermes', '''
echo "$*" >> "$HOME/calls"
case "$*" in
    'kanban boards') echo bug-bounty ;;
    '-p crew cron list') echo ' Name: bounty-scout-hourly'; exit "${LIST_RC:-0}" ;;
esac
''')

    def command(self, name, body):
        path = self.bin / name
        path.write_text('#!/bin/sh\n' + body + '\n')
        path.chmod(0o700)

    def install(self, *options, **env):
        return subprocess.run(['bash', 'install.sh', '--skip-systemd', *options],
                              cwd=self.repo, env={**self.env, **env}, capture_output=True, text=True, timeout=15)

    def test_default_preview_neither_creates_directories_nor_invokes_tools(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('DRY RUN', result.stdout)
        self.assertFalse(self.ws.exists())
        self.assertFalse((self.home / 'calls').exists())
        self.assertFalse((self.home / 'hermes').exists())

    def test_update_merges_code_and_keeps_local_configuration(self):
        source = self.repo / 'profiles/crew/config.yaml'
        source.parent.mkdir(parents=True)
        source.write_text('workspace: __BOUNTY_WORKSPACE__')
        profile = self.home / 'hermes/profiles/crew/config.yaml'
        profile.parent.mkdir(parents=True)
        profile.write_text('customized')
        for name in ('scripts/custom.py', 'config/pipeline.yaml', 'state/scout-proxy/scope.json'):
            path = self.ws / name
            path.parent.mkdir(parents=True)
            path.write_text('local')
        result = self.install('--apply')
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ('scripts/custom.py', 'config/pipeline.yaml', 'state/scout-proxy/scope.json'):
            self.assertEqual((self.ws / name).read_text(), 'local')
        self.assertEqual((self.ws / 'config/example.yaml').read_text(), 'fixture')
        self.assertEqual((self.ws / 'scripts/sample.py').read_text(), 'fixture')
        self.assertEqual(profile.read_text(), 'customized')
        self.assertEqual(profile.with_suffix('.yaml.template').read_text(), f'workspace: {self.ws}')
        self.assertNotIn(b'\r', (self.ws / 'state/scout-proxy/run.sh').read_bytes())
        self.assertFalse((self.ws / 'state/scout_dispatch.enabled').exists())
        jobs = [line for line in (self.home / 'calls').read_text().splitlines() if 'cron create' in line]
        self.assertTrue(jobs)
        self.assertTrue(all('--paused' in line.split() for line in jobs))
        self.assertFalse(any('bounty-scout-hourly' in line for line in jobs))

    def test_unavailable_job_listing_prevents_creation(self):
        result = self.install('--apply', LIST_RC='9')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot list crew cron jobs', result.stderr)
        self.assertNotIn('cron create', (self.home / 'calls').read_text())

    def test_copy_failure_prevents_board_setup(self):
        self.command('cp', 'exit 8')
        result = self.install('--apply')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('kanban', (self.home / 'calls').read_text())

    def test_failed_comparison_does_not_announce_a_successful_sync(self):
        self.command('cmp', 'exit 1')
        result = self.install('--apply')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('COPY FAILED', result.stderr)
        self.assertNotIn('scripts -> crew ok', result.stdout)

    @unittest.skipUnless((ROOT / 'windows/Install-Windows.ps1').is_file(), 'WSL wrapper only in checkout')
    def test_wsl_preview_uses_supplied_workspace_without_copying(self):
        wrapper = (ROOT / 'windows/Install-Windows.ps1').read_text()
        shell = wrapper.split("$installCmd = @'\n", 1)[1].split("\n'@", 1)[0]
        result = subprocess.run(['bash', '-c', shell, '--', str(self.repo), '~/custom workspace',
                                 'local', '--dry-run'], env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        target = self.home / 'custom workspace'
        self.assertIn(f'Target workspace={target},', result.stdout)
        self.assertFalse(target.exists())
        self.assertFalse((self.home / 'calls').exists())


class BoardSafetyTests(unittest.TestCase):
    def setUp(self):
        self.ws = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(mock.patch.dict(os.environ, {'BOUNTY_WORKSPACE': str(self.ws),
                                                       'HERMES_KANBAN_HOME': str(self.ws)}))
        self.enterContext(mock.patch.object(sys, 'path', sys.path.copy()))
        self.out = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.err = self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def load(self, path):
        spec = importlib.util.spec_from_file_location(Path(path).stem, ROOT / path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_discovery_preview_does_no_work(self):
        discovery = self.load('scripts/discovery_pass.py')
        with mock.patch.object(discovery, 'source_programs') as sources, \
                mock.patch.object(discovery, 'class_sweep') as sweep, \
                mock.patch.object(discovery.promote_hits, 'run') as promote:
            self.assertEqual(discovery.main(['--refresh', '--dry-run']), 0)
            self.assertEqual(sources.mock_calls, [])
            self.assertEqual(sweep.mock_calls, [])
            promote.assert_not_called()

    def test_phone_update_does_not_infer_submission_from_completed_tasks(self):
        phone = self.load('scripts/bounty_phone_status.py')
        with mock.patch.object(phone, 'collect', return_value=({'done': 3}, [])), \
                mock.patch.object(phone, '_outcome', return_value=(None, None)):
            text, signature = phone.build()
        self.assertIn('3 steps have finished', text)
        self.assertNotIn('submitted', json.loads(signature))
        self.assertNotIn('went in', text)
        self.assertNotIn('sent in', text)

    def test_failed_archival_is_not_reported_as_success(self):
        triage = self.load('scripts/triage_sweep.py')
        board = self.ws / 'board.db'
        with contextlib.closing(sqlite3.connect(board)) as db:
            db.execute('CREATE TABLE tasks (id, workspace_path, title, status, created_at)')
            db.execute("INSERT INTO tasks VALUES ('a', ?, 'stub', 'triage', 1)", (str(self.ws),))
            db.commit()
        with mock.patch.object(triage, 'BOARD_DB', board), \
                mock.patch.object(triage, 'classify', return_value=('archive', 'fixture')), \
                mock.patch.object(sys, 'argv', ['triage']), \
                mock.patch.object(subprocess, 'run', return_value=mock.Mock(returncode=1)):
            self.assertEqual(triage.main(), 1)
        self.assertNotIn('archived a', self.out.getvalue())
        self.assertIn('archive failed', self.err.getvalue())

    def test_unconfirmed_block_stops_dispatch(self):
        dws = self.load('dispatch_with_scopes.py')
        row = {'id': 't_review', 'assignee': 'bounty-submitter',
               'workspace_path': str(self.ws / 'cases' / 'example')}
        proxies, review = mock.Mock(), mock.Mock()
        proxies.reap_orphans.return_value = []
        review.verify_or_explain.return_value = (False, 'no decision')
        with mock.patch.dict(sys.modules, researcher_proxies=proxies, review_guard=review), \
             mock.patch.object(dws, 'rows_for', return_value=[row]), \
             mock.patch.object(dws, 'ensure_role_skills') as skills, \
             mock.patch.object(dws, 'provision') as provision, \
             mock.patch.object(subprocess, 'run') as run:
            run.side_effect = [subprocess.CompletedProcess([], 3), OSError('offline')]
            for _ in range(2):
                self.assertEqual(dws.main([]), 1)
            self.assertEqual(run.call_count, 2)
            for call in run.call_args_list:
                self.assertEqual(call.args[0][4:6], ['block', 't_review'])
            skills.assert_not_called()
            provision.assert_not_called()
        self.assertNotIn('GATED', self.out.getvalue())
        self.assertIn('could not block', self.err.getvalue())

    def test_merge_skills_preserves_first_occurrences(self):
        dws = self.load('dispatch_with_scopes.py')
        self.assertEqual(dws.merge_skills('["a", "a", "b", "a"]', ('b', 'c', 'c')), ['a', 'b', 'c'])

    def test_role_verification_rolls_back_incomplete_updates(self):
        dws = self.load('dispatch_with_scopes.py')
        db = self.ws / 'board.db'
        with contextlib.closing(sqlite3.connect(db)) as con:
            con.executescript("""
                CREATE TABLE tasks(id, assignee, status, skills, max_runtime_seconds);
                INSERT INTO tasks VALUES ('r','bounty-reviewer','ready',NULL,NULL);
                CREATE TRIGGER drop_skills AFTER UPDATE OF skills ON tasks
                    BEGIN UPDATE tasks SET skills='[]' WHERE id=NEW.id; END;
            """)
            with mock.patch.object(dws, '_board_db', return_value=db), self.assertRaises(dws.DispatchError):
                dws.ensure_role_skills()
            self.assertEqual(con.execute('SELECT skills, max_runtime_seconds FROM tasks').fetchone(),
                             (None, None))
        self.assertNotIn('ATTACHED', self.out.getvalue())

    def test_empty_mirror_row_is_explicitly_blocked(self):
        dws = self.load('dispatch_with_scopes.py')
        row = {'id': 't_example', 'workspace_path': str(self.ws / 'cases' / 'research-example')}
        with mock.patch.object(dws, 'rows_for', return_value=[row]), \
             mock.patch.object(dws, '_resolve_program', return_value='example'), \
             mock.patch.object(dws, '_mirror_targets', return_value=([], [])), \
             mock.patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertEqual(dws.block_unlisted_assets(), ['t_example'])
        self.assertIn('no in-scope assets', run.call_args.args[0][-1])

    def test_preview_and_unconfirmed_creation(self):
        ph = self.load('scripts/promote_hits.py')
        ph.STATE.mkdir()
        ph.HITS.write_text(json.dumps({'library': [
            {'repo': 'demo/sample', 'line': 1, 'file': 'example.py', 'score': 9}]}))
        ph.SOURCE_PROGRAMS.write_text(json.dumps({'programs': [
            {'handle': 'demo', 'repos': ['demo/sample']}]}))
        runner = mock.Mock(return_value=subprocess.CompletedProcess([], 0, 'unreadable', ''))
        self.assertEqual(len(ph.run(runner=runner, dry_run=True)), 1)
        runner.assert_not_called()
        self.assertFalse(ph.ROTATION.exists())
        self.assertFalse(ph.PROMOTED.exists())
        with self.assertRaises(ph.PromotionUnconfirmed):
            ph.run(runner=runner)
        entry = json.loads(ph.PROMOTED.read_text())['keys']['demo/sample:example.py:1']
        self.assertEqual(entry['status'], 'unconfirmed')
        self.assertNotIn('card', entry)
        self.assertEqual(ph.run(runner=runner), [])
        runner.assert_called_once()

    def test_malformed_promotion_history_is_preserved(self):
        ph = self.load('scripts/promote_hits.py')
        ph.STATE.mkdir()
        ph.PROMOTED.write_text('{"keys":')
        runner = mock.Mock()
        with self.assertRaises(ValueError):
            ph.run(runner=runner)
        runner.assert_not_called()
        self.assertEqual(ph.PROMOTED.read_text(), '{"keys":')


if __name__ == '__main__':
    unittest.main()
