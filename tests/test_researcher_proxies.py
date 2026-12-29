"""Tests for per-case scope proxies.

A scope names one program. The pipeline used a single global proxy with a single scope file, so
two research cards running at once against different programs shared it: whichever program was
published last won and the other card's hosts were denied. A Gutenberg run could not verify its
pin because the live scope still named Nuxt.

These tests pin the invariants that make concurrency safe: sockets are per-case and derived only
from the case name, a missing scope is refused rather than defaulted, and one case's proxy never
serves another case's program.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import researcher_proxies as rp


FIXTURE_STATE = Path('/synthetic/workspace/state/researcher-proxies')


class SocketNamingTests(unittest.TestCase):
    def test_socket_is_per_case(self):
        a = rp.socket_for('research-alpha', FIXTURE_STATE)
        b = rp.socket_for('research-beta', FIXTURE_STATE)
        self.assertNotEqual(a, b)

    def test_socket_is_stable(self):
        expected = FIXTURE_STATE / 'run' / 'research-alpha' / 'proxy.sock'
        self.assertEqual(rp.socket_for('research-alpha', FIXTURE_STATE), expected)

    def test_unsafe_characters_are_neutralised(self):
        # A case name must not be able to escape the state directory.
        state = Path('state')
        sock = rp.socket_for('research-../etc/passwd', state)
        self.assertEqual(sock.parent.parent, state / 'run')
        self.assertNotIn('..', sock.parent.name)

    def test_pidfile_and_audit_are_per_case(self):
        self.assertNotEqual(rp.pidfile_for('research-a'), rp.pidfile_for('research-b'))
        self.assertNotEqual(rp.audit_for('research-a'), rp.audit_for('research-b'))


class SocketDirectoryTests(unittest.TestCase):
    """The sandbox binds the socket's whole directory and refuses anything else in it."""

    def test_the_socket_sits_in_a_directory_of_its_own(self):
        sock = rp.socket_for('research-alpha', FIXTURE_STATE)
        self.assertEqual(sock.name, 'proxy.sock')
        self.assertEqual(rp.socket_dir_for('research-alpha', FIXTURE_STATE), sock.parent)

    def test_two_cases_never_share_a_socket_directory(self):
        # The regression: a shared run/ directory made the second concurrent worker die with
        # "proxy socket directory must hold only the socket, found: research-<other>.sock".
        a = rp.socket_dir_for('research-alpha', FIXTURE_STATE)
        b = rp.socket_dir_for('research-beta', FIXTURE_STATE)
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, b.parent)
        self.assertNotEqual(a.parent, b)

    def test_long_case_names_stay_within_the_af_unix_limit(self):
        name = 'research-elastic-fleet-server-20261117T02-continuation-pass'
        socket = rp.socket_for(name, FIXTURE_STATE)
        self.assertLessEqual(len(os.fsencode(socket)), 96)
        self.assertNotEqual(socket.parent.name, name)
        self.assertNotEqual(socket, rp.socket_for(name + '-2', FIXTURE_STATE))

    def test_overlong_state_directory_is_refused(self):
        with self.assertRaisesRegex(ValueError, '96 bytes'):
            rp.socket_for('case', Path('é' * 60))

    def test_preparing_leaves_only_that_cases_socket(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            directory = rp.socket_dir_for('research-alpha', state)
            directory.mkdir(parents=True)
            (directory / 'research-other.sock').write_text('', encoding='utf-8')
            rp._clear_socket_dir(rp.socket_for('research-alpha', state))
            self.assertEqual(list(directory.iterdir()), [])


def _bind(path: Path):
    import socket
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(path))
    listener.listen(1)
    return listener


class LegacySocketAdoptionTests(unittest.TestCase):
    def test_a_legacy_socket_is_moved_into_its_own_directory(self):
        # The old layout is what the running pipeline left behind; moving it keeps the listener
        # reachable (rename keeps the bound inode), so no in-flight run is interrupted.
        import stat
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            (state / 'run').mkdir(parents=True)
            legacy = rp.legacy_socket_for('research-alpha', state)
            listener = _bind(legacy)
            try:
                sock = rp.socket_for('research-alpha', state)
                sock.parent.mkdir(parents=True)
                rp._adopt_legacy_socket('research-alpha', sock)
                self.assertFalse(legacy.exists())
                self.assertTrue(stat.S_ISSOCK(os.lstat(sock).st_mode))
                self.assertEqual([e.name for e in sock.parent.iterdir()], ['proxy.sock'])
            finally:
                listener.close()

    def test_no_legacy_socket_is_not_an_error(self):
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp)
            sock = rp.socket_for('research-alpha', state)
            sock.parent.mkdir(parents=True)
            rp._adopt_legacy_socket('research-alpha', sock)  # must not raise
            self.assertEqual(list(sock.parent.iterdir()), [])


class EnsureProxyTests(unittest.TestCase):
    def test_missing_scope_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            case = Path(temp) / 'cases' / 'research-none'
            case.mkdir(parents=True)
            ok, message = rp.ensure_proxy(case, spawn=False)
            self.assertFalse(ok)
            self.assertIn('no researcher-scope.json', message)

    def test_does_not_spawn_when_disabled(self):
        with tempfile.TemporaryDirectory() as temp:
            case = Path(temp) / 'cases' / 'research-x'
            case.mkdir(parents=True)
            (case / rp.SCOPE_NAME).write_text('{}', encoding='utf-8')
            ok, message = rp.ensure_proxy(case, spawn=False)
            self.assertFalse(ok)
            self.assertIn('spawn disabled', message)


class RunningCaseDirsTests(unittest.TestCase):
    def test_only_research_dirs_with_a_scope(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cases = root / 'cases'
            cases.mkdir()
            (cases / 'research-has').mkdir()
            (cases / 'research-has' / rp.SCOPE_NAME).write_text('{}', encoding='utf-8')
            (cases / 'research-noscope').mkdir()
            (cases / 'scout-2026-01-01T00').mkdir()
            names = [p.name for p in rp.running_case_dirs(root)]
            self.assertEqual(names, ['research-has'])


class ReapOrphansTests(unittest.TestCase):
    def test_removes_pidfiles_for_cases_no_longer_running(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / 'state' / 'researcher-proxies'
            state.mkdir(parents=True)
            (state / 'research-gone.pid').write_text('999999', encoding='utf-8')
            with mock.patch.object(rp, '_alive', return_value=False), mock.patch.object(rp.os, 'kill') as kill:
                stopped = rp.reap_orphans(set(), workspace=root)
            kill.assert_not_called()
            self.assertIn('research-gone', stopped)
            self.assertFalse((state / 'research-gone.pid').exists())

    def test_keeps_pidfiles_for_running_cases(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / 'state' / 'researcher-proxies'
            state.mkdir(parents=True)
            (state / 'research-live.pid').write_text('999999', encoding='utf-8')
            with mock.patch.object(rp.os, 'kill') as kill:
                rp.reap_orphans({'research-live'}, workspace=root)
            kill.assert_not_called()
            self.assertTrue((state / 'research-live.pid').exists())


if __name__ == '__main__':
    unittest.main()
