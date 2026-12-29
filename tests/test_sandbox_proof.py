"""Exercise the privacy verifier without launching a sandbox or loading profiles."""

import contextlib
import io
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


class ProofTests(unittest.TestCase):
    def invoke(self, name, fake):
        output = io.StringIO()
        with mock.patch.object(sys, 'path', sys.path.copy()), \
                mock.patch.object(subprocess, 'run', side_effect=fake) as run, \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(output), \
                self.assertRaises(SystemExit) as result:
            runpy.run_path(str(ROOT / 'scripts' / f'verify_sandbox_{name}.py'), run_name='__main__')
        run.assert_called_once()
        self.assertFalse(run.call_args.kwargs['cwd'].exists())
        return result.exception.code, output.getvalue()

    def test_only_complete_synthetic_roundtrip_passes(self):
        def success(argv, *, cwd, env, **kwargs):
            calls.append((argv, env, (cwd / 'private').is_file()))
            case = cwd / 'case'
            (case / 'receipt').write_bytes((case / 'input').read_bytes())
            return subprocess.CompletedProcess(argv, 0, b'', b'')

        for name in ('home', 'isolation', 'worker'):
            with self.subTest(name=name):
                calls = []
                self.assertEqual(self.invoke(name, success), (0, 'PASS\n'))
                argv, env, private = calls[0]
                self.assertTrue(private)
                self.assertIn('--clearenv', argv)
                self.assertIn('--unshare-all', argv)
                self.assertNotIn('--share-net', argv)
                self.assertEqual(set(env), {'PATH', 'SANDBOX_PRIVATE_SENTINEL'})

    def test_inconclusive_probe_never_passes_or_relays_output(self):
        for failure in ('missing', 'wrong', 'child', 'output', 'timeout'):
            with self.subTest(failure=failure):
                def fail(argv, *, cwd, **kwargs):
                    case = cwd / 'case'
                    if failure == 'timeout':
                        raise subprocess.TimeoutExpired('private diagnostic', 60)
                    if failure != 'missing':
                        token = (case / 'input').read_bytes()
                        (case / 'receipt').write_bytes(b'wrong' if failure == 'wrong' else token)
                    return subprocess.CompletedProcess(
                        argv, 1 if failure == 'child' else 0,
                        b'private diagnostic' if failure == 'output' else b'', b'')
                self.assertEqual(self.invoke('worker', fail), (1, 'FAIL\n'))
