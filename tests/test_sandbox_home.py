"""Regression test: a sandboxed relative write must land in the bound workspace.

The Chainlink research run wrote its ledger, verdict and PoCs to /sandbox/home/case because HOME
pointed outside the bound workspace. The agent resolves a relative write path against $HOME, so
every deliverable went to a per-task scratch directory that is deleted with the worker.

These tests assert the invariant directly: inside the sandbox, $HOME and the cwd are the same
directory, and that directory is the bound workspace.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
import sandbox_backend as sb


class SandboxHomeTests(unittest.TestCase):
    def test_build_argv_sets_home_to_the_workspace(self):
        argv = sb.build_bwrap_argv(
            bwrap='/usr/bin/bwrap',
            workspace=Path('/tmp/host-case'),
            home=Path('/tmp/host-home'),
            tmp=Path('/tmp/host-tmp'),
            workspace_source='bound',
            proxy_socket=None,
        )
        self.assertIn('--setenv', argv)
        # The HOME value that follows "--setenv HOME" must be the workspace mount.
        idx = argv.index('HOME')
        self.assertEqual(argv[idx + 1], sb.SANDBOX_WORKSPACE,
                         'HOME must be the bound workspace, not the scratch home')

    def test_chdir_is_the_workspace(self):
        argv = sb.build_bwrap_argv(
            bwrap='/usr/bin/bwrap',
            workspace=Path('/tmp/host-case'),
            home=Path('/tmp/host-home'),
            tmp=Path('/tmp/host-tmp'),
            workspace_source='bound',
            proxy_socket=None,
        )
        idx = argv.index('--chdir')
        self.assertEqual(argv[idx + 1], sb.SANDBOX_WORKSPACE)

    def test_caches_stay_out_of_the_findings_dir(self):
        # HOME is the workspace, so GOCACHE must NOT be derived from HOME or build output would
        # land among the findings.
        argv = sb.build_bwrap_argv(
            bwrap='/usr/bin/bwrap',
            workspace=Path('/tmp/host-case'),
            home=Path('/tmp/host-home'),
            tmp=Path('/tmp/host-tmp'),
            workspace_source='bound',
            proxy_socket=None,
        )
        idx = argv.index('GOCACHE')
        gocache = argv[idx + 1]
        self.assertNotIn(sb.SANDBOX_WORKSPACE, gocache,
                         'GOCACHE must not live inside the workspace')
        self.assertIn(sb.SANDBOX_HOME, gocache)

    def test_tmpdir_stays_out_of_the_findings_dir(self):
        argv = sb.build_bwrap_argv(
            bwrap='/usr/bin/bwrap',
            workspace=Path('/tmp/host-case'),
            home=Path('/tmp/host-home'),
            tmp=Path('/tmp/host-tmp'),
            workspace_source='bound',
            proxy_socket=None,
        )
        idx = argv.index('TMPDIR')
        self.assertEqual(argv[idx + 1], sb.SANDBOX_TMP)


if __name__ == '__main__':
    unittest.main()
