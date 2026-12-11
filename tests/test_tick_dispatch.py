"""Tests for the tick's end-of-run dispatch.

Cards used to be created `ready` and then never executed: `kanban.dispatch_in_gateway` is false,
so nothing promoted them to `running` and an unattended hourly tick piled up work that only ran
when a human typed `kanban dispatch`. The tick now dispatches at the end.
"""
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1]))
import bounty_scout_tick as tick


def completed(payload, returncode=0, stderr=''):
    return subprocess.CompletedProcess(
        args=['hermes'], returncode=returncode,
        stdout=json.dumps(payload) if not isinstance(payload, str) else payload,
        stderr=stderr)


class SpawnReadyCardsTests(unittest.TestCase):
    def test_returns_spawned_ids(self):
        # The tick now delegates to dispatch_with_scopes.py, which prints one line per spawn.
        out = 'provisioning 1 research case(s)\n  proxy ok research-x\ndispatched t_a\ndispatched t_b\n'
        runner = mock.Mock(return_value=completed(out))
        self.assertEqual(tick.spawn_ready_cards(runner=runner), ['t_a', 't_b'])

    def test_nothing_ready_is_not_an_error(self):
        runner = mock.Mock(return_value=completed({'spawned': []}))
        self.assertEqual(tick.spawn_ready_cards(runner=runner), [])

    def test_nonzero_exit_returns_empty_and_does_not_raise(self):
        runner = mock.Mock(return_value=completed('', returncode=2, stderr='boom'))
        self.assertEqual(tick.spawn_ready_cards(runner=runner), [])

    def test_unparseable_output_returns_empty(self):
        runner = mock.Mock(return_value=completed('not json'))
        self.assertEqual(tick.spawn_ready_cards(runner=runner), [])

    def test_missing_binary_does_not_raise(self):
        runner = mock.Mock(side_effect=OSError('no hermes'))
        self.assertEqual(tick.spawn_ready_cards(runner=runner), [])

    def test_timeout_does_not_raise(self):
        runner = mock.Mock(side_effect=subprocess.TimeoutExpired('hermes', 120))
        self.assertEqual(tick.spawn_ready_cards(runner=runner), [])

    def test_dispatch_is_bounded(self):
        # A 3.7 GB box must not start an unbounded number of profiles per tick.
        runner = mock.Mock(return_value=completed({'spawned': []}))
        tick.spawn_ready_cards(runner=runner, limit=2)
        argv = runner.call_args[0][0]
        self.assertIn('--max', argv)
        self.assertEqual(argv[argv.index('--max') + 1], '2')

    def test_invokes_the_dispatch_wrapper(self):
        # The wrapper is what provisions scope proxies before spawning, so the tick must call it
        # rather than the bare kanban dispatch command.
        runner = mock.Mock(return_value=completed(''))
        tick.spawn_ready_cards(runner=runner)
        argv = runner.call_args[0][0]
        self.assertTrue(any('dispatch_with_scopes.py' in str(a) for a in argv),
                        f'expected the wrapper, got {argv}')


if __name__ == '__main__':
    unittest.main()
