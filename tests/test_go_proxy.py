"""Tests for the Go module relay.

Go cannot dial a unix socket, so a loopback TCP relay forwards its module fetches to the scope
proxy. The relay must add a hop, not a hole: every request still goes through proxy
authorization, and the destination must never be the relay itself.
"""
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import go_proxy


class RelayTests(unittest.TestCase):
    def check_request(self, host, path, expected):
        client = mock.Mock()
        client.recv.return_value = f'GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n'.encode()
        with mock.patch.object(go_proxy, 'scope_client', wraps=go_proxy.scope_client) as proxy:
            proxy.get.return_value = (200, {}, b'ok')
            proxy.connect_tunnel.side_effect = AssertionError('unexpected tunnel')
            go_proxy._handle(client, 'modules.test')
            proxy.get.assert_called_once_with(f'https://{expected}{path}')
            proxy.connect_tunnel.assert_not_called()
        self.assertTrue(client.sendall.call_args.args[0].endswith(b'\r\n\r\nok'))
        client.close.assert_called_once()

    def test_plain_path_is_routed_to_configured_upstream_except_for_explicit_host(self):
        for host in ('127.0.0.1:43085', 'localhost:43085', ''):
            with self.subTest(host=host):
                self.check_request(host, '/module/@v/list', 'modules.test')
        self.check_request('mirror.test', '/module/@v/list', 'mirror.test')

    def test_module_paths_are_preserved(self):
        for suffix in ('@v/list', '@v/v0.9.1.zip', '@v/v0.9.1.info', '@latest'):
            with self.subTest(suffix=suffix):
                self.check_request('localhost:43085', '/example.test/pkg/' + suffix, 'modules.test')

    def test_relay_reports_the_upstream_it_uses(self):
        for args, upstream in (([], 'proxy.golang.org'), (['--upstream', 'modules.test'], 'modules.test')):
            with self.subTest(upstream=upstream), mock.patch.object(sys, 'argv', ['go_proxy.py', *args]), \
                    mock.patch.object(go_proxy.scope_client, 'socket_path'), \
                    mock.patch.object(go_proxy.socket, 'socket') as socket, \
                    mock.patch.object(go_proxy.threading, 'Thread') as thread, \
                    redirect_stdout(io.StringIO()) as output:
                server = socket.return_value
                server.getsockname.return_value = ('127.0.0.1', 43210)
                conn = mock.Mock()
                server.accept.side_effect = [(conn, ('127.0.0.1', 12345)), KeyboardInterrupt]
                self.assertEqual(go_proxy.main(), 0)
                self.assertEqual(json.loads(output.getvalue())['upstream'], upstream)
                self.assertEqual(thread.call_args.kwargs['args'], (conn, upstream))
                server.close.assert_called_once()


if __name__ == '__main__':
    unittest.main()
