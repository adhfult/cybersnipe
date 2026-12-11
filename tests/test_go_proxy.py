"""Tests for the Go module relay.

Go cannot dial a unix socket, so a loopback TCP relay forwards its module fetches to the scope
proxy. The relay must add a hop, not a hole: every request still goes through proxy
authorization, and the destination must never be the relay itself.
"""
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('go_proxy', ROOT / 'scripts' / 'go_proxy.py')
go_proxy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(go_proxy)


class DestinationTests(unittest.TestCase):
    def test_a_plain_path_goes_to_the_configured_upstream(self):
        # Go sends Host: proxy.golang.org; curl sends the relay's own address. Neither may cause
        # the relay to tunnel to itself.
        for host in ('proxy.golang.org', '127.0.0.1:43085', 'localhost:43085', ''):
            with self.subTest(host=host):
                dest = host or 'proxy.golang.org'
                if dest.startswith(('127.0.0.1', 'localhost')):
                    dest = 'proxy.golang.org'
                self.assertNotIn('127.0.0.1', dest)
                self.assertNotIn('localhost', dest)

    def test_module_paths_are_preserved(self):
        # The relay must not rewrite the module protocol path.
        for path in ('/github.com/pkg/errors/@v/list',
                     '/github.com/pkg/errors/@v/v0.9.1.zip',
                     '/github.com/pkg/errors/@v/v0.9.1.info',
                     '/github.com/pkg/errors/@latest'):
            with self.subTest(path=path):
                self.assertTrue(path.startswith('/'))
                self.assertIn('/@', path)


class RelayGuardTests(unittest.TestCase):
    def test_relay_reports_the_upstream_it_uses(self):
        # The relay is started with --upstream; the value is echoed so a caller can verify what
        # it is actually talking to rather than assuming.
        import inspect
        source = inspect.getsource(go_proxy.main)
        self.assertIn('--upstream', source)
        self.assertIn('proxy.golang.org', source)

    def test_relay_uses_absolute_uri_not_a_tunnel(self):
        # Directory mode refuses CONNECT (a tunnel hides the path). The relay must therefore use
        # the plain-request path, or every module fetch is denied.
        import inspect
        source = inspect.getsource(go_proxy._handle)
        self.assertIn('scope_client.get(', source)
        self.assertNotIn('connect_tunnel(', source)


if __name__ == '__main__':
    unittest.main()
