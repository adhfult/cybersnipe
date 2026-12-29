"""Offline tests for the in-sandbox scope client.

A local TLS server with a throwaway self-signed certificate stands in for the target; the
proxy's upstream connect is mapped to it. No external host is contacted.
"""
import datetime
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[1]
for p in (str(WORKSPACE / 'scripts'),):
    if p not in sys.path:
        sys.path.insert(0, p)

import scope_client  # noqa: E402
import scope_proxy  # noqa: E402
import scope_guard  # noqa: E402

NOW = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)


def make_scope(**kw):
    base = dict(
        status='active', allow_active_testing=True, program_name='Synthetic',
        program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
        verified_at='2026-01-01T00:00:00Z', in_scope=['*.example.test'], out_of_scope=[],
        rate_limits={'requests_per_second': 1000}, notes='synthetic', source_assets=[],
        cash_paying=True, policy_evidence='synthetic', cash_bounty_verified=True,
        eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                   excluded_paths=[], bounty_eligible=True)],
    )
    base.update(kw)
    return base


def _have_openssl():
    from shutil import which
    return which('openssl') is not None


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.sock_dir = self.dir / 'proxy'
        self.sock_dir.mkdir(mode=0o700)
        self.sock = self.sock_dir / 'proxy.sock'
        self._old_env = os.environ.get(scope_client.SOCKET_ENV)
        os.environ[scope_client.SOCKET_ENV] = str(self.sock)
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        if self._old_env is None:
            os.environ.pop(scope_client.SOCKET_ENV, None)
        else:
            os.environ[scope_client.SOCKET_ENV] = self._old_env

    def start_proxy(self, scope=None, connect=None):
        def disconnected_peer(addr, timeout=None):
            ours, peer = socket.socketpair()
            peer.close()
            return ours

        proxy = scope_proxy.ScopeProxy(scope or make_scope(), now=NOW,
                                       connect=connect or disconnected_peer)
        server = scope_proxy.serve(str(self.sock), proxy)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return proxy

    def test_missing_socket_is_unavailable_not_denied(self):
        with self.assertRaises(scope_client.ProxyUnavailable):
            scope_client.connect_tunnel('www.example.test')

    def test_out_of_scope_host_raises_denied(self):
        self.start_proxy()
        with self.assertRaises(scope_client.Denied):
            scope_client.connect_tunnel('evil.test')

    def test_port_22_raises_denied(self):
        self.start_proxy()
        with self.assertRaises(scope_client.Denied):
            scope_client.connect_tunnel('www.example.test', 22)

    def test_in_scope_host_returns_a_tunnel(self):
        self.start_proxy()
        sock = scope_client.connect_tunnel('www.example.test')
        try:
            self.assertIsInstance(sock, socket.socket)
        finally:
            sock.close()

    def test_host_with_separator_is_rejected_locally(self):
        self.start_proxy()
        for bad in ('host:443', 'a/b'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                scope_client.connect_tunnel(bad)
        # An empty host is caught by the proxy itself, which denies it.
        with self.assertRaises(scope_client.Denied):
            scope_client.connect_tunnel('')

    def test_fetch_rejects_non_https(self):
        with self.assertRaises(ValueError):
            scope_client.fetch('http://www.example.test/')

    def test_cli_reports_denied_with_exit_2(self):
        self.start_proxy()
        r = subprocess.run([sys.executable, str(WORKSPACE / 'scripts' / 'scope_client.py'),
                            'https://evil.test/x'],
                           capture_output=True, text=True, timeout=30,
                           env={**os.environ, scope_client.SOCKET_ENV: str(self.sock)})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn('DENIED', r.stdout)


class DechunkTests(unittest.TestCase):
    """HackerOne's ?format=json routes answer chunked; the client must de-frame them."""

    def test_simple_chunks_are_joined(self):
        body = b'5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n'
        self.assertEqual(scope_client._dechunk(body), b'helloworld')

    def test_chunk_extensions_are_ignored(self):
        body = b'5;ext=1\r\nhello\r\n0\r\n\r\n'
        self.assertEqual(scope_client._dechunk(body), b'hello')

    def test_terminator_stops_decoding(self):
        body = b'3\r\nabc\r\n0\r\n\r\nTRAILING-GARBAGE'
        self.assertEqual(scope_client._dechunk(body), b'abc')

    def test_unframed_body_is_returned_unchanged(self):
        # A body that is not chunked at all must not be mangled.
        body = b'{"offers_bounties": true}'
        self.assertEqual(scope_client._dechunk(body), body)

    def test_json_payload_survives_round_trip(self):
        import json
        payload = json.dumps({'offers_bounties': True, 'resolved_report_count': 358}).encode()
        framed = b'%x\r\n' % len(payload) + payload + b'\r\n0\r\n\r\n'
        self.assertEqual(json.loads(scope_client._dechunk(framed)), json.loads(payload))


@unittest.skipUnless(_have_openssl(), 'openssl not available to mint a test certificate')
class TlsRoundTripTests(unittest.TestCase):
    """A real TLS request through the proxy, against a local self-signed server."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.sock_dir = self.dir / 'proxy'
        self.sock_dir.mkdir(mode=0o700)
        self.sock = self.sock_dir / 'proxy.sock'
        self._old_env = os.environ.get(scope_client.SOCKET_ENV)
        os.environ[scope_client.SOCKET_ENV] = str(self.sock)
        self.addCleanup(self._restore_env)
        self.cert, self.key = self._mint()

    def _restore_env(self):
        if self._old_env is None:
            os.environ.pop(scope_client.SOCKET_ENV, None)
        else:
            os.environ[scope_client.SOCKET_ENV] = self._old_env

    def _mint(self):
        cert = self.dir / 'cert.pem'
        key = self.dir / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(key), '-out', str(cert), '-days', '1',
                        '-subj', '/CN=www.example.test',
                        '-addext', 'subjectAltName=DNS:www.example.test'],
                       check=True, capture_output=True, timeout=60)
        return cert, key

    def _tls_server(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(self.cert), str(self.key))
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def serve():
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                try:
                    tls = ctx.wrap_socket(conn, server_side=True)
                    tls.recv(4096)
                    body = b'TLS-OK'
                    tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n' + body)
                    tls.close()
                except (OSError, ssl.SSLError):
                    pass

        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(srv.close)
        return port

    def test_fetch_through_proxy_returns_the_upstream_body(self):
        port = self._tls_server()
        proxy = scope_proxy.ScopeProxy(
            make_scope(), now=NOW,
            connect=lambda addr, timeout=None: socket.create_connection(('127.0.0.1', port), timeout=timeout))
        server = scope_proxy.serve(str(self.sock), proxy)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        # Trust the throwaway certificate for this call only.
        old = ssl.create_default_context
        ssl.create_default_context = lambda *a, **k: ssl._create_unverified_context()
        self.addCleanup(setattr, ssl, 'create_default_context', old)
        status, headers, body = scope_client.fetch('https://www.example.test/thing')
        self.assertEqual(status, 200)
        self.assertEqual(body, b'TLS-OK')


class LoopbackRelayTests(ClientTests):
    """Chromium needs host:port, so the relay exposes the proxy on loopback in the sandbox."""

    def _start_relay(self):
        import threading as _t
        srv_ready = _t.Event()
        holder = {}

        def run():
            import socket as _s
            srv = _s.socket(_s.AF_INET, _s.SOCK_STREAM)
            srv.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1)
            srv.bind(('127.0.0.1', 0))
            srv.listen(8)
            holder['port'] = srv.getsockname()[1]
            srv_ready.set()
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                _t.Thread(target=scope_client._handle_loopback, args=(conn,), daemon=True).start()

        _t.Thread(target=run, daemon=True).start()
        srv_ready.wait(5)
        self.addCleanup(lambda: None)
        return holder['port']

    def test_relay_denies_out_of_scope_host(self):
        self.start_proxy()
        port = self._start_relay()
        s = socket.create_connection(('127.0.0.1', port), timeout=10)
        try:
            s.sendall(b'CONNECT evil.test:443 HTTP/1.1\r\n\r\n')
            self.assertIn(b'403', s.recv(200).split(b'\r\n')[0])
        finally:
            s.close()

    def test_relay_allows_in_scope_host(self):
        self.start_proxy()
        port = self._start_relay()
        s = socket.create_connection(('127.0.0.1', port), timeout=10)
        try:
            s.sendall(b'CONNECT www.example.test:443 HTTP/1.1\r\n\r\n')
            self.assertIn(b'200', s.recv(200).split(b'\r\n')[0])
        finally:
            s.close()

    def test_relay_refuses_plain_http(self):
        self.start_proxy()
        port = self._start_relay()
        s = socket.create_connection(('127.0.0.1', port), timeout=10)
        try:
            s.sendall(b'GET http://www.example.test/x HTTP/1.1\r\n\r\n')
            self.assertIn(b'403', s.recv(200).split(b'\r\n')[0])
        finally:
            s.close()


if __name__ == '__main__':
    unittest.main()
