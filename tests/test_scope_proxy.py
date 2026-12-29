"""Offline tests for the scope-enforcing egress proxy.

No target is contacted: a loopback listener owned by the test stands in for the upstream, and
the proxy's ``connect`` is either that listener or a stub that records and refuses.
"""
import datetime
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import scope_guard  # noqa: E402
import scope_proxy  # noqa: E402

NOW = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)


def scope(**overrides):
    base = dict(
        status='active', allow_active_testing=True, program_name='Synthetic',
        program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
        verified_at='2026-01-01T00:00:00Z', in_scope=['*.example.test', 'example.test'],
        out_of_scope=['private.example.test'], rate_limits={}, notes='synthetic',
        source_assets=[], cash_paying=True, policy_evidence='synthetic policy',
        cash_bounty_verified=True,
        eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                   excluded_paths=['/admin/'], bounty_eligible=True),
                              dict(origin='https://api.example.test', paths=['/v1/'],
                                   excluded_paths=[], bounty_eligible=True)],
    )
    base.update(overrides)
    return base


class FakeUpstream:
    """A loopback listener that answers one request, so forwarding can be observed."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.received = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        try:
            conn, _ = self.sock.accept()
        except OSError:
            return
        with conn:
            data = conn.recv(4096)
            self.received.append(data)
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok')

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class ProxyTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.sock_path = str(self.dir / 'proxy.sock')
        self.connections = []

    def make_proxy(self, scope_obj=None, **kw):
        """A proxy whose upstream connect is a stub that records the destination.

        The stub returns a connected socketpair end, so a client sees 200 and forwarding is
        exercised without any real network destination.
        """
        def connect(addr, timeout=None):
            self.connections.append(addr)
            ours, theirs = socket.socketpair()
            theirs.close()
            return ours
        proxy = scope_proxy.ScopeProxy(scope_obj or scope(), now=NOW, connect=connect, **kw)
        server = scope_proxy.serve(self.sock_path, proxy)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return proxy

    def request(self, head: bytes, timeout=5) -> bytes:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(self.sock_path)
        try:
            s.sendall(head)
            chunks = []
            while True:
                try:
                    data = s.recv(4096)
                except socket.timeout:
                    break
                if not data:
                    break
                chunks.append(data)
            return b''.join(chunks)
        finally:
            s.close()


class AuthorizationTests(ProxyTestCase):
    def test_in_scope_connect_is_allowed(self):
        self.make_proxy()
        resp = self.request(b'CONNECT www.example.test:443 HTTP/1.1\r\nHost: www.example.test\r\n\r\n')
        self.assertIn(b'200', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [('www.example.test', 443)])

    def test_out_of_scope_host_is_denied_before_any_connection(self):
        self.make_proxy()
        resp = self.request(b'CONNECT evil.test:443 HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertIn(b'denied by scope proxy', resp)
        self.assertEqual(self.connections, [], 'a denied host must never be connected')

    def test_excluded_subdomain_is_denied(self):
        self.make_proxy()
        resp = self.request(b'CONNECT private.example.test:443 HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_wildcard_scope_does_not_authorize_an_unlisted_origin(self):
        # in_scope has *.example.test, but eligible_http_assets names only two exact origins.
        self.make_proxy()
        resp = self.request(b'CONNECT other.example.test:443 HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_plain_request_is_authorized_by_full_url_including_path(self):
        self.make_proxy()
        resp = self.request(b'GET https://api.example.test/v1/thing HTTP/1.1\r\nHost: api.example.test\r\n\r\n')
        self.assertNotIn(b'403', resp)
        self.assertEqual(self.connections, [('api.example.test', 443)])

    def test_plain_request_outside_the_asset_path_prefix_is_denied(self):
        self.make_proxy()
        resp = self.request(b'GET https://api.example.test/v2/thing HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_excluded_path_is_denied(self):
        self.make_proxy()
        resp = self.request(b'GET https://www.example.test/admin/panel HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_stale_scope_denies_every_destination(self):
        stale = scope(verified_at='2025-12-01T00:00:00Z')
        self.make_proxy(stale)
        resp = self.request(b'CONNECT www.example.test:443 HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertIn(b'stale', resp)
        self.assertEqual(self.connections, [])

    def test_non_cash_program_denies(self):
        self.make_proxy(scope(cash_paying=False))
        resp = self.request(b'CONNECT www.example.test:443 HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_inactive_program_denies(self):
        self.make_proxy(scope(status='inactive'))
        resp = self.request(b'CONNECT www.example.test:443 HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])


class RequestParsingTests(ProxyTestCase):
    def test_port_other_than_443_or_80_is_refused(self):
        self.make_proxy()
        for target in (b'CONNECT www.example.test:22 HTTP/1.1\r\n\r\n',
                       b'CONNECT www.example.test:8080 HTTP/1.1\r\n\r\n',
                       b'CONNECT www.example.test:5432 HTTP/1.1\r\n\r\n'):
            with self.subTest(target=target):
                resp = self.request(target)
                self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_connect_target_without_port_is_refused(self):
        self.make_proxy()
        resp = self.request(b'CONNECT www.example.test HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_connect_target_with_credentials_is_refused(self):
        self.make_proxy()
        resp = self.request(b'CONNECT user:pass@www.example.test:443 HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_relative_request_target_is_refused(self):
        self.make_proxy()
        resp = self.request(b'GET /relative HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_malformed_request_line_is_refused(self):
        self.make_proxy()
        for head in (b'GARBAGE\r\n\r\n', b'GET\r\n\r\n', b'GET https://x.test/ NOTHTTP\r\n\r\n'):
            with self.subTest(head=head):
                resp = self.request(head)
                self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_oversized_head_is_refused(self):
        self.make_proxy()
        resp = self.request(b'GET https://www.example.test/ HTTP/1.1\r\nX: ' + b'a' * 20000 + b'\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_split_authority_rejects_bad_shapes(self):
        for target in ('host', 'host:', ':443', 'host:abc', 'u:p@host:443', 'host:44 3'):
            with self.subTest(target=target), self.assertRaises(scope_proxy.ProxyDenied):
                scope_proxy.split_authority(target)
        self.assertEqual(scope_proxy.split_authority('host:443'), ('host', 443))


class RateLimitTests(ProxyTestCase):
    def start_paced_proxy(self):
        now = [100.0]
        slept = []

        def sleep(n):
            slept.append(n)
            now[0] += n

        limiter = scope_guard.RateLimiter(2.0, clock=lambda: now[0], sleep=sleep)
        fixture = scope()
        # CONNECT requires permission for the origin root on both test hosts.
        fixture['eligible_http_assets'][1]['paths'] = ['/']
        self.make_proxy(fixture, limiter=limiter)
        return slept

    def check_connect(self, host, status):
        reply = self.request(f'CONNECT {host}:443 HTTP/1.1\r\n\r\n'.encode())
        self.assertIn(status, reply.split(b'\r\n')[0])

    def test_requests_to_one_host_are_paced(self):
        slept = self.start_paced_proxy()
        for _ in range(3):
            self.check_connect('www.example.test', b'200')
        self.assertEqual(slept, [2.0, 2.0])

    def test_different_hosts_are_paced_independently(self):
        slept = self.start_paced_proxy()
        self.check_connect('www.example.test', b'200')
        self.check_connect('api.example.test', b'200')
        self.assertEqual(slept, [])

    def test_published_limit_is_honoured(self):
        proxy = scope_proxy.ScopeProxy(scope(rate_limits={'requests_per_second': 0.25}), now=NOW)
        self.assertEqual(proxy.limiter.interval, 4.0)

    def test_denied_request_does_not_consume_a_rate_slot(self):
        slept = self.start_paced_proxy()
        self.check_connect('www.example.test', b'200')
        denied = self.request(b'GET https://www.example.test/admin/panel HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', denied.split(b'\r\n')[0])
        self.assertEqual(slept, [])
        self.assertEqual(self.connections, [('www.example.test', 443)])


class ForwardingTests(ProxyTestCase):
    def test_connect_tunnel_forwards_bytes_both_ways(self):
        upstream = FakeUpstream()
        self.addCleanup(upstream.close)
        proxy = scope_proxy.ScopeProxy(
            scope(), now=NOW,
            connect=lambda addr, timeout=None: socket.create_connection(('127.0.0.1', upstream.port)))
        server = scope_proxy.serve(self.sock_path, proxy)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(self.sock_path)
        try:
            s.sendall(b'CONNECT www.example.test:443 HTTP/1.1\r\n\r\n')
            head = s.recv(1024)
            self.assertIn(b'200', head)
            s.sendall(b'GET / HTTP/1.1\r\nHost: www.example.test\r\n\r\n')
            data = s.recv(4096)
            self.assertIn(b'200 OK', data)
        finally:
            s.close()
        self.assertTrue(upstream.received, 'the upstream saw no request')

    def test_upstream_failure_is_502_not_a_crash(self):
        proxy = scope_proxy.ScopeProxy(
            scope(), now=NOW,
            connect=lambda addr, timeout=None: (_ for _ in ()).throw(ConnectionRefusedError('nope')))
        server = scope_proxy.serve(self.sock_path, proxy)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        resp = self.request(b'CONNECT www.example.test:443 HTTP/1.1\r\n\r\n')
        self.assertIn(b'502', resp.split(b'\r\n')[0])


class AuditTests(ProxyTestCase):
    def test_each_decision_is_recorded(self):
        audit_path = self.dir / 'audit.jsonl'
        audit = audit_path.open('w', encoding='utf-8')
        self.addCleanup(audit.close)
        self.make_proxy(audit=audit)
        self.request(b'CONNECT www.example.test:443 HTTP/1.1\r\n\r\n')
        self.request(b'CONNECT evil.test:443 HTTP/1.1\r\n\r\n')
        audit.flush()
        lines = [json.loads(l) for l in audit_path.read_text().splitlines() if l.strip()]
        decisions = [l['decision'] for l in lines]
        self.assertIn('allow', decisions)
        self.assertIn('deny', decisions)
        self.assertTrue(any('evil.test' in l['detail'] for l in lines))


class SocketLifecycleTests(ProxyTestCase):
    def test_socket_is_owner_only(self):
        self.make_proxy()
        mode = os.stat(self.sock_path).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_regular_file_is_preserved(self):
        Path(self.sock_path).write_text('not a socket')
        with self.assertRaises(RuntimeError):
            scope_proxy.serve(self.sock_path, scope_proxy.ScopeProxy(scope(), now=NOW))
        self.assertEqual(Path(self.sock_path).read_text(), 'not a socket')

    def test_serve_creates_the_parent_directory(self):
        nested = str(self.dir / 'a' / 'b' / 'proxy.sock')
        server = scope_proxy.serve(nested, scope_proxy.ScopeProxy(scope(), now=NOW))
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.assertTrue(Path(nested).exists())


class DirectoryModeTests(ProxyTestCase):
    """Directory-read mode: GET and Git fetch POST, allowlisted host and path, never a CONNECT tunnel."""

    def make_directory_proxy(self, **kw):
        kw.setdefault('directory_hosts', ['hackerone.com'])
        kw.setdefault('directory_paths', ['/'])
        return self.make_proxy(**kw)

    def test_get_to_the_directory_host_is_allowed(self):
        self.make_directory_proxy()
        resp = self.request(b'GET https://hackerone.com/programs HTTP/1.1\r\nHost: hackerone.com\r\n\r\n')
        self.assertNotIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [('hackerone.com', 443)])

    def test_connect_tunnel_is_never_allowed_in_directory_mode(self):
        # A tunnel hides the path, so it could reach any path on the host.
        self.make_directory_proxy()
        resp = self.request(b'CONNECT hackerone.com:443 HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_non_get_methods_are_refused_on_an_ordinary_path(self):
        self.make_directory_proxy()
        for method in (b'POST', b'PUT', b'DELETE', b'PATCH'):
            with self.subTest(method=method):
                resp = self.request(method + b' https://hackerone.com/x HTTP/1.1\r\n\r\n')
                self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_other_hosts_are_refused(self):
        self.make_directory_proxy()
        for host in (b'evil.test', b'api.hackerone.com', b'hackerone.com.evil.test'):
            with self.subTest(host=host):
                resp = self.request(b'GET https://' + host + b'/x HTTP/1.1\r\n\r\n')
                self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_path_prefix_is_enforced(self):
        self.make_directory_proxy(directory_paths=['/programs'])
        ok = self.request(b'GET https://hackerone.com/programs/x HTTP/1.1\r\n\r\n')
        self.assertNotIn(b'403', ok.split(b'\r\n')[0])
        self.assertEqual(self.connections, [('hackerone.com', 443)])
        bad = self.request(b'GET https://hackerone.com/admin HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', bad.split(b'\r\n')[0])

    def test_git_upload_pack_post_is_allowed(self):
        # git's smart-HTTP fetch is a POST to /repo.git/git-upload-pack. Without it a worker
        # cannot clone a pinned ref, so it cannot produce a reproducible PoC or fix.
        self.make_directory_proxy()
        resp = self.request(b'POST https://hackerone.com/o/r.git/git-upload-pack HTTP/1.1\r\n\r\n')
        self.assertNotIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [('hackerone.com', 443)])

    def test_git_receive_pack_post_is_refused(self):
        # A push is a write and must never be authorized.
        self.make_directory_proxy()
        resp = self.request(b'POST https://hackerone.com/o/r.git/git-receive-pack HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])

    def test_other_posts_are_still_refused(self):
        self.make_directory_proxy()
        for path in ('/graphql', '/api/v1/thing', '/submit'):
            with self.subTest(path=path):
                resp = self.request(f'POST https://hackerone.com{path} HTTP/1.1\r\n\r\n'.encode())
                self.assertIn(b'403', resp.split(b'\r\n')[0], path)
                self.assertEqual(self.connections, [])

    def test_query_strings_are_allowed_for_sitemap_enumeration(self):
        # The sitemap index needs ?first=a..z to list program handles; without it the directory
        # cannot be enumerated at all.
        self.make_directory_proxy()
        resp = self.request(b'GET https://hackerone.com/sitemap.xml?first=v HTTP/1.1\r\n\r\n')
        self.assertNotIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [('hackerone.com', 443)])

    def test_query_string_cannot_smuggle_a_destination(self):
        # A query must stay inert: no absolute URL, no authority, no encoded traversal.
        self.make_directory_proxy()
        for query in ('next=https://evil.test/', 'next=//evil.test/', 'p=../admin',
                      'p=%2e%2e%2fadmin', 'p=..%2fadmin'):
            with self.subTest(query=query):
                resp = self.request(f'GET https://hackerone.com/x?{query} HTTP/1.1\r\n\r\n'
                                    .encode())
                self.assertIn(b'403', resp.split(b'\r\n')[0], query)
                self.assertEqual(self.connections, [])

    def test_plain_http_is_refused(self):
        self.make_directory_proxy()
        resp = self.request(b'GET http://hackerone.com/programs HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])

    def test_directory_mode_does_not_widen_the_target_scope(self):
        # An out-of-scope host stays refused even with directory mode on.
        self.make_directory_proxy()
        resp = self.request(b'GET https://evil.test/ HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])
        self.assertEqual(self.connections, [])
        # And a host that IS in the target scope is still allowed by the normal path.
        ok = self.request(b'GET https://www.example.test/ HTTP/1.1\r\n\r\n')
        self.assertNotIn(b'403', ok.split(b'\r\n')[0])
        self.assertEqual(self.connections, [('www.example.test', 443)])

    def test_without_directory_mode_everything_is_refused(self):
        self.make_proxy()  # no directory_hosts
        resp = self.request(b'GET https://hackerone.com/programs HTTP/1.1\r\n\r\n')
        self.assertIn(b'403', resp.split(b'\r\n')[0])


class OriginFormTests(unittest.TestCase):
    """An absolute-URI proxy request must be rewritten to origin-form for the upstream."""

    def test_absolute_uri_becomes_origin_form(self):
        head = b'GET https://hackerone.com/programs HTTP/1.1\r\nHost: hackerone.com\r\n\r\n'
        out = scope_proxy._origin_form(head, 'https://hackerone.com/programs')
        self.assertTrue(out.startswith(b'GET /programs HTTP/1.1\r\n'), out)
        self.assertIn(b'Host: hackerone.com', out)

    def test_query_string_is_preserved(self):
        head = b'GET https://h.example.test/a?b=1 HTTP/1.1\r\n\r\n'
        out = scope_proxy._origin_form(head, 'https://h.example.test/a?b=1')
        self.assertTrue(out.startswith(b'GET /a?b=1 HTTP/1.1'), out)

    def test_empty_path_becomes_slash(self):
        head = b'GET https://hackerone.com HTTP/1.1\r\n\r\n'
        out = scope_proxy._origin_form(head, 'https://hackerone.com')
        self.assertTrue(out.startswith(b'GET / HTTP/1.1'), out)

    def test_malformed_head_is_returned_unchanged(self):
        head = b'GARBAGE\r\n\r\n'
        self.assertEqual(scope_proxy._origin_form(head, 'https://h.example.test/'), head)


class RepoPinningTests(unittest.TestCase):
    """Host-level allowlisting let a source task read ANY repo on raw.githubusercontent.com.

    A WordPress run fetched WordPress/Gutenberg while its scope pinned Basecamp. The host was
    allowed, so the path check passed. Restrict GitHub reads to the pinned repositories.
    """

    def _proxy(self, assets):
        scope = {
            'status': 'active', 'allow_active_testing': False, 'program_name': 'p',
            'program_url': 'https://hackerone.com/p', 'policy_url': 'https://hackerone.com/p',
            'verified_at': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'in_scope': [], 'out_of_scope': [], 'rate_limits': {}, 'notes': 'x',
            'source_assets': assets,
        }
        hosts = scope_guard.source_hosts(scope)
        return scope_proxy.ScopeProxy(scope, directory_hosts=hosts, directory_paths=['/'])

    def test_pinned_repo_is_allowed(self):
        proxy = self._proxy([{'url': 'https://github.com/basecamp/trix', 'ref': 'v2.1.19'}])
        self.assertEqual(
            proxy.authorize_request(
                'https://raw.githubusercontent.com/basecamp/trix/v2.1.19/src/x.js'), 'raw.githubusercontent.com')

    def test_unpinned_repo_is_denied(self):
        proxy = self._proxy([{'url': 'https://github.com/basecamp/trix', 'ref': 'v2.1.19'}])
        with self.assertRaises(scope_proxy.ProxyDenied):
            proxy.authorize_request('https://raw.githubusercontent.com/WordPress/gutenberg/x/y.ts')

    def test_api_for_pinned_repo_is_allowed(self):
        proxy = self._proxy([{'url': 'https://github.com/basecamp/trix', 'ref': 'v2.1.19'}])
        self.assertEqual(
            proxy.authorize_request('https://api.github.com/repos/basecamp/trix/tags'),
            'api.github.com')

    def test_api_for_unpinned_repo_is_denied(self):
        proxy = self._proxy([{'url': 'https://github.com/basecamp/trix', 'ref': 'v2.1.19'}])
        with self.assertRaises(scope_proxy.ProxyDenied):
            proxy.authorize_request('https://api.github.com/repos/WordPress/gutenberg/issues')

    def test_multiple_pinned_repos_all_allowed(self):
        proxy = self._proxy([
            {'url': 'https://github.com/basecamp/trix', 'ref': 'v1'},
            {'url': 'https://github.com/basecamp/stimulus', 'ref': 'v2'},
        ])
        for url in ('https://raw.githubusercontent.com/basecamp/trix/v1/a.js',
                    'https://raw.githubusercontent.com/basecamp/stimulus/v2/b.js'):
            self.assertIsNotNone(proxy.authorize_request(url), url)

    def test_no_assets_means_no_restriction(self):
        # A directory-only scope (the Scout) has no pinned repos and keeps its host allowlist.
        scope = {
            'status': 'active', 'allow_active_testing': False, 'program_name': 'p',
            'program_url': 'https://hackerone.com/p', 'policy_url': 'https://hackerone.com/p',
            'verified_at': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
            'in_scope': [], 'out_of_scope': [], 'rate_limits': {}, 'notes': 'x',
            'source_assets': [],
        }
        proxy = scope_proxy.ScopeProxy(scope,
                                       directory_hosts=['raw.githubusercontent.com'],
                                       directory_paths=['/'])
        self.assertIsNotNone(proxy.authorize_request(
            'https://raw.githubusercontent.com/anything/at/all/x.js'))


if __name__ == '__main__':
    unittest.main()
