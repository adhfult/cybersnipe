"""Backend integration tests for the scope-proxy mount (offline, real bwrap)."""
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parents[1]
for p in (str(WORKSPACE), str(WORKSPACE / 'scripts'), os.environ.get('HERMES_AGENT_DIR', str(Path.home() / '.hermes' / 'hermes-agent'))):
    if p not in sys.path:
        sys.path.insert(0, p)

import sandbox_backend as sb  # noqa: E402
import scope_proxy  # noqa: E402
import scope_guard  # noqa: E402
import datetime  # noqa: E402


def make_scope():
    return dict(
        status='active', allow_active_testing=True, program_name='Synthetic',
        program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
        verified_at='2026-01-01T00:00:00Z', in_scope=['*.example.test'], out_of_scope=[],
        rate_limits={}, notes='synthetic', source_assets=[], cash_paying=True,
        policy_evidence='synthetic', cash_bounty_verified=True,
        eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                   excluded_paths=[], bounty_eligible=True)],
    )


class ProxyMountTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.envs = []

    def tearDown(self):
        for env in self.envs:
            try:
                env.cleanup()
            except Exception:
                pass

    def live_socket(self):
        """A real listening unix socket in its own directory."""
        d = self.root / 'proxy'
        d.mkdir(mode=0o700)
        path = d / 'proxy.sock'
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(path))
        s.listen(1)
        self.addCleanup(s.close)
        return path

    def make(self, **kw):
        kw.setdefault('bwrap_path', sb.DEFAULT_BWRAP)
        kw.setdefault('state_root', self.root / 'state')
        kw.setdefault('protected', ())
        kw.setdefault('task_id', 'proxy-task')
        kw.setdefault('cwd', '/workspace')
        kw.setdefault('timeout', 60)
        kw.setdefault('workspace', self.root / 'case')
        Path(kw['workspace']).mkdir(exist_ok=True)
        env = sb.BubblewrapEnvironment(**kw)
        self.envs.append(env)
        return env

    def test_without_a_proxy_the_sandbox_has_no_egress_and_no_proxy_env(self):
        env = self.make()
        r = env.execute("echo \"proxy=[$HTTPS_PROXY]\"; echo \"sock=[$HERMES_SCOPE_PROXY_SOCKET]\"; "
                        "ls /run/scope-proxy 2>&1")
        out = r['output']
        self.assertIn('proxy=[]', out)
        self.assertIn('sock=[]', out)
        self.assertIn('No such file or directory', out)

    def test_proxy_socket_is_mounted_and_advertised(self):
        sock = self.live_socket()
        env = self.make(proxy_socket=sock)
        r = env.execute("echo \"sock=[$HERMES_SCOPE_PROXY_SOCKET]\"; "
                        "test -S /run/scope-proxy/proxy.sock && echo SOCKET_PRESENT; "
                        "echo \"https=[$HTTPS_PROXY]\"")
        out = r['output']
        self.assertIn('SOCKET_PRESENT', out)
        self.assertIn('sock=[/run/scope-proxy/proxy.sock]', out)
        self.assertIn('https=[unix:/run/scope-proxy/proxy.sock]', out)

    def test_sandbox_still_has_no_network_interface_with_a_proxy(self):
        sock = self.live_socket()
        env = self.make(proxy_socket=sock)
        r = env.execute("cat /proc/net/dev | tail -n +3 | cut -d: -f1 | tr -d ' ' | tr '\\n' ','; "
                        "echo; tail -n +2 /proc/net/route | wc -l")
        out = r['output']
        self.assertIn('lo,', out)
        self.assertTrue(out.strip().endswith('0'), out)

    def test_proxy_directory_with_other_entries_is_refused(self):
        sock = self.live_socket()
        (sock.parent / 'extra.txt').write_text('x')
        with self.assertRaises(sb.SandboxPolicyError):
            self.make(proxy_socket=sock)

    def test_non_socket_proxy_path_is_refused(self):
        f = self.root / 'notasock'
        f.write_text('x')
        with self.assertRaises(sb.SandboxPolicyError):
            self.make(proxy_socket=f)

    def test_missing_proxy_socket_is_refused(self):
        with self.assertRaises(sb.SandboxPolicyError):
            self.make(proxy_socket=self.root / 'nope' / 'proxy.sock')

    def test_relative_proxy_path_is_refused(self):
        with self.assertRaises(sb.SandboxPolicyError):
            self.make(proxy_socket='proxy.sock')

    def test_socket_replaced_after_creation_blocks_the_next_spawn(self):
        sock = self.live_socket()
        env = self.make(proxy_socket=sock)
        self.assertEqual(env.execute('echo ok')['returncode'], 0)
        sock.unlink()
        sock.write_text('not a socket now')
        with self.assertRaises(sb.SandboxIsolationError):
            env.execute('echo should-not-run')

    def test_build_argv_adds_proxy_bind_and_env_only_when_given(self):
        base = sb.build_bwrap_argv('/usr/bin/bwrap', Path('/w'), Path('/h'), Path('/t'))
        self.assertNotIn('HTTPS_PROXY', base)
        self.assertNotIn(sb.SANDBOX_PROXY_DIR, ' '.join(base))
        with_proxy = sb.build_bwrap_argv('/usr/bin/bwrap', Path('/w'), Path('/h'), Path('/t'),
                                         proxy_socket=Path('/run/x/proxy.sock'))
        joined = ' '.join(with_proxy)
        self.assertIn('/run/x', joined)
        self.assertIn('HTTPS_PROXY', joined)
        self.assertIn(sb.PROXY_SOCKET_ENV, joined)


class ProxyEndToEndTests(unittest.TestCase):
    """A sandbox talks to the real proxy: allowed host tunnels, denied host refuses."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.envs = []

    def tearDown(self):
        for env in self.envs:
            try:
                env.cleanup()
            except Exception:
                pass

    def test_allowed_and_denied_through_the_mounted_socket(self):
        d = self.root / 'proxy'
        d.mkdir(mode=0o700)
        sock_path = d / 'proxy.sock'
        now = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)

        def connect(addr, timeout=None):
            ours, peer = socket.socketpair()
            peer.close()
            return ours

        proxy = scope_proxy.ScopeProxy(make_scope(), now=now, connect=connect)
        server = scope_proxy.serve(str(sock_path), proxy)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        case = self.root / 'case'
        case.mkdir()
        (case / 'inner.py').write_text(
            "import socket\n"
            "def call(head):\n"
            "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "    s.settimeout(10)\n"
            "    s.connect('/run/scope-proxy/proxy.sock')\n"
            "    s.sendall(head)\n"
            "    d = s.recv(200)\n"
            "    s.close()\n"
            "    return d.split(b'\\r\\n')[0].decode()\n"
            "print('ALLOWED:', call(b'CONNECT www.example.test:443 HTTP/1.1\\r\\n\\r\\n'))\n"
            "print('DENIED:', call(b'CONNECT evil.test:443 HTTP/1.1\\r\\n\\r\\n'))\n"
            "print('PORT:', call(b'CONNECT www.example.test:22 HTTP/1.1\\r\\n\\r\\n'))\n"
        )
        env = sb.BubblewrapEnvironment(
            bwrap_path=sb.DEFAULT_BWRAP, state_root=self.root / 'state', protected=(),
            task_id='e2e', cwd='/workspace', timeout=60, workspace=case, proxy_socket=sock_path)
        self.envs.append(env)
        out = env.execute('python3 /workspace/inner.py')['output']
        self.assertIn('ALLOWED: HTTP/1.1 200', out)
        self.assertIn('DENIED: HTTP/1.1 403', out)
        self.assertIn('PORT: HTTP/1.1 403', out)


if __name__ == '__main__':
    unittest.main()
