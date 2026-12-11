"""End-to-end: a sandbox with the scope proxy mounted reaches only authorized destinations.

Offline. A loopback HTTP server owned by this script stands in for the target; the proxy
authorizes by host, so the scope names that host and the proxy's upstream connect is mapped
to the local listener.
"""
import os
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_WS = _HERE.parent
_HERMES_ROOT = Path(os.environ.get('HERMES_ROOT', str(Path.home() / '.hermes')))
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_WS))
sys.path.insert(0, os.environ.get('HERMES_AGENT_DIR', str(_HERMES_ROOT / 'hermes-agent')))
import scope_proxy  # noqa: E402
import scope_guard  # noqa: E402

import datetime


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'UPSTREAM-OK'
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main():
    upstream = HTTPServer(('127.0.0.1', 0), Handler)
    up_port = upstream.server_address[1]
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    scratch = _HERMES_ROOT / 'profiles' / 'bounty' / 'cache' / 'scratch'
    scratch.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.mkdtemp(dir=str(scratch))
    sock_dir = Path(tmp) / 'proxy'
    sock_dir.mkdir(mode=0o700)
    sock_path = sock_dir / 'proxy.sock'

    scope = dict(
        status='active', allow_active_testing=True, program_name='Synthetic',
        program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
        verified_at='2026-01-01T00:00:00Z', in_scope=['*.example.test'],
        out_of_scope=[], rate_limits={'requests_per_second': 100}, notes='synthetic',
        source_assets=[], cash_paying=True, policy_evidence='synthetic',
        cash_bounty_verified=True,
        eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                   excluded_paths=[], bounty_eligible=True)],
    )
    now = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)

    def connect(addr, timeout=None):
        # Map every authorized host to the local stand-in listener.
        return socket.create_connection(('127.0.0.1', up_port), timeout=timeout)

    proxy = scope_proxy.ScopeProxy(scope, now=now, connect=connect)
    server = scope_proxy.serve(str(sock_path), proxy)

    # Build a real sandbox with the proxy mounted.
    from sandbox_backend import BubblewrapEnvironment
    case = Path(tmp) / 'case'
    case.mkdir()
    env = BubblewrapEnvironment(
        bwrap_path='/usr/bin/bwrap', state_root=Path(tmp) / 'state',
        protected=(), task_id='proxy-proof-2', cwd='/workspace', timeout=60,
        workspace=case, proxy_socket=sock_path)
    try:
        inner = Path(tmp) / 'inner.py'
        inner.write_text(
            "import socket\n"
            "def call(head):\n"
            "    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "    s.settimeout(10)\n"
            "    s.connect('/run/scope-proxy/proxy.sock')\n"
            "    s.sendall(head)\n"
            "    data = s.recv(300)\n"
            "    s.close()\n"
            "    return data\n"
            "r = call(b'CONNECT www.example.test:443 HTTP/1.1\\r\\n\\r\\n')\n"
            "print('ALLOWED:', r.split(b'\\r\\n')[0].decode())\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "s.settimeout(10)\n"
            "s.connect('/run/scope-proxy/proxy.sock')\n"
            "s.sendall(b'CONNECT www.example.test:443 HTTP/1.1\\r\\n\\r\\n')\n"
            "s.recv(100)\n"
            "s.sendall(b'GET / HTTP/1.1\\r\\nHost: www.example.test\\r\\n\\r\\n')\n"
            "buf = b''\n"
            "while b'UPSTREAM-OK' not in buf:\n"
            "    chunk = s.recv(300)\n"
            "    if not chunk:\n"
            "        break\n"
            "    buf += chunk\n"
            "print('BODY:', buf.decode(errors='replace').split('\\r\\n\\r\\n')[-1])\n"
            "s.close()\n"
            "print('DENIED:', call(b'CONNECT evil.test:443 HTTP/1.1\\r\\n\\r\\n').split(b'\\r\\n')[0].decode())\n"
            "print('PORT22:', call(b'CONNECT www.example.test:22 HTTP/1.1\\r\\n\\r\\n').split(b'\\r\\n')[0].decode())\n"
        )
        # The inner script must be readable inside the sandbox: copy it into the workspace.
        (case / 'inner.py').write_text(inner.read_text())
        r = env.execute("python3 /workspace/inner.py")
        print(r['output'])
        print('--- direct egress attempt (no proxy) ---')
        r2 = env.execute("python3 -c \"import socket;s=socket.socket();s.settimeout(3);"
                         "print(s.connect_ex(('1.1.1.1',443)))\"")
        print('direct connect_ex:', r2['output'].strip(), '(non-zero = no route)')
    finally:
        env.cleanup()
        server.shutdown()
        upstream.shutdown()


if __name__ == '__main__':
    main()
