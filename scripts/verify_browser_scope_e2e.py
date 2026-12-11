"""End-to-end: browser-style traffic (loopback TCP proxy) inside a real sandbox.

Proves the browser path has the same controls as the terminal path: Chromium is pointed at a
loopback relay, the relay forwards to the scope proxy, and the proxy authorizes each host.
"""
import datetime
import os
import socket
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_WS = _HERE.parent
_HERMES_ROOT = Path(os.environ.get('HERMES_ROOT', str(Path.home() / '.hermes')))
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_WS))
sys.path.insert(0, os.environ.get('HERMES_AGENT_DIR', str(_HERMES_ROOT / 'hermes-agent')))

import scope_proxy
import sandbox_backend as sb

PROBE = r'''
import socket, sys, threading
sys.path.insert(0, '/workspace')
import scope_client

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 0))
srv.listen(8)
port = srv.getsockname()[1]
print('relay_port', port)


def loop():
    while True:
        try:
            c, _ = srv.accept()
        except OSError:
            return
        threading.Thread(target=scope_client._handle_loopback, args=(c,), daemon=True).start()


threading.Thread(target=loop, daemon=True).start()


def call(head):
    c = socket.create_connection(('127.0.0.1', port), timeout=10)
    c.sendall(head)
    d = c.recv(300)
    c.close()
    return d.split(b'\r\n')[0].decode()


print('ALLOWED:', call(b'CONNECT www.example.test:443 HTTP/1.1\r\n\r\n'))
print('DENIED:', call(b'CONNECT evil.test:443 HTTP/1.1\r\n\r\n'))
print('PORT22:', call(b'CONNECT www.example.test:22 HTTP/1.1\r\n\r\n'))
s = socket.socket()
s.settimeout(3)
print('direct_external:', s.connect_ex(('1.1.1.1', 443)))
'''


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'BROWSER-OK'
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
    tmp = Path(tempfile.mkdtemp(dir=str(scratch)))
    sock_dir = tmp / 'proxy'
    sock_dir.mkdir(mode=0o700)
    sock_path = sock_dir / 'proxy.sock'

    scope = dict(
        status='active', allow_active_testing=True, program_name='Synthetic',
        program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
        verified_at='2026-01-01T00:00:00Z', in_scope=['*.example.test'], out_of_scope=[],
        rate_limits={'requests_per_second': 1000}, notes='synthetic', source_assets=[],
        cash_paying=True, policy_evidence='synthetic', cash_bounty_verified=True,
        eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                   excluded_paths=[], bounty_eligible=True)],
    )
    now = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)

    def connect(addr, timeout=None):
        return socket.create_connection(('127.0.0.1', up_port), timeout=timeout)

    proxy = scope_proxy.ScopeProxy(scope, now=now, connect=connect)
    server = scope_proxy.serve(str(sock_path), proxy)

    case = tmp / 'case'
    case.mkdir()
    (case / 'scope_client.py').write_text(
        (_HERE / 'scope_client.py').read_text())
    (case / 'probe.py').write_text(PROBE)

    env = sb.BubblewrapEnvironment(
        bwrap_path=sb.DEFAULT_BWRAP, state_root=tmp / 'state', protected=(),
        task_id='browser-probe', cwd='/workspace', timeout=60,
        workspace=case, proxy_socket=sock_path)
    try:
        r = env.execute('python3 /workspace/probe.py')
        print(r['output'])
    finally:
        env.cleanup()
        server.shutdown()
        upstream.shutdown()


if __name__ == '__main__':
    main()
