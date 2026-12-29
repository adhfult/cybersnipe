"""End-to-end: a sandbox with the scope proxy mounted reaches only authorized destinations.

Offline. A loopback HTTP server owned by this script stands in for the target; the proxy
authorizes by host, so the scope names that host and the proxy's upstream connect is mapped
to the local listener.
"""
from contextlib import ExitStack
import socket
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_WS = _HERE.parent
sys.path[:0] = [str(_HERE), str(_WS), str(_WS / "src")]
import scope_proxy  # noqa: E402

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


def _sandbox(stack):
    upstream = HTTPServer(('127.0.0.1', 0), Handler)
    stack.callback(upstream.server_close)
    up_port = upstream.server_address[1]
    threading.Thread(target=upstream.serve_forever, daemon=True).start()

    stack.callback(upstream.shutdown)
    tmp = stack.enter_context(tempfile.TemporaryDirectory(prefix="proof-"))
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

    stack.callback(server.server_close)
    stack.callback(server.shutdown)

    # Build a real sandbox with the proxy mounted.
    from sandbox_backend import BubblewrapEnvironment
    case = Path(tmp) / 'case'
    case.mkdir()
    env = BubblewrapEnvironment(
        bwrap_path='/usr/bin/bwrap', state_root=Path(tmp) / 'state',
        protected=(), task_id='proxy-proof-2', cwd='/workspace', timeout=60,
        workspace=case, proxy_socket=sock_path)
    stack.callback(env.cleanup)
    return env, case


def _verify(stack):
    env, case = _sandbox(stack)
    inner = case / 'inner.py'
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
    r = env.execute("python3 /workspace/inner.py")
    expected = [
        "ALLOWED: HTTP/1.1 200 Connection Established",
        "BODY: UPSTREAM-OK",
        "DENIED: HTTP/1.1 403 Forbidden",
        "PORT22: HTTP/1.1 403 Forbidden",
    ]
    if r['returncode'] or r['output'].splitlines() != expected:
        return False
    return isolated_network(env)


def isolated_network(env):
    result = env.execute("python3 -I -c 'import socket,sys; "
                         "sys.exit([name for _,name in socket.if_nameindex()] != [\"lo\"])'")
    return result["returncode"] == 0 and not result["output"].strip()


def main(check=_verify):
    try:
        with ExitStack() as stack:
            passed = check(stack)
    except Exception:
        passed = False
    print("PASS" if passed else "FAIL")
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
