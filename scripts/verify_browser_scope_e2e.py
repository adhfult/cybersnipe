"""Offline loopback relay proof inside an isolated disposable sandbox."""

import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
from verify_scope_proxy_e2e import _sandbox, isolated_network, main


PROBE = r'''
import socket, sys, threading
sys.path.insert(0, '/workspace')
import scope_client

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 0))
srv.listen(8)
port = srv.getsockname()[1]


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
'''


def _verify(stack):
    env, case = _sandbox(stack)
    (case / 'scope_client.py').write_bytes((_HERE / 'scope_client.py').read_bytes())
    (case / 'probe.py').write_text(PROBE)
    result = env.execute('python3 /workspace/probe.py')
    expected = [
        "ALLOWED: HTTP/1.1 200 Connection Established",
        "DENIED: HTTP/1.1 403 Forbidden",
        "PORT22: HTTP/1.1 403 Forbidden",
    ]
    return result["returncode"] == 0 and result["output"].splitlines() == expected and isolated_network(env)


if __name__ == '__main__':
    sys.exit(main(_verify))
