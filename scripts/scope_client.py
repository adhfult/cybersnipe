#!/usr/bin/env python3
"""Minimal HTTP client for the scope proxy socket (runs INSIDE a worker sandbox).

A sandbox has no network interface, so ordinary HTTP libraries fail. This module speaks
``CONNECT`` to the scope proxy's unix socket, which authorizes the destination and tunnels the
bytes. It is deliberately tiny and has no dependencies: the sandbox has no site-packages.

Usage from a worker script::

    from scope_client import fetch
    status, headers, body = fetch('https://www.example.test/api/thing')

Every call is authorized by the proxy; a refusal raises :class:`Denied` with the proxy's reason.
This client cannot bypass scope: it has no other route to the network.
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import threading
from urllib.parse import urlsplit

DEFAULT_SOCKET = "/run/scope-proxy/proxy.sock"
BOUNTY_SOCKET_ENV = "BOUNTY_SCOPE_PROXY_SOCKET"
SOCKET_ENV = "HERMES_SCOPE_PROXY_SOCKET"


class Denied(Exception):
    """The scope proxy refused the destination."""


class ProxyUnavailable(Exception):
    """The proxy socket is missing or unreachable: the sandbox has no egress."""


def socket_path(override: str | os.PathLike[str] | None = None) -> str:
    if override is not None and str(override).strip():
        return os.fspath(override)
    return (
        os.environ.get(BOUNTY_SOCKET_ENV)
        or os.environ.get(SOCKET_ENV)
        or DEFAULT_SOCKET
    )


def _read_head(sock: socket.socket) -> tuple[int, dict[str, str]]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ProxyUnavailable("proxy closed before sending a response")
        buf += chunk
    head, _, _rest = buf.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[1].isdigit():
        raise ProxyUnavailable(f"malformed proxy response: {lines[0]!r}")
    code = int(parts[1])
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()
    return code, headers


def get(url: str, *, timeout: float = 30.0,
        headers: dict[str, str] | None = None,
        proxy_socket: str | os.PathLike[str] | None = None) -> tuple[int, dict[str, str], bytes]:
    """One read-only GET through the proxy using an ABSOLUTE-URI request.

    This is the form directory mode accepts: the proxy sees the full URL, so it can check the
    host and the path. ``CONNECT`` is refused there by design because a tunnel hides the path.
    Only ``https`` is allowed -- plaintext HTTP can be tampered with in transit.

    Returns ``(status, headers, body)``. Raises :class:`Denied` when the proxy refuses.
    """
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError(f"only absolute https URLs are supported: {url!r}")
    if u.port is not None or u.fragment:
        raise ValueError(f"directory reads take no port or fragment: {url!r}")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    sock_target = socket_path(proxy_socket)
    try:
        s.connect(sock_target)
    except OSError as exc:
        s.close()
        raise ProxyUnavailable(f"cannot reach the scope proxy at {sock_target}: {exc}") from exc
    try:
        lines = [f"GET {url} HTTP/1.1", f"Host: {u.hostname}",
                 "Connection: close", "User-Agent: hermes-scope-client/1"]
        for name, value in (headers or {}).items():
            lines.append(f"{name}: {value}")
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1"))
        return _read_message(s)
    finally:
        s.close()


def _read_message(s: socket.socket) -> tuple[int, dict[str, str], bytes]:
    """Read one full HTTP response from ``s``. Returns ``(status, headers, body)``."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    code, headers = _read_head_bytes(head)
    if code == 403:
        raise Denied("scope proxy denied the request")
    body = rest
    # A chunked response must be de-framed here: callers get the entity body, not transfer
    # framing. HackerOne's ?format=json routes answer chunked, and leaving the framing in
    # place makes the JSON unparseable.
    if "chunked" in headers.get("transfer-encoding", "").lower():
        while not body.endswith(b"0\r\n\r\n") and len(body) < 64 * 1024 * 1024:
            chunk = s.recv(65536)
            if not chunk:
                break
            body += chunk
        return code, headers, _dechunk(body)
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        body += chunk
    return code, headers, body


def _dechunk(body: bytes) -> bytes:
    """Decode HTTP/1.1 chunked transfer framing.

    A body that is not chunked at all is returned unchanged: callers pass whatever the server
    sent, and mangling a plain JSON or HTML body would be worse than leaving it framed.
    """
    out = b""
    remaining = body
    while remaining:
        line, sep, rest = remaining.partition(b"\r\n")
        if not sep:
            # No CRLF at all: not chunked.
            return body
        token = line.split(b";")[0].strip()
        if not token or not all(c in b"0123456789abcdefABCDEF" for c in token):
            # Not a chunk header: this body was never chunked.
            return body
        size = int(token, 16)
        if size == 0:
            return out
        if len(rest) < size:
            return body
        out += rest[:size]
        remaining = rest[size + 2:]
    return body


def _read_head_bytes(head: bytes) -> tuple[int, dict[str, str]]:
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    try:
        code = int(lines[0].split(" ")[1])
    except (IndexError, ValueError):
        raise ProxyUnavailable(f"malformed proxy response: {lines[0][:80]!r}")
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        if name:
            headers[name.strip().lower()] = value.strip()
    return code, headers


def connect_tunnel(
    host: str,
    port: int = 443,
    timeout: float = 30.0,
    *,
    proxy_socket: str | os.PathLike[str] | None = None,
) -> socket.socket:
    """An authorized raw tunnel to ``host:port``. Raises Denied or ProxyUnavailable."""
    if ":" in host or "/" in host:
        raise ValueError(f"host must be a bare hostname: {host!r}")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    sock_target = socket_path(proxy_socket)
    try:
        s.connect(sock_target)
    except OSError as exc:
        s.close()
        raise ProxyUnavailable(f"cannot reach the scope proxy at {sock_target}: {exc}") from exc
    s.sendall(f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode("ascii"))
    code, _headers = _read_head(s)
    if code == 403:
        s.close()
        raise Denied(f"scope proxy denied {host}:{port}")
    if code != 200:
        s.close()
        raise ProxyUnavailable(f"scope proxy returned {code} for {host}:{port}")
    return s


def fetch(url: str, *, method: str = "GET", headers: dict[str, str] | None = None,
          body: bytes | None = None, timeout: float = 30.0,
          proxy_socket: str | os.PathLike[str] | None = None) -> tuple[int, dict[str, str], bytes]:
    """One HTTPS request through the proxy. Returns ``(status, headers, body)``."""
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError(f"only absolute https URLs are supported: {url!r}")
    raw = connect_tunnel(u.hostname, u.port or 443, timeout, proxy_socket=proxy_socket)
    try:
        ctx = ssl.create_default_context()
        tls = ctx.wrap_socket(raw, server_hostname=u.hostname)
        try:
            path = u.path or "/"
            if u.query:
                path += "?" + u.query
            lines = [f"{method} {path} HTTP/1.1", f"Host: {u.hostname}",
                     "Connection: close", "User-Agent: hermes-scope-client/1"]
            for name, value in (headers or {}).items():
                lines.append(f"{name}: {value}")
            if body is not None:
                lines.append(f"Content-Length: {len(body)}")
            request = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
            tls.sendall(request + (body or b""))
            data = b""
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                data += chunk
        finally:
            tls.close()
    except BaseException:
        raw.close()
        raise
    head, _, payload = data.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0].decode("iso-8859-1")
    parts = status_line.split(" ", 2)
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    resp_headers = {}
    for line in head.split(b"\r\n")[1:]:
        name, sep, value = line.decode("iso-8859-1").partition(":")
        if sep:
            resp_headers[name.strip().lower()] = value.strip()
    return status, resp_headers, payload


def _relay(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _handle_loopback(
    client: socket.socket,
    *,
    proxy_socket: str | os.PathLike[str] | None = None,
) -> None:
    """Serve one Chromium-style request: parse its CONNECT/absolute-URI head, then tunnel."""
    client.settimeout(120)
    try:
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = client.recv(4096)
            if not chunk:
                return
            head += chunk
            if len(head) > 16384:
                return
        line = head.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        parts = line.split(" ")
        if len(parts) != 3:
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        method, target = parts[0].upper(), parts[1]
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            upstream = connect_tunnel(
                host, int(port) if port.isdigit() else 443, proxy_socket=proxy_socket
            )
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        else:
            u = urlsplit(target)
            if u.scheme != "https" or not u.hostname:
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            upstream = connect_tunnel(
                u.hostname, u.port or 443, proxy_socket=proxy_socket
            )
            upstream.sendall(head)
        t = threading.Thread(target=_relay, args=(client, upstream), daemon=True)
        t.start()
        _relay(upstream, client)
        t.join(120)
        upstream.close()
    except Denied:
        try:
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass
    except (OSError, ProxyUnavailable, ValueError):
        try:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def run_loopback_relay(
    port: int = 0,
    *,
    proxy_socket: str | os.PathLike[str] | None = None,
) -> int:
    """Listen on 127.0.0.1 inside the sandbox and forward everything to the scope proxy.

    Chromium's ``--proxy-server`` takes ``host:port``, not a unix path, so a browser needs a
    loopback TCP endpoint. The sandbox has no external interface, so this listener is still
    the only way out, and every request it forwards is authorized by the proxy.
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(64)
    print(json.dumps({"loopback_proxy": f"127.0.0.1:{srv.getsockname()[1]}"}), flush=True)
    try:
        while True:
            conn, _ = srv.accept()
            threading.Thread(
                target=_handle_loopback,
                args=(conn,),
                kwargs={"proxy_socket": proxy_socket},
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        return 0
    finally:
        srv.close()


def main(argv: list[str] | None = None) -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('url', nargs='?')
    parser.add_argument('--method', default='GET')
    parser.add_argument('--loopback-relay', action='store_true',
                        help='run a loopback TCP proxy in the sandbox (for Chromium --proxy-server)')
    parser.add_argument('--port', type=int, default=0)
    parser.add_argument('--socket', default=None,
                        help='explicit scope proxy Unix socket path (overrides env/default)')
    args = parser.parse_args(argv)
    if args.loopback_relay:
        return run_loopback_relay(args.port, proxy_socket=args.socket)
    if not args.url:
        parser.error('a URL is required unless --loopback-relay is given')
    try:
        status, _headers, body = fetch(args.url, method=args.method,
                                       proxy_socket=args.socket)
    except Denied as exc:
        print(f"DENIED: {exc}", flush=True)
        return 2
    except (ProxyUnavailable, OSError, ValueError) as exc:
        print(f"UNAVAILABLE: {exc}", flush=True)
        return 1
    print(json.dumps({"status": status, "bytes": len(body)}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
