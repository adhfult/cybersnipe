"""Dependency-free in-sandbox HTTP client for the scope proxy Unix socket.

Runs inside isolated worker sandboxes (empty network namespace, zero site-packages).
Supports ``BOUNTY_SCOPE_PROXY_SOCKET`` and legacy ``HERMES_SCOPE_PROXY_SOCKET``,
``get`` (absolute-URI directory/registry reads), ``connect_tunnel``, ``fetch``,
chunked transfer de-framing, and ``--loopback-relay`` / :class:`LoopbackRelay` for
Chromium, Lightpanda, and active SDKs.
"""

from __future__ import annotations

import argparse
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


def _read_head_bytes(head: bytes) -> tuple[int, dict[str, str]]:
    lines = head.decode("iso-8859-1", "replace").split("\r\n")
    try:
        code = int(lines[0].split(" ")[1])
    except (IndexError, ValueError):
        raise ProxyUnavailable(f"malformed proxy response: {lines[0][:80]!r}")
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        if name:
            headers[name.strip().lower()] = value.strip()
    return code, headers


def _read_head(sock: socket.socket) -> tuple[int, dict[str, str]]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ProxyUnavailable("proxy closed before sending a response")
        buf += chunk
    head, _, _rest = buf.partition(b"\r\n\r\n")
    return _read_head_bytes(head)


def _dechunk(body: bytes) -> bytes:
    """Decode HTTP/1.1 chunked transfer framing, returning plain bodies unchanged."""
    out = b""
    remaining = body
    while remaining:
        line, sep, rest = remaining.partition(b"\r\n")
        if not sep:
            return body
        token = line.split(b";")[0].strip()
        if not token or not all(c in b"0123456789abcdefABCDEF" for c in token):
            return body
        size = int(token, 16)
        if size == 0:
            return out
        if len(rest) < size:
            return body
        out += rest[:size]
        remaining = rest[size + 2 :]
    return body


def _read_message(s: socket.socket) -> tuple[int, dict[str, str], bytes]:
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


def _append_headers(lines: list[str], headers: dict[str, str] | None) -> None:
    for name, value in (headers or {}).items():
        if any(c in name for c in "\r\n:") or any(c in value for c in "\r\n"):
            raise ValueError(f"invalid header {name!r}")
        lines.append(f"{name}: {value}")


def get(
    url: str,
    *,
    timeout: float = 30.0,
    headers: dict[str, str] | None = None,
    proxy_socket: str | os.PathLike[str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One read-only GET through the proxy using an ABSOLUTE-URI request."""
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError(f"only absolute https URLs are supported: {url!r}")
    if u.port is not None or u.fragment:
        raise ValueError(f"directory reads take no port or fragment: {url!r}")
    lines = [
        f"GET {url} HTTP/1.1",
        f"Host: {u.hostname}",
        "Connection: close",
        "User-Agent: bounty-scope-client/1",
    ]
    _append_headers(lines, headers)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    sock_target = socket_path(proxy_socket)
    try:
        s.connect(sock_target)
    except OSError as exc:
        s.close()
        raise ProxyUnavailable(f"cannot reach the scope proxy at {sock_target}: {exc}") from exc
    try:
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1"))
        return _read_message(s)
    finally:
        s.close()


def connect_tunnel(
    host: str,
    port: int = 443,
    timeout: float = 30.0,
    *,
    proxy_socket: str | os.PathLike[str] | None = None,
) -> socket.socket:
    """Open an authorized CONNECT tunnel to ``host:port``. Raises Denied or ProxyUnavailable."""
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


def fetch(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 30.0,
    proxy_socket: str | os.PathLike[str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One HTTPS request through a CONNECT tunnel. Returns ``(status, headers, body)``."""
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError(f"only absolute https URLs are supported: {url!r}")
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    lines = [
        f"{method} {path} HTTP/1.1",
        f"Host: {u.hostname}",
        "Connection: close",
        "User-Agent: bounty-scope-client/1",
    ]
    _append_headers(lines, headers)
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
    raw = connect_tunnel(u.hostname, u.port or 443, timeout, proxy_socket=proxy_socket)
    try:
        ctx = ssl.create_default_context()
        tls = ctx.wrap_socket(raw, server_hostname=u.hostname)
        try:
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
    status, resp_headers = _read_head_bytes(head)
    if "chunked" in resp_headers.get("transfer-encoding", "").lower():
        payload = _dechunk(payload)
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
    """Serve one browser/SDK request: parse CONNECT or absolute-URI, forward via proxy."""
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
        head_only, sep, leftover = head.partition(b"\r\n\r\n")
        line = head_only.split(b"\r\n", 1)[0].decode("iso-8859-1", "replace")
        parts = line.split(" ")
        if len(parts) != 3:
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            return
        method, target = parts[0].upper(), parts[1]
        if method == "CONNECT":
            host, sep, port_str = target.rpartition(":")
            if not sep or not host or not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            upstream = connect_tunnel(
                host, int(port_str), proxy_socket=proxy_socket
            )
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if leftover:
                upstream.sendall(leftover)
            t = threading.Thread(target=_relay, args=(client, upstream), daemon=True)
            t.start()
            _relay(upstream, client)
            t.join(120)
            upstream.close()
        else:
            u = urlsplit(target)
            if u.scheme not in ("http", "https") or not u.hostname:
                client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                return
            upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            upstream.settimeout(120)
            upstream.connect(socket_path(proxy_socket))
            try:
                upstream.sendall(head)
                threading.Thread(target=_relay, args=(client, upstream), daemon=True).start()
                _relay(upstream, client)
            finally:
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


class LoopbackRelay:
    """In-sandbox loopback TCP relay forwarding to the scope proxy Unix socket."""

    def __init__(
        self,
        port: int = 0,
        *,
        proxy_socket: str | os.PathLike[str] | None = None,
    ) -> None:
        self._proxy_socket = proxy_socket
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", port))
        self._srv.listen(64)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._srv.getsockname()[:2]
        return host, port

    def start(self) -> "LoopbackRelay":
        self._thread.start()
        return self

    def _serve(self) -> None:
        self._srv.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=_handle_loopback,
                args=(conn,),
                kwargs={"proxy_socket": self._proxy_socket},
                daemon=True,
            ).start()

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def __enter__(self) -> "LoopbackRelay":
        return self.start()

    def __exit__(self, *_exc) -> None:
        self.close()


def run_loopback_relay(
    port: int = 0,
    *,
    proxy_socket: str | os.PathLike[str] | None = None,
) -> int:
    """Listen on 127.0.0.1 and forward everything to the scope proxy Unix socket."""
    with LoopbackRelay(port, proxy_socket=proxy_socket) as relay:
        host, bound_port = relay.address
        print(json.dumps({"loopback_proxy": f"{host}:{bound_port}"}), flush=True)
        try:
            while True:
                threading.Event().wait(3600)
        except KeyboardInterrupt:
            return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", nargs="?")
    parser.add_argument("--method", default="GET")
    parser.add_argument(
        "--loopback-relay",
        action="store_true",
        help="run a loopback TCP proxy in the sandbox (for Lightpanda/Chromium/SDKs)",
    )
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument(
        "--socket",
        default=None,
        help="explicit scope proxy Unix socket path (overrides env/default)",
    )
    args = parser.parse_args(argv)
    if args.loopback_relay:
        return run_loopback_relay(args.port, proxy_socket=args.socket)
    if not args.url:
        parser.error("a URL is required unless --loopback-relay is given")
    try:
        status, _headers, body = fetch(
            args.url, method=args.method, proxy_socket=args.socket
        )
    except Denied as exc:
        print(f"DENIED: {exc}", flush=True)
        return 2
    except (ProxyUnavailable, OSError, ValueError) as exc:
        print(f"UNAVAILABLE: {exc}", flush=True)
        return 1
    print(json.dumps({"status": status, "bytes": len(body)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
