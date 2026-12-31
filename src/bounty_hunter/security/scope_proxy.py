"""Scope-enforcing egress proxy: the only way out of a worker sandbox.

Listens on a 0600 per-case Unix socket, authorizes every destination through
:mod:`bounty_hunter.security.scope_guard` (and optionally dynamic multi-platform
``directory_hosts`` and :mod:`bounty_hunter.security.registry_guard`), enforces
single-request body framing (``_relay_body_once``), pinned-repo prefix locks across
GitHub/GitLab/Codeberg/Bitbucket, host-side safe-harbor & API token injection,
and JSONL audit logging. Pure Python stdlib; zero Hermes imports.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import socketserver
import ssl
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional, Sequence
from urllib.parse import quote, unquote, urlsplit

from bounty_hunter.security import registry_guard, scope_guard

PACKAGE_INTERVAL = 0.05
DEFAULT_SOCKET = "/run/scope-proxy/proxy.sock"
ALLOWED_PORTS = frozenset({443, 80})
MAX_HEADER_BYTES = 16 * 1024
CONNECT_TIMEOUT_S = 15
TUNNEL_IDLE_TIMEOUT_S = 120
BUFFER = 65536

_FORGE_CODE_HOSTS = frozenset(
    {
        "github.com",
        "raw.githubusercontent.com",
        "api.github.com",
        "gitlab.com",
        "codeberg.org",
        "bitbucket.org",
        "api.bitbucket.org",
    }
)


def _default_workspace() -> Path:
    return Path(os.environ.get("BOUNTY_WORKSPACE", str(Path.home() / "bounty-workspace")))


def default_host_auth_map(workspace: Path | None = None) -> dict[str, tuple[str, str, str, str]]:
    """Map host -> (env_var_name, default_secret_file, header_name, value_prefix).

    Secrets live strictly host-side and are never passed into worker sandboxes.
    """
    ws = workspace or _default_workspace()
    secrets_dir = ws / "state" / "secrets"
    return {
        "api.github.com": ("BOUNTY_GITHUB_TOKEN_FILE", str(secrets_dir / "github-token"), "Authorization", "Bearer "),
        "gitlab.com": ("BOUNTY_GITLAB_TOKEN_FILE", str(secrets_dir / "gitlab-token"), "PRIVATE-TOKEN", ""),
        "codeberg.org": ("BOUNTY_CODEBERG_TOKEN_FILE", str(secrets_dir / "codeberg-token"), "Authorization", "token "),
        "api.bitbucket.org": ("BOUNTY_BITBUCKET_TOKEN_FILE", str(secrets_dir / "bitbucket-token"), "Authorization", "Bearer "),
        "api.intigriti.com": ("BOUNTY_INTIGRITI_TOKEN_FILE", str(secrets_dir / "intigriti-token"), "Authorization", "Bearer "),
        "api.yeswehack.com": ("BOUNTY_YESWEHACK_TOKEN_FILE", str(secrets_dir / "yeswehack-token"), "Authorization", "Bearer "),
    }


DEFAULT_HOST_AUTH_MAP = default_host_auth_map()


class ProxyDenied(Exception):
    """The destination or framing is not authorized. Client gets 403 and no connection."""


def _read_head_and_leftover(sock: socket.socket) -> tuple[bytes, bytes]:
    """Read request headers up to ``\\r\\n\\r\\n``; return ``(head_with_crlfcrlf, leftover_bytes)``."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ProxyDenied("client closed before sending a complete request head")
        buf += chunk
        if len(buf) > MAX_HEADER_BYTES:
            raise ProxyDenied("request head too large")
    raw = bytes(buf)
    head, sep, leftover = raw.partition(b"\r\n\r\n")
    if len(head) > MAX_HEADER_BYTES:
        raise ProxyDenied("request head too large")
    return head + sep, leftover




def _validate_framing_headers(head: bytes, method: str) -> None:
    """Reject ambiguous Content-Length / Transfer-Encoding smuggling patterns."""
    lines = head.split(b"\r\n")[1:]
    content_lengths: list[int] = []
    has_transfer_encoding = False
    for line in lines:
        if not line:
            continue
        name, sep, value = line.partition(b":")
        if not sep:
            continue
        lname = name.strip().lower()
        if lname == b"transfer-encoding":
            has_transfer_encoding = True
        elif lname == b"content-length":
            raw_val = value.strip()
            if not raw_val.isdigit():
                raise ProxyDenied("invalid Content-Length header")
            content_lengths.append(int(raw_val))
    if has_transfer_encoding and content_lengths:
        raise ProxyDenied("ambiguous Content-Length and Transfer-Encoding headers")
    if len(set(content_lengths)) > 1:
        raise ProxyDenied("conflicting Content-Length headers")
    if has_transfer_encoding and method != "CONNECT":
        raise ProxyDenied("Transfer-Encoding is not permitted on non-CONNECT proxy requests")


def parse_request(head: bytes) -> tuple[str, str, str]:
    """``(method, target, version)`` from a raw request head. Refuses malformed/smuggled heads."""
    try:
        line = head.split(b"\r\n", 1)[0].decode("ascii")
    except UnicodeDecodeError as exc:
        raise ProxyDenied("request line is not ASCII") from exc
    parts = line.split(" ")
    if len(parts) != 3:
        raise ProxyDenied(f"malformed request line: {line[:80]!r}")
    method, target, version = parts
    if not version.startswith("HTTP/"):
        raise ProxyDenied(f"unsupported protocol: {version!r}")
    upper_method = method.upper()
    _validate_framing_headers(head, upper_method)
    return upper_method, target, version


def split_authority(target: str) -> tuple[str, int]:
    """``host:port`` from a CONNECT target. A missing port is refused, never guessed."""
    if "@" in target:
        raise ProxyDenied("CONNECT target must not carry credentials")
    host, sep, port = target.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise ProxyDenied(f"CONNECT target must be host:port, got {target!r}")
    return host, int(port)


class ScopeProxy:
    """Authorizes and forwards one request at a time; shared state is the rate limiter."""

    def __init__(
        self,
        scope: dict[str, Any],
        *,
        now=None,
        max_age=scope_guard.MAX_SCOPE_AGE,
        clock=time.monotonic,
        connect=socket.create_connection,
        limiter=None,
        audit=None,
        directory_hosts: Sequence[str] | None = None,
        directory_paths: Sequence[str] | None = None,
        registry: bool = False,
        watch: Path | str | None = None,
        host_auth_map: dict[str, tuple[str, str, str, str]] | None = None,
    ) -> None:
        self.scope = scope
        self._now = now
        self._max_age = max_age
        self._connect = connect
        self._audit = audit
        # Preserve dynamic platform directory_hosts separately so hot-reload never drops them.
        self._base_directory_hosts = tuple(directory_hosts or ())
        self._directory_hosts = tuple(_directory_hosts(scope, self._base_directory_hosts) or ())
        self._directory_paths = tuple(directory_paths or ("/",))
        self._registry = bool(registry)
        self._host_auth_map = host_auth_map if host_auth_map is not None else default_host_auth_map()
        self._package_limiter = scope_guard.RateLimiter(PACKAGE_INTERVAL, clock=clock)
        self._watch = Path(watch) if watch is not None else None
        self._watch_stamp = self._mtime_of(self._watch)
        self._watch_lock = threading.Lock()
        if limiter is not None:
            self.limiter = limiter
        else:
            try:
                interval = scope_guard.min_interval(scope, now=now, max_age=max_age)
            except (ValueError, TypeError) as exc:
                interval = scope_guard.DEFAULT_INTERVAL
                if audit is not None:
                    try:
                        audit.write(
                            json.dumps(
                                {
                                    "at": time.time(),
                                    "decision": "config",
                                    "detail": f"rate limit fell back to {interval}s: {exc}",
                                }
                            )
                            + "\n"
                        )
                        audit.flush()
                    except (OSError, ValueError):
                        pass
            self.limiter = scope_guard.RateLimiter(interval, clock=clock)
        self._lock = threading.Lock()

    @staticmethod
    def _mtime_of(path: Path | None) -> int | None:
        if path is None:
            return None
        try:
            return path.stat().st_mtime_ns
        except OSError:
            return None

    def _refresh(self) -> None:
        """Hot-reload scope when watched file mtime changes; preserve base directory_hosts."""
        if self._watch is None:
            return
        stamp = self._mtime_of(self._watch)
        if stamp is None or stamp == self._watch_stamp:
            return
        with self._watch_lock:
            if stamp == self._watch_stamp:
                return
            try:
                loaded = json.loads(self._watch.read_text(encoding="utf-8"))
                scope_guard.validate_scope(loaded)
            except (OSError, ValueError, TypeError):
                self._watch_stamp = stamp
                return
            self.scope = loaded
            self._directory_hosts = tuple(_directory_hosts(loaded, self._base_directory_hosts) or ())
            self._watch_stamp = stamp
            self._record("reload", str(self._watch))

    def _record(self, decision: str, detail: str) -> None:
        if self._audit is None:
            return
        with self._lock:
            self._audit.write(json.dumps({"at": time.time(), "decision": decision, "detail": detail}) + "\n")
            self._audit.flush()

    def authorize_connect(self, target: str) -> str:
        """Authorize a CONNECT tunnel on port 443/80 for exact active scope origin."""
        self._refresh()
        host, port = split_authority(target)
        if port not in ALLOWED_PORTS:
            raise ProxyDenied(f"port {port} is not permitted (only 443/80)")
        url = f"https://{host}/"
        try:
            norm_host = scope_guard.authorize(self.scope, url, now=self._now, max_age=self._max_age)
            origin = f"https://{norm_host}"
            for asset in scope_guard.eligible_assets(self.scope):
                if asset["origin"] == origin and "/" in asset["paths"] and asset["excluded_paths"]:
                    raise ProxyDenied(
                        f"CONNECT is not permitted when {origin} has excluded_paths"
                    )
        except (ValueError, TypeError) as exc:
            raise ProxyDenied(str(exc)) from exc
        return norm_host

    def authorize_request(self, target: str, method: str = "GET") -> str:
        """Authorize an absolute-URI HTTP(S) request; return host or raise ProxyDenied."""
        self._refresh()
        if not target.lower().startswith(("http://", "https://")):
            raise ProxyDenied(f"proxy request must be an absolute URI, got {target[:60]!r}")
        try:
            return scope_guard.authorize(
                self.scope,
                target,
                now=self._now,
                max_age=self._max_age,
                method=method,
            )
        except (ValueError, TypeError) as exc:
            target_error = exc
        if self._directory_hosts:
            host = self._authorize_directory(target, method)
            if host is not None:
                return host
        if self._registry:
            host = self._authorize_registry(target, method)
            if host is not None:
                return host
        raise ProxyDenied(str(target_error))

    def _authorize_registry(self, target: str, method: str) -> Optional[str]:
        u = urlsplit(target)
        if u.scheme not in ("https", "http") or not u.hostname:
            return None
        if u.username is not None or u.password is not None or u.fragment:
            return None
        port = u.port if u.port is not None else (443 if u.scheme == "https" else 80)
        try:
            return registry_guard.authorize_registry(u.hostname, method, port)
        except registry_guard.RegistryDenied:
            return None

    def _authorize_directory(self, target: str, method: str) -> Optional[str]:
        method = method.upper()
        if method not in ("GET", "HEAD", "POST"):
            return None
        u = urlsplit(target)
        if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None:
            return None
        if u.port is not None or u.fragment:
            return None
        host = u.hostname.lower()
        if not any(scope_guard.matches(host, entry) for entry in self._directory_hosts):
            return None
        path = u.path or "/"
        if not _safe_directory_path(path):
            return None
        decoded_path = unquote(path)
        if method == "POST" and not path.endswith("/git-upload-pack"):
            return None
        if not any(path.startswith(prefix) and decoded_path.startswith(prefix) for prefix in self._directory_paths):
            return None

        public_search = (
            method == "GET"
            and (
                (host == "api.github.com" and path.startswith("/search/") and decoded_path.startswith("/search/"))
                or (host == "gitlab.com" and path == "/api/v4/search")
                or (host == "codeberg.org" and path == "/api/v1/repos/search")
            )
        )
        allowed = _pinned_repo_prefixes(self.scope)
        if allowed and host in _FORGE_CODE_HOSTS and not public_search:
            if not any(
                _prefix_matches(path, prefix) and _prefix_matches(decoded_path, unquote(prefix))
                for prefix in allowed
            ):
                return None

        if u.query:
            lowered = unquote(u.query).lower()
            if "://" in lowered or "//" in lowered or "\\" in lowered:
                return None
            if any(token in lowered for token in ("../", "..%2f", "%2e%2e", "\x00")):
                return None
        return host

    def pace(self, host: str) -> None:
        if self._registry and registry_guard.is_registry_host(host):
            self._package_limiter.wait(host)
            return
        self.limiter.wait(host)

    def connect(self, host: str, port: int) -> socket.socket:
        return self._connect((host, port), timeout=CONNECT_TIMEOUT_S)


def _safe_directory_path(path: str) -> bool:
    """Reject traversal, double-encoding, backslashes, empty segments, and control chars."""
    if not path.startswith("/"):
        return False
    if "%25" in path.lower():
        return False
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in path):
        return False
    if "\\" in path or ";" in path or "//" in path:
        return False
    if any(seg in (".", "..") for seg in path.split("/")):
        return False
    decoded = unquote(path)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        return False
    if "\\" in decoded or ";" in decoded or "//" in decoded:
        return False
    if any(seg in (".", "..") for seg in decoded.split("/")):
        return False
    return True


def _prefix_matches(path: str, prefix: str) -> bool:
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(prefix + "/")


def _with_scope_headers(head: bytes, scope: dict[str, Any], host: str) -> bytes:
    """Inject ``scope['required_headers']`` host-side ONLY for matching ``in_scope`` hosts."""
    required = (scope or {}).get("required_headers") or {}
    if not isinstance(required, dict) or not required:
        return head
    in_scope = (scope or {}).get("in_scope") or []
    if not any(scope_guard.matches(host, entry) for entry in in_scope):
        return head
    lowered = head.lower()
    extra = b""
    for name, value in required.items():
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        if not name or any(ch in name for ch in ":\r\n ") or any(ch in value for ch in "\r\n"):
            continue
        if b"\n" + name.lower().encode("ascii", "ignore") + b":" in lowered:
            continue
        extra += name.encode("ascii", "ignore") + b": " + value.encode("ascii", "ignore") + b"\r\n"
    if not extra:
        return head
    first, sep, rest = head.partition(b"\r\n")
    if not sep:
        return head
    return first + sep + extra + rest


def _read_secret_for_host(
    host: str,
    host_auth_map: dict[str, tuple[str, str, str, str]],
) -> tuple[str, str, str] | None:
    spec = host_auth_map.get(host.lower())
    if not spec:
        return None
    env_var, default_path, header_name, prefix = spec
    path_str = os.environ.get(env_var)
    if not path_str and env_var == "BOUNTY_GITHUB_TOKEN_FILE":
        path_str = os.environ.get("GITHUB_TOKEN_FILE")
    path_str = path_str or default_path
    if not path_str:
        return None
    try:
        token = Path(path_str).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not token or any(ch in token for ch in "\r\n"):
        return None
    return header_name, prefix, token


def _with_host_auth(
    head: bytes,
    host: str,
    *,
    host_auth_map: dict[str, tuple[str, str, str, str]] | None = None,
) -> bytes:
    """Attach host-side API/VCS auth header for configured hosts; never overwrite client header."""
    mapping = host_auth_map if host_auth_map is not None else DEFAULT_HOST_AUTH_MAP
    secret = _read_secret_for_host(host, mapping)
    if secret is None:
        return head
    header_name, prefix, token = secret
    lowered = head.lower()
    needle = header_name.lower().encode("ascii", "ignore") + b":"
    if b"\r\n" + needle in lowered or lowered.startswith(needle):
        return head
    first, sep, rest = head.partition(b"\r\n")
    if not sep:
        return head
    extra = (
        header_name.encode("ascii", "ignore")
        + b": "
        + (prefix + token).encode("ascii", "ignore")
        + b"\r\n"
    )
    return first + sep + extra + rest


def _with_github_auth(head: bytes, host: str) -> bytes:
    """Backward-compatible helper delegating to :func:`_with_host_auth`."""
    return _with_host_auth(head, host)


def _origin_form(head: bytes, target: str) -> bytes:
    u = urlsplit(target)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    first, sep, rest = head.partition(b"\r\n")
    parts = first.split(b" ")
    if len(parts) != 3:
        return head
    return b" ".join([parts[0], path.encode("iso-8859-1", "replace"), parts[2]]) + sep + rest


def _relay_body_once(
    head: bytes,
    client: socket.socket,
    upstream: socket.socket,
    *,
    leftover: bytes = b"",
) -> None:
    """Forward strictly the declared Content-Length body of ONE request, then stop.

    Any trailing bytes in ``leftover`` or queued on ``client`` beyond ``Content-Length``
    are dropped so a smuggled second request cannot ride on the connection.
    """
    length = 0
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"content-length:"):
            try:
                length = int(line.split(b":", 1)[1].strip())
            except ValueError:
                length = 0
            break
    if length <= 0:
        return
    sent = 0
    try:
        if leftover:
            to_send = leftover[:length]
            if to_send:
                upstream.sendall(to_send)
                sent += len(to_send)
        while sent < length:
            chunk = client.recv(min(BUFFER, length - sent))
            if not chunk:
                break
            upstream.sendall(chunk)
            sent += len(chunk)
    except (OSError, ssl.SSLError):
        pass


def _relay(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(BUFFER)
            if not data:
                break
            dst.sendall(data)
    except (OSError, ssl.SSLError):
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


class _Handler(socketserver.BaseRequestHandler):
    proxy: ScopeProxy

    def handle(self) -> None:
        client = self.request
        client.settimeout(TUNNEL_IDLE_TIMEOUT_S)
        try:
            head, leftover = _read_head_and_leftover(client)
            method, target, _version = parse_request(head)
        except ProxyDenied as exc:
            self._refuse(str(exc))
            return
        try:
            if method == "CONNECT":
                host = self.proxy.authorize_connect(target)
                port = split_authority(target)[1]
            else:
                host = self.proxy.authorize_request(target, method)
                port = 443 if target.lower().startswith("https://") else 80
            self.proxy.pace(host)
            upstream = self.proxy.connect(host, port)
            if method != "CONNECT" and port == 443:
                upstream = ssl.create_default_context().wrap_socket(upstream, server_hostname=host)
        except ProxyDenied as exc:
            self.proxy._record("deny", f"{target}: {exc}")
            self._refuse(str(exc))
            return
        except OSError as exc:
            self.proxy._record("error", f"{target}: {exc}")
            self._respond(502, f"upstream connect failed: {exc}")
            return
        self.proxy._record("allow", target)
        try:
            if method == "CONNECT":
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if leftover:
                    upstream.sendall(leftover)
                t = threading.Thread(target=_relay, args=(client, upstream), daemon=True)
                t.start()
                _relay(upstream, client)
                t.join(TUNNEL_IDLE_TIMEOUT_S)
            else:
                upstream.sendall(
                    _with_scope_headers(
                        _with_host_auth(
                            _origin_form(head, target),
                            host,
                            host_auth_map=self.proxy._host_auth_map,
                        ),
                        self.proxy.scope,
                        host,
                    )
                )
                _relay_body_once(head, client, upstream, leftover=leftover)
                _relay(upstream, client)
        except OSError:
            pass
        finally:
            for s in (upstream, client):
                try:
                    s.close()
                except OSError:
                    pass

    def _refuse(self, reason: str) -> None:
        self._respond(403, f"denied by scope proxy: {reason}")

    def _respond(self, code: int, message: str) -> None:
        body = (message + "\n").encode("utf-8", "replace")
        head = (
            f"HTTP/1.1 {code} {_reason(code)}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        try:
            self.request.sendall(head + body)
        except OSError:
            pass


def _reason(code: int) -> str:
    return {200: "OK", 403: "Forbidden", 502: "Bad Gateway"}.get(code, "Error")


_UNIX_SOCKETS_AVAILABLE = all(
    hasattr(mod, attr)
    for mod, attr in (
        (socket, "AF_UNIX"),
        (socketserver, "UnixStreamServer"),
        (socketserver, "ThreadingUnixStreamServer"),
    )
)

_UnixServerBase = (
    socketserver.ThreadingUnixStreamServer
    if _UNIX_SOCKETS_AVAILABLE
    else socketserver.TCPServer
)


def _require_unix_sockets() -> None:
    if not _UNIX_SOCKETS_AVAILABLE:
        raise RuntimeError(
            "scope_proxy requires Unix-domain sockets, but "
            "socketserver.ThreadingUnixStreamServer is unavailable on this platform"
        )


class _Server(_UnixServerBase):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        _require_unix_sockets()
        super().__init__(*args, **kwargs)


def _is_socket(path: Path) -> bool:
    try:
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except OSError:
        return False


def serve(sock_path: str | Path, proxy: ScopeProxy, *, ready: threading.Event | None = None) -> _Server:
    """Bind the 0600 Unix socket and start serving in a background thread."""
    _require_unix_sockets()
    path = Path(sock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not _is_socket(path):
            raise RuntimeError(f"refusing to replace a non-socket at {path}")
        path.unlink()
    handler = type("Handler", (_Handler,), {"proxy": proxy})
    server = _Server(str(path), handler)
    os.chmod(path, 0o600)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if ready is not None:
        ready.set()
    return server


def _pinned_repo_prefixes(scope: dict[str, Any]) -> list[str]:
    """Path prefixes for pinned GitHub, GitLab, Codeberg, and Bitbucket repos."""
    prefixes: list[str] = []
    for asset in (scope or {}).get("source_assets") or []:
        if not isinstance(asset, dict):
            continue
        url = asset.get("url") or ""
        if not isinstance(url, str):
            continue
        u = urlsplit(url)
        host = (u.hostname or "").lower()
        parts = [p for p in (u.path or "").split("/") if p]
        if len(parts) < 2:
            continue
        if host == "github.com":
            owner, repo = parts[0], parts[1].removesuffix(".git")
            prefixes.extend(
                [
                    f"/{owner}/{repo}/",
                    f"/{owner}/{repo}.git/",
                    f"/repos/{owner}/{repo}/",
                    f"/repos/{owner}/{repo}",
                ]
            )
        elif host == "gitlab.com":
            repo_parts = parts[: parts.index("-")] if "-" in parts else parts
            if len(repo_parts) >= 2:
                repo_path = "/".join(repo_parts).removesuffix(".git")
                encoded = quote(repo_path, safe="")
                prefixes.extend(
                    [
                        f"/{repo_path}/",
                        f"/{repo_path}.git/",
                        f"/api/v4/projects/{encoded}/",
                        f"/api/v4/projects/{encoded}",
                    ]
                )
        elif host == "codeberg.org":
            owner, repo = parts[0], parts[1].removesuffix(".git")
            prefixes.extend(
                [
                    f"/{owner}/{repo}/",
                    f"/{owner}/{repo}.git/",
                    f"/api/v1/repos/{owner}/{repo}/",
                    f"/api/v1/repos/{owner}/{repo}",
                ]
            )
        elif host == "bitbucket.org":
            ws, repo = parts[0], parts[1].removesuffix(".git")
            prefixes.extend(
                [
                    f"/{ws}/{repo}/",
                    f"/{ws}/{repo}.git/",
                    f"/2.0/repositories/{ws}/{repo}/",
                    f"/2.0/repositories/{ws}/{repo}",
                ]
            )
    return prefixes


def _directory_hosts(scope: dict[str, Any], explicit: Sequence[str] | None) -> list[str] | None:
    hosts = [h.lower() for h in (explicit or ()) if isinstance(h, str) and h.strip()]
    for host in scope_guard.source_hosts(scope):
        low = host.lower()
        if low not in hosts:
            hosts.append(low)
    return hosts or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", type=Path, help="scope.json the proxy enforces")
    parser.add_argument("--socket", default=DEFAULT_SOCKET)
    parser.add_argument("--audit", type=Path, help="append one JSON line per decision")
    parser.add_argument("--now", help="ISO-8601 clock override for offline tests")
    parser.add_argument("--directory-host", action="append", default=None)
    parser.add_argument("--directory-path", action="append", default=None)
    parser.add_argument("--registry", action="store_true")
    args = parser.parse_args(argv)
    try:
        scope = json.loads(args.scope.read_text(encoding="utf-8"))
        scope_guard.validate_scope(scope)
        now = scope_guard.parse_time(args.now, "--now") if args.now else None
        audit = args.audit.open("a", encoding="utf-8") if args.audit else None
        proxy = ScopeProxy(
            scope,
            now=now,
            audit=audit,
            directory_hosts=args.directory_host,
            directory_paths=args.directory_path,
            registry=args.registry,
            watch=args.scope,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1
    try:
        server = serve(args.socket, proxy)
    except RuntimeError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1
    print(f"scope proxy listening on {args.socket}", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
