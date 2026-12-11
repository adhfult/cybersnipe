#!/usr/bin/env python3
"""Scope-enforcing egress proxy: the only way out of a worker sandbox.

This is the enforcement point `scope_guard` was missing. `scope_guard.authorize` decides
whether a URL is in scope; this proxy is what actually makes the network obey that decision.

Design (fail closed):

* The proxy listens on a **unix socket**, which the sandbox sees through a bind mount. The
  sandbox keeps its own empty network namespace (only ``lo``), so the proxy is the sole path
  to the outside. A destination the proxy refuses is simply unreachable from inside.
* Clients speak HTTP through it: ``CONNECT host:443`` for TLS (the sandbox does its own TLS,
  so the proxy never sees plaintext or credentials) and absolute-URI requests for plain
  ``http://``. A CONNECT target is authorized by host and port; a plain request is authorized
  by its full URL, including path.
* Every decision goes through :func:`scope_guard.authorize`, so host scope, out-of-scope
  exclusions, exact asset origins/path prefixes and the 24-hour ``verified_at`` freshness
  window are enforced by the same code the offline tests cover.
* Redirects are not followed by the proxy: the client follows them, and each hop is a fresh
  request that must pass ``authorize`` again. That is strictly safer than authorizing a chain
  the client might not walk.
* Per-host pacing uses :class:`scope_guard.RateLimiter` with the program's published limit
  (never below 1 req/s).
* Only ports 443 (and 80 for an explicitly authorized plain-HTTP asset) are connectable, so a
  scope entry cannot be used to reach an arbitrary service on the host.

Nothing here contacts a target by itself: it refuses unless a caller presents a scope and the
destination passes the guard.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import registry_guard  # noqa: E402
import scope_guard  # noqa: E402

# Package mirrors are not the target, so the program's rate limit does not apply to them. 20 req/s
# is still polite to npm/PyPI and turns a 250-package install from ~20 minutes into well under a
# minute. The scope's own limit still governs every request to the program itself.
PACKAGE_INTERVAL = 0.05

DEFAULT_SOCKET = "/run/hermes-scope-proxy/proxy.sock"
# A CONNECT tunnel is only offered for these ports. 443 is HTTPS; 80 is plain HTTP, which is
# only reachable when the scope names an http asset (scope_guard only authorizes https).
ALLOWED_PORTS = frozenset({443, 80})
MAX_HEADER_BYTES = 16 * 1024
CONNECT_TIMEOUT_S = 15
TUNNEL_IDLE_TIMEOUT_S = 120
BUFFER = 65536


class ProxyDenied(Exception):
    """The destination is not authorized. The client gets 403 and no connection."""


def _read_head(sock: socket.socket) -> bytes:
    """Read request headers up to the blank line, bounded. Raises ProxyDenied on abuse."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ProxyDenied("client closed before sending a complete request head")
        buf += chunk
        if len(buf) > MAX_HEADER_BYTES:
            raise ProxyDenied("request head too large")
    return bytes(buf)


def parse_request(head: bytes) -> tuple[str, str, str]:
    """``(method, target, version)`` from a raw request head. Refuses anything malformed."""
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
    return method.upper(), target, version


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

    def __init__(self, scope: dict, *, now=None, max_age=scope_guard.MAX_SCOPE_AGE,
                 clock=time.monotonic, connect=socket.create_connection,
                 limiter=None, audit=None, directory_hosts=None, directory_paths=None,
                 registry=False, watch=None):
        self.scope = scope
        self._now = now
        self._max_age = max_age
        self._connect = connect
        self._audit = audit
        # Directory-read mode: a narrow, read-only allowlist for pages that are NOT target
        # assets (e.g. a program directory). It is separate from the target-testing scope on
        # purpose: scope_guard's cash/asset gates must never be relaxed to read a public page,
        # and this mode can only ever reach the listed hosts and path prefixes with GET.
        self._directory_hosts = tuple(directory_hosts or ())
        self._directory_paths = tuple(directory_paths or ("/",))
        # Registry mode: build-time dependency downloads only. Deliberately a third, separate
        # policy rather than a widening of the target scope -- see registry_guard. It can never
        # authorize a host outside REGISTRY_HOSTS, and it is off unless the caller asks for it.
        self._registry = bool(registry)
        # Separate, much faster pacing for package mirrors (see pace()).
        self._package_limiter = scope_guard.RateLimiter(PACKAGE_INTERVAL, clock=clock)
        # Scope hot-reload. The proxy used to read its scope once at startup and hold it in
        # memory forever, so publishing a new program's scope had no effect until a restart: a
        # Chainlink run was denied every GitHub host because the proxy was still serving a
        # PortSwigger scope from ninety minutes earlier. With a watch path, the scope file is
        # re-read whenever its mtime changes, so publishing takes effect on the next request.
        self._watch = Path(watch) if watch is not None else None
        self._watch_stamp = self._mtime_of(self._watch)
        self._watch_lock = threading.Lock()
        # One limiter for the whole proxy: pacing is per host across every client, so two
        # workers cannot double the request rate by each staying under the limit.
        #
        # A stale or uninterpretable scope must not stop the proxy from starting: the proxy
        # has to be able to answer 403 per request rather than die, and the operator needs the
        # denial in the audit log. Fall back to the strictest interval; every request is still
        # refused by authorize() because the scope itself is stale.
        if limiter is not None:
            self.limiter = limiter
        else:
            try:
                interval = scope_guard.min_interval(scope, now=now, max_age=max_age)
            except (ValueError, TypeError) as exc:
                # A stale scope makes min_interval raise, and the fallback silently reverts to
                # 1 req/s -- so raising a rate limit looked like it had no effect. Say so.
                interval = scope_guard.DEFAULT_INTERVAL
                if audit is not None:
                    try:
                        audit.write(json.dumps({
                            "at": time.time(), "decision": "config",
                            "detail": f"rate limit fell back to {interval}s: {exc}",
                        }) + "\n")
                        audit.flush()
                    except (OSError, ValueError):
                        pass
            self.limiter = scope_guard.RateLimiter(interval, clock=clock)
        self._lock = threading.Lock()

    @staticmethod
    def _mtime_of(path):
        """The scope file's mtime, or ``None`` when it cannot be read."""
        if path is None:
            return None
        try:
            return path.stat().st_mtime_ns
        except OSError:
            return None

    def _refresh(self) -> None:
        """Reload the scope when the watched file changed. Never raises.

        A bad reload keeps the previous scope in force: a half-written or invalid file must not
        silently widen or blank the policy mid-run. The next request retries.
        """
        if self._watch is None:
            return
        stamp = self._mtime_of(self._watch)
        if stamp is None or stamp == self._watch_stamp:
            return
        with self._watch_lock:
            # Re-check under the lock: another thread may have reloaded already.
            if stamp == self._watch_stamp:
                return
            try:
                loaded = json.loads(self._watch.read_text(encoding='utf-8'))
                scope_guard.validate_scope(loaded)
            except (OSError, ValueError, TypeError):
                self._watch_stamp = stamp  # do not retry the same broken file this request
                return
            self.scope = loaded
            self._directory_hosts = tuple(_directory_hosts(loaded, None) or ())
            self._watch_stamp = stamp
            self._record('reload', str(self._watch))

    def _record(self, decision: str, detail: str) -> None:
        if self._audit is None:
            return
        with self._lock:
            self._audit.write(json.dumps({"at": time.time(), "decision": decision,
                                          "detail": detail}) + "\n")
            self._audit.flush()

    def authorize_connect(self, target: str) -> str:
        """Authorize a CONNECT tunnel; return the host. Raises ProxyDenied.

        A CONNECT tunnel hides the path, so directory mode never authorizes one: a tunnel would
        let the client reach any path on the host. Directory reads must use plain absolute-URI
        requests, where the path is visible and checked.
        """
        self._refresh()
        host, port = split_authority(target)
        if port not in ALLOWED_PORTS:
            raise ProxyDenied(f"port {port} is not permitted (only 443/80)")
        # A CONNECT tunnel has no path, so authorize the origin root. The scope must name the
        # exact origin; a wildcard hostname alone does not authorize a tunnel.
        url = f"https://{host}/"
        try:
            scope_guard.authorize(self.scope, url, now=self._now, max_age=self._max_age)
        except (ValueError, TypeError) as exc:
            raise ProxyDenied(str(exc)) from exc
        return host

    def authorize_request(self, target: str, method: str = "GET") -> str:
        """Authorize a plain absolute-URI request; return the host."""
        self._refresh()
        if not target.lower().startswith(("http://", "https://")):
            raise ProxyDenied(f"proxy request must be an absolute URI, got {target[:60]!r}")
        try:
            return scope_guard.authorize(self.scope, target, now=self._now,
                                         max_age=self._max_age, method=method)
        except (ValueError, TypeError) as exc:
            target_error = exc
        # Target-testing scope refused it. Directory mode may still allow a read-only GET to an
        # allowlisted directory host -- never a target asset, never a write.
        if self._directory_hosts:
            host = self._authorize_directory(target, method)
            if host is not None:
                return host
        # Registry mode is checked last and is strictly narrower: exact package hosts, GET/HEAD
        # only. It cannot authorize a target asset even if the program scope names that host.
        if self._registry:
            host = self._authorize_registry(target, method)
            if host is not None:
                return host
        raise ProxyDenied(str(target_error))

    def _authorize_registry(self, target: str, method: str) -> Optional[str]:
        """Build-time dependency read: exact registry host, GET/HEAD, no credentials.

        Returns ``None`` (not an exception) for anything that is not a registry read, so the
        caller reports the *scope* refusal, which is the more informative message.
        """
        u = urlsplit(target)
        if u.scheme not in ("https", "http") or not u.hostname:
            return None
        if u.username is not None or u.password is not None:
            return None
        if u.fragment:
            return None
        port = u.port if u.port is not None else (443 if u.scheme == "https" else 80)
        try:
            return registry_guard.authorize_registry(u.hostname, method, port)
        except registry_guard.RegistryDenied:
            return None

    def _authorize_directory(self, target: str, method: str) -> Optional[str]:
        """Directory-read check: allowlisted host, allowlisted path prefix.

        GET is the normal case. ``POST .../git-upload-pack`` is also allowed: git's smart-HTTP
        protocol uses POST to *fetch* (upload-pack is a read; receive-pack is a write and stays
        refused). Without it a worker cannot clone a pinned ref, so it cannot build a
        reproducible PoC or a fix against an exact commit.
        """
        method = method.upper()
        if method not in ("GET", "POST"):
            return None
        u = urlsplit(target)
        if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None:
            return None
        if u.port is not None or u.fragment:
            return None
        host = u.hostname
        if not any(scope_guard.matches(host, entry) for entry in self._directory_hosts):
            return None
        path = u.path or "/"
        if method == "POST":
            # Only git's fetch endpoint. receive-pack (push) and every other POST stay refused.
            if not path.endswith("/git-upload-pack"):
                return None
        if not any(path.startswith(prefix) for prefix in self._directory_paths):
            return None
        # Host-level allowlisting alone lets a source task read ANY repository on
        # raw.githubusercontent.com, not just the ones its scope pinned. When the scope names
        # source assets, restrict GitHub reads to those repositories so a run cannot wander
        # into unrelated code (or another program's private disclosure).
        #
        # api.github.com/search/* is exempt from that restriction and must be: its path is
        # /search/..., which can never match a pinned-repo prefix, so the check denied EVERY
        # code and issue search by construction. That silently made duplicate research
        # impossible -- runs recorded "duplicate search INCOMPLETE" and a researcher was told
        # the capability did not exist. Search reads public index data, like registry mode reads
        # public package data; it is not access to a pinned repository, and it grants nothing
        # against a target asset. GET only, and the query-inertness check below still applies.
        public_search = (host == "api.github.com" and method == "GET"
                         and path.startswith("/search/"))
        allowed = _pinned_repo_prefixes(self.scope)
        if allowed and host in _GITHUB_CODE_HOSTS and not public_search:
            if not any(path.startswith(prefix) for prefix in allowed):
                return None
        # A query string is allowed (the sitemap needs ?first=a..z), but it must not be a way to
        # smuggle a different destination: no absolute URL, no scheme, no authority, no encoded
        # traversal. The host and path were already checked above; this keeps the query inert.
        if u.query:
            lowered = unquote(u.query).lower()
            if "://" in lowered or "//" in lowered or "\\" in lowered:
                return None
            if any(token in lowered for token in ("../", "..%2f", "%2e%2e", "\x00")):
                return None
        return host

    def pace(self, host: str) -> None:
        """Wait the appropriate interval before the next request to ``host``.

        The scope's rate limit is a promise made to the *program*, and nothing else. Applying it to
        package CDNs was what made dependency work impossible: at the typical 0.2 req/s floor, a
        250-package install is over twenty minutes of pure waiting, which is why a run recorded
        "two 360 s chunks got to 173 packages and still failed to import". Registry hosts get their
        own, much faster limit -- they are public mirrors and were never part of the scope promise.
        """
        if self._registry and registry_guard.is_registry_host(host):
            self._package_limiter.wait(host)
            return
        self.limiter.wait(host)

    def connect(self, host: str, port: int) -> socket.socket:
        """Open the upstream connection. Only called after authorization and pacing."""
        return self._connect((host, port), timeout=CONNECT_TIMEOUT_S)


def _with_scope_headers(head: bytes, scope: dict, host: str) -> bytes:
    """Attach any headers the program's policy mandates for traffic to its own assets.

    CLEAR's policy requires ``X-Bug-Bounty: HackerOne-<username>`` on every request as part of its
    safe-harbour conditions. Leaving that to the client means a single forgotten header voids the
    protection, and it would be invisible in the result -- the traffic still looks conforming.
    Injecting it here makes conformance structural. It applies only to hosts the scope names, and a
    client-supplied value is never overwritten.
    """
    required = (scope or {}).get('required_headers') or {}
    if not isinstance(required, dict) or not required:
        return head
    in_scope = (scope or {}).get('in_scope') or []
    if not any(scope_guard.matches(host, entry) for entry in in_scope):
        return head
    lowered = head.lower()
    extra = b''
    for name, value in required.items():
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        # Headers follow "\r\n", so the byte immediately before a name is "\n", not "\r". Matching
        # on "\r" + name never fired and the header was injected twice when a client had already
        # set it.
        if b'\n' + name.lower().encode('ascii', 'ignore') + b':' in lowered:
            continue  # the client already set it; never overwrite
        extra += name.encode('ascii', 'ignore') + b': ' + value.encode('ascii', 'ignore') + b'\r\n'
    if not extra:
        return head
    first, sep, rest = head.partition(b'\r\n')
    if not sep:
        return head
    return first + sep + extra + rest


def _github_token() -> str:
    """The GitHub API token, read once from a file only the owner can read.

    Kept host-side on purpose. The sandbox is where untrusted page content is parsed, so a token
    placed in its environment is a token a prompt injection can exfiltrate. Here the worker never
    sees it: the proxy attaches it to the upstream request after the worker has gone.
    """
    global _GITHUB_TOKEN_CACHE
    if _GITHUB_TOKEN_CACHE is not None:
        return _GITHUB_TOKEN_CACHE
    path = os.environ.get("GITHUB_TOKEN_FILE", GITHUB_TOKEN_FILE)
    token = ""
    if path:
        try:
            token = Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            token = ""
    _GITHUB_TOKEN_CACHE = token
    return token


def _with_github_auth(head: bytes, host: str) -> bytes:
    """Attach the GitHub token to an api.github.com request the client did not already authorize.

    Unauthenticated GitHub search allows 10 requests a minute and the pipeline hit that ceiling,
    which is why duplicate checks kept being recorded as incomplete. Authenticated allows 30.
    Nothing is added for any other host, and a client-supplied Authorization is left alone.
    """
    if host != "api.github.com":
        return head
    token = _github_token()
    if not token:
        return head
    lowered = head.lower()
    if b"\r\nauthorization:" in lowered or lowered.startswith(b"authorization:"):
        return head
    first, sep, rest = head.partition(b"\r\n")
    if not sep:
        return head
    extra = b"Authorization: Bearer " + token.encode("ascii", "ignore") + b"\r\n"
    return first + sep + extra + rest


def _origin_form(head: bytes, target: str) -> bytes:
    """Rewrite an absolute-URI request line to origin-form for the upstream.

    A proxy request line is ``GET https://host/path HTTP/1.1``; an origin server expects
    ``GET /path HTTP/1.1``. Sending the absolute form to the origin makes it answer 400.
    """
    u = urlsplit(target)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    first, sep, rest = head.partition(b"\r\n")
    parts = first.split(b" ")
    if len(parts) != 3:
        return head
    return b" ".join([parts[0], path.encode("iso-8859-1", "replace"), parts[2]]) + sep + rest


def _relay_body_once(head: bytes, client: socket.socket, upstream: socket.socket) -> None:
    """Forward exactly the declared body of the ONE authorized request, then stop.

    Relaying the client->upstream direction freely let a second, un-authorized request ride on
    the same keep-alive connection: an allowed GET followed by POST /submit produced one pacing
    call and one allow record but two forwarded requests. Only the bytes this request declared
    are sent; anything after them would be a new request and is dropped.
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
    proxy: ScopeProxy  # set on the subclass

    def handle(self) -> None:
        client = self.request
        client.settimeout(TUNNEL_IDLE_TIMEOUT_S)
        try:
            head = _read_head(client)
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
                # An absolute-URI https request arrives as plaintext but must reach the origin
                # over TLS. Wrap the upstream socket; the client side stays plaintext, which is
                # fine because it is a loopback/unix hop inside the sandbox.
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
            else:
                # Forward any body bytes already read with the head (git-upload-pack sends one),
                # plus the rest of the declared body. Without this a POST reaches the origin
                # with headers only and the fetch fails.
                upstream.sendall(_with_scope_headers(
                    _with_github_auth(_origin_form(head, target), host),
                    self.proxy.scope, host))
                # Only this request's declared body; nothing after it is forwarded.
                _relay_body_once(head, client, upstream)
            if method == "CONNECT":
                # A CONNECT tunnel is opaque by definition: once established, the proxy cannot
                # authorize individual requests, methods, paths or rates inside it. It is kept
                # only for clients that need it, and it is the reason CONNECT is refused outright
                # when a scope requires request-level restrictions (see authorize_connect).
                t = threading.Thread(target=_relay, args=(client, upstream), daemon=True)
                t.start()
                _relay(upstream, client)
                t.join(TUNNEL_IDLE_TIMEOUT_S)
            else:
                # Exactly one authorized request per connection. The client->upstream direction
                # is not relayed freely: that would carry a second, un-authorized request on the
                # same keep-alive connection. The response is relayed back, then the connection
                # closes and any further request needs a fresh connection -- and a fresh
                # authorization.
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
        head = (f"HTTP/1.1 {code} {_reason(code)}\r\n"
                f"Content-Type: text/plain; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n").encode("ascii")
        try:
            self.request.sendall(head + body)
        except OSError:
            pass


def _reason(code: int) -> str:
    return {200: "OK", 403: "Forbidden", 502: "Bad Gateway"}.get(code, "Error")


class _Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(sock_path: str, proxy: ScopeProxy, *, ready: threading.Event | None = None) -> _Server:
    """Bind the unix socket and start serving in a background thread. Returns the server."""
    path = Path(sock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() or path.is_symlink():
        # A stale socket from a dead proxy is removed; anything else is refused rather than
        # silently replaced, so the proxy never clobbers an unrelated file.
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


_GITHUB_CODE_HOSTS = frozenset({"raw.githubusercontent.com", "github.com", "api.github.com"})

# Host-side only. Never read into a sandbox environment.
GITHUB_TOKEN_FILE = os.environ.get(
    "BOUNTY_GITHUB_TOKEN_FILE",
    str(Path(os.environ.get("BOUNTY_WORKSPACE", str(Path.home() / "bounty-workspace")))
        / "state" / "secrets" / "github-token"),
)
_GITHUB_TOKEN_CACHE = None


def _pinned_repo_prefixes(scope):
    """Path prefixes for the repositories a scope actually pins.

    ``raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>`` and
    ``api.github.com/repos/<owner>/<repo>/...`` both start with the repo identity, so a simple
    prefix check is enough to keep reads inside the pinned set.
    """
    prefixes = []
    for asset in (scope or {}).get("source_assets") or []:
        if not isinstance(asset, dict):
            continue
        url = asset.get("url") or ""
        match = re.search(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", url)
        if not match:
            continue
        owner, repo = match.group(1), match.group(2).rstrip(".")
        prefixes.append(f"/{owner}/{repo}/")
        prefixes.append(f"/repos/{owner}/{repo}")
    return prefixes


def _directory_hosts(scope, explicit):
    """The directory-mode host allowlist: explicit hosts plus hosts of pinned source assets.

    A researcher's scope pins source assets (e.g. github.com) that it must be able to read. Those
    hosts are added automatically so a source-only task can reach its own source. The set is
    exactly as wide as the pinned assets -- nothing else is added.
    """
    hosts = list(explicit or ())
    for host in scope_guard.source_hosts(scope):
        if host not in hosts:
            hosts.append(host)
    return hosts or None


def _is_socket(path: Path) -> bool:
    import stat
    try:
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except OSError:
        return False


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scope', type=Path, help='scope.json the proxy enforces')
    parser.add_argument('--socket', default=DEFAULT_SOCKET)
    parser.add_argument('--audit', type=Path, help='append one JSON line per decision')
    parser.add_argument('--now', help='ISO-8601 clock override for offline tests')
    parser.add_argument('--directory-host', action='append', default=None,
                        help='allow read-only GET to this host (repeatable). Directory mode is '
                             'separate from the target-testing scope and never authorizes CONNECT.')
    parser.add_argument('--directory-path', action='append', default=None,
                        help='path prefix allowed in directory mode (repeatable; default "/")')
    parser.add_argument('--registry', action='store_true',
                        help='also allow build-time dependency downloads from the exact package '
                             'registries in registry_guard (GET/HEAD only; never a target asset)')
    args = parser.parse_args(argv)
    try:
        scope = json.loads(args.scope.read_text(encoding='utf-8'))
        scope_guard.validate_scope(scope)
        now = scope_guard.parse_time(args.now, '--now') if args.now else None
        audit = args.audit.open('a', encoding='utf-8') if args.audit else None
        proxy = ScopeProxy(scope, now=now, audit=audit,
                           directory_hosts=_directory_hosts(scope, args.directory_host),
                           directory_paths=args.directory_path,
                           registry=args.registry,
                           watch=args.scope)
    except (OSError, ValueError, TypeError) as exc:
        print(f'REFUSED: {exc}', file=sys.stderr)
        return 1
    server = serve(args.socket, proxy)
    print(f'scope proxy listening on {args.socket}', flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    return 0


if __name__ == '__main__':
    sys.exit(main())
