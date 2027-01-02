"""Pluggable browser engines: Lightpanda 1.0.11 (default), LightHttp, and RAM-capped Chromium."""

from __future__ import annotations

import asyncio
import json
import os
try:
    import resource
except ImportError:  # Windows native Python
    resource = None  # type: ignore[assignment]
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from bounty_hunter.browser.cdp import CDPClient, CDPConnectionError, CDPError, discover_ws_url
from bounty_hunter.browser.interceptor import (
    CDPScopeInterceptor,
    DetectedWall,
    InterceptDecision,
    detect_human_action_wall,
)
from bounty_hunter.security import proxy_manager, scope_client, scope_guard

# At most one Chromium process at a time across the process.
CHROMIUM_SEMAPHORE = asyncio.Semaphore(1)
CHROMIUM_MEMORY_MAX_BYTES = 650 * 1024 * 1024

CHROMIUM_MINIMAL_FLAGS: tuple[str, ...] = (
    "--headless=new",
    "--disable-gpu",
    "--disable-software-rasterizer",
    "--disable-dev-shm-usage",
    "--renderer-process-limit=1",
    "--js-flags=--max-old-space-size=256",
    "--disk-cache-size=1048576",
    "--media-cache-size=1048576",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-default-apps",
    "--mute-audio",
    "--no-first-run",
    "--no-default-browser-check",
    "--password-store=basic",
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def validate_loopback_proxy_url(proxy_url: Optional[str]) -> Optional[str]:
    """Validate that *proxy_url* is an explicit loopback ``http://<loopback>:<port>`` URL."""
    if proxy_url is None:
        return None
    if not isinstance(proxy_url, str) or not proxy_url.strip():
        raise ValueError("proxy_url must be a non-empty loopback URL or None")
    raw = proxy_url.strip()
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw):
        raise ValueError(f"proxy_url contains invalid characters: {proxy_url!r}")
    parsed = urlsplit(raw)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "http" or host not in _LOOPBACK_HOSTS:
        raise ValueError(f"proxy_url must use http:// on a loopback host, got {proxy_url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("proxy_url must not carry credentials")
    if parsed.port is None or not (1 <= int(parsed.port) <= 65535):
        raise ValueError(f"proxy_url must specify a valid port, got {proxy_url!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError(f"proxy_url must be a bare host:port origin, got {proxy_url!r}")
    return raw


def _is_loopback_url(url: str) -> bool:
    parsed = urlsplit(url)
    return parsed.scheme == "http" and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS


_IDENTITY_FORBIDDEN_HEADERS = frozenset(
    {
        "host",
        "cookie",
        "set-cookie",
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-authorization",
        "proxy-connection",
        "upgrade",
        "te",
        "trailer",
    }
)


def _build_identity_headers(
    headers: Optional[Mapping[str, str]] = None,
    cookies: Optional[Mapping[str, str]] = None,
) -> dict[str, str]:
    """Validate and merge optional per-identity headers/cookies for one fetch."""
    merged: dict[str, str] = {}
    seen: dict[str, str] = {}
    for name, value in (headers or {}).items():
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        clean_name = name.strip()
        if (
            not clean_name
            or len(clean_name) > 64
            or any(ch in clean_name for ch in ":\r\n\x00 ")
            or any(ch in value for ch in "\r\n\x00")
            or len(value) > 2048
        ):
            continue
        low = clean_name.lower()
        if low in _IDENTITY_FORBIDDEN_HEADERS:
            continue
        if low in seen:
            del merged[seen[low]]
        seen[low] = clean_name
        merged[clean_name] = value
    cookie_parts: list[str] = []
    for name, value in (cookies or {}).items():
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        if (
            not name
            or len(name) > 64
            or any(ch in name for ch in " ;,=\r\n\x00")
            or any(ch in value for ch in ";\r\n\x00")
            or len(value) > 4096
        ):
            continue
        cookie_parts.append(f"{name}={value}")
    if cookie_parts:
        existing_key = next((k for k in merged if k.lower() == "cookie"), None)
        if existing_key:
            del merged[existing_key]
        merged["Cookie"] = "; ".join(cookie_parts)
    return merged


def _build_storage_bootstrap_script(
    local_storage: Optional[Mapping[str, str]] = None,
    session_storage: Optional[Mapping[str, str]] = None,
) -> str:
    """Build a JS snippet that seeds isolated per-identity storage on new documents."""
    groups: list[tuple[str, Mapping[str, str]]] = []
    if local_storage:
        groups.append(("localStorage", dict(local_storage)))
    if session_storage:
        groups.append(("sessionStorage", dict(session_storage)))
    if not groups:
        return ""
    lines = ["(function(){try{"]
    for storage_name, mapping in groups:
        for key, value in list(mapping.items())[:100]:
            if not isinstance(key, str) or not isinstance(value, str):
                continue
            k_json = json.dumps(key[:200])
            v_json = json.dumps(value[:4096])
            lines.append(f"{storage_name}.setItem({k_json},{v_json});")
    lines.append("}catch(e){}})();")
    return "".join(lines)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never follow HTTP 30x redirects automatically on loopback fetches."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"redirect blocked by scope boundary -> {newurl}",
            headers,
            fp,
        )


def _unix_proxy_fetch(
    sock_path: Path,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    timeout: float = 15.0,
) -> tuple[int, str]:
    """Perform one HTTPS GET through an explicit AF_UNIX scope_proxy socket without touching os.environ."""
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError(f"only absolute https URLs are supported via scope proxy: {url!r}")
    port = u.port or 443
    path = u.path or "/"
    if u.query:
        path += "?" + u.query

    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {u.hostname}",
        "Connection: close",
        "User-Agent: bounty-scope-client/1",
    ]
    scope_client._append_headers(lines, dict(headers or {}))
    request_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")

    if not hasattr(socket, "AF_UNIX"):
        raise scope_client.ProxyUnavailable("AF_UNIX sockets are not supported on this platform")
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except (AttributeError, OSError) as exc:
        raise scope_client.ProxyUnavailable(f"cannot open scope proxy socket: {exc}") from exc
    sock.settimeout(timeout)
    try:
        sock.connect(str(sock_path))
    except OSError as exc:
        sock.close()
        raise scope_client.ProxyUnavailable(f"cannot reach the scope proxy at {sock_path}: {exc}") from exc

    try:
        sock.sendall(f"CONNECT {u.hostname}:{port} HTTP/1.1\r\nHost: {u.hostname}\r\n\r\n".encode("ascii"))
        code, _hdrs = scope_client._read_head(sock)
        if code == 403:
            raise scope_client.Denied(f"scope proxy denied {u.hostname}:{port}")
        if code != 200:
            raise scope_client.ProxyUnavailable(f"scope proxy returned {code} for {u.hostname}:{port}")

        ctx = ssl.create_default_context()
        tls = ctx.wrap_socket(sock, server_hostname=u.hostname)
        try:
            tls.sendall(request_bytes)
            data = bytearray()
            while True:
                chunk = tls.recv(65536)
                if not chunk:
                    break
                data.extend(chunk)
        finally:
            tls.close()
    finally:
        try:
            sock.close()
        except OSError:
            pass

    head, _, payload = bytes(data).partition(b"\r\n\r\n")
    status, resp_headers = scope_client._read_head_bytes(head)
    if "chunked" in resp_headers.get("transfer-encoding", "").lower():
        payload = scope_client._dechunk(payload)
    return int(status), payload.decode("utf-8", errors="replace")


class EngineError(RuntimeError):
    """Base error for browser engine execution."""


class EngineUnavailableError(EngineError):
    """Raised when the requested browser binary is missing or cannot start."""


@dataclass
class EnginePageResult:
    """Normalized page load result produced by any ``BrowserEngine``."""

    url: str
    final_url: str = ""
    status: int = 0
    raw_text: str = ""
    title: str = ""
    html: str = ""
    eval_result: Any = None
    screenshot_b64: str = ""
    decisions: tuple[InterceptDecision, ...] = ()
    wall: Optional[DetectedWall] = None
    engine_name: str = ""
    error: str = ""
    response_headers: Mapping[str, str] = field(default_factory=dict)
    local_storage: Mapping[str, str] = field(default_factory=dict)
    session_storage: Mapping[str, str] = field(default_factory=dict)


class _TextExtractor(HTMLParser):
    """Minimal stdlib HTML-to-text & title extractor for ``LightHttpEngine``."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        low = tag.lower()
        if low in ("script", "style", "noscript"):
            self._skip_depth += 1
        elif low == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        low = tag.lower()
        if low in ("script", "style", "noscript") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif low == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._skip_depth == 0:
            stripped = data.strip()
            if stripped:
                self.text_parts.append(stripped)


def extract_html_text(html: str) -> tuple[str, str]:
    """Return ``(title, visible_text)`` from HTML using Python stdlib."""
    parser = _TextExtractor()
    parser.feed(html or "")
    parser.close()
    title = " ".join("".join(parser.title_parts).split())
    text = "\n".join(parser.text_parts)
    return title, text


def _is_executable_file(path: Path) -> bool:
    try:
        if not path.is_file():
            return False
        if os.name == "nt":
            return True
        return os.access(path, os.X_OK)
    except OSError:
        return False


def _lightpanda_binary_name() -> str:
    return "lightpanda.exe" if os.name == "nt" else "lightpanda"


def find_lightpanda_binary(explicit: Optional[str] = None) -> Optional[str]:
    """Locate the Lightpanda binary: explicit, bundled runtime, ``~/.local/bin``, then PATH."""
    if explicit:
        explicit_path = Path(explicit)
        if _is_executable_file(explicit_path):
            return str(explicit)

    bundled_dir = os.environ.get("CYBERSNIPE_BUNDLED_BIN")
    if bundled_dir:
        bundled_bin = Path(bundled_dir) / _lightpanda_binary_name()
        if _is_executable_file(bundled_bin):
            return str(bundled_bin)

    local_bin = Path.home() / ".local" / "bin" / _lightpanda_binary_name()
    if _is_executable_file(local_bin):
        return str(local_bin)

    return shutil.which("lightpanda")


def find_chromium_binary(explicit: Optional[str] = None) -> Optional[str]:
    """Locate Chromium/Headless Shell: explicit, bundled env, bundled bin, PATH, then Windows installs."""
    if explicit:
        explicit_path = Path(explicit)
        if _is_executable_file(explicit_path):
            return str(explicit)

    bundled_chromium = os.environ.get("CYBERSNIPE_BUNDLED_CHROMIUM")
    if bundled_chromium:
        bundled_chromium_path = Path(bundled_chromium)
        if _is_executable_file(bundled_chromium_path):
            return str(bundled_chromium)

    bundled_dir = os.environ.get("CYBERSNIPE_BUNDLED_BIN")
    if bundled_dir:
        bundled_name = "chrome-headless-shell.exe" if os.name == "nt" else "chrome-headless-shell"
        bundled_bin = Path(bundled_dir) / bundled_name
        if _is_executable_file(bundled_bin):
            return str(bundled_bin)

    for name in (
        "chrome-headless-shell",
        "chrome-headless-shell.exe",
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
        "chrome",
        "msedge",
    ):
        found = shutil.which(name)
        if found:
            return found

    if os.name == "nt":
        roots: list[Path] = []
        for env_name in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            root = os.environ.get(env_name)
            if root:
                roots.append(Path(root))
        for root in roots:
            for rel in (
                ("Microsoft", "Edge", "Application", "msedge.exe"),
                ("Google", "Chrome", "Application", "chrome.exe"),
            ):
                candidate = root.joinpath(*rel)
                if _is_executable_file(candidate):
                    return str(candidate)
    return None


def _systemd_user_available() -> bool:
    if not shutil.which("systemd-run"):
        return False
    try:
        res = subprocess.run(
            ["systemd-run", "--user", "--scope", "--quiet", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


class BrowserEngine(ABC):
    """Abstract browser execution engine with dual-layer fail-closed scope support."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Short engine identifier (``lightpanda``, ``lighthttp``, ``chromium``)."""

    async def __aenter__(self) -> "BrowserEngine":
        await self.start()
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.stop()

    @abstractmethod
    async def start(self) -> None:
        """Start engine resources if needed."""

    @abstractmethod
    async def stop(self) -> None:
        """Terminate browser processes and clean temporary sockets/profiles."""

    @abstractmethod
    async def fetch_page(
        self,
        url: str,
        *,
        mode: str = "inspect_and_draft",
        scope: Optional[Mapping[str, Any]] = None,
        directory_hosts: Sequence[str] = (),
        directory_paths: Sequence[str] = ("/",),
        audit_path: Optional[Path | str] = None,
        allow_loopback_http: bool = False,
        allowed_loopback_ports: Sequence[int] = (),
        timeout: float = 20.0,
        capture_screenshot: bool = False,
        evaluate_js: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
        cookies: Optional[Mapping[str, str]] = None,
        local_storage: Optional[Mapping[str, str]] = None,
        session_storage: Optional[Mapping[str, str]] = None,
    ) -> EnginePageResult:
        """Navigate to *url* under strict scope enforcement and return extracted page content.

        Optional ``headers``/``cookies``/``local_storage``/``session_storage`` are
        supplied by the stateful per-identity session manager; defaults preserve
        the original single-job behavior.
        """


class LightHttpEngine(BrowserEngine):
    """Zero-JS HTTP fetcher strictly routed through ``scope_client`` / ``scope_proxy``."""

    def __init__(
        self,
        *,
        proxy_socket: Optional[Path | str] = None,
        proxy_url: Optional[str] = None,
    ) -> None:
        self.proxy_socket = Path(proxy_socket) if proxy_socket is not None else None
        self.proxy_url = validate_loopback_proxy_url(proxy_url)

    @property
    def name(self) -> str:
        return "lighthttp"

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    async def fetch_html(
        self,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        timeout: float = 15.0,
    ) -> tuple[int, str]:
        """Fetch *url* through ``scope_client`` (or no-redirect loopback HTTP in test mode)."""
        parsed = urlsplit(url)
        is_loopback = parsed.scheme == "http" and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS
        if self.proxy_socket is not None:
            return await asyncio.to_thread(
                _unix_proxy_fetch,
                self.proxy_socket,
                url,
                headers=headers,
                timeout=timeout,
            )
        if os.environ.get(scope_client.BOUNTY_SOCKET_ENV) or os.environ.get(scope_client.SOCKET_ENV):
            status, _hdrs, body = await asyncio.to_thread(
                scope_client.fetch, url, headers=dict(headers or {}), timeout=timeout
            )
            return int(status), body.decode("utf-8", errors="replace")

        if is_loopback:
            def _do_loopback() -> tuple[int, str]:
                opener = urllib.request.build_opener(_NoRedirectHandler())
                req = urllib.request.Request(url, headers=dict(headers or {}), method="GET")
                try:
                    with opener.open(req, timeout=timeout) as resp:
                        return int(resp.status), resp.read().decode("utf-8", errors="replace")
                except urllib.error.HTTPError as exc:
                    body = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
                    return int(exc.code), body

            return await asyncio.to_thread(_do_loopback)

        raise EngineUnavailableError(
            "LightHttpEngine refuses direct non-loopback egress without a scope proxy socket"
        )

    async def fetch_page(
        self,
        url: str,
        *,
        mode: str = "inspect_and_draft",
        scope: Optional[Mapping[str, Any]] = None,
        directory_hosts: Sequence[str] = (),
        directory_paths: Sequence[str] = ("/",),
        audit_path: Optional[Path | str] = None,
        allow_loopback_http: bool = False,
        allowed_loopback_ports: Sequence[int] = (),
        timeout: float = 20.0,
        capture_screenshot: bool = False,
        evaluate_js: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
        cookies: Optional[Mapping[str, str]] = None,
        local_storage: Optional[Mapping[str, str]] = None,
        session_storage: Optional[Mapping[str, str]] = None,
    ) -> EnginePageResult:
        # Enforce identical scope rules via CDPScopeInterceptor.evaluate before issuing any HTTP request
        gate = CDPScopeInterceptor(
            client=None,  # type: ignore[arg-type]
            scope=scope,
            directory_hosts=directory_hosts,
            directory_paths=directory_paths,
            mode=mode,
            audit_path=audit_path,
            block_images=True,
            allow_loopback_http=allow_loopback_http,
            allowed_loopback_ports=allowed_loopback_ports,
        )
        decision = gate.evaluate(url=url, method="GET", resource_type="Document")
        gate._write_audit(decision)
        if not decision.allowed:
            return EnginePageResult(
                url=url,
                final_url=url,
                status=403,
                decisions=(decision,),
                engine_name=self.name,
                error=f"scope denied: {decision.reason}",
            )

        req_headers = _build_identity_headers(headers, cookies)
        if scope and decision.headers_injected:
            raw_req = scope.get("required_headers") or {}
            for k in decision.headers_injected:
                if k in raw_req:
                    req_headers[k] = str(raw_req[k])

        status, body = await self.fetch_html(url, headers=req_headers, timeout=timeout)
        title, raw_text = extract_html_text(body)
        wall = detect_human_action_wall(url=url, title=title, body_text=raw_text or body, status_code=status)
        return EnginePageResult(
            url=url,
            final_url=url,
            status=status,
            raw_text=raw_text,
            title=title,
            html=body,
            decisions=(decision,),
            wall=wall,
            engine_name=self.name,
        )


class _CDPBrowserBase(BrowserEngine):
    """Shared CDP navigation, Fetch interception, evaluation, and guaranteed teardown."""

    _proc: Optional[subprocess.Popen[bytes]] = None
    _client: Optional[CDPClient] = None

    async def _run_cdp_navigation(
        self,
        client: CDPClient,
        url: str,
        *,
        mode: str,
        scope: Optional[Mapping[str, Any]],
        directory_hosts: Sequence[str],
        directory_paths: Sequence[str],
        audit_path: Optional[Path | str],
        block_images: bool,
        allow_loopback_http: bool,
        allowed_loopback_ports: Sequence[int],
        timeout: float,
        capture_screenshot: bool,
        evaluate_js: Optional[str],
        headers: Optional[Mapping[str, str]] = None,
        cookies: Optional[Mapping[str, str]] = None,
        local_storage: Optional[Mapping[str, str]] = None,
        session_storage: Optional[Mapping[str, str]] = None,
        browser_context_id: Optional[str] = None,
    ) -> EnginePageResult:
        identity_headers = _build_identity_headers(headers, cookies)
        storage_script = _build_storage_bootstrap_script(local_storage, session_storage)
        session_id = await client.create_session(timeout=timeout, browser_context_id=browser_context_id)
        # Preserve the existing interceptor API. Identity headers are supplied to
        # the browser via Network.setExtraHTTPHeaders and, when a scope is active,
        # merged into a private scope copy's safe-harbor headers so Fetch
        # interception never strips them during continueRequest reconstruction.
        interceptor_scope: Optional[Mapping[str, Any]] = scope
        if scope is not None and identity_headers:
            scoped_copy = dict(scope)
            merged_required = dict(scope.get("required_headers") or {})
            merged_required.update(identity_headers)
            scoped_copy["required_headers"] = merged_required
            interceptor_scope = scoped_copy
        interceptor = CDPScopeInterceptor(
            client,
            session_id=session_id,
            scope=interceptor_scope,
            directory_hosts=directory_hosts,
            directory_paths=directory_paths,
            mode=mode,
            audit_path=audit_path,
            block_images=block_images,
            allow_loopback_http=allow_loopback_http,
            allowed_loopback_ports=allowed_loopback_ports,
        )
        initial_decision = interceptor.evaluate(url=url, method="GET", resource_type="Document")
        if not initial_decision.allowed:
            interceptor.decisions.append(initial_decision)
            interceptor._write_audit(initial_decision)
            return EnginePageResult(
                url=url,
                final_url=url,
                status=403,
                decisions=tuple(interceptor.decisions),
                engine_name=self.name,
                error=f"scope denied: {initial_decision.reason}",
            )
        await interceptor.enable()

        doc_status = 0
        final_url = url
        doc_response_headers: dict[str, str] = {}
        dom_ready = asyncio.Event()

        def _on_response(params: dict[str, Any], sid: Optional[str]) -> None:
            nonlocal doc_status, final_url, doc_response_headers
            if sid and sid != session_id:
                return
            if params.get("type") == "Document" or doc_status == 0:
                resp = params.get("response") or {}
                if resp.get("status"):
                    doc_status = int(resp["status"])
                if resp.get("url"):
                    final_url = str(resp["url"])
                raw_hdrs = resp.get("headers")
                if isinstance(raw_hdrs, Mapping):
                    doc_response_headers = {
                        str(k): str(v) for k, v in raw_hdrs.items() if isinstance(k, str)
                    }

        def _on_dom_ready(_params: dict[str, Any], sid: Optional[str]) -> None:
            if sid and sid != session_id:
                return
            dom_ready.set()

        client.on("Network.responseReceived", _on_response)
        client.on("Page.domContentEventFired", _on_dom_ready)
        client.on("Page.loadEventFired", _on_dom_ready)

        try:
            await client.send("Page.enable", {}, session_id=session_id, timeout=timeout)
            await client.send("Network.enable", {}, session_id=session_id, timeout=timeout)
            if identity_headers:
                await client.send(
                    "Network.setExtraHTTPHeaders",
                    {"headers": identity_headers},
                    session_id=session_id,
                    timeout=timeout,
                )
            if cookies:
                cookie_list = [
                    {"name": name, "value": value, "url": url}
                    for name, value in cookies.items()
                    if isinstance(name, str) and isinstance(value, str) and name and value
                ]
                if cookie_list:
                    await client.send(
                        "Network.setCookies",
                        {"cookies": cookie_list},
                        session_id=session_id,
                        timeout=timeout,
                    )
            if storage_script:
                await client.send(
                    "Page.addScriptToEvaluateOnNewDocument",
                    {"source": storage_script},
                    session_id=session_id,
                    timeout=timeout,
                )
            nav_res = await client.send("Page.navigate", {"url": url}, session_id=session_id, timeout=timeout)
            denied_docs = [
                d for d in interceptor.decisions if not d.allowed and d.resource_type == "Document"
            ]
            if denied_docs:
                return EnginePageResult(
                    url=url,
                    final_url=final_url,
                    status=403,
                    decisions=tuple(interceptor.decisions),
                    engine_name=self.name,
                    error=f"scope denied: {denied_docs[0].reason}",
                )
            if nav_res.get("errorText"):
                return EnginePageResult(
                    url=url,
                    final_url=final_url,
                    status=doc_status,
                    decisions=tuple(interceptor.decisions),
                    engine_name=self.name,
                    error=str(nav_res["errorText"]),
                )
            try:
                await asyncio.wait_for(dom_ready.wait(), timeout=min(5.0, timeout))
            except asyncio.TimeoutError:
                pass
            # Small settle window for inline fetch/XHR subresources to hit Fetch.requestPaused
            await asyncio.sleep(0.1)

            denied_after = [
                d for d in interceptor.decisions if not d.allowed and d.resource_type == "Document"
            ]
            if denied_after:
                return EnginePageResult(
                    url=url,
                    final_url=final_url,
                    status=403,
                    decisions=tuple(interceptor.decisions),
                    engine_name=self.name,
                    error=f"scope denied: {denied_after[0].reason}",
                )

            async def _eval(expr: str) -> Any:
                res = await client.send(
                    "Runtime.evaluate",
                    {"expression": expr, "returnByValue": True},
                    session_id=session_id,
                    timeout=timeout,
                )
                return (res.get("result") or {}).get("value")

            title = str(await _eval("document.title || ''") or "")
            raw_text = str(await _eval("document.body ? document.body.innerText : ''") or "")
            html = str(await _eval("document.documentElement ? document.documentElement.outerHTML : ''") or "")
            if not raw_text and html:
                _t, raw_text = extract_html_text(html)

            eval_result = None
            if evaluate_js:
                eval_result = await _eval(evaluate_js)

            screenshot_b64 = ""
            if capture_screenshot:
                try:
                    shot = await client.send("Page.captureScreenshot", {"format": "png"}, session_id=session_id, timeout=timeout)
                    screenshot_b64 = str(shot.get("data") or "")
                except CDPError:
                    screenshot_b64 = ""

            wall = detect_human_action_wall(
                url=final_url or url,
                title=title,
                body_text=raw_text or html,
                status_code=doc_status or 200,
            )
            return EnginePageResult(
                url=url,
                final_url=final_url,
                status=doc_status or 200,
                raw_text=raw_text,
                title=title,
                html=html,
                eval_result=eval_result,
                screenshot_b64=screenshot_b64,
                decisions=tuple(interceptor.decisions),
                wall=wall,
                engine_name=self.name,
                response_headers=doc_response_headers,
            )
        finally:
            client.off("Network.responseReceived", _on_response)
            client.off("Page.domContentEventFired", _on_dom_ready)
            client.off("Page.loadEventFired", _on_dom_ready)
            await interceptor.disable()


class LightpandaEngine(_CDPBrowserBase):
    """Default lightweight JS browser engine backed by ``lightpanda serve --unix-socket``."""

    DEFAULT_STARTUP_TIMEOUT = 5.0

    def __init__(
        self,
        *,
        case_name: str = "browser-default",
        state_dir: Optional[Path | str] = None,
        lightpanda_bin: Optional[str] = None,
        proxy_url: Optional[str] = None,
        v8_max_heap_mb: int = 384,
        watchdog_ms: int = 30000,
        http_nav_delay_ms: int = 200,
        allow_loopback_http: bool = False,
        allowed_loopback_ports: Sequence[int] = (),
        ca_cert: Optional[Path | str] = None,
        startup_timeout: float = DEFAULT_STARTUP_TIMEOUT,
    ) -> None:
        self.case_name = case_name
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self._explicit_bin = lightpanda_bin
        self.proxy_url = validate_loopback_proxy_url(proxy_url)
        self.v8_max_heap_mb = int(v8_max_heap_mb)
        self.watchdog_ms = int(watchdog_ms)
        self.http_nav_delay_ms = int(http_nav_delay_ms)
        self.allow_loopback_http = bool(allow_loopback_http)
        self.allowed_loopback_ports = tuple(int(p) for p in allowed_loopback_ports)
        self.ca_cert = Path(ca_cert) if ca_cert is not None else None
        self.startup_timeout = max(0.0, float(startup_timeout))
        self.cdp_socket: Optional[Path] = None
        self._temp_state: Optional[tempfile.TemporaryDirectory[str]] = None
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._client: Optional[CDPClient] = None

    @property
    def name(self) -> str:
        return "lightpanda"

    def build_launch_argv(self, cdp_sock: Path) -> list[str]:
        binary = find_lightpanda_binary(self._explicit_bin)
        if not binary:
            raise EngineUnavailableError(
                "lightpanda binary not found (bundled runtime via CYBERSNIPE_BUNDLED_BIN, "
                "~/.local/bin/lightpanda, or PATH)"
            )
        argv = [
            binary,
            "serve",
            "--unix-socket",
            str(cdp_sock),
            "--block-private-networks",
            "--v8-max-heap-mb",
            str(self.v8_max_heap_mb),
            "--watchdog-ms",
            str(self.watchdog_ms),
            "--http-nav-delay",
            str(self.http_nav_delay_ms),
            "--disable-metrics",
        ]
        if self.proxy_url:
            argv.extend(["--http-proxy", self.proxy_url])
        if self.ca_cert is not None:
            argv.extend(["--ca-cert", str(self.ca_cert)])
        # Exempt loopback ONLY for the sandbox loopback proxy relay or explicit offline loopback tests.
        proxy_host = (urlsplit(self.proxy_url).hostname or "").lower() if self.proxy_url else ""
        if self.allow_loopback_http or proxy_host in _LOOPBACK_HOSTS:
            argv.extend(["--block-cidrs", "-127.0.0.1/32"])
        return argv

    def _stderr_tail(self, limit: int = 400) -> str:
        proc = self._proc
        stderr = getattr(proc, "stderr", None) if proc is not None else None
        if stderr is None:
            return ""
        try:
            data = stderr.read()
        except (OSError, ValueError):
            return ""
        if isinstance(data, bytes):
            return data.decode("utf-8", "replace")[-limit:]
        return str(data)[-limit:]

    async def start(self) -> None:
        if self._proc is not None and self._proc.poll() is None and self._client is not None:
            return
        if self._proc is not None or self._client is not None or self._temp_state is not None:
            await self.stop()
        if not self.proxy_url and not self.allow_loopback_http:
            raise EngineUnavailableError(
                "LightpandaEngine requires a validated loopback proxy_url (Layer 1 scope_proxy)"
            )
        try:
            if self.state_dir is None:
                self._temp_state = tempfile.TemporaryDirectory(prefix="lp-cdp-")
                state = Path(self._temp_state.name)
            else:
                state = self.state_dir
            cdp_sock = proxy_manager.cdp_socket_for(self.case_name, state)
            if len(str(cdp_sock).encode("utf-8")) > proxy_manager.MAX_UNIX_SOCKET_PATH:
                raise EngineError(f"CDP socket path exceeds {proxy_manager.MAX_UNIX_SOCKET_PATH} bytes: {cdp_sock}")
            cdp_sock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                os.chmod(cdp_sock.parent, 0o700)
            except OSError:
                if os.name == "posix":
                    raise
            proxy_manager._clear_socket_dir(cdp_sock)
            if cdp_sock.exists():
                cdp_sock.unlink()
            self.cdp_socket = cdp_sock

            argv = self.build_launch_argv(cdp_sock)
            env = os.environ.copy()
            env["LIGHTPANDA_DISABLE_TELEMETRY"] = "true"
            popen_kwargs: dict[str, Any] = {}
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
            self._proc = subprocess.Popen(
                argv,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                **popen_kwargs,
            )
            deadline = time.monotonic() + self.startup_timeout
            last_connect_error: Optional[BaseException] = None
            backoff = 0.03
            while True:
                if self._proc.poll() is not None:
                    err = self._stderr_tail()
                    raise EngineUnavailableError(f"lightpanda exited early: {err}")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if proxy_manager._is_socket(cdp_sock):
                    try:
                        client = await CDPClient.connect_unix(
                            cdp_sock,
                            timeout=max(0.001, min(remaining, self.startup_timeout)),
                        )
                    except (CDPConnectionError, OSError, asyncio.TimeoutError) as exc:
                        last_connect_error = exc
                        if self._proc.poll() is not None:
                            err = self._stderr_tail()
                            raise EngineUnavailableError(f"lightpanda exited early: {err}") from exc
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        await asyncio.sleep(min(backoff, remaining))
                        backoff = min(backoff * 1.5, 0.1)
                        continue
                    self._client = client
                    return
                await asyncio.sleep(min(0.03, max(0.0, deadline - time.monotonic())))
            if self._proc.poll() is not None:
                err = self._stderr_tail()
                raise EngineUnavailableError(f"lightpanda exited early: {err}")
            if last_connect_error is not None:
                raise EngineUnavailableError(
                    f"lightpanda CDP connection failed at {cdp_sock} within "
                    f"{self.startup_timeout:.1f}s: {last_connect_error}"
                ) from last_connect_error
            raise EngineUnavailableError(f"lightpanda did not bind CDP socket at {cdp_sock}")
        except BaseException:
            await self.stop()
            raise

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.close()
            except Exception:
                pass
            self._client = None
        if self._proc is not None:
            proc = self._proc
            self._proc = None
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except (OSError, subprocess.SubprocessError):
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except (OSError, subprocess.SubprocessError):
                        pass
            if getattr(proc, "stderr", None) is not None:
                try:
                    proc.stderr.close()
                except OSError:
                    pass
        if self.cdp_socket is not None:
            try:
                if self.cdp_socket.exists():
                    self.cdp_socket.unlink()
            except OSError:
                pass
            try:
                self.cdp_socket.parent.rmdir()
            except OSError:
                pass
            self.cdp_socket = None
        if self._temp_state is not None:
            try:
                self._temp_state.cleanup()
            except OSError:
                pass
            self._temp_state = None

    async def fetch_page(
        self,
        url: str,
        *,
        mode: str = "inspect_and_draft",
        scope: Optional[Mapping[str, Any]] = None,
        directory_hosts: Sequence[str] = (),
        directory_paths: Sequence[str] = ("/",),
        audit_path: Optional[Path | str] = None,
        allow_loopback_http: bool = False,
        allowed_loopback_ports: Sequence[int] = (),
        timeout: float = 20.0,
        capture_screenshot: bool = False,
        evaluate_js: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
        cookies: Optional[Mapping[str, str]] = None,
        local_storage: Optional[Mapping[str, str]] = None,
        session_storage: Optional[Mapping[str, str]] = None,
    ) -> EnginePageResult:
        eff_loopback = allow_loopback_http or self.allow_loopback_http
        if not self.proxy_url and not (eff_loopback and _is_loopback_url(url)):
            return EnginePageResult(
                url=url,
                final_url=url,
                status=403,
                engine_name=self.name,
                error="scope denied: proxy_url (loopback scope proxy relay) is required for non-loopback navigation",
            )
        eff_ports = tuple(allowed_loopback_ports) or self.allowed_loopback_ports
        try:
            await self.start()
            assert self._client is not None
            return await self._run_cdp_navigation(
                self._client,
                url,
                mode=mode,
                scope=scope,
                directory_hosts=directory_hosts,
                directory_paths=directory_paths,
                audit_path=audit_path,
                block_images=not capture_screenshot,
                allow_loopback_http=eff_loopback,
                allowed_loopback_ports=eff_ports,
                timeout=timeout,
                capture_screenshot=capture_screenshot,
                evaluate_js=evaluate_js,
                headers=headers,
                cookies=cookies,
                local_storage=local_storage,
                session_storage=session_storage,
            )
        finally:
            await self.stop()


class ChromiumEngine(_CDPBrowserBase):
    """RAM-hardened on-demand Chromium fallback ONLY for visual or HTML5 parser parity."""

    semaphore = CHROMIUM_SEMAPHORE
    CDP_CONNECT_TIMEOUT = 5.0

    def __init__(
        self,
        *,
        require_visual: bool = False,
        require_chromium_parser: bool = False,
        fallback: bool = False,
        chromium_bin: Optional[str] = None,
        proxy_url: Optional[str] = None,
        use_systemd_scope: bool = True,
        memory_max_bytes: int = CHROMIUM_MEMORY_MAX_BYTES,
        allow_loopback_http: bool = False,
        allowed_loopback_ports: Sequence[int] = (),
    ) -> None:
        if not (require_visual or require_chromium_parser or fallback):
            raise ValueError(
                "ChromiumEngine is an on-demand fallback ONLY for require_visual=True, "
                "require_chromium_parser=True, or fallback=True"
            )
        self.require_visual = bool(require_visual)
        self.require_chromium_parser = bool(require_chromium_parser)
        self.fallback = bool(fallback)
        self._explicit_bin = chromium_bin
        self.proxy_url = validate_loopback_proxy_url(proxy_url)
        self.use_systemd_scope = bool(use_systemd_scope)
        self.memory_max_bytes = int(memory_max_bytes)
        self.allow_loopback_http = bool(allow_loopback_http)
        self.allowed_loopback_ports = tuple(int(p) for p in allowed_loopback_ports)
        self._profile_dir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._client: Optional[CDPClient] = None

    @property
    def name(self) -> str:
        return "chromium"

    def build_launch_argv(self, profile_dir: Path) -> list[str]:
        binary = find_chromium_binary(self._explicit_bin)
        if not binary:
            raise EngineUnavailableError(
                "chromium / headless-shell binary not found (bundled Chromium Headless Shell via "
                "CYBERSNIPE_BUNDLED_CHROMIUM, PATH, or Chrome/Edge)"
            )
        argv = [
            binary,
            *CHROMIUM_MINIMAL_FLAGS,
            f"--user-data-dir={profile_dir}",
            "--remote-debugging-port=0",
            "--remote-debugging-address=127.0.0.1",
        ]
        if self.proxy_url:
            argv.append(f"--proxy-server={self.proxy_url}")
        argv.append("about:blank")
        return argv

    def wrap_cgroup_argv(self, inner_argv: list[str]) -> tuple[list[str], Any]:
        """Wrap *inner_argv* in ``systemd-run --user --scope`` or ``RLIMIT_AS`` fallback."""
        if self.use_systemd_scope and _systemd_user_available():
            return (
                [
                    "systemd-run",
                    "--user",
                    "--scope",
                    "--quiet",
                    "-p",
                    f"MemoryMax={self.memory_max_bytes}",
                    "-p",
                    "MemorySwapMax=0",
                    "-p",
                    "TasksMax=64",
                    "--",
                    *inner_argv,
                ],
                None,
            )
        if shutil.which("prlimit"):
            return (["prlimit", f"--as={self.memory_max_bytes}", "--", *inner_argv], None)

        mem = self.memory_max_bytes

        if resource is None or not hasattr(os, "setsid"):
            return inner_argv, None

        def _preexec() -> None:
            os.setsid()
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))

        return inner_argv, _preexec

    async def start(self) -> None:
        if self._proc is not None and self._proc.poll() is None and self._client is not None:
            return
        if not self.proxy_url and not self.allow_loopback_http:
            raise EngineUnavailableError(
                "ChromiumEngine requires a validated loopback proxy_url (Layer 1 scope_proxy)"
            )
        self._profile_dir = tempfile.TemporaryDirectory(prefix="bh-chromium-")
        profile = Path(self._profile_dir.name)
        inner_argv = self.build_launch_argv(profile)
        launch_argv, preexec = self.wrap_cgroup_argv(inner_argv)
        kwargs: dict[str, Any] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": subprocess.PIPE,
        }
        if preexec is not None:
            kwargs["preexec_fn"] = preexec
        elif os.name == "posix":
            kwargs["start_new_session"] = True
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if creationflags:
                kwargs["creationflags"] = creationflags
        self._proc = subprocess.Popen(launch_argv, **kwargs)

        ws_url = await self._wait_for_devtools_ws(profile, timeout=8.0)
        connect_timeout = max(0.0, float(self.CDP_CONNECT_TIMEOUT))
        deadline = time.monotonic() + connect_timeout
        last_connect_error: Optional[BaseException] = None
        backoff = 0.05
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                self._client = await CDPClient.connect(
                    ws_url, timeout=max(0.001, min(remaining, connect_timeout))
                )
                return
            except (CDPConnectionError, OSError, asyncio.TimeoutError) as exc:
                last_connect_error = exc
                if self._proc is not None and self._proc.poll() is not None:
                    err = (
                        self._proc.stderr.read().decode("utf-8", "replace")[-400:]
                        if self._proc.stderr
                        else ""
                    )
                    await self.stop()
                    raise EngineUnavailableError(f"chromium exited early: {err}") from exc
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                await asyncio.sleep(min(backoff, remaining))
                backoff = min(backoff * 1.5, 0.2)
        await self.stop()
        if last_connect_error is not None:
            raise EngineUnavailableError(
                f"chromium CDP connection failed at {ws_url} within "
                f"{connect_timeout:.1f}s: {last_connect_error}"
            ) from last_connect_error
        raise EngineUnavailableError(f"chromium did not accept CDP connection at {ws_url}")

    async def _wait_for_devtools_ws(self, profile: Path, *, timeout: float) -> str:
        port_file = profile / "DevToolsActivePort"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._proc is not None and self._proc.poll() is not None:
                err = self._proc.stderr.read().decode("utf-8", "replace")[-400:] if self._proc.stderr else ""
                await self.stop()
                raise EngineUnavailableError(f"chromium exited early: {err}")
            if port_file.is_file():
                lines = port_file.read_text(encoding="utf-8", errors="replace").splitlines()
                if len(lines) >= 2 and lines[0].strip().isdigit():
                    port = int(lines[0].strip())
                    path = lines[1].strip()
                    return f"ws://127.0.0.1:{port}{path}"
            await asyncio.sleep(0.05)
        await self.stop()
        raise EngineUnavailableError("chromium did not write DevToolsActivePort before timeout")

    async def stop(self) -> None:
        if self._client is not None:
            try:
                await self._client.close()
            except Exception:
                pass
            self._client = None
        if self._proc is not None:
            proc = self._proc
            self._proc = None
            if proc.poll() is None:
                killpg = getattr(os, "killpg", None)
                killed = False
                if killpg is not None:
                    try:
                        killpg(proc.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
                        killed = True
                    except OSError:
                        pass
                if not killed:
                    try:
                        proc.kill()
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=2.0)
                except (OSError, subprocess.SubprocessError):
                    pass
            if getattr(proc, "stderr", None) is not None:
                try:
                    proc.stderr.close()
                except OSError:
                    pass
        if self._profile_dir is not None:
            try:
                self._profile_dir.cleanup()
            except OSError:
                pass
            self._profile_dir = None

    async def fetch_page(
        self,
        url: str,
        *,
        mode: str = "inspect_and_draft",
        scope: Optional[Mapping[str, Any]] = None,
        directory_hosts: Sequence[str] = (),
        directory_paths: Sequence[str] = ("/",),
        audit_path: Optional[Path | str] = None,
        allow_loopback_http: bool = False,
        allowed_loopback_ports: Sequence[int] = (),
        timeout: float = 20.0,
        capture_screenshot: bool = False,
        evaluate_js: Optional[str] = None,
        headers: Optional[Mapping[str, str]] = None,
        cookies: Optional[Mapping[str, str]] = None,
        local_storage: Optional[Mapping[str, str]] = None,
        session_storage: Optional[Mapping[str, str]] = None,
    ) -> EnginePageResult:
        eff_loopback = allow_loopback_http or self.allow_loopback_http
        if not self.proxy_url and not (eff_loopback and _is_loopback_url(url)):
            return EnginePageResult(
                url=url,
                final_url=url,
                status=403,
                engine_name=self.name,
                error="scope denied: proxy_url (loopback scope proxy relay) is required for non-loopback navigation",
            )
        eff_ports = tuple(allowed_loopback_ports) or self.allowed_loopback_ports
        async with self.semaphore:
            try:
                await self.start()
                assert self._client is not None
                return await self._run_cdp_navigation(
                    self._client,
                    url,
                    mode=mode,
                    scope=scope,
                    directory_hosts=directory_hosts,
                    directory_paths=directory_paths,
                    audit_path=audit_path,
                    block_images=not (self.require_visual or capture_screenshot),
                    allow_loopback_http=eff_loopback,
                    allowed_loopback_ports=eff_ports,
                    timeout=timeout,
                    capture_screenshot=capture_screenshot or self.require_visual,
                    evaluate_js=evaluate_js,
                    headers=headers,
                    cookies=cookies,
                    local_storage=local_storage,
                    session_storage=session_storage,
                )
            finally:
                await self.stop()


def select_engine(
    *,
    require_visual: bool = False,
    require_chromium_parser: bool = False,
    zero_js: bool = False,
    case_name: str = "browser-default",
    state_dir: Optional[Path | str] = None,
    proxy_socket: Optional[Path | str] = None,
    proxy_url: Optional[str] = None,
    allow_loopback_http: bool = False,
    allowed_loopback_ports: Sequence[int] = (),
) -> BrowserEngine:
    """Select the lightest compliant ``BrowserEngine`` for a job."""
    validated_proxy = validate_loopback_proxy_url(proxy_url)
    if require_visual or require_chromium_parser:
        return ChromiumEngine(
            require_visual=require_visual,
            require_chromium_parser=require_chromium_parser,
            proxy_url=validated_proxy,
            allow_loopback_http=allow_loopback_http,
            allowed_loopback_ports=allowed_loopback_ports,
        )
    if zero_js:
        return LightHttpEngine(proxy_socket=proxy_socket, proxy_url=validated_proxy)
    if find_lightpanda_binary() is None and find_chromium_binary() is not None:
        return ChromiumEngine(
            fallback=True,
            proxy_url=validated_proxy,
            allow_loopback_http=allow_loopback_http,
            allowed_loopback_ports=allowed_loopback_ports,
        )
    return LightpandaEngine(
        case_name=case_name,
        state_dir=state_dir,
        proxy_url=validated_proxy,
        allow_loopback_http=allow_loopback_http,
        allowed_loopback_ports=allowed_loopback_ports,
    )
