"""Pluggable browser engines: Lightpanda 1.0.3 (default), LightHttp, and RAM-capped Chromium."""

from __future__ import annotations

import asyncio
import json
import os
import re
import resource
import shutil
import signal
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
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_DEVTOOLS_WS_RE = re.compile(r"DevTools listening on (ws://127\.0\.0\.1:\d+/[^\s]+)")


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


def find_lightpanda_binary(explicit: Optional[str] = None) -> Optional[str]:
    if explicit and Path(explicit).is_file():
        return str(explicit)
    local_bin = Path.home() / ".local" / "bin" / "lightpanda"
    if local_bin.is_file():
        return str(local_bin)
    return shutil.which("lightpanda")


def find_chromium_binary(explicit: Optional[str] = None) -> Optional[str]:
    if explicit and Path(explicit).is_file():
        return str(explicit)
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        found = shutil.which(name)
        if found:
            return found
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
        timeout: float = 20.0,
        capture_screenshot: bool = False,
        evaluate_js: Optional[str] = None,
    ) -> EnginePageResult:
        """Navigate to *url* under strict scope enforcement and return extracted page content."""


class LightHttpEngine(BrowserEngine):
    """Zero-JS HTTP fetcher strictly routed through ``scope_client`` / ``scope_proxy``."""

    def __init__(
        self,
        *,
        proxy_socket: Optional[Path | str] = None,
        proxy_url: Optional[str] = None,
    ) -> None:
        self.proxy_socket = Path(proxy_socket) if proxy_socket is not None else None
        self.proxy_url = proxy_url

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
        """Fetch *url* through ``scope_client`` (or loopback HTTP in test mode)."""
        parsed = urlsplit(url)
        is_loopback = parsed.scheme == "http" and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS
        if self.proxy_socket is not None or os.environ.get(scope_client.BOUNTY_SOCKET_ENV) or os.environ.get(scope_client.SOCKET_ENV):
            if self.proxy_socket is not None:
                prev = os.environ.get(scope_client.BOUNTY_SOCKET_ENV)
                os.environ[scope_client.BOUNTY_SOCKET_ENV] = str(self.proxy_socket)
                try:
                    status, _hdrs, body = await asyncio.to_thread(
                        scope_client.fetch, url, headers=dict(headers or {}), timeout=timeout
                    )
                finally:
                    if prev is None:
                        os.environ.pop(scope_client.BOUNTY_SOCKET_ENV, None)
                    else:
                        os.environ[scope_client.BOUNTY_SOCKET_ENV] = prev
            else:
                status, _hdrs, body = await asyncio.to_thread(
                    scope_client.fetch, url, headers=dict(headers or {}), timeout=timeout
                )
            return int(status), body.decode("utf-8", errors="replace")

        if is_loopback:
            def _do_loopback() -> tuple[int, str]:
                req = urllib.request.Request(url, headers=dict(headers or {}), method="GET")
                try:
                    with urllib.request.urlopen(req, timeout=timeout) as resp:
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
        timeout: float = 20.0,
        capture_screenshot: bool = False,
        evaluate_js: Optional[str] = None,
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

        req_headers: dict[str, str] = {}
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
        timeout: float,
        capture_screenshot: bool,
        evaluate_js: Optional[str],
    ) -> EnginePageResult:
        session_id = await client.create_session(timeout=timeout)
        interceptor = CDPScopeInterceptor(
            client,
            session_id=session_id,
            scope=scope,
            directory_hosts=directory_hosts,
            directory_paths=directory_paths,
            mode=mode,
            audit_path=audit_path,
            block_images=block_images,
            allow_loopback_http=allow_loopback_http,
        )
        await interceptor.enable()

        doc_status = 0
        final_url = url
        dom_ready = asyncio.Event()

        def _on_response(params: dict[str, Any], sid: Optional[str]) -> None:
            nonlocal doc_status, final_url
            if sid and sid != session_id:
                return
            if params.get("type") == "Document" or doc_status == 0:
                resp = params.get("response") or {}
                if resp.get("status"):
                    doc_status = int(resp["status"])
                if resp.get("url"):
                    final_url = str(resp["url"])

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
            nav_res = await client.send("Page.navigate", {"url": url}, session_id=session_id, timeout=timeout)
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
            )
        finally:
            client.off("Network.responseReceived", _on_response)
            client.off("Page.domContentEventFired", _on_dom_ready)
            client.off("Page.loadEventFired", _on_dom_ready)
            await interceptor.disable()


class LightpandaEngine(_CDPBrowserBase):
    """Default lightweight JS browser engine backed by ``lightpanda serve --unix-socket``."""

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
        ca_cert: Optional[Path | str] = None,
    ) -> None:
        self.case_name = case_name
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self._explicit_bin = lightpanda_bin
        self.proxy_url = proxy_url
        self.v8_max_heap_mb = int(v8_max_heap_mb)
        self.watchdog_ms = int(watchdog_ms)
        self.http_nav_delay_ms = int(http_nav_delay_ms)
        self.allow_loopback_http = bool(allow_loopback_http)
        self.ca_cert = Path(ca_cert) if ca_cert is not None else None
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
            raise EngineUnavailableError("lightpanda binary not found (~/.local/bin/lightpanda or PATH)")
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

    async def start(self) -> None:
        if self._proc is not None and self._proc.poll() is None and self._client is not None:
            return
        if self.state_dir is None:
            self._temp_state = tempfile.TemporaryDirectory(prefix="lp-cdp-")
            state = Path(self._temp_state.name)
        else:
            state = self.state_dir
        cdp_sock = proxy_manager.cdp_socket_for(self.case_name, state)
        if len(str(cdp_sock).encode("utf-8")) > proxy_manager.MAX_UNIX_SOCKET_PATH:
            raise EngineError(f"CDP socket path exceeds {proxy_manager.MAX_UNIX_SOCKET_PATH} bytes: {cdp_sock}")
        cdp_sock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(cdp_sock.parent, 0o700)
        proxy_manager._clear_socket_dir(cdp_sock)
        if cdp_sock.exists():
            cdp_sock.unlink()
        self.cdp_socket = cdp_sock

        argv = self.build_launch_argv(cdp_sock)
        env = os.environ.copy()
        env["LIGHTPANDA_DISABLE_TELEMETRY"] = "true"
        self._proc = subprocess.Popen(
            argv,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            if proxy_manager._is_socket(cdp_sock):
                break
            if self._proc.poll() is not None:
                err = self._proc.stderr.read().decode("utf-8", "replace")[-400:] if self._proc.stderr else ""
                await self.stop()
                raise EngineUnavailableError(f"lightpanda exited early: {err}")
            await asyncio.sleep(0.03)
        if not proxy_manager._is_socket(cdp_sock):
            await self.stop()
            raise EngineUnavailableError(f"lightpanda did not bind CDP socket at {cdp_sock}")
        self._client = await CDPClient.connect_unix(cdp_sock, timeout=5.0)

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
        timeout: float = 20.0,
        capture_screenshot: bool = False,
        evaluate_js: Optional[str] = None,
    ) -> EnginePageResult:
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
                allow_loopback_http=allow_loopback_http or self.allow_loopback_http,
                timeout=timeout,
                capture_screenshot=capture_screenshot,
                evaluate_js=evaluate_js,
            )
        finally:
            await self.stop()


class ChromiumEngine(_CDPBrowserBase):
    """RAM-hardened on-demand Chromium fallback ONLY for visual or HTML5 parser parity."""

    semaphore = CHROMIUM_SEMAPHORE

    def __init__(
        self,
        *,
        require_visual: bool = False,
        require_chromium_parser: bool = False,
        chromium_bin: Optional[str] = None,
        proxy_url: Optional[str] = None,
        use_systemd_scope: bool = True,
        memory_max_bytes: int = CHROMIUM_MEMORY_MAX_BYTES,
    ) -> None:
        if not (require_visual or require_chromium_parser):
            raise ValueError(
                "ChromiumEngine is an on-demand fallback ONLY for require_visual=True or require_chromium_parser=True"
            )
        self.require_visual = bool(require_visual)
        self.require_chromium_parser = bool(require_chromium_parser)
        self._explicit_bin = chromium_bin
        self.proxy_url = proxy_url
        self.use_systemd_scope = bool(use_systemd_scope)
        self.memory_max_bytes = int(memory_max_bytes)
        self._profile_dir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._client: Optional[CDPClient] = None

    @property
    def name(self) -> str:
        return "chromium"

    def build_launch_argv(self, profile_dir: Path) -> list[str]:
        binary = find_chromium_binary(self._explicit_bin)
        if not binary:
            raise EngineUnavailableError("chromium / google-chrome binary not found")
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

        def _preexec() -> None:
            os.setsid()
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))

        return inner_argv, _preexec

    async def start(self) -> None:
        if self._proc is not None and self._proc.poll() is None and self._client is not None:
            return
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
        else:
            kwargs["start_new_session"] = True
        self._proc = subprocess.Popen(launch_argv, **kwargs)

        ws_url = await self._wait_for_devtools_ws(profile, timeout=8.0)
        self._client = await CDPClient.connect(ws_url, timeout=5.0)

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
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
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
        timeout: float = 20.0,
        capture_screenshot: bool = False,
        evaluate_js: Optional[str] = None,
    ) -> EnginePageResult:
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
                    allow_loopback_http=allow_loopback_http,
                    timeout=timeout,
                    capture_screenshot=capture_screenshot or self.require_visual,
                    evaluate_js=evaluate_js,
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
) -> BrowserEngine:
    """Select the lightest compliant ``BrowserEngine`` for a job."""
    if require_visual or require_chromium_parser:
        return ChromiumEngine(
            require_visual=require_visual,
            require_chromium_parser=require_chromium_parser,
            proxy_url=proxy_url,
        )
    if zero_js:
        return LightHttpEngine(proxy_socket=proxy_socket, proxy_url=proxy_url)
    return LightpandaEngine(
        case_name=case_name,
        state_dir=state_dir,
        proxy_url=proxy_url,
        allow_loopback_http=allow_loopback_http,
    )
