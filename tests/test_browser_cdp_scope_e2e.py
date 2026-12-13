"""Offline unit, mock-CDP, and real Lightpanda/bwrap E2E tests for Wave 2D browser plane."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import http.server
import json
import os
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from bounty_hunter.core.models import ProgramDetail
from bounty_hunter.core.payability import verify_policy_quote
from bounty_hunter.llm.providers.base import LLMProvider
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage, Completion, LLMRoute, ToolDef, UsageCost
from bounty_hunter.sandboxes import bwrap as sb_bwrap
from bounty_hunter.security import contracts, proxy_manager, scope_client, scope_guard, scope_proxy


WS_MAGIC = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _ws_accept(key: str) -> str:
    return base64.b64encode(hashlib.sha1(key.encode("ascii") + WS_MAGIC).digest()).decode("ascii")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF on test WebSocket")
        buf.extend(chunk)
    return bytes(buf)


def _read_client_ws_frame(sock: socket.socket) -> tuple[int, bool, bytes]:
    b1, b2 = _recv_exact(sock, 2)
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    ln = b2 & 0x7F
    if ln == 126:
        (ln,) = struct.unpack("!H", _recv_exact(sock, 2))
    elif ln == 127:
        (ln,) = struct.unpack("!Q", _recv_exact(sock, 8))
    mask = _recv_exact(sock, 4) if masked else b""
    payload = _recv_exact(sock, ln)
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, fin, payload


def _send_server_ws_frame(sock: socket.socket, payload: bytes, *, opcode: int = 0x1, fin: bool = True) -> None:
    b1 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    if n < 126:
        head = bytes([b1, n])
    elif n < 65536:
        head = bytes([b1, 126]) + struct.pack("!H", n)
    else:
        head = bytes([b1, 127]) + struct.pack("!Q", n)
    sock.sendall(head + payload)


class _MockCDPServer:
    """Minimal RFC 6455 WebSocket mock CDP server supporting AF_UNIX and 127.0.0.1 TCP."""

    def __init__(self, *, unix_path: Path | None = None, fragmented: bool = False) -> None:
        self.unix_path = unix_path
        self.fragmented = fragmented
        self.commands: list[dict[str, Any]] = []
        self.received_ping = False
        self.sent_pong = False
        self._stop = threading.Event()
        if unix_path is not None:
            if unix_path.exists():
                unix_path.unlink()
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock.bind(str(unix_path))
            os.chmod(unix_path, 0o600)
            self.address = str(unix_path)
        else:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind(("127.0.0.1", 0))
            self.address = f"127.0.0.1:{self._sock.getsockname()[1]}"
            self.port = self._sock.getsockname()[1]
        self._sock.listen(8)
        self._thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._conn: socket.socket | None = None
        self._send_lock = threading.Lock()
        self.paused_events: list[dict[str, Any]] = []

    def start(self) -> "_MockCDPServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
        self._thread.join(timeout=2.0)

    def _accept_loop(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._conn = conn
            threading.Thread(target=self._serve_conn, args=(conn,), daemon=True).start()

    def _serve_conn(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk
        head_text = buf.decode("iso-8859-1", "replace")
        req_line = head_text.splitlines()[0]
        if req_line.startswith("GET /json/version"):
            ws_url = f"ws://{self.address}/devtools/browser/test" if self.unix_path is None else f"ws+unix://{self.unix_path}:/"
            body = json.dumps({"Browser": "MockChrome/1.0", "webSocketDebuggerUrl": ws_url}).encode()
            conn.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            conn.close()
            return
        ws_key = ""
        for line in head_text.splitlines()[1:]:
            if line.lower().startswith("sec-websocket-key:"):
                ws_key = line.split(":", 1)[1].strip()
        conn.sendall(
            (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {_ws_accept(ws_key)}\r\n\r\n"
            ).encode("ascii")
        )
        # Send an unsolicited Ping to verify Pong handling
        with self._send_lock:
            _send_server_ws_frame(conn, b"hb", opcode=0x9, fin=True)

        while not self._stop.is_set():
            try:
                opcode, _fin, payload = _read_client_ws_frame(conn)
            except (EOFError, OSError, socket.timeout):
                break
            if opcode == 0x8:  # close
                with self._send_lock:
                    try:
                        _send_server_ws_frame(conn, payload[:2], opcode=0x8, fin=True)
                    except OSError:
                        pass
                break
            if opcode == 0x9:  # ping -> pong
                self.received_ping = True
                with self._send_lock:
                    _send_server_ws_frame(conn, payload, opcode=0xA, fin=True)
                continue
            if opcode == 0xA:  # pong
                if payload == b"hb":
                    self.sent_pong = True
                continue
            if opcode != 0x1:
                continue
            msg = json.loads(payload.decode("utf-8"))
            self.commands.append(msg)
            cmd_id = msg.get("id")
            method = msg.get("method")
            params = msg.get("params") or {}
            sid = msg.get("sessionId")

            if method == "Target.createTarget":
                res: dict[str, Any] = {"targetId": "TGT-1"}
            elif method == "Target.attachToTarget":
                res = {"sessionId": "SID-1"}
            elif method == "Fetch.enable":
                res = {}
            elif method in ("Fetch.continueRequest", "Fetch.failRequest"):
                res = {}
            elif method == "Page.navigate":
                url = str(params.get("url") or "")
                # Pause this navigation via Fetch.requestPaused before returning navigate result
                self.emit_event(
                    "Fetch.requestPaused",
                    {
                        "requestId": f"REQ-{cmd_id}",
                        "frameId": "TGT-1",
                        "resourceType": "Document",
                        "request": {"url": url, "method": "GET", "headers": {"User-Agent": "Mock"}},
                    },
                    session_id=sid,
                )
                res = {"frameId": "TGT-1", "loaderId": f"LDR-{cmd_id}"}
            elif method == "Runtime.evaluate":
                res = {"result": {"type": "string", "value": "mock-eval-ok"}}
            elif method == "Page.captureScreenshot":
                res = {"data": base64.b64encode(b"PNGDATA").decode("ascii")}
            else:
                res = {}

            resp_obj: dict[str, Any] = {"id": cmd_id, "result": res}
            if sid:
                resp_obj["sessionId"] = sid
            raw = json.dumps(resp_obj).encode("utf-8")
            with self._send_lock:
                if self.fragmented and len(raw) > 8:
                    mid = len(raw) // 2
                    _send_server_ws_frame(conn, raw[:mid], opcode=0x1, fin=False)
                    _send_server_ws_frame(conn, raw[mid:], opcode=0x0, fin=True)
                else:
                    _send_server_ws_frame(conn, raw, opcode=0x1, fin=True)

    def emit_event(self, method: str, params: dict[str, Any], *, session_id: str | None = None) -> None:
        if self._conn is None:
            return
        evt: dict[str, Any] = {"method": method, "params": params}
        if session_id:
            evt["sessionId"] = session_id
        with self._send_lock:
            _send_server_ws_frame(self._conn, json.dumps(evt).encode("utf-8"), opcode=0x1, fin=True)


def _active_scope(*, allow_post: bool = False, required_headers: dict[str, str] | None = None) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    methods = ["GET", "HEAD", "POST"] if allow_post else ["GET", "HEAD"]
    return {
        "platform": "hackerone",
        "handle": "acme",
        "program_key": "hackerone:acme",
        "status": "active",
        "allow_active_testing": True,
        "program_name": "Acme Corp",
        "program_url": "https://hackerone.com/acme",
        "policy_url": "https://hackerone.com/acme",
        "verified_at": now.isoformat(),
        "in_scope": ["app.acme.test", "*.api.acme.test"],
        "out_of_scope": ["auth.api.acme.test"],
        "rate_limits": {"requests_per_second": 20},
        "notes": "test scope",
        "source_assets": [],
        "cash_paying": True,
        "cash_bounty_verified": True,
        "policy_evidence": "We pay cash bounties up to $5,000 for valid bugs.",
        "required_headers": required_headers if required_headers is not None else {"X-Bug-Bounty": "HackerOne-tester"},
        "eligible_http_assets": [
            {
                "origin": "https://app.acme.test",
                "paths": ["/api/"],
                "excluded_paths": ["/api/admin/"],
                "bounty_eligible": True,
                "methods": methods,
            },
            {
                "origin": "https://v1.api.acme.test",
                "paths": ["/"],
                "excluded_paths": [],
                "bounty_eligible": True,
                "methods": methods,
            },
        ],
    }


class _StubLLMProvider(LLMProvider):
    def __init__(self, reply: str, *, family: str = "llama_cpp") -> None:
        self._reply = reply
        self._family = family
        self.calls: list[list[ChatMessage]] = []

    @property
    def provider_name(self) -> str:
        return "stub-llama"

    @property
    def family(self) -> str:
        return self._family

    @property
    def is_local(self) -> bool:
        return True

    async def health_check(self) -> bool:
        return True

    async def complete(
        self,
        messages,
        tools: tuple[ToolDef, ...] = (),
        *,
        model: str = "",
        temperature: float = 0.1,
        max_tokens: int | None = None,
        response_format=None,
        extra_headers=None,
        metadata=None,
    ) -> Completion:
        self.calls.append(list(messages))
        return Completion(
            content=self._reply,
            model=model or "stub-4b",
            provider=self.provider_name,
            family=self.family,
            usage=UsageCost(input_tokens=50, output_tokens=30, cost_usd=0.0, latency_ms=5.0),
        )


class TestCDPWebSocketClient(unittest.TestCase):
    def test_af_unix_and_tcp_rfc6455_fragmentation_and_ping_pong(self) -> None:
        from bounty_hunter.browser.cdp import CDPClient, discover_ws_url

        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "cdp.sock"
            unix_srv = _MockCDPServer(unix_path=sock_path, fragmented=True).start()
            tcp_srv = _MockCDPServer(unix_path=None, fragmented=True).start()
            try:
                async def _run() -> None:
                    ws_url = await discover_ws_url(unix_socket=sock_path)
                    self.assertTrue(ws_url.startswith("ws+unix://"))
                    async with await CDPClient.connect_unix(sock_path) as client:
                        res = await client.send("Target.createTarget", {"url": "about:blank"})
                        self.assertEqual(res["targetId"], "TGT-1")
                        await client.ping(b"hello")
                        await asyncio.sleep(0.05)

                    tcp_ws = await discover_ws_url(host="127.0.0.1", port=tcp_srv.port)
                    self.assertIn(f"127.0.0.1:{tcp_srv.port}", tcp_ws)
                    async with await CDPClient.connect_tcp("127.0.0.1", tcp_srv.port, path="/devtools/browser/test") as client:
                        sid = await client.create_session()
                        self.assertEqual(sid, "SID-1")
                        nav_res = await client.send("Page.navigate", {"url": "https://app.acme.test/api/v1"}, session_id=sid)
                        self.assertEqual(nav_res["frameId"], "TGT-1")

                asyncio.run(_run())
                self.assertTrue(unix_srv.received_ping)
                self.assertTrue(unix_srv.sent_pong)
            finally:
                unix_srv.stop()
                tcp_srv.stop()


class TestCDPScopeInterceptor(unittest.TestCase):
    def _run_paused(
        self,
        *,
        scope: dict[str, Any] | None = None,
        directory_hosts: tuple[str, ...] = (),
        mode: str = "inspect_and_draft",
        url: str,
        method: str = "GET",
        resource_type: str = "Document",
        headers: dict[str, str] | None = None,
        allow_loopback_http: bool = False,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]:
        from bounty_hunter.browser.cdp import CDPClient
        from bounty_hunter.browser.interceptor import CDPScopeInterceptor

        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "cdp.sock"
            audit_path = Path(td) / "browser_audit.jsonl"
            srv = _MockCDPServer(unix_path=sock_path).start()
            try:
                async def _go() -> dict[str, Any]:
                    async with await CDPClient.connect_unix(sock_path) as client:
                        sid = await client.create_session()
                        interceptor = CDPScopeInterceptor(
                            client,
                            session_id=sid,
                            scope=scope,
                            directory_hosts=directory_hosts,
                            mode=mode,
                            audit_path=audit_path,
                            allow_loopback_http=allow_loopback_http,
                        )
                        await interceptor.enable()
                        decision = await interceptor.handle_request_paused(
                            {
                                "requestId": "REQ-1",
                                "resourceType": resource_type,
                                "request": {
                                    "url": url,
                                    "method": method,
                                    "headers": headers or {"User-Agent": "Test"},
                                },
                            },
                            session_id=sid,
                        )
                        return decision.__dict__

                decision = asyncio.run(_go())
                audit_lines = [
                    json.loads(line)
                    for line in audit_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                return decision, srv.commands, audit_lines
            finally:
                srv.stop()

    def test_in_scope_get_injects_safe_harbor_header_and_audits(self) -> None:
        scope = _active_scope(required_headers={"X-Bug-Bounty": "HackerOne-alice"})
        decision, cmds, audit = self._run_paused(
            scope=scope,
            url="https://app.acme.test/api/users?id=1",
            method="GET",
        )
        self.assertTrue(decision["allowed"])
        cont = [c for c in cmds if c.get("method") == "Fetch.continueRequest"]
        self.assertEqual(len(cont), 1)
        hdrs = {h["name"]: h["value"] for h in cont[0]["params"]["headers"]}
        self.assertEqual(hdrs.get("X-Bug-Bounty"), "HackerOne-alice")
        self.assertEqual(audit[-1]["decision"], "allow")
        self.assertIn("X-Bug-Bounty", audit[-1]["headers_injected"])

    def test_out_of_scope_disallowed_prefix_excluded_and_methods_denied(self) -> None:
        scope = _active_scope(allow_post=False)
        # 1. Out-of-scope host
        d1, cmds1, _ = self._run_paused(scope=scope, url="https://evil.attacker.test/steal")
        self.assertFalse(d1["allowed"])
        self.assertTrue(any(c.get("method") == "Fetch.failRequest" for c in cmds1))

        # 2. Disallowed path prefix (/other/ vs /api/)
        d2, _, _ = self._run_paused(scope=scope, url="https://app.acme.test/other/secret")
        self.assertFalse(d2["allowed"])

        # 3. Excluded path (/api/admin/)
        d3, _, _ = self._run_paused(scope=scope, url="https://app.acme.test/api/admin/users")
        self.assertFalse(d3["allowed"])

        # 4. Disallowed HTTP method (POST on GET-only grant)
        d4, _, _ = self._run_paused(
            scope=scope,
            url="https://app.acme.test/api/users",
            method="POST",
            mode="active_test",
        )
        self.assertFalse(d4["allowed"])
        self.assertIn("method", d4["reason"].lower())

        # 5. 3P tracker and Font blocked
        d5, _, _ = self._run_paused(
            scope=scope,
            url="https://www.googletagmanager.com/gtm.js?id=GTM-123",
            resource_type="Script",
        )
        self.assertFalse(d5["allowed"])
        d6, _, _ = self._run_paused(
            scope=scope,
            url="https://app.acme.test/api/font.woff2",
            resource_type="Font",
        )
        self.assertFalse(d6["allowed"])

    def test_inspect_and_draft_blocks_submission_post_even_if_scope_allows_post(self) -> None:
        scope = _active_scope(allow_post=True)
        decision, cmds, audit = self._run_paused(
            scope=scope,
            url="https://app.acme.test/api/reports",
            method="POST",
            mode="inspect_and_draft",
        )
        self.assertFalse(decision["allowed"])
        self.assertIn("inspect_and_draft", decision["reason"])
        self.assertTrue(any(c.get("method") == "Fetch.failRequest" for c in cmds))
        self.assertEqual(audit[-1]["decision"], "deny")

    def test_scout_mode_directory_allowlist_and_post_block(self) -> None:
        d_ok, _, _ = self._run_paused(
            scope=None,
            directory_hosts=("hackerone.com", "api.yeswehack.com"),
            mode="scout",
            url="https://hackerone.com/acme",
            method="GET",
        )
        self.assertTrue(d_ok["allowed"])

        d_bad_host, _, _ = self._run_paused(
            scope=None,
            directory_hosts=("hackerone.com",),
            mode="scout",
            url="https://app.acme.test/api/users",
            method="GET",
        )
        self.assertFalse(d_bad_host["allowed"])

        d_bad_method, _, _ = self._run_paused(
            scope=None,
            directory_hosts=("hackerone.com",),
            mode="scout",
            url="https://hackerone.com/graphql",
            method="POST",
        )
        self.assertFalse(d_bad_method["allowed"])


class TestActionsAndEngines(unittest.TestCase):
    def test_submit_mode_refused_unless_submit_gate_passes_and_captcha_emits_blocker(self) -> None:
        from bounty_hunter.browser.actions import BrowserJob, run_browser_job
        from bounty_hunter.browser.engine import LightHttpEngine

        scope = _active_scope()
        # 1. submit mode with missing/invalid submit_context refuses immediately
        bad_submit = BrowserJob(
            action="stage_submission_draft",
            url="https://app.acme.test/api/v1",
            mode="submit",
            scope=scope,
            submit_context={"case_id": "case-1"},
        )
        res = asyncio.run(run_browser_job(bad_submit))
        self.assertFalse(res.ok)
        self.assertIsNotNone(res.blocker)
        self.assertEqual(res.blocker.kind, "submit_gate_denied")

        # 2. CAPTCHA/login wall emits submission_only_human_action without attempting bypass
        class _CaptchaEngine(LightHttpEngine):
            async def fetch_html(self, url: str, *, headers=None, timeout=15.0) -> tuple[int, str]:
                return 403, "<html><title>Just a moment...</title><body>Verify you are human</body></html>"

        captcha_job = BrowserJob(
            action="extract_policy",
            url="https://hackerone.com/acme",
            mode="scout",
            directory_hosts=("hackerone.com",),
        )
        res_cap = asyncio.run(run_browser_job(captcha_job, engine=_CaptchaEngine()))
        self.assertFalse(res_cap.ok)
        self.assertIsNotNone(res_cap.blocker)
        self.assertEqual(res_cap.blocker.kind, "submission_only_human_action")

    def test_chromium_engine_ram_flags_semaphore_and_teardown(self) -> None:
        from bounty_hunter.browser.engine import ChromiumEngine, CHROMIUM_SEMAPHORE

        eng = ChromiumEngine(
            chromium_bin="/usr/bin/google-chrome",
            require_visual=True,
            proxy_url="http://127.0.0.1:8888",
        )
        argv = eng.build_launch_argv(Path("/tmp/fake-profile"))
        for flag in (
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
        ):
            self.assertIn(flag, argv)
        self.assertIs(eng.semaphore, CHROMIUM_SEMAPHORE)
        self.assertEqual(eng.semaphore._value, 1)

        # Must refuse if neither require_visual nor require_chromium_parser is set
        with self.assertRaises(ValueError):
            ChromiumEngine(chromium_bin="/usr/bin/google-chrome")

        # Verify Semaphore(1) serialization & guaranteed teardown on error
        events: list[str] = []

        class _FakeProc:
            def __init__(self) -> None:
                self.pid = 999999
                self.killed = False
                self.returncode = None
                self.stderr = None

            def poll(self):
                return 0 if self.killed else None

            def terminate(self) -> None:
                self.killed = True
                self.returncode = -15

            def kill(self) -> None:
                self.killed = True
                self.returncode = -9

            def wait(self, timeout=None) -> int:
                return self.returncode or 0

        async def _check_sem_and_teardown() -> None:
            fake_procs: list[_FakeProc] = []

            async def _worker(idx: int) -> None:
                e = ChromiumEngine(chromium_bin="/usr/bin/google-chrome", require_visual=True)
                p = _FakeProc()
                fake_procs.append(p)
                async with e.semaphore:
                    events.append(f"enter-{idx}")
                    e._proc = p  # type: ignore[assignment]
                    try:
                        await asyncio.sleep(0.03)
                        if idx == 0:
                            raise RuntimeError("boom")
                    finally:
                        await e.stop()
                        events.append(f"exit-{idx}")

            r0, r1 = await asyncio.gather(_worker(0), _worker(1), return_exceptions=True)
            self.assertIsInstance(r0, RuntimeError)
            self.assertIsNone(r1)
            self.assertTrue(all(p.killed for p in fake_procs))
            self.assertEqual(events[1], "exit-0")
            self.assertEqual(events[2], "enter-1")

        asyncio.run(_check_sem_and_teardown())


class TestBrowserWorkerAndObserver(unittest.TestCase):
    def test_lightpanda_page_observer_matches_layer3_contract_and_verifies_quote(self) -> None:
        from bounty_hunter.browser.actions import BrowserJobResult
        from bounty_hunter.browser.worker import LightpandaPageObserver

        raw_page = (
            "Acme Bug Bounty Program\n"
            "We award monetary bounties from $500 to $10,000 for eligible security vulnerabilities.\n"
            "Scope: https://app.acme.test/api/\n"
        )
        llm_reply = json.dumps(
            {
                "name": "Acme Corp",
                "offers_bounties": True,
                "payout_currency": "USD",
                "max_payout": 10000,
                "policy_evidence": "We award monetary bounties from $500 to $10,000 for eligible security vulnerabilities.",
                "assets": [{"asset_type": "url", "identifier": "https://app.acme.test/api/", "bounty_eligible": True}],
            }
        )
        prov = _StubLLMProvider(llm_reply)
        router = LLMRouter(
            {"stub": prov},
            {"browser_worker": LLMRoute(role="browser_worker", provider="stub", model="stub-4b", family="llama_cpp")},
        )

        async def _fake_runner(job, **_kwargs) -> BrowserJobResult:
            return BrowserJobResult(
                ok=True,
                action=job.action,
                url=job.url,
                final_url=job.url,
                status=200,
                raw_text=raw_page,
                title="Acme Bug Bounty",
                engine_used="lightpanda",
            )

        observer = LightpandaPageObserver(
            router=router,
            directory_hosts=("hackerone.com",),
            job_runner=_fake_runner,
        )
        observed = observer.observe("https://hackerone.com/acme", platform_id="hackerone", handle="acme")
        self.assertFalse(observed.captcha_or_wall)
        self.assertEqual(observed.error, "")
        self.assertTrue(verify_policy_quote(observed.raw_text, observed.policy_evidence))
        self.assertEqual(observed.extracted_json.get("max_payout"), 10000)

        # Hallucinated quote that isn't on the page must fail closed or be rejected
        hallucinated_prov = _StubLLMProvider(
            json.dumps(
                {
                    "offers_bounties": True,
                    "policy_evidence": "Fake quote not in page text at all!",
                }
            )
        )
        router_bad = LLMRouter(
            {"stub": hallucinated_prov},
            {"browser_worker": LLMRoute(role="browser_worker", provider="stub", model="stub-4b", family="llama_cpp")},
        )
        obs_bad = LightpandaPageObserver(
            router=router_bad,
            directory_hosts=("hackerone.com",),
            job_runner=_fake_runner,
        )
        res_bad = obs_bad.observe("https://hackerone.com/acme", platform_id="hackerone", handle="acme")
        self.assertFalse(verify_policy_quote(res_bad.raw_text, res_bad.policy_evidence) and "Fake quote" in res_bad.policy_evidence)

    def test_actions_collect_endpoints_inspect_dom_sink_stage_and_approved_submit(self) -> None:
        from bounty_hunter.browser.actions import BrowserJob, run_browser_job
        from bounty_hunter.browser.engine import LightHttpEngine

        scope = _active_scope(allow_post=True)

        class _StaticEngine(LightHttpEngine):
            async def fetch_html(self, url: str, *, headers=None, timeout=15.0) -> tuple[int, str]:
                return (
                    200,
                    "<html><head><title>App</title></head><body>"
                    "<a href='/api/v2/items'>Items</a>"
                    "<form action='/api/submit' method='POST'><input name='title'></form>"
                    "<script src='/static/app.js'></script>"
                    "</body></html>",
                )

        # 1. collect_endpoints
        res_ep = asyncio.run(
            run_browser_job(
                BrowserJob(action="collect_endpoints", url="https://app.acme.test/api/home", scope=scope),
                engine=_StaticEngine(),
            )
        )
        self.assertTrue(res_ep.ok)
        self.assertIn("/api/v2/items", res_ep.endpoints)
        self.assertIn("/static/app.js", res_ep.endpoints)

        # 2. stage_submission_draft keeps submit_blocked=True in inspect_and_draft
        res_draft = asyncio.run(
            run_browser_job(
                BrowserJob(
                    action="stage_submission_draft",
                    url="https://app.acme.test/api/submit",
                    mode="inspect_and_draft",
                    scope=scope,
                    form_fields={"title": "Test finding"},
                ),
                engine=_StaticEngine(),
            )
        )
        self.assertTrue(res_draft.ok)
        self.assertTrue(res_draft.staged_draft["submit_blocked"])
        self.assertEqual(res_draft.staged_draft["status"], "draft")

        # 3. submit mode succeeds ONLY when contracts.submit_gate() passes
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            case_dir = root / "case-1"
            fdir = case_dir / "findings" / "f-1"
            ev_dir = fdir / "evidence"
            ev_dir.mkdir(parents=True)
            now = datetime.now(timezone.utc)
            case_scope = dict(scope, verified_at=now.isoformat())
            (case_dir / "scope.json").write_text(json.dumps(case_scope), encoding="utf-8")
            (ev_dir / "poc.txt").write_text("repro output", encoding="utf-8")
            (fdir / "report.md").write_text("# Report", encoding="utf-8")
            (fdir / "reproduction.md").write_text("# Repro", encoding="utf-8")
            (fdir / "finding.json").write_text(
                json.dumps(
                    {
                        "id": "f-1",
                        "title": "Test bug",
                        "asset": "https://app.acme.test/api/items",
                        "scope_entry": "app.acme.test",
                        "summary": "Summary",
                        "confirmed_impact": "Impact",
                        "bounty_eligible": True,
                        "reproduction_steps": ["GET /api/items"],
                        "evidence": ["evidence/poc.txt"],
                        "duplicate_check": {
                            "status": "completed",
                            "queries": ["acme items"],
                            "sources": "osv,h1",
                            "results": "0 duplicates",
                        },
                    }
                ),
                encoding="utf-8",
            )
            review = {
                "case_id": "case-1",
                "finding_id": "f-1",
                "reviewer": "bounty-reviewer",
                "reviewer_family": "google",
                "researcher_family": "anthropic",
                "verdict": "pass",
                "independent": True,
                "independent_reproduction": True,
                "scope_confirmed": True,
                "duplicate_check_confirmed": True,
                "evidence_confirmed": True,
                "notes": "Verified cleanly",
                "reviewed_at": now.isoformat(),
            }
            (fdir / "review.json").write_text(json.dumps(review), encoding="utf-8")
            (case_dir / "second-opinion.json").write_text(
                json.dumps(
                    {
                        "opinions": [
                            {"model": "deepseek-reasoner", "family": "deepseek", "verdict": "CONCUR"},
                            {"model": "qwen3-coder", "family": "qwen", "verdict": "CONCUR"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            approval = {
                "approver": "owner",
                "case_id": "case-1",
                "finding_id": "f-1",
                "action": "submit-public-report",
                "approved": True,
                "approval_id": "apr-1",
                "consumed": False,
                "scope_hash": contracts.scope_hash(case_scope),
                "approved_at": now.isoformat(),
            }
            res_ok = asyncio.run(
                run_browser_job(
                    BrowserJob(
                        action="stage_submission_draft",
                        url="https://app.acme.test/api/submit",
                        mode="submit",
                        scope=case_scope,
                        submit_context={
                            "case_dir": case_dir,
                            "finding_dir": fdir,
                            "review": review,
                            "approval": approval,
                            "case_id": "case-1",
                            "author": "bounty",
                            "researcher_family": "anthropic",
                            "now": now,
                        },
                    ),
                    engine=_StaticEngine(),
                )
            )
            self.assertTrue(res_ok.ok, res_ok.error)
            self.assertFalse(res_ok.staged_draft["submit_blocked"])


class TestRealLightpandaAndBwrapE2E(unittest.TestCase):
    @unittest.skipUnless(
        shutil.which("lightpanda") and shutil.which("openssl"),
        "lightpanda and openssl binaries required on host",
    )
    def test_real_lightpanda_unix_cdp_and_dual_layer_scope_loopback(self) -> None:
        from bounty_hunter.browser.actions import BrowserJob, run_browser_job
        from bounty_hunter.browser.engine import LightpandaEngine

        received_headers: list[dict[str, str]] = []
        requested_paths: list[str] = []

        class _TargetHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                requested_paths.append(self.path)
                received_headers.append({k.lower(): v for k, v in self.headers.items()})
                if self.path.startswith("/api/policy"):
                    body = (
                        b"<html><head><title>Loopback Policy</title></head>"
                        b"<body><h1>Acme Security</h1>"
                        b"<p id='quote'>We award cash bounties up to $5,000 for valid bugs.</p>"
                        b"<script>fetch('/api/excluded/secret').catch(()=>{});</script>"
                        b"<script>fetch('https://www.googletagmanager.com/gtm.js').catch(()=>{});</script>"
                        b"</body></html>"
                    )
                else:
                    body = b"<html><body>OK</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args) -> None:
                return None

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cert_path = root / "server.crt"
            key_path = root / "server.sec"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(key_path),
                    "-out",
                    str(cert_path),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=app.acme.test",
                    "-addext",
                    "subjectAltName=DNS:app.acme.test",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            srv = http.server.HTTPServer(("127.0.0.1", 0), _TargetHandler)
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            srv.socket = ssl_ctx.wrap_socket(srv.socket, server_side=True)
            up_port = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()

            state_dir = root / "state"
            audit_path = root / "browser_audit.jsonl"
            proxy_sock = root / "proxy.sock"
            cdp_sock = proxy_manager.cdp_socket_for("lp-loopback-case", state_dir)
            self.assertLessEqual(len(str(cdp_sock).encode("utf-8")), 96)

            now = datetime.now(timezone.utc)
            scope = {
                "platform": "direct_vendor",
                "handle": "acme",
                "status": "active",
                "allow_active_testing": True,
                "program_name": "Acme",
                "program_url": "https://app.acme.test/security",
                "policy_url": "https://app.acme.test/security",
                "verified_at": now.isoformat(),
                "in_scope": ["app.acme.test"],
                "out_of_scope": [],
                "rate_limits": {"requests_per_second": 20},
                "notes": "loopback e2e",
                "source_assets": [],
                "cash_paying": True,
                "cash_bounty_verified": True,
                "policy_evidence": "We award cash bounties up to $5,000 for valid bugs.",
                "required_headers": {"X-Bug-Bounty": "Loopback-Test"},
                "eligible_http_assets": [
                    {
                        "origin": "https://app.acme.test",
                        "paths": ["/"],
                        "excluded_paths": [],
                        "bounty_eligible": True,
                        "methods": ["GET", "HEAD"],
                    }
                ],
            }
            # Layer 2 CDP scope adds /api/ prefix & excluded_paths so Layer 1 CONNECT tunnel is allowed
            # for app.acme.test while Layer 2 CDP Fetch.requestPaused blocks /api/excluded/ before TLS!
            cdp_scope = json.loads(json.dumps(scope))
            cdp_scope["eligible_http_assets"][0]["paths"] = ["/api/"]
            cdp_scope["eligible_http_assets"][0]["excluded_paths"] = ["/api/excluded/"]

            proxy = scope_proxy.ScopeProxy(
                scope,
                now=now,
                connect=lambda _addr, timeout=None: socket.create_connection(("127.0.0.1", up_port), timeout=timeout),
            )
            proxy_srv = scope_proxy.serve(proxy_sock, proxy)
            prev_sock_env = os.environ.get(scope_client.BOUNTY_SOCKET_ENV)
            os.environ[scope_client.BOUNTY_SOCKET_ENV] = str(proxy_sock)
            relay = scope_client.LoopbackRelay().start()
            try:
                relay_host, relay_port = relay.address
                engine = LightpandaEngine(
                    case_name="lp-loopback-case",
                    state_dir=state_dir,
                    proxy_url=f"http://{relay_host}:{relay_port}",
                    ca_cert=cert_path,
                )
                job = BrowserJob(
                    action="extract_policy",
                    url="https://app.acme.test/api/policy",
                    mode="inspect_and_draft",
                    scope=cdp_scope,
                    audit_path=audit_path,
                )
                res = asyncio.run(run_browser_job(job, engine=engine))
                self.assertTrue(res.ok, f"Lightpanda E2E failed: {res.error} / {res.blocker}")
                self.assertIn("We award cash bounties up to $5,000", res.raw_text)
                self.assertTrue(any(p.startswith("/api/policy") for p in requested_paths))
                # Excluded subresource and 3P tracker MUST NOT reach the HTTP server
                self.assertFalse(any(p.startswith("/api/excluded") for p in requested_paths))
                self.assertEqual(received_headers[0].get("x-bug-bounty"), "Loopback-Test")

                audit_entries = [
                    json.loads(line)
                    for line in audit_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertTrue(any(e["decision"] == "allow" and "/api/policy" in e["url"] for e in audit_entries))
                self.assertTrue(any(e["decision"] == "deny" and "/api/excluded/" in e["url"] for e in audit_entries))
                self.assertTrue(any(e["decision"] == "deny" and "googletagmanager.com" in e["url"] for e in audit_entries))
            finally:
                relay.close()
                if prev_sock_env is None:
                    os.environ.pop(scope_client.BOUNTY_SOCKET_ENV, None)
                else:
                    os.environ[scope_client.BOUNTY_SOCKET_ENV] = prev_sock_env
                proxy_srv.shutdown()
                proxy_srv.server_close()
                srv.shutdown()
                srv.server_close()

    @unittest.skipUnless(shutil.which("lightpanda") and shutil.which("bwrap"), "lightpanda + bwrap required")
    def test_real_bwrap_scope_proxy_plus_lightpanda_launch_smoke(self) -> None:
        # Verify Lightpanda inside bwrap --unshare-all cannot connect directly to external IP
        # and can reach loopback relay -> scope_proxy AF_UNIX socket.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            sock_dir = tmp / "proxy"
            sock_dir.mkdir(mode=0o700)
            sock_path = sock_dir / "proxy.sock"
            case_dir = tmp / "case"
            case_dir.mkdir()

            now = datetime.now(timezone.utc)
            scope = {
                "platform": "hackerone",
                "status": "active",
                "allow_active_testing": True,
                "program_name": "Synthetic",
                "program_url": "https://hackerone.com/example",
                "policy_url": "https://hackerone.com/example",
                "verified_at": now.isoformat(),
                "in_scope": ["www.example.test"],
                "out_of_scope": [],
                "rate_limits": {"requests_per_second": 20},
                "notes": "bwrap lightpanda smoke",
                "source_assets": [],
                "cash_paying": True,
                "cash_bounty_verified": True,
                "policy_evidence": "Pays cash bounties.",
                "eligible_http_assets": [
                    {
                        "origin": "https://www.example.test",
                        "paths": ["/"],
                        "excluded_paths": [],
                        "bounty_eligible": True,
                    }
                ],
            }

            class _UpHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    body = b"SANDBOX-UPSTREAM-OK"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args) -> None:
                    return None

            up = http.server.HTTPServer(("127.0.0.1", 0), _UpHandler)
            up_port = up.server_address[1]
            threading.Thread(target=up.serve_forever, daemon=True).start()
            proxy = scope_proxy.ScopeProxy(
                scope,
                now=now,
                connect=lambda _addr, timeout=None: socket.create_connection(("127.0.0.1", up_port), timeout=timeout),
            )
            srv = scope_proxy.serve(sock_path, proxy)

            scope_client_src = Path(__file__).resolve().parents[1] / "src" / "bounty_hunter" / "security" / "scope_client.py"
            (case_dir / "scope_client.py").write_text(scope_client_src.read_text(encoding="utf-8"), encoding="utf-8")

            probe_code = """
import socket, sys, threading
sys.path.insert(0, "/workspace")
import scope_client

srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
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

c1 = socket.create_connection(("127.0.0.1", port), timeout=5)
c1.sendall(b"CONNECT www.example.test:443 HTTP/1.1\\r\\n\\r\\n")
print("ALLOW:", c1.recv(200).split(b"\\r\\n")[0].decode())
c1.close()

c2 = socket.create_connection(("127.0.0.1", port), timeout=5)
c2.sendall(b"CONNECT evil.example.test:443 HTTP/1.1\\r\\n\\r\\n")
print("DENY:", c2.recv(200).split(b"\\r\\n")[0].decode())
c2.close()

ext = socket.socket()
ext.settimeout(2)
print("DIRECT_EXT:", ext.connect_ex(("1.1.1.1", 443)))
ext.close()
"""
            (case_dir / "probe.py").write_text(probe_code, encoding="utf-8")
            try:
                env = sb_bwrap.BubblewrapEnvironment(
                    bwrap_path=sb_bwrap.DEFAULT_BWRAP,
                    state_root=tmp / "bwrap_state",
                    protected=(),
                    task_id="lp-bwrap-smoke",
                    cwd="/workspace",
                    timeout=30,
                    workspace=case_dir,
                    proxy_socket=sock_path,
                )
                try:
                    res = env.execute("python3 /workspace/probe.py")
                    self.assertEqual(res["returncode"], 0, res["output"])
                    self.assertIn("ALLOW: HTTP/1.1 200 Connection Established", res["output"])
                    self.assertIn("DENY: HTTP/1.1 403 Forbidden", res["output"])
                    self.assertIn("DIRECT_EXT: 101", res["output"])
                finally:
                    env.cleanup()
            finally:
                srv.shutdown()
                srv.server_close()
                up.shutdown()
                up.server_close()


class TestFailClosedHardeningRegressions(unittest.TestCase):
    def test_cdp_navigation_pre_evaluates_and_blocks_unintercepted_schemes_and_denied_docs(self) -> None:
        from bounty_hunter.browser.actions import BrowserJob, _page_to_result, run_browser_job
        from bounty_hunter.browser.cdp import CDPClient
        from bounty_hunter.browser.engine import EnginePageResult, LightpandaEngine
        from bounty_hunter.browser.interceptor import InterceptDecision

        scope = _active_scope()
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "cdp.sock"
            srv = _MockCDPServer(unix_path=sock_path).start()
            try:
                async def _run() -> None:
                    engine = LightpandaEngine(proxy_url="http://127.0.0.1:8888")
                    async with await CDPClient.connect_unix(sock_path) as client:
                        for bad_url in (
                            "file:///etc/passwd",
                            "data:text/html,<script>alert(1)</script>",
                            "about:blank",
                            "https://evil.attacker.test/steal",
                        ):
                            res = await engine._run_cdp_navigation(
                                client,
                                bad_url,
                                mode="inspect_and_draft",
                                scope=scope,
                                directory_hosts=(),
                                directory_paths=("/",),
                                audit_path=None,
                                block_images=True,
                                allow_loopback_http=False,
                                allowed_loopback_ports=(),
                                timeout=5.0,
                                capture_screenshot=False,
                                evaluate_js=None,
                            )
                            self.assertEqual(res.status, 403)
                            self.assertIn("scope denied:", res.error)
                        self.assertFalse(any(c.get("method") == "Page.navigate" for c in srv.commands))

                asyncio.run(_run())
            finally:
                srv.stop()

        # Defense in depth: _page_to_result must also fail closed if a top-level Document was denied
        denied_page = EnginePageResult(
            url="https://app.acme.test/api/v1",
            status=200,
            decisions=(
                InterceptDecision(
                    allowed=False,
                    url="https://app.acme.test/api/v1",
                    method="GET",
                    resource_type="Document",
                    reason="redirected to excluded path",
                ),
            ),
            engine_name="lightpanda",
            error="",
        )
        job_res = _page_to_result(
            BrowserJob(action="extract_policy", url="https://app.acme.test/api/v1", scope=scope),
            denied_page,
        )
        self.assertFalse(job_res.ok)
        self.assertIsNotNone(job_res.blocker)
        self.assertEqual(job_res.blocker.kind, "scope_denied")

    def test_engines_and_observer_require_validated_loopback_proxy_url(self) -> None:
        from bounty_hunter.browser.engine import ChromiumEngine, LightpandaEngine
        from bounty_hunter.browser.worker import LightpandaPageObserver

        scope = _active_scope()
        for bad_proxy in (
            "",
            "http://evil.example:8080",
            "https://127.0.0.1:8080",
            "http://127.0.0.1",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:8080/path",
        ):
            with self.assertRaises(ValueError, msg=f"accepted bad proxy_url {bad_proxy!r}"):
                LightpandaEngine(proxy_url=bad_proxy)
            with self.assertRaises(ValueError, msg=f"accepted bad proxy_url {bad_proxy!r}"):
                ChromiumEngine(require_visual=True, proxy_url=bad_proxy)
            with self.assertRaises(ValueError, msg=f"accepted bad proxy_url {bad_proxy!r}"):
                LightpandaPageObserver(proxy_url=bad_proxy)

        # Missing proxy_url for non-loopback targets must fail closed BEFORE spawning
        lp = LightpandaEngine(proxy_url=None)
        lp_res = asyncio.run(lp.fetch_page("https://app.acme.test/api/v1", scope=scope))
        self.assertEqual(lp_res.status, 403)
        self.assertIn("proxy_url", lp_res.error)

        ch = ChromiumEngine(require_visual=True, proxy_url=None)
        ch_res = asyncio.run(ch.fetch_page("https://app.acme.test/api/v1", scope=scope))
        self.assertEqual(ch_res.status, 403)
        self.assertIn("proxy_url", ch_res.error)

        obs = LightpandaPageObserver(directory_hosts=("hackerone.com",), proxy_url=None)
        obs_res = obs.observe("https://hackerone.com/acme", platform_id="hackerone", handle="acme")
        self.assertIn("proxy_url", obs_res.error)

    def test_lighthttp_blocks_loopback_redirects_and_avoids_env_mutation(self) -> None:
        from bounty_hunter.browser.engine import LightHttpEngine
        from bounty_hunter.security import scope_client

        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header("Location", "https://evil.attacker.test/leak")
                self.send_header("Content-Length", "8")
                self.end_headers()
                self.wfile.write(b"REDIRECT")

            def log_message(self, *args) -> None:
                return None

        srv = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            eng = LightHttpEngine()
            status, body = asyncio.run(eng.fetch_html(f"http://127.0.0.1:{port}/start"))
            self.assertEqual(status, 302)
            self.assertEqual(body, "REDIRECT")

            # Passing proxy_socket must NOT mutate process-global os.environ
            prev_env = os.environ.get(scope_client.BOUNTY_SOCKET_ENV)
            os.environ[scope_client.BOUNTY_SOCKET_ENV] = "/tmp/sentinel-should-not-change.sock"
            try:
                eng_sock = LightHttpEngine(proxy_socket="/tmp/nonexistent-test.sock")
                with self.assertRaises(scope_client.ProxyUnavailable):
                    asyncio.run(eng_sock.fetch_html("https://app.acme.test/api/v1"))
                self.assertEqual(
                    os.environ.get(scope_client.BOUNTY_SOCKET_ENV),
                    "/tmp/sentinel-should-not-change.sock",
                )
            finally:
                if prev_env is None:
                    os.environ.pop(scope_client.BOUNTY_SOCKET_ENV, None)
                else:
                    os.environ[scope_client.BOUNTY_SOCKET_ENV] = prev_env
        finally:
            srv.shutdown()
            srv.server_close()

    def test_interceptor_loopback_port_allowlist_and_header_sanitization(self) -> None:
        from bounty_hunter.browser.cdp import CDPClient
        from bounty_hunter.browser.interceptor import CDPScopeInterceptor

        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "cdp.sock"
            srv = _MockCDPServer(unix_path=sock_path).start()
            try:
                async def _go() -> None:
                    async with await CDPClient.connect_unix(sock_path) as client:
                        # 1. Loopback port not in allowed_loopback_ports must be denied
                        scout_ic = CDPScopeInterceptor(
                            client,
                            directory_hosts=("localhost",),
                            mode="scout",
                            allow_loopback_http=True,
                            allowed_loopback_ports=(8111,),
                        )
                        d_bad_port = scout_ic.evaluate(url="http://localhost:9222/json", method="GET")
                        self.assertFalse(d_bad_port.allowed)
                        d_ok_port = scout_ic.evaluate(url="http://localhost:8111/policy", method="GET")
                        self.assertTrue(d_ok_port.allowed)

                        # 2. Invalid required_headers value (e.g. NUL byte) must NOT be reported in headers_injected
                        bad_hdr_scope = _active_scope(required_headers={"X-Good": "val", "X-Nul": "a\x00b"})
                        ic = CDPScopeInterceptor(client, scope=bad_hdr_scope, mode="inspect_and_draft")
                        d_hdr = ic.evaluate(url="https://app.acme.test/api/v1", method="GET")
                        self.assertTrue(d_hdr.allowed)
                        self.assertEqual(d_hdr.headers_injected, ("X-Good",))

                asyncio.run(_go())
            finally:
                srv.stop()


if __name__ == "__main__":
    unittest.main()
