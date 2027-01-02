"""Lightweight pure-stdlib async Chrome DevTools Protocol (CDP) WebSocket client.

Implements RFC 6455 WebSocket framing over both ``AF_UNIX`` sockets (for
``lightpanda serve --unix-socket ...``) and loopback TCP (``127.0.0.1`` for
on-demand ``ChromiumEngine``), with zero external dependencies.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import json
import os
import struct
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Optional
from urllib.parse import urlsplit

_WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_OP_CONT = 0x0
_OP_TEXT = 0x1
_OP_BIN = 0x2
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA
_MAX_FRAME_BYTES = 32 * 1024 * 1024

CDPEventHandler = Callable[[dict[str, Any], Optional[str]], Any]


class CDPConnectionError(RuntimeError):
    """Raised when the CDP WebSocket connection or handshake fails."""


class CDPError(RuntimeError):
    """Raised when a CDP command returns a protocol error."""

    def __init__(self, method: str, code: int, message: str, data: Any = None) -> None:
        self.method = method
        self.code = code
        self.cdp_message = message
        self.data = data
        super().__init__(f"CDP {method} failed ({code}): {message}")


def _ws_accept_digest(sec_key: str) -> str:
    return base64.b64encode(hashlib.sha1(sec_key.encode("ascii") + _WS_GUID).digest()).decode("ascii")


def _parse_ws_url(ws_url: str) -> tuple[str, str, int, str]:
    """Parse ``ws+unix:///path/to/sock:/ws`` or ``ws://127.0.0.1:port/path``.

    Returns ``(transport, target, port, ws_path)`` where ``transport`` is ``'unix'`` or ``'tcp'``.
    """
    raw = (ws_url or "").strip()
    if raw.startswith("ws+unix://"):
        rest = raw[len("ws+unix://") :]
        if ":" in rest:
            sock_part, path_part = rest.split(":", 1)
            ws_path = path_part if path_part.startswith("/") else "/" + path_part
        else:
            sock_part, ws_path = rest, "/"
        if not sock_part:
            raise CDPConnectionError(f"invalid ws+unix URL: {ws_url!r}")
        return "unix", sock_part, 0, ws_path

    parsed = urlsplit(raw)
    if parsed.scheme != "ws" or not parsed.hostname:
        raise CDPConnectionError(f"unsupported CDP WebSocket URL (only ws:// loopback or ws+unix://): {ws_url!r}")
    host = parsed.hostname.lower()
    if host not in _LOOPBACK_HOSTS:
        raise CDPConnectionError(f"refusing non-loopback CDP TCP host: {host!r}")
    if parsed.port is None:
        raise CDPConnectionError(f"CDP TCP URL requires an explicit port: {ws_url!r}")
    ws_path = parsed.path or "/"
    if parsed.query:
        ws_path += f"?{parsed.query}"
    return "tcp", host, int(parsed.port), ws_path


async def _read_http_response(reader: asyncio.StreamReader) -> tuple[int, dict[str, str], bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = await reader.read(4096)
        if not chunk:
            raise CDPConnectionError("connection closed before HTTP response headers completed")
        buf.extend(chunk)
        if len(buf) > 64 * 1024:
            raise CDPConnectionError("HTTP response header exceeded 64 KiB")
    raw = bytes(buf)
    head_bytes, _, rest = raw.partition(b"\r\n\r\n")
    lines = head_bytes.decode("iso-8859-1", "replace").split("\r\n")
    if not lines or len(lines[0].split(" ")) < 2:
        raise CDPConnectionError(f"malformed HTTP response line: {lines[:1]!r}")
    try:
        status = int(lines[0].split(" ")[1])
    except ValueError as exc:
        raise CDPConnectionError(f"invalid HTTP status in {lines[0]!r}") from exc
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, val = line.partition(":")
        if sep:
            headers[name.strip().lower()] = val.strip()
    return status, headers, rest


async def discover_ws_url(
    *,
    unix_socket: Path | str | None = None,
    host: str = "127.0.0.1",
    port: int = 9222,
    timeout: float = 5.0,
) -> str:
    """Query ``GET /json/version`` over AF_UNIX or loopback TCP to get ``webSocketDebuggerUrl``."""
    if unix_socket is not None:
        reader, writer = await asyncio.wait_for(
            asyncio.open_unix_connection(str(unix_socket)),
            timeout=timeout,
        )
        host_hdr = "localhost"
    else:
        if host.lower() not in _LOOPBACK_HOSTS:
            raise CDPConnectionError(f"refusing non-loopback CDP discovery host: {host!r}")
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, int(port)),
            timeout=timeout,
        )
        host_hdr = f"{host}:{int(port)}"
    try:
        req = f"GET /json/version HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n"
        writer.write(req.encode("ascii"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        status, headers, body = await asyncio.wait_for(_read_http_response(reader), timeout=timeout)
        if status != 200:
            raise CDPConnectionError(f"/json/version returned HTTP {status}")
        if "content-length" in headers:
            needed = int(headers["content-length"])
            while len(body) < needed:
                chunk = await asyncio.wait_for(reader.read(needed - len(body)), timeout=timeout)
                if not chunk:
                    break
                body += chunk
            body = body[:needed]
        else:
            rest = await asyncio.wait_for(reader.read(), timeout=timeout)
            body += rest
        info = json.loads(body.decode("utf-8"))
        ws_url = str(info.get("webSocketDebuggerUrl") or "")
        if not ws_url:
            raise CDPConnectionError("/json/version response missing webSocketDebuggerUrl")
        return ws_url
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


class CDPClient:
    """Pure-stdlib async RFC 6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        initial_buffer: bytes = b"",
    ) -> None:
        self._reader = reader
        self._writer = writer
        self._buf = bytearray(initial_buffer)
        self._write_lock = asyncio.Lock()
        self._next_id = 1
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._handlers: dict[str, list[CDPEventHandler]] = {}
        self._waiters: dict[str, list[tuple[Optional[Callable[[dict[str, Any]], bool]], asyncio.Future[dict[str, Any]]]]] = {}
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._closed = False
        self._disposed = False
        self._close_sent = False
        self._reader_task: Optional[asyncio.Task[None]] = None

    @classmethod
    async def connect(cls, ws_url: str, *, timeout: float = 10.0) -> "CDPClient":
        transport, target, port, ws_path = _parse_ws_url(ws_url)
        if transport == "unix":
            return await cls.connect_unix(target, path=ws_path, timeout=timeout)
        return await cls.connect_tcp(target, port, path=ws_path, timeout=timeout)

    @classmethod
    async def connect_unix(
        cls,
        socket_path: Path | str,
        *,
        path: str = "/",
        timeout: float = 10.0,
    ) -> "CDPClient":
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(socket_path)),
                timeout=timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise CDPConnectionError(f"failed to connect CDP unix socket {socket_path}: {exc}") from exc
        return await cls._handshake(reader, writer, host_header="localhost", path=path, timeout=timeout)

    @classmethod
    async def connect_tcp(
        cls,
        host: str = "127.0.0.1",
        port: int = 9222,
        *,
        path: str = "/",
        timeout: float = 10.0,
    ) -> "CDPClient":
        if host.lower() not in _LOOPBACK_HOSTS:
            raise CDPConnectionError(f"refusing non-loopback CDP TCP host: {host!r}")
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, int(port)),
                timeout=timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise CDPConnectionError(f"failed to connect CDP TCP {host}:{port}: {exc}") from exc
        return await cls._handshake(
            reader,
            writer,
            host_header=f"{host}:{int(port)}",
            path=path,
            timeout=timeout,
        )

    @staticmethod
    async def _close_writer(writer: asyncio.StreamWriter) -> None:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass

    @classmethod
    async def _handshake(
        cls,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        host_header: str,
        path: str,
        timeout: float,
    ) -> "CDPClient":
        ws_path = path if path.startswith("/") else "/" + path
        if any(ch in ws_path for ch in "\r\n\x00") or any(ch in host_header for ch in "\r\n\x00"):
            raise CDPConnectionError("CRLF or NUL byte disallowed in WebSocket handshake headers")
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {ws_path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        try:
            writer.write(req.encode("ascii"))
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            status, headers, leftover = await asyncio.wait_for(_read_http_response(reader), timeout=timeout)
            if status != 101:
                raise CDPConnectionError(f"WebSocket upgrade rejected with HTTP {status}")
            if headers.get("upgrade", "").lower() != "websocket":
                raise CDPConnectionError(f"invalid Upgrade header: {headers.get('upgrade')!r}")
            expected = _ws_accept_digest(key)
            if headers.get("sec-websocket-accept") != expected:
                raise CDPConnectionError("Sec-WebSocket-Accept digest mismatch")
        except CDPConnectionError:
            await cls._close_writer(writer)
            raise
        except (OSError, asyncio.TimeoutError) as exc:
            await cls._close_writer(writer)
            raise CDPConnectionError(f"CDP WebSocket handshake failed: {exc}") from exc
        except BaseException:
            await cls._close_writer(writer)
            raise

        client = cls(reader, writer, initial_buffer=leftover)
        client._start_reader()
        return client

    def _start_reader(self) -> None:
        if self._reader_task is None:
            self._reader_task = asyncio.create_task(self._reader_loop())

    async def __aenter__(self) -> "CDPClient":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.close()

    def on(self, method: str, handler: CDPEventHandler) -> None:
        self._handlers.setdefault(method, []).append(handler)

    def off(self, method: str, handler: CDPEventHandler) -> None:
        lst = self._handlers.get(method)
        if lst and handler in lst:
            lst.remove(handler)

    async def wait_for_event(
        self,
        method: str,
        *,
        predicate: Optional[Callable[[dict[str, Any]], bool]] = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._waiters.setdefault(method, []).append((predicate, fut))
        try:
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            lst = self._waiters.get(method)
            if lst:
                self._waiters[method] = [(p, f) for (p, f) in lst if f is not fut]

    async def send(
        self,
        method: str,
        params: Optional[Mapping[str, Any]] = None,
        *,
        session_id: Optional[str] = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        if self._closed:
            raise CDPConnectionError("CDP client is closed")
        cmd_id = self._next_id
        self._next_id += 1
        payload: dict[str, Any] = {"id": cmd_id, "method": method}
        if params is not None:
            payload["params"] = dict(params)
        if session_id is not None:
            payload["sessionId"] = session_id

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[cmd_id] = fut
        try:
            await self._send_frame(_OP_TEXT, json.dumps(payload, separators=(",", ":")).encode("utf-8"))
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending.pop(cmd_id, None)

    async def create_session(
        self,
        url: str = "about:blank",
        *,
        browser_context_id: Optional[str] = None,
        timeout: float = 15.0,
    ) -> str:
        """Create a page target and attach with flattened session routing.

        When *browser_context_id* is supplied the target is created inside that
        isolated CDP browser context (separate cookies/storage/profile).
        """
        create_params: dict[str, Any] = {"url": url}
        if browser_context_id is not None:
            create_params["browserContextId"] = str(browser_context_id)
        created = await self.send("Target.createTarget", create_params, timeout=timeout)
        target_id = created.get("targetId")
        if not target_id:
            raise CDPConnectionError(f"Target.createTarget did not return targetId: {created!r}")
        attached = await self.send(
            "Target.attachToTarget",
            {"targetId": target_id, "flatten": True},
            timeout=timeout,
        )
        session_id = attached.get("sessionId")
        if not session_id:
            raise CDPConnectionError(f"Target.attachToTarget did not return sessionId: {attached!r}")
        return str(session_id)

    async def ping(self, data: bytes = b"") -> None:
        await self._send_frame(_OP_PING, data)

    async def close(self) -> None:
        if self._disposed:
            return
        self._disposed = True
        self._closed = True
        if not self._close_sent:
            self._close_sent = True
            try:
                await asyncio.wait_for(self._send_frame(_OP_CLOSE, struct.pack("!H", 1000)), timeout=1.0)
            except (OSError, asyncio.TimeoutError, CDPConnectionError):
                pass
        if self._reader_task is not None and not self._reader_task.done():
            self._reader_task.cancel()
            try:
                await self._reader_task
            except (asyncio.CancelledError, Exception):
                pass
        for task in list(self._bg_tasks):
            if not task.done():
                task.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
        self._fail_pending(CDPConnectionError("CDP client closed"))
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except OSError:
            pass

    def _fail_pending(self, exc: BaseException) -> None:
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending.clear()
        for entries in list(self._waiters.values()):
            for _pred, fut in entries:
                if not fut.done():
                    fut.set_exception(exc)
        self._waiters.clear()

    async def _send_frame(self, opcode: int, payload: bytes) -> None:
        n = len(payload)
        mask = os.urandom(4)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", n))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", n))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        async with self._write_lock:
            self._writer.write(bytes(header) + masked)
            await self._writer.drain()

    async def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = await self._reader.read(65536)
            if not chunk:
                raise EOFError("WebSocket EOF")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    async def _read_raw_frame(self) -> tuple[bool, int, bytes]:
        b1, b2 = await self._read_exact(2)
        fin = bool(b1 & 0x80)
        opcode = b1 & 0x0F
        masked = bool(b2 & 0x80)
        ln = b2 & 0x7F
        if ln == 126:
            (ln,) = struct.unpack("!H", await self._read_exact(2))
        elif ln == 127:
            (ln,) = struct.unpack("!Q", await self._read_exact(8))
        if ln > _MAX_FRAME_BYTES:
            raise CDPConnectionError(f"WebSocket frame too large: {ln} bytes")
        mask = await self._read_exact(4) if masked else b""
        payload = await self._read_exact(ln)
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return fin, opcode, payload

    async def _reader_loop(self) -> None:
        frag_opcode: Optional[int] = None
        frag_chunks: list[bytes] = []
        frag_size = 0
        try:
            while not self._closed:
                fin, opcode, payload = await self._read_raw_frame()
                if opcode == _OP_PING:
                    try:
                        await self._send_frame(_OP_PONG, payload)
                    except OSError:
                        break
                    continue
                if opcode == _OP_PONG:
                    continue
                if opcode == _OP_CLOSE:
                    if not self._close_sent:
                        self._close_sent = True
                        try:
                            await self._send_frame(_OP_CLOSE, payload[:2])
                        except OSError:
                            pass
                    self._closed = True
                    break

                if opcode in (_OP_TEXT, _OP_BIN):
                    if frag_opcode is not None:
                        raise CDPConnectionError("received new data frame while fragmented message pending")
                    if fin:
                        if opcode == _OP_TEXT:
                            self._handle_message(payload.decode("utf-8"))
                        continue
                    frag_opcode = opcode
                    frag_chunks = [payload]
                    frag_size = len(payload)
                elif opcode == _OP_CONT:
                    if frag_opcode is None:
                        raise CDPConnectionError("unexpected continuation frame")
                    frag_size += len(payload)
                    if frag_size > _MAX_FRAME_BYTES:
                        raise CDPConnectionError("fragmented WebSocket message exceeded size cap")
                    frag_chunks.append(payload)
                    if fin:
                        full = b"".join(frag_chunks)
                        op = frag_opcode
                        frag_opcode = None
                        frag_chunks = []
                        frag_size = 0
                        if op == _OP_TEXT:
                            self._handle_message(full.decode("utf-8"))
                else:
                    raise CDPConnectionError(f"unsupported WebSocket opcode: {opcode:#x}")
        except (EOFError, OSError, UnicodeDecodeError, CDPConnectionError) as exc:
            self._fail_pending(exc if isinstance(exc, CDPConnectionError) else CDPConnectionError(str(exc)))
        except asyncio.CancelledError:
            raise
        finally:
            self._closed = True
            self._fail_pending(CDPConnectionError("CDP reader terminated"))

    def _handle_message(self, raw_text: str) -> None:
        msg = json.loads(raw_text)
        if "id" in msg:
            cmd_id = msg["id"]
            fut = self._pending.get(cmd_id)
            if fut is not None and not fut.done():
                if "error" in msg and msg["error"] is not None:
                    err = msg["error"]
                    fut.set_exception(
                        CDPError(
                            str(msg.get("method") or f"cmd#{cmd_id}"),
                            int(err.get("code", -1)),
                            str(err.get("message", "unknown CDP error")),
                            err.get("data"),
                        )
                    )
                else:
                    fut.set_result(dict(msg.get("result") or {}))
            return

        method = msg.get("method")
        if not method:
            return
        params = dict(msg.get("params") or {})
        session_id = msg.get("sessionId")

        waiters = self._waiters.get(method)
        if waiters:
            remaining = []
            for pred, fut in waiters:
                if fut.done():
                    continue
                if pred is None or pred(params):
                    fut.set_result(params)
                else:
                    remaining.append((pred, fut))
            self._waiters[method] = remaining

        for handler in list(self._handlers.get(method, ())):
            task = asyncio.create_task(self._invoke_handler(handler, params, session_id))
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)

    @staticmethod
    async def _invoke_handler(
        handler: CDPEventHandler,
        params: dict[str, Any],
        session_id: Optional[str],
    ) -> None:
        res = handler(params, session_id)
        if inspect.isawaitable(res):
            await res
