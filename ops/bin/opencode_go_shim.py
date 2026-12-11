#!/usr/bin/env python3
"""Local OpenAI-compatible shim for the OpenCode Go endpoint.

Why this exists
---------------
OpenCode's Go endpoint requires an ``x-opencode-session`` header on every request and refuses
("Request is missing x-opencode-session and cannot be routed efficiently") without it. Hermes
sends no such header, and it has no per-provider custom-header setting: the header table in
``agent/agent_init.py`` is hardcoded to OpenRouter, NVIDIA, Kimi, Qwen, ChatGPT and xAI.

So Hermes talks to this shim on localhost, and the shim adds the header and forwards to
``https://opencode.ai/zen/go/v1``. Nothing else is changed: the path, body, streaming and
``Authorization`` header pass through untouched, so the response is byte-for-byte what the Go
endpoint returned.

The session id is stable per process and persisted, so repeated runs reuse one routing session
rather than minting a new one per request.
"""
from __future__ import annotations

import json
import os
import sys
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

UPSTREAM = os.environ.get('OPENCODE_GO_UPSTREAM', 'https://opencode.ai/zen/go/v1')
LISTEN_HOST = os.environ.get('OPENCODE_SHIM_HOST', '127.0.0.1')
LISTEN_PORT = int(os.environ.get('OPENCODE_SHIM_PORT', '8787'))
SESSION_FILE = Path(os.environ.get(
    'OPENCODE_SHIM_SESSION_FILE',
    str(Path.home() / '.local' / 'state' / 'opencode-go-shim' / 'session')))

# Headers the shim owns or must not forward verbatim.
_HOP_BY_HOP = frozenset({
    'host', 'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
    'te', 'trailers', 'transfer-encoding', 'upgrade', 'content-length',
})


def session_id() -> str:
    """A stable routing session id, persisted so restarts do not churn sessions."""
    try:
        if SESSION_FILE.is_file():
            existing = SESSION_FILE.read_text(encoding='utf-8').strip()
            if existing:
                return existing
    except OSError:
        pass
    new = f'hermes-{uuid.uuid4()}'
    try:
        SESSION_FILE.parent.mkdir(parents=True, exist_ok=True)
        SESSION_FILE.write_text(new, encoding='utf-8')
    except OSError:
        pass
    return new


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):  # quieter default logging
        sys.stderr.write('shim: ' + (fmt % args) + '\n')

    def _forward(self, method: str) -> None:
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length) if length else None

        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in _HOP_BY_HOP}
        headers['x-opencode-session'] = session_id()
        headers.setdefault('Content-Type', 'application/json')

        url = UPSTREAM.rstrip('/') + self.path
        req = Request(url, data=body, headers=headers, method=method)
        try:
            with urlopen(req, timeout=300) as resp:
                self._relay(resp.status, resp.headers, resp.read())
        except HTTPError as exc:
            self._relay(exc.code, exc.headers, exc.read())
        except URLError as exc:
            payload = json.dumps({'error': {'type': 'shim_upstream_error',
                                            'message': str(exc.reason)}}).encode()
            self._relay(502, {'Content-Type': 'application/json'}, payload)

    def _relay(self, status: int, headers, payload: bytes) -> None:
        self.send_response(status)
        for key, value in (headers.items() if hasattr(headers, 'items') else []):
            if key.lower() in _HOP_BY_HOP:
                continue
            self.send_header(key, value)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._forward('GET')

    def do_POST(self):
        self._forward('POST')

    def do_HEAD(self):
        self._forward('HEAD')


def main() -> int:
    sid = session_id()
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    print(f'opencode-go shim on http://{LISTEN_HOST}:{LISTEN_PORT} -> {UPSTREAM}', flush=True)
    print(f'session: {sid}', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
