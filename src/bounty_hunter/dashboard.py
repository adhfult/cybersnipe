"""Read-only, single-workspace HTTP interface for trusted local operators."""

import base64
import hmac
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from importlib.resources import files
import os
from pathlib import Path
import re
import sys
from urllib.parse import parse_qsl

from .core.credentials import generation
from .core.reports import summary, window
from .core.diagnostics import INPUT_ERRORS, resolve_workspace, restricted
from .core.recovery import IntegrityCache
from .dashboard_view import render


def _filters(query):
    options = {}
    for name, value in parse_qsl(query, strict_parsing=True, keep_blank_values=True, max_num_fields=3):
        if name in options or name not in {"start", "end", "theme"}:
            raise ValueError("unexpected parameter")
        options[name] = value
    start, end = options.get("start", ""), options.get("end", "")
    window(start, end)
    theme = options.get("theme", "dark")
    if theme not in {"light", "dark"}:
        raise ValueError("invalid theme")
    return start, end, theme


def _permissions(root):
    """Report observable mode bits only. ACLs and disk encryption are external."""
    if os.name != "posix":
        return "Check OS permissions"
    try:
        for path in (root, root / "state", root / "state/pipeline.db"):
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                return "Review permissions"
    except OSError:
        return "Check OS permissions"
    return "Owner only"


def _safeguards(server, config):
    from .core import checkpoints
    policy = config.get("controls", {})
    try:
        if server.audit_head or os.path.lexists(server.workspace / "state" / checkpoints.NAME):
            result = checkpoints.inspect(server.workspace, expect=server.audit_head)
        else:
            result = {"state": "uninitialized"}
    except INPUT_ERRORS:
        result = {"state": "invalid"}
    audit = {k: result[k] for k in ("state", "anchored", "changed") if k in result}
    modes = _permissions(server.workspace)
    return {"permissions": modes, "limits": config.get("limits", {}), "policy": policy, "dispatch": config.get("dispatch", {}),
            "restricted": restricted(config) and modes == "Owner only", "audit": audit, "source": server.source}


class _Handler(BaseHTTPRequestHandler):
    server_version = "CyberSnipe"
    sys_version = ""
    timeout = 5

    def log_message(self, *args):
        # Request paths and credentials must stay out of logs.
        pass

    def _send(self, code, body=b"", content="text/plain"):
        self.send_response(code)
        if content == "application/json":
            self.send_header("Content-Disposition", 'attachment; filename="diagnostics.json"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; "
                         "font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        if code == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="CyberSnipe local maintenance"')
        self.send_header("Content-Type", content if content == "font/woff2" else content + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        host = f"127.0.0.1:{self.server.server_port}"
        if self.headers.get_all("Host") != [host] or self.headers.get("Sec-Fetch-Site") in ("cross-site", "same-site"):
            return self._send(403)
        try:
            if generation(self.server.workspace) != self.server.generation:
                self.server.expected = None
        except INPUT_ERRORS:
            self.server.expected = None
        if self.server.expected is None:
            return self._send(403)
        auth = self.headers.get_all("Authorization", [])
        if len(auth) != 1 or not hmac.compare_digest(auth[0].encode("latin-1"), self.server.expected):
            return self._send(401)
        if self.path in self.server.assets:
            return self._send(200, *self.server.assets[self.path])
        path, _, query = self.path.partition("?")
        if path not in ("/", "/diagnostics.json"):
            return self._send(404)
        try:
            start, end, theme = _filters(query)
        except ValueError:
            return self._send(400, b"Invalid date range or display options.")
        try:
            report = summary(self.server.workspace, start=start, end=end, limit=500 if start or end else 48,
                             include_controls=path == "/", integrity_cache=self.server.integrity_cache)
            if path == "/diagnostics.json":
                body = json.dumps(report, allow_nan=False, indent=2).encode()
                return self._send(200, body, "application/json")
            report["security"] = _safeguards(self.server, report["configuration"])
            page = render(report, report["history"], self.server.available, theme=theme)
        except INPUT_ERRORS:
            return self._send(503, b"Workspace or diagnostic data unavailable.")
        self._send(200, page.encode(), "text/html")


class _LocalServer(HTTPServer):
    def handle_error(self, request, client_address):
        # Do not print a traceback containing request data.
        print("Dashboard request failed.", file=sys.stderr)


def make_server(workspace: Path, port: int, available: str | None, password: str, *, audit_head=None):
    root = resolve_workspace(workspace)
    if not 0 <= port <= 65535 or not re.fullmatch(r"[!-~]{20,256}", password):
        raise ValueError("invalid port or password")
    if audit_head is not None and not re.fullmatch(r"[a-f0-9]{64}", audit_head):
        raise ValueError("invalid audit head")
    if available is not None and not re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,5}){2}", available):
        raise ValueError("expected a three-part release version")
    package = files(__package__.split(".")[0])
    assets = {"/" + name: (package.joinpath(name).read_bytes(), mime) for name, mime in (
        ("dashboard.css", "text/css"), ("dashboard.svg", "image/svg+xml"), ("geist.woff2", "font/woff2"),
    )}
    epoch = generation(root)
    server = _LocalServer(("127.0.0.1", port), _Handler)
    server.integrity_cache = IntegrityCache()
    server.generation = epoch
    server.workspace = root
    server.audit_head = audit_head
    server.source = "Provided at launch"
    server.available = available
    server.assets = assets
    server.expected = b"Basic " + base64.b64encode(("maintenance:" + password).encode())
    return server


def serve(workspace, port, available, *, keyring=False, audit_head=None):
    from .core.credentials import lookup, prompt
    epoch = generation(workspace)
    password = lookup(workspace) if keyring else os.environ.get("BOUNTY_DASHBOARD_PASSWORD")
    if not password and sys.stdin.isatty():
        password = prompt("Dashboard password (20–256 visible ASCII characters): ")
    if not password:
        print("Set BOUNTY_DASHBOARD_PASSWORD or start in a terminal.", file=sys.stderr)
        raise ValueError("password required")
    with make_server(workspace, port, available, password, audit_head=audit_head) as server:
        if epoch != server.generation:
            raise ValueError("credential changed during launch")
        server.source = "Linux keyring" if keyring else (
            "Environment" if os.environ.get("BOUNTY_DASHBOARD_PASSWORD") else "Hidden prompt")
        print(f"http://127.0.0.1:{server.server_port}/   User: maintenance", flush=True)
        server.serve_forever()
