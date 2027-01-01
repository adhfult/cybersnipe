"""Tests for the general HTTP and file tools on SafeTypedTools (offline only)."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import tempfile
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from bounty_hunter.llm.types import ToolDef
from bounty_hunter.tools.safe_agent import (
    MAX_HTTP_BODY_BYTES,
    MAX_HTTP_RESPONSE_BYTES,
    MAX_LIST_RESULTS,
    SAFE_TYPED_TOOL_DEFINITIONS,
    SafeTypedTools,
)
from bounty_hunter.tools.sdk import ActiveGrantConfig

EXISTING_TOOLS = {
    "nuclei_scan",
    "httpx_probe",
    "ffuf_scan",
    "katana_scan",
    "semgrep_scan",
    "ast_grep_scan",
    "gitleaks_scan",
    "slither_scan",
    "foundry_test",
    "js_extract",
    "write_file",
    "edit_file",
}
NEW_TOOLS = {"http_request", "list_files", "move_file", "delete_file"}


def make_scope(*, origin: str = "https://app.example.test", methods=None) -> dict:
    now = datetime.now(timezone.utc)
    asset = {
        "origin": origin,
        "paths": ["/api/"],
        "excluded_paths": ["/api/admin/"],
        "bounty_eligible": True,
    }
    if methods is not None:
        asset["methods"] = list(methods)
    return {
        "platform": "hackerone",
        "program_name": "Example Program",
        "program_url": "https://hackerone.com/example",
        "policy_url": "https://hackerone.com/example",
        "verified_at": now.isoformat(),
        "status": "active",
        "allow_active_testing": True,
        "in_scope": ["app.example.test"],
        "out_of_scope": [],
        "rate_limits": {"requests_per_second": 10},
        "notes": "test scope",
        "source_assets": [],
        "cash_paying": True,
        "cash_bounty_verified": True,
        "policy_evidence": "Testing https://app.example.test is authorized.",
        "eligible_http_assets": [asset],
    }


def make_grant(*, proxy_url: str = "http://127.0.0.1:18080", **overrides) -> ActiveGrantConfig:
    values = {
        "proxy_url": proxy_url,
        "max_rps": 10.0,
        "safe_harbor_headers": {"X-Bug-Bounty": "HackerOne-test"},
        "granted_origins": ("https://app.example.test",),
        "granted_prefixes": ("https://app.example.test/api/",),
    }
    values.update(overrides)
    return ActiveGrantConfig(**values)


class FakeResponse:
    def __init__(self, *, status_code: int = 200, headers=None, content: bytes = b"", chunks=None):
        self.status_code = status_code
        self.headers = headers or {}
        self.content = content
        self._chunks = chunks

    def iter_bytes(self):
        if self._chunks is not None:
            for chunk in self._chunks:
                yield chunk
            return
        yield self.content


class FakeClient:
    def __init__(self, recorder: dict, response: FakeResponse | None = None, error: Exception | None = None, **kwargs):
        self.recorder = recorder
        self.response = response
        self.error = error
        self.kwargs = kwargs
        self.recorder.setdefault("clients", []).append({"kwargs": kwargs})

    def request(self, method, url, headers=None, content=None):
        self.recorder["request"] = {
            "method": method,
            "url": url,
            "headers": dict(headers or {}),
            "content": content,
        }
        if self.error is not None:
            raise self.error
        assert self.response is not None
        return self.response

    def close(self):
        self.recorder["closed"] = True


def make_client_factory(recorder: dict, *, response=None, error=None):
    def factory(**kwargs):
        return FakeClient(recorder, response=response, error=error, **kwargs)

    return factory


class HttpRequestTests(unittest.TestCase):
    def _tools(self, tmp: str, *, scope=None, grant=None, factory=None) -> SafeTypedTools:
        return SafeTypedTools(
            case_dir=tmp,
            scope=scope if scope is not None else make_scope(methods=["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]),
            active_grant=grant,
            http_client_factory=factory,
        )

    def test_denied_without_grant_scope_or_with_out_of_scope_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            recorder: dict = {}
            factory = make_client_factory(recorder, response=FakeResponse())
            tools_no_grant = self._tools(tmp, grant=None, factory=factory)
            out, progress, err = asyncio.run(
                tools_no_grant.execute("http_request", {"url": "https://app.example.test/api/health"})
            )
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "no_active_grant")
            self.assertEqual(recorder.get("clients", []), [])

            tools_no_scope = SafeTypedTools(
                case_dir=tmp,
                scope=None,
                active_grant=make_grant(),
                http_client_factory=factory,
            )
            out, _p, err = asyncio.run(
                tools_no_scope.execute("http_request", {"url": "https://app.example.test/api/health"})
            )
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "missing_scope")

            tools = self._tools(tmp, grant=make_grant(), factory=factory)
            for bad_url in (
                "https://other.example.test/api/health",
                "https://app.example.test/api/admin/users",
                "https://app.example.test/outside",
                "http://app.example.test/api/health",
            ):
                out, progress, err = asyncio.run(tools.execute("http_request", {"url": bad_url}))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], bad_url)
                self.assertFalse(progress)
                self.assertEqual(err, 403, bad_url)
            self.assertEqual(recorder.get("clients", []), [])

    def test_method_policy_from_scope_is_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            recorder: dict = {}
            tools = self._tools(
                tmp,
                scope=make_scope(methods=["GET"]),
                grant=make_grant(),
                factory=make_client_factory(recorder, response=FakeResponse()),
            )
            out, progress, err = asyncio.run(
                tools.execute("http_request", {"url": "https://app.example.test/api/health", "method": "POST"})
            )
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "scope_denied")
            self.assertEqual(recorder.get("clients", []), [])

    def test_proxy_timeout_headers_and_body_are_sent_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            recorder: dict = {}
            response = FakeResponse(
                status_code=201,
                headers={"Content-Type": "application/json", "Location": "https://app.example.test/api/next"},
                content=b'{"hello": "world"}',
            )
            tools = self._tools(
                tmp,
                grant=make_grant(),
                factory=make_client_factory(recorder, response=response),
            )
            for method in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
                recorder.clear()
                out, progress, err = asyncio.run(
                    tools.execute(
                        "http_request",
                        {
                            "url": "https://app.example.test/api/health",
                            "method": method,
                            "headers": {"X-Custom": "yes"},
                            "body": "payload",
                            "timeout_seconds": 999999,
                        },
                    )
                )
                payload = json.loads(out)
                self.assertTrue(payload["ok"], method)
                self.assertTrue(progress, method)
                self.assertIsNone(err, method)
                client_call = recorder["clients"][0]
                self.assertEqual(client_call["kwargs"]["proxy"], "http://127.0.0.1:18080")
                self.assertEqual(client_call["kwargs"]["follow_redirects"], False)
                self.assertEqual(client_call["kwargs"]["trust_env"], False)
                self.assertEqual(client_call["kwargs"]["timeout"], 60.0)
                request = recorder["request"]
                self.assertEqual(request["method"], method)
                self.assertEqual(request["url"], "https://app.example.test/api/health")
                self.assertEqual(request["content"], b"payload")
                self.assertEqual(request["headers"]["X-Bug-Bounty"], "HackerOne-test")
                self.assertEqual(request["headers"]["X-Custom"], "yes")
                self.assertTrue(recorder["closed"])
                self.assertEqual(payload["status"], 201)
                self.assertEqual(payload["location"], "https://app.example.test/api/next")
                self.assertEqual(payload["body"], '{"hello": "world"}')
                self.assertFalse(payload["redirected"])

    def test_redirect_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            recorder: dict = {}
            response = FakeResponse(
                status_code=302,
                headers={"Location": "https://app.example.test/api/next"},
                content=b"moved",
            )
            tools = self._tools(
                tmp,
                grant=make_grant(),
                factory=make_client_factory(recorder, response=response),
            )
            out, progress, err = asyncio.run(
                tools.execute("http_request", {"url": "https://app.example.test/api/health"})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["status"], 302)
            self.assertEqual(payload["location"], "https://app.example.test/api/next")
            self.assertFalse(payload["redirected"])
            self.assertEqual(len(recorder["clients"]), 1)
            self.assertEqual(recorder["request"]["url"], "https://app.example.test/api/health")

    def test_response_is_bounded_and_secrets_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            recorder: dict = {}
            secret = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
            body = (f"prefix {secret} " + ("A" * (MAX_HTTP_RESPONSE_BYTES + 4096))).encode("utf-8")
            response = FakeResponse(
                status_code=200,
                headers={
                    "X-Auth": "Bearer abcdefghijklmnopqrstuvwxyz",
                    "Content-Length": str(len(body)),
                },
                chunks=[body[:1024], body[1024:MAX_HTTP_RESPONSE_BYTES + 100]],
            )
            tools = self._tools(
                tmp,
                grant=make_grant(),
                factory=make_client_factory(recorder, response=response),
            )
            out, progress, err = asyncio.run(
                tools.execute("http_request", {"url": "https://app.example.test/api/health"})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertTrue(payload["truncated"])
            self.assertNotIn(secret, payload["body"])
            self.assertIn("[REDACTED:GITHUB_TOKEN]", payload["body"])
            self.assertLessEqual(len(payload["body"].encode("utf-8")), MAX_HTTP_RESPONSE_BYTES)
            self.assertNotIn("abcdefghijklmnopqrstuvwxyz", payload["headers"]["x-auth"])
            self.assertIn("[REDACTED:BEARER]", payload["headers"]["x-auth"])

    def test_errors_are_classified_without_secret_leakage(self) -> None:
        class ReadTimeout(Exception):
            pass

        class ProxyError(Exception):
            pass

        with tempfile.TemporaryDirectory() as tmp:
            secret = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
            checks = [
                (ReadTimeout(f"timed out {secret}"), "timeout", 504),
                (ProxyError(f"proxy failed {secret}"), "proxy_error", 502),
                (RuntimeError(f"boom {secret}"), "request_error", 502),
            ]
            for error, expected_code, expected_status in checks:
                recorder: dict = {}
                tools = self._tools(
                    tmp,
                    grant=make_grant(),
                    factory=make_client_factory(recorder, error=error),
                )
                out, progress, err = asyncio.run(
                    tools.execute("http_request", {"url": "https://app.example.test/api/health"})
                )
                payload = json.loads(out)
                self.assertFalse(payload["ok"])
                self.assertFalse(progress)
                self.assertEqual(err, expected_status)
                self.assertEqual(payload["code"], expected_code)
                self.assertNotIn(secret, payload["error"])
                self.assertNotIn("X-Bug-Bounty", payload["error"])
                self.assertTrue(recorder["closed"])

    def test_invalid_headers_body_method_url_and_timeout_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            recorder: dict = {}
            tools = self._tools(
                tmp,
                grant=make_grant(),
                factory=make_client_factory(recorder, response=FakeResponse()),
            )
            bad_args = [
                # headers
                {"url": "https://app.example.test/api/health", "headers": ["X: y"]},
                {"url": "https://app.example.test/api/health", "headers": "X: y"},
                {"url": "https://app.example.test/api/health", "headers": {"X-Test": "a\r\nInjected: b"}},
                {"url": "https://app.example.test/api/health", "headers": {"X-Test": "a\x00b"}},
                {"url": "https://app.example.test/api/health", "headers": {"Bad:Name": "v"}},
                {"url": "https://app.example.test/api/health", "headers": {"Host": "evil.example"}},
                {"url": "https://app.example.test/api/health", "headers": {"Proxy-Authorization": "Basic x"}},
                {"url": "https://app.example.test/api/health", "headers": {"Connection": "keep-alive"}},
                {"url": "https://app.example.test/api/health", "headers": {"Transfer-Encoding": "chunked"}},
                {"url": "https://app.example.test/api/health", "headers": {"X-Bug-Bounty": "override"}},
                {"url": "https://app.example.test/api/health", "headers": {"x-bug-bounty": "override"}},
                {"url": "https://app.example.test/api/health", "headers": {"X-Test": 5}},
                # body
                {"url": "https://app.example.test/api/health", "method": "POST", "body": 5},
                {"url": "https://app.example.test/api/health", "method": "POST", "body": "\ud800"},
                {"url": "https://app.example.test/api/health", "method": "POST", "body": "a" * (MAX_HTTP_BODY_BYTES + 1)},
                # method
                {"url": "https://app.example.test/api/health", "method": "TRACE"},
                {"url": "https://app.example.test/api/health", "method": "CONNECT"},
                {"url": "https://app.example.test/api/health", "method": 7},
                # url
                {"url": "ftp://app.example.test/api/health"},
                {"url": "file:///etc/passwd"},
                {"url": "/api/health"},
                {"url": ""},
                {"url": 7},
                # timeout
                {"url": "https://app.example.test/api/health", "timeout_seconds": 0},
                {"url": "https://app.example.test/api/health", "timeout_seconds": -1},
                {"url": "https://app.example.test/api/health", "timeout_seconds": True},
                {"url": "https://app.example.test/api/health", "timeout_seconds": "5"},
                {"url": "https://app.example.test/api/health", "timeout_seconds": float("inf")},
            ]
            for args in bad_args:
                out, progress, err = asyncio.run(tools.execute("http_request", args))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], args)
                self.assertFalse(progress, args)
                self.assertIn(err, (400, 403, 413), args)
                json.dumps(payload)
            self.assertEqual(recorder.get("clients", []), [])

    def test_default_transport_routes_through_loopback_proxy_and_never_direct(self) -> None:
        seen: list[tuple[str, str]] = []
        lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_CONNECT(self):  # noqa: N802
                with lock:
                    seen.append(("CONNECT", self.path))
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                self.close_connection = True

            def do_GET(self):  # noqa: N802
                with lock:
                    seen.append(("GET", self.path))
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                self.close_connection = True

            def log_message(self, *_args):  # noqa: D401
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address[:2]
            with tempfile.TemporaryDirectory() as tmp:
                tools = SafeTypedTools(
                    case_dir=tmp,
                    scope=make_scope(methods=["GET"]),
                    active_grant=make_grant(proxy_url=f"http://{host}:{port}"),
                )
                out, progress, err = asyncio.run(
                    tools.execute("http_request", {"url": "https://app.example.test/api/health"})
                )
                payload = json.loads(out)
                self.assertFalse(payload["ok"])
                self.assertFalse(progress)
                self.assertEqual(err, 502)
                json.dumps(payload)
                with lock:
                    self.assertTrue(any(method == "CONNECT" and "app.example.test:443" in target for method, target in seen))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)


class ListFilesTests(unittest.TestCase):
    def _build_tree(self, case: Path) -> None:
        (case / "a.txt").write_text("a", encoding="utf-8")
        (case / "sub").mkdir()
        (case / "sub" / "b.py").write_text("b" * 10, encoding="utf-8")
        (case / "sub" / "deep").mkdir()
        (case / "sub" / "deep" / "c.py").write_text("ccc", encoding="utf-8")
        (case / ".hidden.txt").write_text("hidden", encoding="utf-8")
        (case / ".hiddendir").mkdir()
        (case / ".hiddendir" / "x.py").write_text("x", encoding="utf-8")
        # Denied secret/protected paths must never appear.
        (case / ".env").write_text("SECRET=1", encoding="utf-8")
        (case / ".env.local").write_text("SECRET=2", encoding="utf-8")
        (case / "auth.json").write_text("{}", encoding="utf-8")
        (case / "key.pem").write_text("pem", encoding="utf-8")
        (case / "scope.json").write_text("{}", encoding="utf-8")
        (case / "researcher-scope.json").write_text("{}", encoding="utf-8")
        (case / "state" / "secrets").mkdir(parents=True)
        (case / "state" / "secrets" / "token.txt").write_text("tok", encoding="utf-8")
        (case / "state" / "active-testing").mkdir(parents=True)
        (case / "state" / "active-testing" / "example.json").write_text("{}", encoding="utf-8")
        (case / "secrets").mkdir()
        (case / "secrets" / "nested.txt").write_text("n", encoding="utf-8")

    def test_list_files_filters_secrets_hidden_and_symlinks_deterministically(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            case = base / "case"
            case.mkdir()
            self._build_tree(case)
            outside = base / "outside"
            outside.mkdir()
            (outside / "leak.txt").write_text("leak", encoding="utf-8")
            (case / "linkdir").symlink_to(outside)
            (case / "link.txt").symlink_to(outside / "leak.txt")

            tools = SafeTypedTools(case_dir=case)
            out, progress, err = asyncio.run(tools.execute("list_files", {}))
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            paths = [entry["path"] for entry in payload["entries"]]
            self.assertEqual(paths, sorted(paths))
            for expected in ("a.txt", "sub", "sub/b.py", "sub/deep", "sub/deep/c.py"):
                self.assertIn(expected, paths)
            for forbidden in (
                ".env",
                ".env.local",
                "auth.json",
                "key.pem",
                "scope.json",
                "researcher-scope.json",
                "state/secrets",
                "state/secrets/token.txt",
                "state/active-testing",
                "state/active-testing/example.json",
                "secrets",
                "secrets/nested.txt",
                ".hidden.txt",
                ".hiddendir",
                ".hiddendir/x.py",
                "linkdir",
                "linkdir/leak.txt",
                "link.txt",
            ):
                self.assertNotIn(forbidden, paths, forbidden)
            self.assertNotIn("leak", paths)
            a_entry = next(e for e in payload["entries"] if e["path"] == "a.txt")
            self.assertEqual(a_entry["type"], "file")
            self.assertEqual(a_entry["size"], 1)
            sub_entry = next(e for e in payload["entries"] if e["path"] == "sub")
            self.assertEqual(sub_entry["type"], "dir")

            # include_hidden exposes hidden non-secret entries only.
            out, _p, _err = asyncio.run(tools.execute("list_files", {"include_hidden": True}))
            hidden_paths = [entry["path"] for entry in json.loads(out)["entries"]]
            self.assertIn(".hidden.txt", hidden_paths)
            self.assertIn(".hiddendir/x.py", hidden_paths)
            self.assertNotIn(".env", hidden_paths)
            self.assertNotIn("auth.json", hidden_paths)
            self.assertNotIn("linkdir", hidden_paths)

            # Glob filtering and root-relative paths.
            out, _p, _err = asyncio.run(tools.execute("list_files", {"glob": "**/*.py"}))
            glob_paths = [entry["path"] for entry in json.loads(out)["entries"]]
            self.assertEqual(glob_paths, ["sub/b.py", "sub/deep/c.py"])
            out, _p, _err = asyncio.run(tools.execute("list_files", {"path": "sub", "glob": "*.py"}))
            payload = json.loads(out)
            self.assertEqual([entry["path"] for entry in payload["entries"]], ["sub/b.py", "sub/deep/c.py"])
            # Single file target.
            out, _p, _err = asyncio.run(tools.execute("list_files", {"path": "a.txt"}))
            payload = json.loads(out)
            self.assertEqual([entry["path"] for entry in payload["entries"]], ["a.txt"])

    def test_list_files_bounds_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            for idx in range(5):
                (case / f"f{idx}.txt").write_text(str(idx), encoding="utf-8")
            tools = SafeTypedTools(case_dir=case)
            out, _p, _err = asyncio.run(tools.execute("list_files", {"max_results": 2}))
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["count"], 2)
            self.assertTrue(payload["truncated"])
            self.assertEqual([e["path"] for e in payload["entries"]], ["f0.txt", "f1.txt"])

            out, _p, _err = asyncio.run(tools.execute("list_files", {"max_results": 5000}))
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["max_results"], MAX_LIST_RESULTS)

            bad_args = [
                {"path": "../escape"},
                {"path": str(case)},
                {"path": "a\\b"},
                {"glob": "../*.py"},
                {"glob": "/etc/*"},
                {"glob": "a" * 400},
                {"glob": 5},
                {"max_results": 0},
                {"max_results": -1},
                {"max_results": True},
                {"max_results": "2"},
                {"include_hidden": "yes"},
            ]
            for args in bad_args:
                out, progress, err = asyncio.run(tools.execute("list_files", args))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], args)
                self.assertFalse(progress, args)
                self.assertIn(err, (400, 403), args)

            # Directly targeting a secret/protected path is refused, not silently empty.
            (case / ".env").write_text("SECRET=1", encoding="utf-8")
            (case / "state" / "secrets").mkdir(parents=True)
            for secret_path in (".env", "state/secrets"):
                out, progress, err = asyncio.run(tools.execute("list_files", {"path": secret_path}))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], secret_path)
                self.assertFalse(progress, secret_path)
                self.assertEqual(err, 403, secret_path)

    def test_list_files_rejects_symlink_target_and_supports_workspace_root(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            case = base / "case"
            ws = base / "ws"
            case.mkdir()
            ws.mkdir()
            (ws / "wsfile.txt").write_text("workspace", encoding="utf-8")
            (case / "realfile.txt").write_text("case", encoding="utf-8")
            outside = base / "outside"
            outside.mkdir()
            (outside / "x.txt").write_text("x", encoding="utf-8")
            (case / "linkdir").symlink_to(outside)
            (ws / "linkdir").symlink_to(outside)
            tools = SafeTypedTools(case_dir=case, workspace=ws)
            for path in ("linkdir", str(ws / "wsfile.txt")):
                out, progress, err = asyncio.run(tools.execute("list_files", {"path": path}))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], path)
                self.assertFalse(progress, path)
                self.assertIn(err, (400, 403), path)
            out, _p, _err = asyncio.run(tools.execute("list_files", {"path": "wsfile.txt"}))
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertEqual([e["path"] for e in payload["entries"]], ["wsfile.txt"])


class MoveDeleteFileTests(unittest.TestCase):
    def _tools(self, case: Path, **kwargs) -> SafeTypedTools:
        return SafeTypedTools(case_dir=case, **kwargs)

    def test_move_file_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "source.txt").write_text("hello", encoding="utf-8")
            (case / "existing.txt").write_text("old", encoding="utf-8")
            tools = self._tools(case)

            out, progress, err = asyncio.run(
                tools.execute("move_file", {"source": "source.txt", "destination": "nested/deep/moved.txt"})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["source"], "source.txt")
            self.assertEqual(payload["destination"], "nested/deep/moved.txt")
            self.assertEqual(payload["bytes"], 5)
            self.assertFalse(payload["overwritten"])
            self.assertFalse((case / "source.txt").exists())
            self.assertEqual((case / "nested" / "deep" / "moved.txt").read_text(encoding="utf-8"), "hello")

            # create_parents=false refuses missing parents.
            (case / "plain.txt").write_text("plain", encoding="utf-8")
            out, _p, err = asyncio.run(
                tools.execute(
                    "move_file",
                    {"source": "plain.txt", "destination": "missing/dir/plain.txt", "create_parents": False},
                )
            )
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 400)
            self.assertTrue((case / "plain.txt").exists())
            self.assertFalse((case / "missing").exists())

            # No overwrite unless overwrite=true.
            (case / "a.txt").write_text("A", encoding="utf-8")
            out, _p, err = asyncio.run(
                tools.execute("move_file", {"source": "a.txt", "destination": "existing.txt"})
            )
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 409)
            self.assertEqual(payload["code"], "already_exists")
            self.assertEqual((case / "a.txt").read_text(encoding="utf-8"), "A")
            self.assertEqual((case / "existing.txt").read_text(encoding="utf-8"), "old")

            out, _p, err = asyncio.run(
                tools.execute(
                    "move_file",
                    {"source": "a.txt", "destination": "existing.txt", "overwrite": True},
                )
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["overwritten"])
            self.assertFalse((case / "a.txt").exists())
            self.assertEqual((case / "existing.txt").read_text(encoding="utf-8"), "A")

            # Same path and missing source rejected.
            (case / "same.txt").write_text("s", encoding="utf-8")
            out, _p, err = asyncio.run(
                tools.execute("move_file", {"source": "same.txt", "destination": "same.txt"})
            )
            self.assertFalse(json.loads(out)["ok"])
            self.assertEqual(err, 400)
            out, _p, err = asyncio.run(
                tools.execute("move_file", {"source": "nope.txt", "destination": "x.txt"})
            )
            self.assertFalse(json.loads(out)["ok"])
            self.assertEqual(err, 404)

    def test_move_file_rejects_containment_secret_symlink_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            case = base / "case"
            case.mkdir()
            outside = base / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_text("outside", encoding="utf-8")
            (case / "file.txt").write_text("inside", encoding="utf-8")
            (case / "dir").mkdir()
            (case / "dir" / "inner.txt").write_text("inner", encoding="utf-8")
            (case / ".env").write_text("SECRET=1", encoding="utf-8")
            (case / "auth.json").write_text("{}", encoding="utf-8")
            (case / "key.pem").write_text("pem", encoding="utf-8")
            (case / "scope.json").write_text("{}", encoding="utf-8")
            (case / "researcher-scope.json").write_text("{}", encoding="utf-8")
            (case / "state" / "secrets").mkdir(parents=True)
            (case / "state" / "secrets" / "tok.txt").write_text("tok", encoding="utf-8")
            (case / "state" / "active-testing").mkdir(parents=True)
            (case / "state" / "active-testing" / "g.json").write_text("{}", encoding="utf-8")
            (case / "link.txt").symlink_to(outside / "secret.txt")
            (case / "linkdir").symlink_to(outside)
            tools = self._tools(case)

            denied_moves = [
                {"source": "file.txt", "destination": "../escape.txt"},
                {"source": "file.txt", "destination": str(outside / "escape.txt")},
                {"source": "file.txt", "destination": ".env"},
                {"source": "file.txt", "destination": "nested/auth.json"},
                {"source": "file.txt", "destination": "nested/key.pem"},
                {"source": "file.txt", "destination": "state/secrets/t.txt"},
                {"source": "file.txt", "destination": "state/active-testing/x.json"},
                {"source": "file.txt", "destination": "scope.json"},
                {"source": ".env", "destination": "leak.txt"},
                {"source": "scope.json", "destination": "moved-scope.json"},
                {"source": "link.txt", "destination": "stolen.txt"},
                {"source": "file.txt", "destination": "linkdir/out.txt"},
                {"source": "dir", "destination": "dir2"},
                {"source": "file.txt", "destination": "dir"},
            ]
            for args in denied_moves:
                out, progress, err = asyncio.run(tools.execute("move_file", args))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], args)
                self.assertEqual(err, 403, args)
                self.assertFalse(progress, args)
            self.assertEqual((case / "file.txt").read_text(encoding="utf-8"), "inside")
            self.assertEqual((outside / "secret.txt").read_text(encoding="utf-8"), "outside")
            self.assertEqual((case / "dir" / "inner.txt").read_text(encoding="utf-8"), "inner")
            self.assertFalse((base / "escape.txt").exists())
            self.assertFalse((outside / "escape.txt").exists())

            # Special file (FIFO) rejected when supported.
            if hasattr(os, "mkfifo"):
                fifo = case / "pipe.fifo"
                os.mkfifo(fifo)
                out, _p, err = asyncio.run(
                    tools.execute("move_file", {"source": "pipe.fifo", "destination": "moved.txt"})
                )
                payload = json.loads(out)
                self.assertFalse(payload["ok"])
                self.assertEqual(err, 403)
                self.assertTrue(stat.S_ISFIFO(os.lstat(fifo).st_mode))

    def test_delete_file_semantics_and_protections(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            case = base / "case"
            case.mkdir()
            ws = base / "ws"
            ws.mkdir()
            (ws / "wsfile.txt").write_text("workspace", encoding="utf-8")
            outside = base / "outside"
            outside.mkdir()
            (outside / "keep.txt").write_text("keep", encoding="utf-8")

            (case / "scratch.txt").write_text("12345", encoding="utf-8")
            (case / "findings" / "f1").mkdir(parents=True)
            (case / "findings" / "f1" / "finding.json").write_text("{}", encoding="utf-8")
            (case / "dir").mkdir()
            (case / "dir" / "inner.txt").write_text("inner", encoding="utf-8")
            (case / "link.txt").symlink_to(outside / "keep.txt")
            (case / "linkdir").symlink_to(outside)
            protected_files = [
                ".env",
                "auth.json",
                "key.pem",
                "scope.json",
                "researcher-scope.json",
                "state/secrets/token.txt",
                "state/active-testing/example.json",
            ]
            for rel in protected_files:
                p = case / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("protected", encoding="utf-8")

            tools = self._tools(case, workspace=ws)
            out, progress, err = asyncio.run(tools.execute("delete_file", {"path": "scratch.txt"}))
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["path"], "scratch.txt")
            self.assertEqual(payload["bytes"], 5)
            self.assertTrue(payload["deleted"])
            self.assertFalse((case / "scratch.txt").exists())

            out, _p, _err = asyncio.run(
                tools.execute("delete_file", {"path": "findings/f1/finding.json"})
            )
            self.assertTrue(json.loads(out)["ok"])
            self.assertFalse((case / "findings" / "f1" / "finding.json").exists())

            denied = [
                "../escape.txt",
                str(case / "any.txt"),
                ".env",
                "auth.json",
                "key.pem",
                "scope.json",
                "researcher-scope.json",
                "state/secrets/token.txt",
                "state/active-testing/example.json",
                "link.txt",
                "linkdir/keep.txt",
                "dir",
                "wsfile.txt",
                "missing.txt",
            ]
            for rel in denied:
                out, progress, err = asyncio.run(tools.execute("delete_file", {"path": rel}))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], rel)
                self.assertFalse(progress, rel)
                self.assertIn(err, (400, 403, 404), rel)
            for rel in protected_files:
                self.assertTrue((case / rel).exists(), rel)
            self.assertEqual((outside / "keep.txt").read_text(encoding="utf-8"), "keep")
            self.assertEqual((ws / "wsfile.txt").read_text(encoding="utf-8"), "workspace")
            self.assertTrue((case / "dir" / "inner.txt").exists())

            if hasattr(os, "mkfifo"):
                fifo = case / "pipe.fifo"
                os.mkfifo(fifo)
                out, _p, err = asyncio.run(tools.execute("delete_file", {"path": "pipe.fifo"}))
                payload = json.loads(out)
                self.assertFalse(payload["ok"])
                self.assertEqual(err, 403)
                self.assertTrue(stat.S_ISFIFO(os.lstat(fifo).st_mode))


class GeneralToolDefinitionTests(unittest.TestCase):
    def test_definitions_include_new_tools_with_bounded_schemas(self) -> None:
        defs = {d.name: d for d in SAFE_TYPED_TOOL_DEFINITIONS}
        self.assertTrue(EXISTING_TOOLS.issubset(defs))
        self.assertTrue(NEW_TOOLS.issubset(defs))
        for definition in SAFE_TYPED_TOOL_DEFINITIONS:
            self.assertIsInstance(definition, ToolDef)
            payload = definition.to_dict()
            json.dumps(payload)
            self.assertEqual(payload["parameters"].get("type"), "object")
            self.assertIs(payload["parameters"].get("additionalProperties"), False)
        self.assertEqual(
            defs["http_request"].parameters["properties"]["method"]["enum"],
            ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        )
        self.assertEqual(defs["list_files"].parameters["properties"]["max_results"]["maximum"], 1000)
        self.assertEqual(defs["list_files"].parameters["properties"]["max_results"]["default"], 200)

    def test_unknown_arguments_are_rejected_for_new_tools(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "a.txt").write_text("a", encoding="utf-8")
            tools = SafeTypedTools(
                case_dir=case,
                scope=make_scope(methods=["GET"]),
                active_grant=make_grant(),
                http_client_factory=make_client_factory({}, response=FakeResponse()),
            )
            calls = [
                ("http_request", {"url": "https://app.example.test/api/health", "nope": 1}),
                ("list_files", {"nope": 1}),
                ("move_file", {"source": "a.txt", "destination": "b.txt", "nope": 1}),
                ("delete_file", {"path": "a.txt", "nope": 1}),
            ]
            for name, args in calls:
                out, progress, err = asyncio.run(tools.execute(name, args))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], name)
                self.assertFalse(progress, name)
                self.assertEqual(err, 400, name)
            self.assertTrue((case / "a.txt").exists())


if __name__ == "__main__":
    unittest.main()
