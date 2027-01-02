"""Offline tests for the typed ``protocol_scan`` agent tool integration."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.llm.types import ToolDef  # noqa: E402
from bounty_hunter.tools.safe_agent import (  # noqa: E402
    MAX_TARGETS,
    SAFE_TYPED_TOOL_DEFINITIONS,
    SafeTypedTools,
    _redact_json_value,
)
from bounty_hunter.tools.sdk import ActiveGrantConfig  # noqa: E402

APP_URL = "https://app.example.test"
SECRET = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
RAW_COOKIE_VALUE = "RAWCOOKIEVALUE123"
_DEFAULT = object()

GRAPHQL_SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "subscriptionType": None,
            "types": [
                {"name": "Query", "kind": "OBJECT"},
                {"name": "Mutation", "kind": "OBJECT"},
            ],
        }
    }
}


def _asset(
    origin: str,
    paths: tuple[str, ...] | list[str] = ("/",),
    *,
    excluded_paths: tuple[str, ...] | list[str] = (),
    methods: list[str] | None = None,
) -> dict:
    asset: dict = {
        "origin": origin,
        "paths": list(paths),
        "excluded_paths": list(excluded_paths),
        "bounty_eligible": True,
    }
    if methods is not None:
        asset["methods"] = list(methods)
    return asset


def make_scope(
    *,
    origin: str = APP_URL,
    paths: tuple[str, ...] | list[str] = ("/",),
    excluded_paths: tuple[str, ...] | list[str] = (),
    methods: list[str] | None = None,
    verified_at: datetime | None = None,
    assets: list[dict] | None = None,
    in_scope: list[str] | None = None,
) -> dict:
    now = verified_at or datetime.now(timezone.utc)
    if assets is None:
        assets = [_asset(origin, paths, excluded_paths=excluded_paths, methods=methods)]
    if in_scope is None:
        in_scope = []
        for asset in assets:
            host = urlsplit(asset["origin"]).hostname
            if host and host not in in_scope:
                in_scope.append(host)
    return {
        "platform": "hackerone",
        "program_name": "Example Program",
        "program_url": "https://hackerone.com/example",
        "policy_url": "https://hackerone.com/example",
        "verified_at": now.isoformat(),
        "status": "active",
        "allow_active_testing": True,
        "in_scope": in_scope,
        "out_of_scope": [],
        "rate_limits": {"requests_per_second": 10},
        "notes": "test scope",
        "source_assets": [],
        "cash_paying": True,
        "cash_bounty_verified": True,
        "policy_evidence": "Testing https://app.example.test is authorized.",
        "eligible_http_assets": assets,
    }


def make_grant(
    *,
    granted_origins: tuple[str, ...] = (APP_URL,),
    granted_prefixes: tuple[str, ...] = (APP_URL + "/",),
    **overrides,
) -> ActiveGrantConfig:
    values = {
        "proxy_url": "http://127.0.0.1:18080",
        "max_rps": 10.0,
        "safe_harbor_headers": {"X-Bug-Bounty": "HackerOne-test"},
        "granted_origins": granted_origins,
        "granted_prefixes": granted_prefixes,
    }
    values.update(overrides)
    return ActiveGrantConfig(**values)


class FakeResponse:
    def __init__(self, *, status_code: int = 200, headers=None, content: bytes = b""):
        self.status_code = status_code
        self.headers = headers or {}
        self.content = content

    def iter_bytes(self):
        yield self.content


class RecordingClient:
    def __init__(self, recorder: dict, responder, **kwargs):
        self.recorder = recorder
        self.responder = responder
        self.kwargs = kwargs
        self.recorder["clients"].append(kwargs)

    def request(self, method, url, headers=None, content=None):
        call = {
            "method": method,
            "url": url,
            "headers": dict(headers or {}),
            "content": content,
        }
        self.recorder["requests"].append(call)
        status, resp_headers, body = self.responder(method, url, call["headers"], content)
        return FakeResponse(status_code=status, headers=resp_headers, content=body)

    def close(self):
        self.recorder["closed"] += 1


def make_client_factory(recorder: dict, responder):
    def factory(**kwargs):
        return RecordingClient(recorder, responder, **kwargs)

    return factory


def make_responder(*, graphql_get_introspection: bool = True):
    def respond(method, url, headers, content):
        path = urlsplit(url).path
        if path in ("", "/"):
            return (
                200,
                {
                    "Content-Type": "text/html; charset=utf-8",
                    "X-Content-Type-Options": "nosniff",
                    "Set-Cookie": f"session={RAW_COOKIE_VALUE}; Path=/; HttpOnly",
                },
                b"<html><body>Example</body></html>",
            )
        if path == "/openapi.json":
            doc = {
                "openapi": "3.0.3",
                "info": {"title": f"Payments API {SECRET}"},
                "paths": {"/payments": {"get": {}}},
                "servers": [{"url": APP_URL}],
                "components": {"securitySchemes": {"bearer": {"type": "http"}}},
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(doc).encode("utf-8")
        if path == "/graphql":
            if method == "GET" and not graphql_get_introspection:
                return 405, {"Content-Type": "text/plain"}, b"method not allowed"
            return 200, {"Content-Type": "application/json"}, json.dumps(GRAPHQL_SCHEMA).encode("utf-8")
        if path == "/.well-known/security.txt":
            body = (
                "Contact: mailto:security@example.test\n"
                "Expires: 2030-01-01T00:00:00Z\n"
                "Preferred-Languages: en\n"
                "Canonical: https://app.example.test/.well-known/security.txt\n"
                "Policy: https://app.example.test/policy\n"
            )
            return 200, {"Content-Type": "text/plain"}, body.encode("utf-8")
        if path == "/.well-known/openid-configuration":
            doc = {
                "issuer": APP_URL,
                "authorization_endpoint": f"{APP_URL}/oauth/authorize",
                "token_endpoint": f"{APP_URL}/oauth/token",
                "jwks_uri": f"{APP_URL}/.well-known/jwks.json",
                "scopes_supported": ["openid", "profile"],
                "code_challenge_methods_supported": ["S256"],
            }
            return 200, {"Content-Type": "application/json"}, json.dumps(doc).encode("utf-8")
        return 404, {"Content-Type": "text/plain"}, b"not found"

    return respond


def _make_tools(
    tmp: str,
    *,
    scope=_DEFAULT,
    grant=_DEFAULT,
    recorder=_DEFAULT,
    responder=None,
    **kwargs,
):
    if scope is _DEFAULT:
        scope = make_scope()
    if grant is _DEFAULT:
        grant = make_grant()
    if recorder is _DEFAULT:
        recorder = {"clients": [], "requests": [], "closed": 0}
    if responder is None:
        responder = make_responder()
    clock_state = {"t": 1000.0}
    sleeps: list[float] = []

    def fake_clock() -> float:
        return clock_state["t"]

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock_state["t"] += seconds

    kwargs.setdefault("clock", fake_clock)
    kwargs.setdefault("sleep", fake_sleep)
    tools = SafeTypedTools(
        case_dir=tmp,
        scope=scope,
        active_grant=grant,
        http_client_factory=make_client_factory(recorder, responder),
        **kwargs,
    )
    return tools, recorder, sleeps


class ProtocolToolDefinitionTests(unittest.TestCase):
    def test_definition_exists_schema_is_bounded_and_json_serializable(self) -> None:
        defs = {d.name: d for d in SAFE_TYPED_TOOL_DEFINITIONS}
        self.assertIn("protocol_scan", defs)
        definition = defs["protocol_scan"]
        self.assertIsInstance(definition, ToolDef)
        payload = definition.to_dict()
        self.assertEqual(payload["name"], "protocol_scan")
        self.assertTrue(payload["description"])
        self.assertIn("GraphQL", payload["description"])
        self.assertIn("security.txt", payload["description"])
        self.assertEqual(payload["parameters"]["type"], "object")
        self.assertIs(payload["parameters"]["additionalProperties"], False)
        properties = payload["parameters"]["properties"]
        self.assertEqual(set(properties), {"target", "urls"})
        self.assertEqual(properties["target"]["type"], "string")
        self.assertEqual(properties["urls"]["type"], "array")
        self.assertEqual(properties["urls"]["items"]["type"], "string")
        json.dumps(payload)

    def test_execute_rejects_unknown_arguments_and_public_method_dispatches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _sleeps = _make_tools(tmp)
            out, progress, err = asyncio.run(
                tools.execute(
                    "protocol_scan",
                    {"target": APP_URL, "method": "POST", "headers": {"X-Test": "nope"}},
                )
            )
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 400)
            self.assertEqual(payload["code"], "invalid_arguments")
            self.assertEqual(recorder["clients"], [])
            self.assertEqual(recorder["requests"], [])

            # Public method routes through _call_impl and returns structured denials.
            no_grant_tools, no_grant_recorder, _ = _make_tools(tmp, grant=None)
            result = no_grant_tools.protocol_scan(target=APP_URL)
            self.assertFalse(result["ok"])
            self.assertEqual(result["tool"], "protocol_scan")
            self.assertEqual(result["code"], "no_active_grant")
            self.assertEqual(no_grant_recorder["clients"], [])


class ProtocolToolSafetyTests(unittest.TestCase):
    def _assert_denied(self, tools, recorder, args, expected_code: str | None = None):
        out, progress, err = asyncio.run(tools.execute("protocol_scan", args))
        payload = json.loads(out)
        self.assertFalse(payload["ok"], args)
        self.assertFalse(progress, args)
        self.assertEqual(err, 403, args)
        self.assertTrue(payload["error"], args)
        if expected_code is not None:
            self.assertEqual(payload["code"], expected_code, args)
        self.assertEqual(recorder["clients"], [], args)
        self.assertEqual(recorder["requests"], [], args)
        return payload

    def test_denied_without_grant_scope_or_valid_grant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = _make_tools(tmp, grant=None)
            self._assert_denied(tools, recorder, {"target": APP_URL}, "no_active_grant")

            tools, recorder, _ = _make_tools(tmp, scope=None)
            self._assert_denied(tools, recorder, {"target": APP_URL}, "missing_scope")

            tools, recorder, _ = _make_tools(tmp, grant={"owner_approved": False})
            self._assert_denied(tools, recorder, {"target": APP_URL}, "invalid_grant")

    def test_target_and_scope_authorization_fail_closed_without_requests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = _make_tools(tmp)
            self._assert_denied(tools, recorder, {"target": "https://other.example.test/"}, "scope_denied")

            tools, recorder, _ = _make_tools(
                tmp,
                scope=make_scope(paths=["/"], excluded_paths=["/admin/"]),
            )
            self._assert_denied(
                tools, recorder, {"target": f"{APP_URL}/admin/"}, "scope_denied"
            )

            tools, recorder, _ = _make_tools(
                tmp,
                scope=make_scope(paths=["/"]),
                grant=make_grant(granted_prefixes=(f"{APP_URL}/api/",)),
            )
            self._assert_denied(tools, recorder, {"target": f"{APP_URL}/"}, "scope_denied")

            stale = datetime.now(timezone.utc) - timedelta(hours=25)
            tools, recorder, _ = _make_tools(tmp, scope=make_scope(verified_at=stale))
            self._assert_denied(tools, recorder, {"target": APP_URL}, "scope_denied")

            tools, recorder, _ = _make_tools(tmp)
            for args in ({}, {"target": ""}, {"target": []}, {"target": 5}):
                out, progress, err = asyncio.run(tools.execute("protocol_scan", args))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], args)
                self.assertFalse(progress, args)
                self.assertEqual(err, 400, args)
                self.assertEqual(payload["code"], "invalid_arguments", args)
            self.assertEqual(recorder["clients"], [])
            self.assertEqual(recorder["requests"], [])

    def test_multiple_urls_fail_closed_if_any_out_of_scope_and_are_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = _make_tools(tmp)
            self._assert_denied(
                tools,
                recorder,
                {"target": APP_URL, "urls": ["https://other.example.test/"]},
                "scope_denied",
            )

            tools, recorder, _ = _make_tools(tmp)
            too_many = [f"{APP_URL}/p{idx}/" for idx in range(MAX_TARGETS + 1)]
            out, progress, err = asyncio.run(
                tools.execute(
                    "protocol_scan",
                    {"target": too_many[0], "urls": too_many[1:]},
                )
            )
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 400)
            self.assertEqual(payload["code"], "invalid_arguments")
            self.assertEqual(recorder["clients"], [])

    def test_multiple_in_scope_urls_are_scanned_and_scoped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            assets = [_asset(APP_URL, ["/"]), _asset("https://api.example.test", ["/"])]
            scope = make_scope(
                assets=assets,
                in_scope=["app.example.test", "api.example.test"],
            )
            grant = make_grant(
                granted_origins=(APP_URL, "https://api.example.test"),
                granted_prefixes=(f"{APP_URL}/", "https://api.example.test/"),
            )
            tools, recorder, _ = _make_tools(tmp, scope=scope, grant=grant)
            out, progress, err = asyncio.run(
                tools.execute(
                    "protocol_scan",
                    {"target": APP_URL, "urls": ["https://api.example.test"]},
                )
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["scanned"], 2)
            self.assertEqual(payload["targets"], [APP_URL, "https://api.example.test"])
            self.assertEqual(payload["findings_count"], len(payload["findings"]))
            hosts = {urlsplit(request["url"]).hostname for request in recorder["requests"]}
            self.assertEqual(hosts, {"app.example.test", "api.example.test"})
            finding_hosts = {urlsplit(finding["url"]).hostname for finding in payload["findings"]}
            self.assertEqual(finding_hosts, {"app.example.test", "api.example.test"})
            keys = [finding["dedup_key"] for finding in payload["findings"]]
            self.assertEqual(len(keys), len(set(keys)))

    def test_active_grant_expiry_is_rechecked_per_request(self) -> None:
        now = datetime.now(timezone.utc)
        grant_doc = {
            "owner_approved": True,
            "granted_at": (now - timedelta(seconds=1)).isoformat(),
            "expires_at": (now + timedelta(seconds=60)).isoformat(),
            "eligible_http_assets": [_asset(APP_URL, ["/"])],
            "safe_harbor_headers": {"X-Bug-Bounty": "HackerOne-test"},
            "proxy_url": "http://127.0.0.1:18080",
            "rate_limits": {"requests_per_second": 10},
        }
        base_responder = make_responder()
        tools_holder: dict[str, SafeTypedTools] = {}

        def responder(method, url, headers, content):
            tools_holder["tools"]._now = now + timedelta(seconds=120)
            return base_responder(method, url, headers, content)

        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _sleeps = _make_tools(
                tmp,
                scope=make_scope(verified_at=now - timedelta(seconds=1)),
                grant=grant_doc,
                responder=responder,
                now=now,
            )
            tools_holder["tools"] = tools
            out, progress, err = asyncio.run(
                tools.execute("protocol_scan", {"target": APP_URL})
            )
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "invalid_grant")
            self.assertEqual(len(recorder["requests"]), 1)

    def test_cookie_name_key_redaction_is_recursive(self) -> None:
        self.assertEqual(
            _redact_json_value(
                {
                    "Cookie: " + RAW_COOKIE_VALUE: [
                        "Cookie: " + RAW_COOKIE_VALUE,
                        {"Cookie: " + RAW_COOKIE_VALUE: "ok"},
                    ]
                }
            ),
            {
                "Cookie: [REDACTED:COOKIE]": [
                    "Cookie: [REDACTED:COOKIE]",
                    {"Cookie: [REDACTED:COOKIE]": "ok"},
                ]
            },
        )


class ProtocolToolHappyPathTests(unittest.TestCase):
    def test_protocol_scan_returns_expected_findings_through_safe_transport(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, sleeps = _make_tools(tmp)
            out, progress, err = asyncio.run(
                tools.execute("protocol_scan", {"target": APP_URL})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["tool"], "protocol_scan")
            self.assertEqual(payload["targets"], [APP_URL])
            self.assertEqual(payload["scanned"], 1)
            self.assertEqual(payload["findings_count"], len(payload["findings"]))

            kinds = {finding["kind"] for finding in payload["findings"]}
            self.assertEqual(
                kinds,
                {
                    "openapi-spec-exposure",
                    "graphql-introspection",
                    "security-txt",
                    "oidc-configuration",
                    "security-headers",
                    "cookie-security",
                },
            )
            keys = [finding["dedup_key"] for finding in payload["findings"]]
            self.assertEqual(len(keys), len(set(keys)))
            for finding in payload["findings"]:
                for field in (
                    "kind",
                    "url",
                    "status",
                    "severity",
                    "confidence",
                    "title",
                    "evidence",
                    "dedup_key",
                ):
                    self.assertIn(field, finding)

            # Every request goes through the loopback proxy without redirects or env trust,
            # and carries the grant safe-harbor header.
            self.assertTrue(recorder["clients"])
            for client_kwargs in recorder["clients"]:
                self.assertEqual(client_kwargs["proxy"], "http://127.0.0.1:18080")
                self.assertIs(client_kwargs["follow_redirects"], False)
                self.assertIs(client_kwargs["trust_env"], False)
            self.assertEqual(recorder["closed"], len(recorder["clients"]))
            self.assertTrue(recorder["requests"])
            for request in recorder["requests"]:
                self.assertEqual(request["headers"].get("X-Bug-Bounty"), "HackerOne-test")
                self.assertNotIn(request["method"], ("POST", "PUT", "PATCH", "DELETE"))
            self.assertFalse(any("other.example" in request["url"] for request in recorder["requests"]))

            # Secrets and raw cookie values never surface in findings.
            serialized = json.dumps(payload)
            self.assertNotIn(SECRET, serialized)
            self.assertNotIn(RAW_COOKIE_VALUE, serialized)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", serialized)

            # RateLimiter pacing was applied per request using the scoped 0.1s interval.
            self.assertGreater(len(recorder["requests"]), 1)
            self.assertEqual(len(sleeps), len(recorder["requests"]) - 1)
            for wait in sleeps:
                self.assertAlmostEqual(wait, 0.1, places=6)

    def test_subpath_base_with_scoped_prefix_stays_inside_scope(self) -> None:
        def responder(method, url, headers, content):
            path = urlsplit(url).path
            if path == "/api/openapi.json":
                doc = {
                    "openapi": "3.0.3",
                    "info": {"title": "Payments API"},
                    "paths": {"/payments": {"get": {}}},
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(doc).encode("utf-8")
            if path == "/api/":
                return (
                    200,
                    {
                        "Content-Type": "text/html",
                        "X-Content-Type-Options": "nosniff",
                    },
                    b"<html></html>",
                )
            return 404, {"Content-Type": "text/plain"}, b"not found"

        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = _make_tools(
                tmp,
                scope=make_scope(paths=["/api/"]),
                grant=make_grant(granted_prefixes=(f"{APP_URL}/api/",)),
                responder=responder,
            )
            out, progress, err = asyncio.run(
                tools.execute("protocol_scan", {"target": f"{APP_URL}/api/"})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"], payload)
            self.assertTrue(progress)
            self.assertIsNone(err)
            kinds = {finding["kind"] for finding in payload["findings"]}
            self.assertIn("openapi-spec-exposure", kinds)
            self.assertNotIn("security-txt", kinds)
            self.assertNotIn("oidc-configuration", kinds)
            self.assertTrue(recorder["requests"])
            for request in recorder["requests"]:
                self.assertTrue(
                    urlsplit(request["url"]).path.startswith("/api/"),
                    request["url"],
                )
                self.assertEqual(request["headers"].get("X-Bug-Bounty"), "HackerOne-test")

    def test_large_protocol_documents_are_parsed_beyond_http_tool_cap(self) -> None:
        def responder(method, url, headers, content):
            path = urlsplit(url).path
            if path == "/openapi.json":
                doc = {
                    "openapi": "3.0.3",
                    "info": {"title": "Large API", "description": "x" * 40000},
                    "paths": {"/payments": {"get": {}}},
                }
                return 200, {"Content-Type": "application/json"}, json.dumps(doc).encode("utf-8")
            if path == "/graphql":
                schema = json.loads(json.dumps(GRAPHQL_SCHEMA))
                schema["data"]["__schema"]["types"].extend(
                    {"name": f"Type{idx:04d}", "kind": "OBJECT"} for idx in range(2000)
                )
                return (
                    200,
                    {"Content-Type": "application/json"},
                    json.dumps(schema).encode("utf-8"),
                )
            if path == "/":
                return 200, {"Content-Type": "text/html"}, b"<html></html>"
            return 404, {"Content-Type": "text/plain"}, b"not found"

        with tempfile.TemporaryDirectory() as tmp:
            tools, _recorder, _sleeps = _make_tools(tmp, responder=responder)
            out, progress, err = asyncio.run(
                tools.execute("protocol_scan", {"target": APP_URL})
            )
            payload = json.loads(out)
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertTrue(payload["ok"], payload)
            kinds = {finding["kind"] for finding in payload["findings"]}
            self.assertIn("openapi-spec-exposure", kinds)
            self.assertIn("graphql-introspection", kinds)
            graphql = next(
                finding
                for finding in payload["findings"]
                if finding["kind"] == "graphql-introspection"
            )
            self.assertEqual(graphql["evidence"]["type_count"], 2002)
            self.assertEqual(len(graphql["evidence"]["type_names"]), 20)

    def test_transport_failure_preserves_other_probe_findings(self) -> None:
        base_responder = make_responder()
        failed_paths: list[str] = []

        def responder(method, url, headers, content):
            path = urlsplit(url).path
            if path == "/openapi.json":
                failed_paths.append(path)
                raise TimeoutError("simulated timeout")
            if path == "/swagger.json":
                failed_paths.append(path)
                raise ConnectionError("simulated connection failure")
            return base_responder(method, url, headers, content)

        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _sleeps = _make_tools(tmp, responder=responder)
            out, progress, err = asyncio.run(
                tools.execute("protocol_scan", {"target": APP_URL})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"], payload)
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(failed_paths, ["/openapi.json", "/swagger.json"])
            kinds = {finding["kind"] for finding in payload["findings"]}
            self.assertNotIn("openapi-spec-exposure", kinds)
            self.assertIn("graphql-introspection", kinds)
            self.assertIn("security-txt", kinds)
            self.assertGreater(len(recorder["requests"]), 2)

    def test_crafted_cookie_name_cannot_leak_raw_header_material(self) -> None:
        base_responder = make_responder()

        def responder(method, url, headers, content):
            if urlsplit(url).path in ("", "/"):
                return (
                    200,
                    {
                        "Content-Type": "text/html",
                        "Set-Cookie": f"Cookie: {RAW_COOKIE_VALUE}=1; Path=/",
                    },
                    b"<html></html>",
                )
            return base_responder(method, url, headers, content)

        with tempfile.TemporaryDirectory() as tmp:
            tools, _recorder, _sleeps = _make_tools(tmp, responder=responder)
            out, progress, err = asyncio.run(
                tools.execute("protocol_scan", {"target": APP_URL})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"], payload)
            self.assertTrue(progress)
            self.assertIsNone(err)
            serialized = json.dumps(payload)
            self.assertNotIn(RAW_COOKIE_VALUE, serialized)
            self.assertIn("[REDACTED:COOKIE]", serialized)

    def test_pacing_uses_injected_rate_limiter_for_each_request(self) -> None:
        class RecordingLimiter:
            def __init__(self):
                self.waits: list[str] = []

            def wait(self, host: str) -> float:
                self.waits.append(host)
                return 0.0

        with tempfile.TemporaryDirectory() as tmp:
            limiter = RecordingLimiter()
            tools, recorder, _sleeps = _make_tools(tmp, rate_limiter=limiter)
            out, _progress, err = asyncio.run(
                tools.execute("protocol_scan", {"target": APP_URL})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertIsNone(err)
            self.assertGreater(len(recorder["requests"]), 1)
            self.assertEqual(len(limiter.waits), len(recorder["requests"]))
            self.assertEqual(set(limiter.waits), {"app.example.test"})


class ProtocolToolPostGatingTests(unittest.TestCase):
    def test_default_get_head_scope_never_posts_and_get_introspection_works(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = _make_tools(
                tmp,
                scope=make_scope(methods=None),
                responder=make_responder(graphql_get_introspection=True),
            )
            out, progress, err = asyncio.run(
                tools.execute("protocol_scan", {"target": APP_URL})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertFalse(any(request["method"] == "POST" for request in recorder["requests"]))
            graphql = [
                finding
                for finding in payload["findings"]
                if finding["kind"] == "graphql-introspection"
            ]
            self.assertEqual(len(graphql), 1)
            self.assertEqual(graphql[0]["url"], f"{APP_URL}/graphql")
            self.assertEqual(graphql[0]["evidence"]["method"], "GET")

    def test_post_permitted_scope_sends_json_graphql_introspection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = _make_tools(
                tmp,
                scope=make_scope(methods=["GET", "HEAD", "POST"]),
                responder=make_responder(graphql_get_introspection=False),
            )
            out, progress, err = asyncio.run(
                tools.execute("protocol_scan", {"target": APP_URL})
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            posts = [request for request in recorder["requests"] if request["method"] == "POST"]
            self.assertTrue(posts)
            graphql_posts = [
                request for request in posts if urlsplit(request["url"]).path == "/graphql"
            ]
            self.assertEqual(len(graphql_posts), 1)
            post = graphql_posts[0]
            self.assertEqual(post["url"], f"{APP_URL}/graphql")
            self.assertEqual(post["headers"].get("Content-Type"), "application/json")
            self.assertEqual(post["headers"].get("X-Bug-Bounty"), "HackerOne-test")
            self.assertIsInstance(post["content"], bytes)
            body = json.loads(post["content"].decode("utf-8"))
            self.assertIn("query", body)
            self.assertIn("__schema", body["query"])

            findings = [
                finding
                for finding in payload["findings"]
                if finding["kind"] == "graphql-introspection"
            ]
            self.assertEqual(len(findings), 1)
            finding = findings[0]
            self.assertEqual(finding["url"], f"{APP_URL}/graphql")
            self.assertEqual(finding["evidence"]["method"], "POST")
            self.assertEqual(finding["evidence"]["query_type"], "Query")
            self.assertEqual(finding["evidence"]["mutation_type"], "Mutation")


if __name__ == "__main__":
    unittest.main()
