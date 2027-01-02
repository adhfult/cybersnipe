"""Offline tests for the typed fail-closed ``stateful_scenario`` SafeTypedTools integration."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from bounty_hunter.llm.types import ToolDef
from bounty_hunter.tools.safe_agent import (
    MAX_STATEFUL_REPORT_CHARS,
    MAX_STATEFUL_TIMEOUT_SECONDS,
    MIN_STATEFUL_TIMEOUT_SECONDS,
    SAFE_TYPED_TOOL_DEFINITIONS,
    SafeTypedTools,
)

APP_URL = "https://app.example.test"
OTHER_HOST = "https://other.example.test"
SECRET = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
AUTH_SECRET = "AUTH_" "BEARER_SECRET_123456789"
CSRF_SECRET = "CSRF_" "SECRET_VALUE_123456"
SESSION_SECRET = "SESSION_" "COOKIE_SECRET_123456"
ACCESS_VAL = "ACCESS_" "TOKEN_SECRET_123456"
CLIENT_VALUE = "bounty-client-123"
RAW_COOKIE = "RAW_COOKIE_VALUE_123456"
_DEFAULT = object()


class FakeResponse:
    def __init__(self, *, status_code: int = 200, headers=None, content: bytes = b""):
        self.status_code = status_code
        self.headers = headers or {}
        self.content = content

    def iter_bytes(self):
        yield self.content


class RecordingRecorder:
    """Thread-safe fake HTTP client factory; never performs network I/O."""

    def __init__(self, responder=None):
        self.responder = responder or self.default_responder
        self.clients: list[dict] = []
        self.requests: list[dict] = []
        self.closed = 0
        self.lock = threading.Lock()

    @staticmethod
    def default_responder(call: dict):
        path = urlsplit(call["url"]).path
        method = call["method"]
        if method == "GET" and path == "/api/login":
            return (
                200,
                {
                    "Content-Type": "text/html; charset=utf-8",
                    "Set-Cookie": f"sid={SESSION_SECRET}; Path=/; HttpOnly; Secure",
                },
                (
                    f'<html><meta name="csrf-token" content="{CSRF_SECRET}">'
                    f"<body>login {SESSION_SECRET}</body></html>"
                ).encode("utf-8"),
            )
        if method == "POST" and path == "/api/action":
            return (
                200,
                {"Content-Type": "application/json"},
                json.dumps(
                    {
                        "ok": True,
                        "token": ACCESS_VAL,
                        "note": "server-only-note",
                    }
                ).encode("utf-8"),
            )
        return (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"ok": True, "note": "server-only-note"}).encode("utf-8"),
        )

    def factory(self, **kwargs):
        with self.lock:
            self.clients.append(dict(kwargs))
        return RecordingClient(self, kwargs)

    def call(self, method: str, url: str, headers: dict, content):
        call = {
            "method": method,
            "url": url,
            "headers": dict(headers or {}),
            "content": content,
        }
        with self.lock:
            self.requests.append(call)
        return self.responder(call)


class RecordingClient:
    def __init__(self, recorder: RecordingRecorder, kwargs: dict):
        self.recorder = recorder
        self.kwargs = kwargs

    def request(self, method, url, headers=None, content=None):
        status, resp_headers, body = self.recorder.call(method, url, headers or {}, content)
        if isinstance(body, str):
            body = body.encode("utf-8")
        return FakeResponse(status_code=status, headers=resp_headers, content=body)

    def close(self):
        with self.recorder.lock:
            self.recorder.closed += 1


class RecordingLimiter:
    def __init__(self):
        self.waits: list[str] = []
        self.lock = threading.Lock()

    def wait(self, host: str) -> float:
        with self.lock:
            self.waits.append(host)
        return 0.0


def make_scope(
    *,
    origin: str = APP_URL,
    paths: tuple[str, ...] = ("/api/",),
    excluded_paths: tuple[str, ...] = ("/api/admin/",),
    methods: list[str] | None = ("GET", "HEAD", "POST"),
    verified_at: datetime | None = None,
) -> dict:
    now = verified_at or datetime.now(timezone.utc)
    asset: dict = {
        "origin": origin,
        "paths": list(paths),
        "excluded_paths": list(excluded_paths),
        "bounty_eligible": True,
    }
    if methods is not None:
        asset["methods"] = list(methods)
    host = urlsplit(origin).hostname or "app.example.test"
    return {
        "platform": "hackerone",
        "program_name": "Example Program",
        "program_url": "https://hackerone.com/example",
        "policy_url": "https://hackerone.com/example",
        "verified_at": now.isoformat(),
        "status": "active",
        "allow_active_testing": True,
        "in_scope": [host],
        "out_of_scope": [],
        "rate_limits": {"requests_per_second": 10},
        "notes": "test scope",
        "source_assets": [],
        "cash_paying": True,
        "cash_bounty_verified": True,
        "policy_evidence": "Testing https://app.example.test is authorized.",
        "eligible_http_assets": [asset],
    }


def make_grant_doc(
    *,
    now: datetime | None = None,
    methods: list[str] | None = ("GET", "HEAD", "POST"),
    expires_delta: timedelta = timedelta(hours=1),
    excluded_paths: tuple[str, ...] = ("/api/admin/",),
    safe_harbor_headers: dict | None = None,
) -> dict:
    current = now or datetime.now(timezone.utc)
    asset: dict = {
        "origin": APP_URL,
        "paths": ["/api/"],
        "excluded_paths": list(excluded_paths),
        "bounty_eligible": True,
    }
    if methods is not None:
        asset["methods"] = list(methods)
    return {
        "owner_approved": True,
        "granted_at": (current - timedelta(minutes=1)).isoformat(),
        "expires_at": (current + expires_delta).isoformat(),
        "eligible_http_assets": [asset],
        "safe_harbor_headers": dict(
            safe_harbor_headers
            or {"X-Bug-Bounty": "HackerOne-test", "Accept": "application/json"}
        ),
        "proxy_url": "http://127.0.0.1:18080",
        "rate_limits": {"requests_per_second": 10},
    }


def make_tools(
    tmp: str,
    *,
    scope=_DEFAULT,
    grant=_DEFAULT,
    responder=None,
    limiter=None,
    now: datetime | None = None,
    **kwargs,
):
    recorder = RecordingRecorder(responder)
    current = now or datetime.now(timezone.utc)
    if scope is _DEFAULT:
        scope = make_scope(verified_at=current)
    if grant is _DEFAULT:
        grant = make_grant_doc(now=current)
    clock_state = {"t": 1000.0}
    sleeps: list[float] = []

    def fake_clock() -> float:
        return clock_state["t"]

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock_state["t"] += seconds

    tools = SafeTypedTools(
        case_dir=tmp,
        scope=scope,
        active_grant=grant,
        http_client_factory=recorder.factory,
        rate_limiter=limiter,
        clock=fake_clock,
        sleep=fake_sleep,
        now=now,
        **kwargs,
    )
    return tools, recorder, sleeps


def base_scenario(**overrides) -> dict:
    scenario = {
        "name": "basic-check",
        "base_url": APP_URL,
        "allowed_methods": ["GET"],
        "steps": [
            {
                "name": "health",
                "request": {"method": "GET", "path": "/api/health"},
                "assert": [{"type": "status", "equals": 200}],
            }
        ],
    }
    scenario.update(overrides)
    return scenario


def _run(tools: SafeTypedTools, args: dict):
    out, progress, err = asyncio.run(tools.execute("stateful_scenario", args))
    return json.loads(out), progress, err


class StatefulScenarioDefinitionTests(unittest.TestCase):
    def test_definition_is_in_expected_tools_bounded_and_json_serializable(self) -> None:
        module_path = Path(__file__).with_name("test_safe_agent_tools.py")
        spec = importlib.util.spec_from_file_location("_safe_agent_tools_module", module_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertIn("stateful_scenario", module.EXPECTED_TOOLS)

        defs = {d.name: d for d in SAFE_TYPED_TOOL_DEFINITIONS}
        self.assertIn("stateful_scenario", defs)
        definition = defs["stateful_scenario"]
        self.assertIsInstance(definition, ToolDef)
        payload = definition.to_dict()
        self.assertEqual(payload["name"], "stateful_scenario")
        self.assertTrue(payload["description"])
        self.assertEqual(payload["parameters"]["type"], "object")
        self.assertIs(payload["parameters"]["additionalProperties"], False)
        self.assertEqual(payload["parameters"].get("required"), ["scenario"])
        properties = payload["parameters"]["properties"]
        self.assertEqual(set(properties), {"scenario", "timeout_seconds"})
        self.assertEqual(properties["scenario"]["type"], "object")
        self.assertEqual(properties["timeout_seconds"]["type"], "number")
        self.assertEqual(
            properties["timeout_seconds"]["minimum"], MIN_STATEFUL_TIMEOUT_SECONDS
        )
        self.assertEqual(
            properties["timeout_seconds"]["maximum"], MAX_STATEFUL_TIMEOUT_SECONDS
        )
        json.dumps(payload)

    def test_public_method_dispatches_and_rejects_unknown_arguments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = make_tools(tmp, grant=None)
            result = tools.stateful_scenario(scenario=base_scenario())
            self.assertFalse(result["ok"])
            self.assertEqual(result["tool"], "stateful_scenario")
            self.assertEqual(result["code"], "no_active_grant")
            self.assertEqual(recorder.requests, [])

            tools, recorder, _ = make_tools(tmp)
            payload, progress, err = _run(
                tools, {"scenario": base_scenario(), "dry_run": True}
            )
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 400)
            self.assertEqual(payload["code"], "invalid_arguments")
            self.assertEqual(recorder.clients, [])
            self.assertEqual(recorder.requests, [])


class StatefulScenarioAllowedTests(unittest.TestCase):
    def test_allowed_multistep_scenario_uses_proxy_headers_pacing_program_and_grant(self) -> None:
        limiter = RecordingLimiter()
        scenario = {
            "name": "multi-step-flow",
            "base_url": APP_URL,
            "variables": {"client_id": CLIENT_VALUE},
            "identities": {
                "alice": {
                    "headers": {
                        "Authorization": f"Bearer {AUTH_SECRET}",
                        "X-Bug-Bounty": "model-override-attempt",
                    },
                    "cookies": {"prefs": "compact"},
                }
            },
            "allowed_methods": ["GET", "POST"],
            "timeout_seconds": 5,
            "steps": [
                {
                    "name": "login_page",
                    "identity": "alice",
                    "request": {"method": "GET", "path": "/api/login"},
                    "extract": [
                        {"name": "csrf", "source": "html", "preset": "csrf_meta", "secret": True},
                        {"name": "session", "source": "cookie", "cookie": "sid", "secret": True},
                    ],
                    "assert": [{"type": "status", "equals": 200}],
                },
                {
                    "name": "submit_action",
                    "identity": "alice",
                    "request": {
                        "method": "POST",
                        "path": "/api/action",
                        "json": {"csrf": "${csrf}", "client": "${client_id}"},
                    },
                    "extract": [
                        {"name": "access_token", "source": "json", "path": "token", "secret": True}
                    ],
                    "assert": [
                        {"type": "status", "equals": 200},
                        {"type": "json", "path": "ok", "equals": True},
                    ],
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            now = datetime.now(timezone.utc)
            tools, recorder, _ = make_tools(tmp, limiter=limiter, now=now)
            payload, progress, err = _run(tools, {"scenario": scenario})
            self.assertTrue(payload["ok"], payload)
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["tool"], "stateful_scenario")
            self.assertEqual(payload["name"], "multi-step-flow")
            self.assertTrue(payload["program_key"].startswith("hackerone:"))
            self.assertTrue(payload["authorization"]["program_checked"])
            self.assertTrue(payload["authorization"]["active_grant_checked"])
            self.assertEqual(payload["assertions"], {"total": 3, "passed": 3, "failed": 0})
            self.assertEqual(len(payload["steps"]), 2)

            # Loopback proxy, no redirects, bounded client settings per request.
            self.assertEqual(len(recorder.clients), 2)
            for client_kwargs in recorder.clients:
                self.assertEqual(client_kwargs["proxy"], "http://127.0.0.1:18080")
                self.assertIs(client_kwargs["follow_redirects"], False)
                self.assertIs(client_kwargs["trust_env"], False)
                self.assertEqual(client_kwargs["timeout"], 5.0)
            self.assertEqual(recorder.closed, 2)

            # Per-request pacing through the injected limiter.
            self.assertEqual(len(limiter.waits), len(recorder.requests))
            self.assertEqual(set(limiter.waits), {"app.example.test"})

            self.assertEqual(len(recorder.requests), 2)
            get_call, post_call = recorder.requests
            self.assertEqual(get_call["method"], "GET")
            self.assertEqual(get_call["url"], APP_URL + "/api/login")
            self.assertEqual(post_call["method"], "POST")
            self.assertEqual(post_call["url"], APP_URL + "/api/action")

            # Safe-harbor headers from the active grant win over scenario headers.
            for call in recorder.requests:
                lower = {k.lower(): v for k, v in call["headers"].items()}
                self.assertEqual(lower["x-bug-bounty"], "HackerOne-test")
                self.assertEqual(lower["accept"], "application/json")
                self.assertEqual(lower["authorization"], f"Bearer {AUTH_SECRET}")
            post_lower = {k.lower(): v for k, v in post_call["headers"].items()}
            self.assertIn(SESSION_SECRET, post_lower.get("cookie", ""))
            self.assertIn("prefs=compact", post_lower.get("cookie", ""))
            body = json.loads(post_call["content"].decode("utf-8"))
            self.assertEqual(body["csrf"], CSRF_SECRET)
            self.assertEqual(body["client"], CLIENT_VALUE)

            # Secrets, cookies, request identity headers, and raw evidence
            # snippets are never returned.
            serialized = json.dumps(payload)
            for secret in (
                AUTH_SECRET,
                CSRF_SECRET,
                SESSION_SECRET,
                ACCESS_VAL,
                CLIENT_VALUE,
            ):
                self.assertNotIn(secret, serialized)
            self.assertNotIn("model-override-attempt", serialized)
            self.assertNotIn("server-only-note", serialized)
            self.assertIn("[EVIDENCE_REDACTED]", serialized)
            self.assertTrue(
                all(set(item) == {"name", "secret"} for item in payload["variables"])
            )
            self.assertFalse(payload["truncated"])

    def test_scenario_timeout_override_is_bounded_and_forwarded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = make_tools(tmp)
            payload, progress, err = _run(
                tools,
                {"scenario": base_scenario(), "timeout_seconds": 0.5},
            )
            self.assertTrue(payload["ok"], payload)
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(recorder.clients[0]["timeout"], 0.5)
            self.assertEqual(payload["limits"]["timeout_seconds"], 0.5)


class StatefulScenarioDenialTests(unittest.TestCase):
    def _assert_denied(
        self,
        tools: SafeTypedTools,
        recorder: RecordingRecorder,
        args: dict,
        *,
        expected_status: int = 403,
        expected_code: str | None = None,
    ):
        payload, progress, err = _run(tools, args)
        self.assertFalse(payload["ok"], payload)
        self.assertFalse(progress)
        self.assertEqual(err, expected_status)
        self.assertTrue(payload["error"])
        if expected_code is not None:
            self.assertEqual(payload["code"], expected_code)
        self.assertEqual(recorder.clients, [])
        self.assertEqual(recorder.requests, [])
        return payload

    def test_denied_without_grant_expired_grant_or_missing_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = datetime.now(timezone.utc)
            tools, recorder, _ = make_tools(tmp, grant=None, now=now)
            self._assert_denied(
                tools, recorder, {"scenario": base_scenario()}, expected_code="no_active_grant"
            )

            expired = make_grant_doc(now=now - timedelta(hours=3), expires_delta=timedelta(hours=1))
            tools, recorder, _ = make_tools(tmp, grant=expired, now=now)
            self._assert_denied(
                tools, recorder, {"scenario": base_scenario()}, expected_code="invalid_grant"
            )

            tools, recorder, _ = make_tools(tmp, scope=None, now=now)
            self._assert_denied(
                tools, recorder, {"scenario": base_scenario()}, expected_code="missing_scope"
            )

    def test_denied_malformed_or_stale_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = datetime.now(timezone.utc)
            tools, recorder, _ = make_tools(
                tmp, scope={"platform": "hackerone", "status": "active"}, now=now
            )
            self._assert_denied(
                tools, recorder, {"scenario": base_scenario()}, expected_code="scope_denied"
            )

            stale_scope = make_scope(verified_at=now - timedelta(hours=48))
            tools, recorder, _ = make_tools(tmp, scope=stale_scope, now=now)
            self._assert_denied(
                tools, recorder, {"scenario": base_scenario()}, expected_code="scope_denied"
            )

    def test_denied_out_of_scope_host_path_and_excluded_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = make_tools(tmp)
            self._assert_denied(
                tools,
                recorder,
                {"scenario": base_scenario(base_url=OTHER_HOST)},
                expected_code="scope_denied",
            )

            tools, recorder, _ = make_tools(tmp)
            out_of_prefix = base_scenario()
            out_of_prefix["steps"] = [
                {"name": "private", "request": {"method": "GET", "path": "/private/data"}}
            ]
            self._assert_denied(
                tools,
                recorder,
                {"scenario": out_of_prefix},
                expected_code="scope_denied",
            )

            tools, recorder, _ = make_tools(tmp)
            excluded = base_scenario()
            excluded["steps"] = [
                {"name": "admin", "request": {"method": "GET", "path": "/api/admin/users"}}
            ]
            self._assert_denied(
                tools, recorder, {"scenario": excluded}, expected_code="scope_denied"
            )

    def test_denied_mutating_methods_unless_grant_and_scope_authorize(self) -> None:
        post_scenario = base_scenario()
        post_scenario["allowed_methods"] = ["POST"]
        post_scenario["steps"] = [
            {
                "name": "create",
                "request": {"method": "POST", "path": "/api/items", "json": {"a": 1}},
            }
        ]

        with tempfile.TemporaryDirectory() as tmp:
            # Scope default/GET-only cannot authorize POST even if grant lists it.
            tools, recorder, _ = make_tools(
                tmp,
                scope=make_scope(methods=None),
                grant=make_grant_doc(methods=["GET", "HEAD", "POST"]),
            )
            self._assert_denied(
                tools, recorder, {"scenario": post_scenario}, expected_code="scope_denied"
            )

            # Grant default/GET-only cannot authorize POST even if scope lists it.
            tools, recorder, _ = make_tools(
                tmp,
                scope=make_scope(methods=["GET", "HEAD", "POST"]),
                grant=make_grant_doc(methods=None),
            )
            self._assert_denied(
                tools, recorder, {"scenario": post_scenario}, expected_code="scope_denied"
            )

            # PUT/PATCH/DELETE are not covered by GET/HEAD/POST grants/scopes.
            for method in ("PUT", "PATCH", "DELETE"):
                method_scenario = base_scenario()
                method_scenario["allowed_methods"] = [method]
                method_scenario["steps"] = [
                    {
                        "name": "mutate",
                        "request": {"method": method, "path": "/api/items", "body": "x=1"},
                    }
                ]
                tools, recorder, _ = make_tools(
                    tmp,
                    scope=make_scope(methods=["GET", "HEAD", "POST"]),
                    grant=make_grant_doc(methods=["GET", "HEAD", "POST"]),
                )
                self._assert_denied(
                    tools, recorder, {"scenario": method_scenario}, expected_code="scope_denied"
                )

    def test_active_grant_expiry_is_rechecked_per_request(self) -> None:
        now = datetime.now(timezone.utc)
        holder: dict[str, SafeTypedTools] = {}
        first_response = {"done": False}

        def responder(call: dict):
            if not first_response["done"]:
                first_response["done"] = True
                holder["tools"]._now = now + timedelta(seconds=120)
            return 200, {"Content-Type": "application/json"}, b'{"ok":true}'

        scenario = {
            "base_url": APP_URL,
            "steps": [
                {"name": "one", "request": {"method": "GET", "path": "/api/one"}},
                {"name": "two", "request": {"method": "GET", "path": "/api/two"}},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = make_tools(
                tmp,
                scope=make_scope(verified_at=now),
                grant=make_grant_doc(now=now, expires_delta=timedelta(seconds=60)),
                responder=responder,
                now=now,
            )
            holder["tools"] = tools
            payload, progress, err = _run(tools, {"scenario": scenario})
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "invalid_grant")
            self.assertEqual(len(recorder.requests), 1)
            self.assertEqual(len(recorder.clients), 1)


class StatefulScenarioValidationAndBoundsTests(unittest.TestCase):
    def _assert_rejected(self, tools, recorder, args, *, expected_status: int = 400):
        payload, progress, err = _run(tools, args)
        self.assertFalse(payload["ok"], payload)
        self.assertFalse(progress)
        self.assertEqual(err, expected_status)
        self.assertEqual(recorder.clients, [])
        self.assertEqual(recorder.requests, [])
        return payload

    def test_unknown_parameters_and_malformed_or_over_bound_scenarios_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = make_tools(tmp)
            for bad_args in (
                {},
                {"scenario": None},
                {"scenario": "not-an-object"},
                {"scenario": ["not", "an", "object"]},
                {"scenario": base_scenario(), "unknown": 1},
                {"scenario": base_scenario(), "timeout_seconds": 0.01},
                {"scenario": base_scenario(), "timeout_seconds": MAX_STATEFUL_TIMEOUT_SECONDS + 1},
                {"scenario": base_scenario(), "timeout_seconds": True},
                {"scenario": base_scenario(), "timeout_seconds": "5"},
            ):
                payload = self._assert_rejected(tools, recorder, bad_args)
                self.assertEqual(payload["code"], "invalid_arguments")

            malformed_scenarios = [
                base_scenario(unknown_key=True),
                base_scenario(steps=[]),
                base_scenario(max_steps=51),
                base_scenario(timeout_seconds=31),
                base_scenario(max_response_bytes=131073),
                base_scenario(max_body_bytes=65537),
                base_scenario(max_parallel_workers=9),
                base_scenario(allowed_methods=["GET", "TRACE"]),
                base_scenario(
                    steps=[{"name": "bad", "request": {"method": "GET", "path": "relative"}}]
                ),
                base_scenario(
                    steps=[
                        {"name": "bad", "request": {"method": "GET", "path": "/api/a?id=${missing}"}}
                    ]
                ),
            ]
            for scenario in malformed_scenarios:
                payload = self._assert_rejected(tools, recorder, {"scenario": scenario})
                self.assertIn(payload["code"], {"invalid_arguments", "safety_denied"})

            # 51 steps exceeds both default max_steps and the hard bound.
            too_many = base_scenario(
                max_steps=50,
                steps=[
                    {"name": f"s{i}", "request": {"method": "GET", "path": "/api/x"}}
                    for i in range(51)
                ],
            )
            payload = self._assert_rejected(tools, recorder, {"scenario": too_many})
            self.assertEqual(payload["code"], "invalid_arguments")

            redirects = _run(
                tools,
                {"scenario": base_scenario(follow_redirects=True)},
            )[0]
            self.assertFalse(redirects["ok"])
            self.assertIn(redirects["code"], {"safety_denied", "invalid_arguments"})
            self.assertEqual(recorder.requests, [])

    def test_redaction_of_secrets_tokens_and_cookies_in_errors(self) -> None:
        secret_path = f"/api/{SECRET}/"
        with tempfile.TemporaryDirectory() as tmp:
            tools, recorder, _ = make_tools(
                tmp,
                scope=make_scope(excluded_paths=(secret_path,)),
                grant=make_grant_doc(excluded_paths=(secret_path,)),
            )
            scenario = base_scenario(
                variables={"secret_value": SECRET},
                steps=[
                    {
                        "name": "hidden",
                        "request": {"method": "GET", "path": "/api/${secret_value}/x"},
                    }
                ],
            )
            payload, progress, err = _run(tools, {"scenario": scenario})
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 403)
            self.assertEqual(recorder.clients, [])
            self.assertEqual(recorder.requests, [])
            serialized = json.dumps(payload)
            self.assertNotIn(SECRET, serialized)
            self.assertNotIn(SECRET, payload["error"])

    def test_report_and_errors_are_bounded_and_truncation_is_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            now = datetime.now(timezone.utc)
            limiter = RecordingLimiter()
            tools, recorder, _ = make_tools(
                tmp, limiter=limiter, now=now, scope=make_scope(verified_at=now)
            )
            # 20 steps x 50 assertions produces a report over the 32KB bound.
            steps = []
            for i in range(20):
                steps.append(
                    {
                        "name": f"step_{i}",
                        "request": {"method": "GET", "path": f"/api/items?page={i}"},
                        "assert": [{"type": "status", "equals": 200} for _ in range(50)],
                    }
                )
            scenario = base_scenario(steps=steps)
            payload, progress, err = _run(tools, {"scenario": scenario})
            self.assertIsNone(err)
            self.assertTrue(payload["ok"], payload.get("error"))
            self.assertTrue(progress)
            self.assertTrue(payload["truncated"])
            encoded = json.dumps(payload, sort_keys=True)
            self.assertLessEqual(len(encoded), MAX_STATEFUL_REPORT_CHARS)
            self.assertEqual(len(recorder.requests), 20)

            # Very long invalid scenario errors are bounded and secret-redacted.
            huge_bad_scenario = {
                ("x" * 5000) + SECRET: 1,
                "steps": [{"request": {"path": "/api/health"}}],
            }
            error_payload, _progress, err = _run(
                tools, {"scenario": huge_bad_scenario}
            )
            self.assertFalse(error_payload["ok"])
            self.assertEqual(err, 400)
            self.assertLessEqual(len(error_payload["error"]), 2100)
            self.assertNotIn(SECRET, error_payload["error"])


if __name__ == "__main__":
    unittest.main()
