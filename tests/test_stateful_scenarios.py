"""Offline tests for the deterministic stateful scenario engine (no live network)."""

from __future__ import annotations

import json
import sys
import threading
import time
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.core.models import (  # noqa: E402
    ProgramDetail,
    ProgramSummary,
    ScopeAsset,
    utc_now,
)
from bounty_hunter.discovery.stateful_scenarios import (  # noqa: E402
    MAX_PARALLEL_WORKERS,
    MAX_STEPS,
    ScenarioValidationError,
    StatefulScenarioEngine,
    parse_scenario,
)
from bounty_hunter.tools.sdk.base import ActiveGrantConfig, ToolSafetyError  # noqa: E402


def _asset(
    host: str = "app.acme.com",
    *,
    paths: tuple[str, ...] = ("/",),
    excluded_paths: tuple[str, ...] = (),
    bounty_eligible: bool = True,
) -> ScopeAsset:
    return ScopeAsset(
        platform="hackerone",
        program_handle="acme",
        asset_type="http",
        identifier=f"https://{host}",
        origin=f"https://{host}",
        paths=paths,
        excluded_paths=excluded_paths,
        bounty_eligible=bounty_eligible,
        first_seen_at=utc_now(),
        last_seen_at=utc_now(),
    )


def _program(
    *,
    assets: tuple[ScopeAsset, ...] = (_asset(),),
    cash_paying: bool = True,
    policy_evidence: str = "We award cash bounties up to $25,000",
    submission_state: str = "open",
    verified_at: datetime | None = None,
    allow_active_testing: bool = True,
) -> ProgramDetail:
    now = utc_now()
    summary = ProgramSummary(
        platform="hackerone",
        handle="acme",
        name="Acme",
        program_url="https://hackerone.com/acme",
        policy_url="https://hackerone.com/acme",
        submission_state=submission_state,
        offers_bounties=cash_paying,
        resolved_report_count=10,
        max_payout=25000 if cash_paying else 0,
        payout_currency="USD",
        has_live_surface=True,
        has_source=False,
        updated_at=verified_at or now,
    )
    return ProgramDetail(
        summary=summary,
        policy_text="policy",
        policy_evidence=policy_evidence,
        cash_paying=cash_paying,
        cash_bounty_verified=cash_paying,
        allow_active_testing=allow_active_testing,
        assets=assets,
        verified_at=verified_at or now,
        scope_hash="hash-acme",
    )


class _Recorder:
    def __init__(self, handler):
        self.handler = handler
        self.calls: list[dict] = []
        self._lock = threading.Lock()

    def __call__(self, url, *, method="GET", headers=None, body=None, timeout=12):
        call = {
            "url": url,
            "method": method,
            "headers": {str(k): str(v) for k, v in (headers or {}).items()},
            "body": body,
            "timeout": timeout,
        }
        with self._lock:
            self.calls.append(call)
        return self.handler(call)


def _path(url: str) -> str:
    return urllib.parse.urlsplit(url).path


def _grant(
    *,
    now: datetime | None = None,
    methods: list[str] | None = None,
    expires_delta: timedelta = timedelta(hours=2),
) -> dict:
    current = now or datetime.now(timezone.utc)
    return {
        "program_key": "hackerone:acme",
        "program": "acme",
        "owner_approved": True,
        "policy_evidence": "authorized testing allowed",
        "granted_at": (current - timedelta(minutes=1)).isoformat(),
        "expires_at": (current + expires_delta).isoformat(),
        "in_scope": ["app.acme.com"],
        "eligible_http_assets": [
            {
                "origin": "https://app.acme.com",
                "paths": ["/", "/api/"],
                "excluded_paths": ["/api/admin/"],
                "bounty_eligible": True,
                "methods": methods if methods is not None else ["GET", "POST", "PUT", "DELETE"],
            }
        ],
        "rate_limits": {"requests_per_second": 10},
    }


class LoaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.program = _program()
        self.engine = StatefulScenarioEngine(http_fetcher=_Recorder(lambda c: (404, {}, "")), throttle_seconds=0.0)

    def test_parse_strict_and_expression_rejection(self) -> None:
        scenario = {
            "name": "basic",
            "base_url": "https://app.acme.com",
            "steps": [
                {"name": "home", "request": {"method": "GET", "path": "/home"}},
            ],
        }
        plan = parse_scenario(scenario)
        self.assertEqual(plan["name"], "basic")
        with self.assertRaises(ScenarioValidationError):
            parse_scenario({**scenario, "unknown": True})
        with self.assertRaises(ScenarioValidationError):
            parse_scenario({**scenario, "steps": []})
        with self.assertRaises(ScenarioValidationError):
            parse_scenario(
                {
                    "base_url": "https://app.acme.com",
                    "variables": {"a": "1"},
                    "steps": [
                        {
                            "request": {
                                "path": "/api/${a+1}",
                            }
                        }
                    ],
                }
            )
        with self.assertRaises(ScenarioValidationError):
            parse_scenario({"steps": [{"request": {"path": "relative"}}]})

    def test_identity_ocaml_and_variable_bounds(self) -> None:
        with self.assertRaises(ScenarioValidationError):
            parse_scenario(
                {
                    "variables": {"a": "x" * 5000},
                    "steps": [{"request": {"path": "/", "url": "https://app.acme.com/"}}],
                }
            )
        with self.assertRaises(ScenarioValidationError):
            parse_scenario(
                {
                    "identities": {"bad name": {}},
                    "steps": [{"request": {"path": "/"}}],
                }
            )

    def test_bounds_steps_body_and_concurrency(self) -> None:
        too_many = [{"request": {"path": "/"}} for _ in range(MAX_STEPS + 1)]
        with self.assertRaises(ScenarioValidationError):
            parse_scenario({"base_url": "https://app.acme.com", "steps": too_many})
        with self.assertRaises(ScenarioValidationError):
            parse_scenario(
                {
                    "base_url": "https://app.acme.com",
                    "max_steps": 2,
                    "steps": [{"request": {"path": "/"}} for _ in range(3)],
                }
            )
        with self.assertRaises(ScenarioValidationError):
            parse_scenario(
                {
                    "base_url": "https://app.acme.com",
                    "steps": [
                        {
                            "request": {
                                "method": "POST",
                                "path": "/x",
                                "body": "A" * 70000,
                            }
                        }
                    ],
                    "allowed_methods": ["POST"],
                }
            )
        with self.assertRaises(ScenarioValidationError):
            parse_scenario(
                {
                    "base_url": "https://app.acme.com",
                    "max_parallel_workers": 2,
                    "steps": [
                        {
                            "parallel": {
                                "count": 3,
                                "max_workers": 2,
                                "barrier": True,
                                "request": {"path": "/race"},
                            }
                        }
                    ],
                }
            )
        with self.assertRaises(ScenarioValidationError):
            parse_scenario(
                {
                    "base_url": "https://app.acme.com",
                    "max_parallel_workers": MAX_PARALLEL_WORKERS + 1,
                    "steps": [{"request": {"path": "/"}}],
                }
            )

    def test_authorization_and_scope_fail_closed_before_any_request(self) -> None:
        rec = _Recorder(lambda c: (200, {}, "ok"))
        engine = StatefulScenarioEngine(http_fetcher=rec, throttle_seconds=0.0)
        scenario = {
            "base_url": "https://app.acme.com",
            "steps": [{"request": {"method": "GET", "path": "/ok"}}],
        }
        # Missing authorization.
        with self.assertRaises(ToolSafetyError):
            engine.run(scenario)
        self.assertEqual(rec.calls, [])

        bad_programs = [
            _program(allow_active_testing=False),
            _program(cash_paying=False),
            _program(submission_state="closed"),
            _program(policy_evidence=""),
            _program(verified_at=utc_now() - timedelta(hours=30)),
            _program(verified_at=utc_now() + timedelta(hours=1)),
            _program(verified_at=utc_now().replace(tzinfo=None)),
        ]
        for delegate in bad_programs:
            with self.assertRaises(ToolSafetyError):
                engine.run(scenario, program=delegate)
        self.assertEqual(rec.calls, [])

        # Out-of-scope host and path.
        with self.assertRaises(ToolSafetyError):
            engine.run(
                {
                    "base_url": "https://evil.other.com",
                    "steps": [{"request": {"path": "/"}}],
                },
                program=self.program,
            )
        scoped = _program(assets=(_asset(paths=("/api/",)),))
        with self.assertRaises(ToolSafetyError):
            engine.run(scenario, program=scoped)
        for bad_path in (
            "/../secret",
            "/api/%2e%2e/secret",
            "/api//x",
            "/api;param/x",
            "/api\\x",
            "/api/bad path",
        ):
            with self.assertRaises(ToolSafetyError):
                engine.run(
                    {
                        "base_url": "https://app.acme.com",
                        "steps": [{"request": {"path": bad_path}}],
                    },
                    program=self.program,
                )
        with self.assertRaises(ToolSafetyError):
            engine.run(
                {
                    "base_url": "http://app.acme.com",
                    "steps": [{"request": {"path": "/"}}],
                },
                program=self.program,
            )
        with self.assertRaises(ToolSafetyError):
            engine.run(
                {
                    "base_url": "https://app.acme.com",
                    "follow_redirects": True,
                    "steps": [{"request": {"path": "/"}}],
                },
                program=self.program,
            )
        self.assertEqual(rec.calls, [])

    def test_forbidden_methods_and_grant_enforcement(self) -> None:
        rec = _Recorder(lambda c: (200, {}, "ok"))
        engine = StatefulScenarioEngine(http_fetcher=rec, throttle_seconds=0.0)
        # POST not allowed by scenario default GET-only.
        with self.assertRaises(ToolSafetyError):
            engine.run(
                {
                    "base_url": "https://app.acme.com",
                    "steps": [{"request": {"method": "POST", "path": "/x", "body": "a=1"}}],
                },
                program=self.program,
            )
        # Scenario allows POST, but grant asset methods only GET -> denied.
        grant = _grant(methods=["GET"], now=datetime.now(timezone.utc))
        with self.assertRaises(ToolSafetyError):
            engine.run(
                {
                    "base_url": "https://app.acme.com",
                    "allowed_methods": ["POST"],
                    "steps": [{"request": {"method": "POST", "path": "/x", "body": "a=1"}}],
                },
                program=self.program,
                grant=grant,
            )
        # Excluded path in grant.
        with self.assertRaises(ToolSafetyError):
            engine.run(
                {
                    "base_url": "https://app.acme.com",
                    "steps": [{"request": {"path": "/api/admin/users"}}],
                },
                program=self.program,
                grant=_grant(),
            )
        # Expired grant.
        expired = _grant(now=datetime.now(timezone.utc) - timedelta(hours=3), expires_delta=timedelta(hours=2))
        with self.assertRaises(ToolSafetyError):
            engine.run(
                {"base_url": "https://app.acme.com", "steps": [{"request": {"path": "/"}}]},
                program=self.program,
                grant=expired,
            )
        self.assertEqual(rec.calls, [])

        # Explicitly permitted mutating method succeeds and merges safe harbor headers.
        rec2 = _Recorder(lambda c: (200, {}, "ok"))
        engine2 = StatefulScenarioEngine(
            http_fetcher=rec2,
            safe_harbor_headers={"X-Bounty": "safe", "Accept": "application/json"},
            throttle_seconds=0.0,
        )
        report = engine2.run(
            {
                "base_url": "https://app.acme.com",
                "allowed_methods": ["POST"],
                "steps": [{"request": {"method": "POST", "path": "/x", "json": {"a": 1}}}],
            },
            program=self.program,
            grant=_grant(),
        )
        self.assertTrue(report["ok"])
        self.assertEqual(rec2.calls[0]["method"], "POST")
        lower = {k.lower(): v for k, v in rec2.calls[0]["headers"].items()}
        self.assertEqual(lower["x-bounty"], "safe")
        self.assertEqual(lower["accept"], "application/json")

    def test_constructor_transport_is_fail_closed(self) -> None:
        with self.assertRaises(ToolSafetyError):
            StatefulScenarioEngine()
        with self.assertRaises(ToolSafetyError):
            StatefulScenarioEngine(proxy_url="http://127.0.0.1:18080")
        with self.assertRaises(ToolSafetyError):
            StatefulScenarioEngine(proxy_url="http://10.0.0.1:8080", safe_harbor_headers={"X-B": "1"})
        with self.assertRaises(ToolSafetyError):
            StatefulScenarioEngine(proxy_url="http://127.0.0.1", safe_harbor_headers={"X-B": "1"})
        with self.assertRaises(ToolSafetyError):
            StatefulScenarioEngine(proxy_url="ftp://127.0.0.1:8080", safe_harbor_headers={"X-B": "1"})
        ok = StatefulScenarioEngine(http_fetcher=lambda *a, **k: (0, {}, ""), throttle_seconds=0.0)
        self.assertIsInstance(ok, StatefulScenarioEngine)

    def test_active_grant_config_enforced(self) -> None:
        rec = _Recorder(lambda c: (200, {}, "ok"))
        engine = StatefulScenarioEngine(http_fetcher=rec, throttle_seconds=0.0)
        auth = ActiveGrantConfig(
            proxy_url="http://127.0.0.1:18080",
            max_rps=1.0,
            safe_harbor_headers={"X-Bounty": "1"},
            granted_origins=("https://app.acme.com",),
            granted_prefixes=("https://app.acme.com/api/",),
        )
        with self.assertRaises(ToolSafetyError):
            engine.run(
                {"base_url": "https://app.acme.com", "steps": [{"request": {"path": "/other"}}]},
                authorization=auth,
            )
        report = engine.run(
            {
                "base_url": "https://app.acme.com",
                "steps": [{"request": {"path": "/api/item"}, "assert": [{"type": "status", "equals": 200}]}],
            },
            authorization=auth,
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["authorization"]["active_grant_checked"], True)


class FlowAndOracleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.program = _program()
        self.engine = StatefulScenarioEngine(http_fetcher=_Recorder(lambda c: (404, {}, "")), throttle_seconds=0.0)

    def test_multistep_login_csrf_oauth_state_flow_and_redaction(self) -> None:
        csrf = "CSRF_SECRET_VALUE_123"
        session = "SESSION_SECRET_COOKIE_456"
        oauth_state = "OAUTH_STATE_SECRET_789"
        auth_code = "AUTH_CODE_SECRET_000"
        access = "ACCESS_TOKEN_SECRET_111"

        def handler(call):
            path = _path(call["url"])
            if call["method"] == "GET" and path == "/login":
                return (
                    200,
                    {"Set-Cookie": f"sid={session}; Path=/; HttpOnly; Secure"},
                    f'<html><meta name="csrf-token" content="{csrf}"></html>',
                )
            if call["method"] == "POST" and path == "/login":
                body = call["body"] or ""
                self.assertIn(f"csrf={csrf}", body)
                self.assertIn(f"sid={session}", call["headers"].get("Cookie", ""))
                return (302, {"Location": f"/oauth/authorize?state={oauth_state}"}, "")
            if call["method"] == "GET" and path == "/oauth/authorize":
                self.assertIn("state=", call["url"])
                return (
                    200,
                    {"Content-Type": "text/html"},
                    f'<a href="/callback?code={auth_code}&state={oauth_state}">continue</a>',
                )
            if call["method"] == "POST" and path == "/oauth/token":
                payload = json.loads(call["body"] or "{}")
                self.assertEqual(payload["code"], auth_code)
                self.assertEqual(payload["state"], oauth_state)
                return (200, {"Content-Type": "application/json"}, json.dumps({"access_token": access}))
            if path == "/api/me":
                self.assertEqual(call["headers"].get("Authorization"), f"Bearer {access}")
                return (200, {"Content-Type": "application/json"}, json.dumps({"user": "alice", "role": "user"}))
            return 404, {}, ""

        rec = _Recorder(handler)
        engine = StatefulScenarioEngine(http_fetcher=rec, throttle_seconds=0.0)
        scenario = {
            "name": "oauth-chain",
            "base_url": "https://app.acme.com",
            "variables": {"client_id": "bounty-client"},
            "identities": {"anon": {}},
            "allowed_methods": ["GET", "POST"],
            "steps": [
                {
                    "name": "login_page",
                    "identity": "anon",
                    "request": {"method": "GET", "path": "/login"},
                    "extract": [
                        {"name": "csrf", "source": "html", "preset": "csrf_meta", "secret": True},
                        {"name": "session", "source": "cookie", "cookie": "sid", "secret": True},
                    ],
                    "assert": [
                        {"type": "status", "equals": 200},
                        {"type": "auth_state", "expect": "authenticated"},
                    ],
                },
                {
                    "name": "submit_login",
                    "identity": "anon",
                    "request": {
                        "method": "POST",
                        "path": "/login",
                        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                        "body": "user=alice&csrf=${csrf}",
                    },
                    "assert": [
                        {"type": "status", "equals": 302},
                        {"type": "header", "header": "Location", "contains": "/oauth/authorize"},
                    ],
                },
                {
                    "name": "authorize",
                    "identity": "anon",
                    "request": {
                        "method": "GET",
                        "path": "/oauth/authorize?client_id=${client_id}&state=${session}",
                        "headers": {"X-CSRF": "${csrf}"},
                    },
                    "extract": [
                        {"name": "oauth_state", "source": "regex", "pattern": r"""state=([^&"'\s<]+)""", "secret": True},
                        {"name": "auth_code", "source": "regex", "pattern": r"""code=([^&"'\s<]+)""", "secret": True},
                    ],
                },
                {
                    "name": "token",
                    "identity": "anon",
                    "request": {
                        "method": "POST",
                        "path": "/oauth/token",
                        "json": {
                            "grant_type": "authorization_code",
                            "code": "${auth_code}",
                            "state": "${oauth_state}",
                        },
                    },
                    "extract": [
                        {"name": "access_token", "source": "json", "path": "access_token", "secret": True},
                    ],
                    "assert": [{"type": "status", "equals": 200}],
                },
                {
                    "name": "me",
                    "identity": "anon",
                    "request": {
                        "method": "GET",
                        "path": "/api/me",
                        "headers": {"Authorization": "Bearer ${access_token}"},
                    },
                    "assert": [
                        {"type": "status", "equals": 200},
                        {"type": "json", "path": "user", "equals": "alice"},
                        {"type": "text", "contains": "alice"},
                    ],
                },
            ],
        }
        report = engine.run(scenario, program=self.program)
        self.assertTrue(report["ok"], json.dumps(report, indent=2))
        self.assertEqual(len(report["steps"]), 5)
        self.assertEqual(report["assertions"]["failed"], 0)
        extracted_names = [
            item["name"] for step in report["steps"] for item in step["extracted"]
        ]
        self.assertIn("csrf", extracted_names)
        self.assertIn("oauth_state", extracted_names)
        serialized = json.dumps(report)
        for secret in (csrf, session, oauth_state, auth_code, access):
            self.assertNotIn(secret, serialized)
        # Variable values are never reported, only names.
        self.assertTrue(all(set(v) == {"name", "secret"} for v in report["variables"]))
        # Headers from earlier step were substituted.
        authorize_call = [c for c in rec.calls if _path(c["url"]) == "/oauth/authorize"][0]
        self.assertEqual(authorize_call["headers"].get("X-CSRF"), csrf)

    def test_multitenant_boundary_and_state_transition(self) -> None:
        marker = "TENANT_A_PRIVATE_RECORD_42"

        def handler(call):
            path = _path(call["url"])
            auth = call["headers"].get("Authorization", "")
            if path == "/api/records/42":
                if auth == "Bearer token-a":
                    return 200, {"Content-Type": "application/json"}, json.dumps({"record": marker, "state": "open"})
                if auth == "Bearer token-b":
                    return 403, {}, "forbidden"
                return 401, {}, "unauthorized"
            if path == "/api/records/42/pay":
                return 200, {"Content-Type": "application/json"}, json.dumps({"state": "paid"})
            return 404, {}, ""

        rec = _Recorder(handler)
        engine = StatefulScenarioEngine(http_fetcher=rec, throttle_seconds=0.0)
        scenario = {
            "base_url": "https://app.acme.com",
            "identities": {
                "tenant_a": {"headers": {"Authorization": "Bearer token-a"}},
                "tenant_b": {"headers": {"Authorization": "Bearer token-b"}},
            },
            "allowed_methods": ["GET", "POST"],
            "steps": [
                {
                    "name": "a_own_record",
                    "identity": "tenant_a",
                    "request": {"path": "/api/records/42"},
                    "extract": [
                        {"name": "record_state", "source": "json", "path": "state", "secret": False},
                    ],
                    "assert": [
                        {
                            "type": "tenant_boundary",
                            "owner_identity": "tenant_a",
                            "actor_identity": "tenant_a",
                            "expect": "allow",
                            "marker": marker,
                        },
                        {"type": "json", "path": "record", "equals": marker},
                    ],
                },
                {
                    "name": "b_cross_record",
                    "identity": "tenant_b",
                    "request": {"path": "/api/records/42"},
                    "assert": [
                        {
                            "type": "tenant_boundary",
                            "owner_identity": "tenant_a",
                            "actor_identity": "tenant_b",
                            "expect": "deny",
                            "marker": marker,
                        },
                        {"type": "auth_state", "expect": "deny"},
                    ],
                },
                {
                    "name": "a_pay",
                    "identity": "tenant_a",
                    "request": {"method": "POST", "path": "/api/records/42/pay", "json": {}},
                    "extract": [
                        {"name": "record_state", "source": "json", "path": "state", "secret": False},
                    ],
                    "assert": [
                        {
                            "type": "state_transition",
                            "variable": "record_state",
                            "from": "open",
                            "to": "paid",
                        },
                    ],
                },
            ],
        }
        report = engine.run(scenario, program=self.program)
        self.assertTrue(report["ok"], json.dumps(report, indent=2))
        self.assertNotIn(marker, json.dumps(report))
        self.assertEqual(report["assertions"]["total"], 5)
        self.assertEqual(report["assertions"]["passed"], 5)

        # Broken tenant boundary: B receives A's record -> oracle fails, no false pass.
        def leaky_handler(call):
            if _path(call["url"]) == "/api/records/42":
                return 200, {}, json.dumps({"record": marker})
            return 404, {}, ""

        leaky = StatefulScenarioEngine(http_fetcher=_Recorder(leaky_handler), throttle_seconds=0.0)
        bad = leaky.run(
            {
                "base_url": "https://app.acme.com",
                "identities": {"tenant_b": {}},
                "steps": [
                    {
                        "name": "b_cross_record",
                        "identity": "tenant_b",
                        "request": {"path": "/api/records/42"},
                        "assert": [
                            {
                                "type": "tenant_boundary",
                                "owner_identity": "tenant_a",
                                "actor_identity": "tenant_b",
                                "expect": "deny",
                                "marker": marker,
                            }
                        ],
                    }
                ],
            },
            program=self.program,
        )
        self.assertFalse(bad["ok"])
        self.assertFalse(bad["steps"][0]["assertions"][0]["passed"])
        self.assertNotIn(marker, json.dumps(bad))


class RaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.program = _program()
        self.engine = StatefulScenarioEngine(http_fetcher=_Recorder(lambda c: (404, {}, "")), throttle_seconds=0.0)

    def test_parallel_barrier_race_single_success(self) -> None:
        count = 4
        entered = threading.Barrier(count)
        max_in_flight = {"value": 0, "current": 0}
        lock = threading.Lock()
        winner = {"id": None}

        def handler(call):
            with lock:
                max_in_flight["current"] += 1
                max_in_flight["value"] = max(max_in_flight["value"], max_in_flight["current"])
            try:
                entered.wait(timeout=3)
            except threading.BrokenBarrierError:
                return 0, {}, ""
            try:
                with lock:
                    if winner["id"] is None:
                        winner["id"] = call["body"]
                        return 200, {"Content-Type": "application/json"}, json.dumps({"winner": 1})
                    return 409, {"Content-Type": "application/json"}, json.dumps({"winner": 0})
            finally:
                with lock:
                    max_in_flight["current"] -= 1

        rec = _Recorder(handler)
        engine = StatefulScenarioEngine(http_fetcher=rec, throttle_seconds=0.0)
        scenario = {
            "base_url": "https://app.acme.com",
            "allowed_methods": ["POST"],
            "max_parallel_workers": 4,
            "steps": [
                {
                    "name": "claim_coupon",
                    "parallel": {
                        "count": count,
                        "barrier": True,
                        "max_workers": 4,
                        "requests": [
                            {"method": "POST", "path": "/api/claim", "json": {"attempt": i}}
                            for i in range(count)
                        ],
                        "assert": [{"type": "status", "in": [200, 409]}],
                        "race_assertions": [{"type": "single_success"}],
                    },
                }
            ],
        }
        report = engine.run(scenario, program=self.program)
        self.assertTrue(report["ok"], json.dumps(report, indent=2))
        self.assertEqual(len(rec.calls), count)
        self.assertEqual(max_in_flight["value"], count)
        step = report["steps"][0]
        self.assertEqual(step["kind"], "parallel")
        self.assertEqual(step["race"]["success_count"], 1)
        self.assertEqual(step["race"]["conflict_count"], count - 1)
        self.assertEqual(step["race"]["duplicate_success_bodies"], 0)
        self.assertEqual([r["copy"] for r in step["results"]], list(range(count)))
        self.assertEqual(report["race_observations"][0]["duplicate_success_bodies"], 0)

    def test_race_duplicate_state_anomaly_detected(self) -> None:
        def handler(call):
            return 200, {"Content-Type": "application/json"}, json.dumps({"balance": 100, "ok": True})

        engine = StatefulScenarioEngine(http_fetcher=_Recorder(handler), throttle_seconds=0.0)
        report = engine.run(
            {
                "base_url": "https://app.acme.com",
                "allowed_methods": ["POST"],
                "max_parallel_workers": 3,
                "steps": [
                    {
                        "name": "double_redeem",
                        "parallel": {
                            "count": 3,
                            "barrier": True,
                            "max_workers": 3,
                            "request": {"method": "POST", "path": "/api/redeem", "json": {"code": "X"}},
                            "race_assertions": [
                                {"type": "single_success"},
                                {"type": "duplicate_success", "max": 0},
                                {"type": "metric", "metric": "success_count", "op": "lte", "value": 1},
                            ],
                        },
                    }
                ],
            },
            program=self.program,
        )
        self.assertFalse(report["ok"])
        race = report["steps"][0]["race"]
        self.assertEqual(race["success_count"], 3)
        self.assertEqual(race["duplicate_success_bodies"], 2)
        self.assertTrue(all(not a["passed"] for a in report["steps"][0]["race_assertions"]))

    def test_bounds_on_response_bytes_and_missing_variable(self) -> None:
        big = "X" * 5000
        rec = _Recorder(lambda c: (200, {}, big))
        engine = StatefulScenarioEngine(http_fetcher=rec, throttle_seconds=0.0)
        report = engine.run(
            {
                "base_url": "https://app.acme.com",
                "max_response_bytes": 100,
                "steps": [
                    {"name": "bounded", "request": {"path": "/api/big"}, "assert": [{"type": "status", "equals": 200}]}
                ],
            },
            program=self.program,
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["steps"][0]["evidence"]["response_bytes"], 100)
        self.assertLessEqual(len(report["steps"][0]["evidence"]["body_snippet"]), 160)

        with self.assertRaises(ScenarioValidationError):
            engine.run(
                {
                    "base_url": "https://app.acme.com",
                    "steps": [{"request": {"path": "/api/${missing}"}}],
                },
                program=self.program,
            )
        # Unsafe substitution values in URL/header are rejected before fetch.
        rec2 = _Recorder(lambda c: (200, {}, "ok"))
        engine2 = StatefulScenarioEngine(http_fetcher=rec2, throttle_seconds=0.0)
        for value, path, header in (
            ("../secret", "/api/${v}", None),
            ("a&b=c", "/api/${v}", None),
            ("ok\r\nX-Injected: 1", "/api/ok", "X-Test: ${v}"),
        ):
            with self.assertRaises(ToolSafetyError):
                engine2.run(
                    {
                        "base_url": "https://app.acme.com",
                        "variables": {"v": value},
                        "steps": [
                            {
                                "request": {
                                    "path": path,
                                    "headers": ({header.split(":")[0]: header.split(":", 1)[1].strip()} if header else {}),
                                }
                            }
                        ],
                    },
                    program=self.program,
                )
        self.assertEqual(rec2.calls, [])

    def test_serialization_is_deterministic(self) -> None:
        def handler(call):
            return 200, {}, "ok"

        engine = StatefulScenarioEngine(http_fetcher=_Recorder(handler), throttle_seconds=0.0)
        scenario = {
            "name": "det",
            "base_url": "https://app.acme.com",
            "steps": [{"name": "one", "request": {"path": "/api/x"}}],
        }
        first = json.dumps(engine.run(scenario, program=self.program), sort_keys=True)
        second = json.dumps(engine.run(scenario, program=self.program), sort_keys=True)
        self.assertEqual(first, second)


if __name__ == "__main__":
    unittest.main()
