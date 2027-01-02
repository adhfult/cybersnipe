"""Offline tests for the typed fail-closed ``browser_job`` SafeTypedTools integration."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from bounty_hunter.browser.actions import BrowserBlocker, BrowserJob, BrowserJobResult
from bounty_hunter.browser.engine import LightHttpEngine
from bounty_hunter.llm.types import ToolDef
from bounty_hunter.tools.safe_agent import (
    BROWSER_JOB_ACTIONS,
    BROWSER_JOB_MODES,
    MAX_BROWSER_AUDIT_EVENTS,
    MAX_BROWSER_ENDPOINTS,
    MAX_BROWSER_STRUCT_CHARS,
    MAX_BROWSER_TEXT_CHARS,
    MAX_BROWSER_TIMEOUT_SECONDS,
    MAX_BROWSER_TITLE_CHARS,
    SAFE_TYPED_TOOL_DEFINITIONS,
    SafeTypedTools,
)
from bounty_hunter.tools.sdk import ActiveGrantConfig, ToolSafetyError

APP_URL = "https://app.example.test"
SECRET = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
RAW_COOKIE = "RAWCOOKIEVALUE123456"
_DEFAULT = object()


def make_scope(*, verified_at: datetime | None = None) -> dict:
    now = verified_at or datetime.now(timezone.utc)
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
        "eligible_http_assets": [
            {
                "origin": APP_URL,
                "paths": ["/api/"],
                "excluded_paths": ["/api/admin/"],
                "bounty_eligible": True,
            }
        ],
    }


def make_grant(**overrides) -> ActiveGrantConfig:
    values = {
        "proxy_url": "http://127.0.0.1:18080",
        "max_rps": 10.0,
        "safe_harbor_headers": {"X-Bug-Bounty": "HackerOne-test"},
        "granted_origins": (APP_URL,),
        "granted_prefixes": (APP_URL + "/api/",),
    }
    values.update(overrides)
    return ActiveGrantConfig(**values)


class FakeBrowserRunner:
    def __init__(self, *, result=None, result_factory=None, exc=None, delay=0.0):
        self.calls: list[dict] = []
        self.result = result
        self.result_factory = result_factory
        self.exc = exc
        self.delay = delay

    async def __call__(self, job: BrowserJob, **kwargs):
        self.calls.append(
            {
                "job": job,
                "proxy_url": job.proxy_url,
                "engine": kwargs.get("engine"),
            }
        )
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.exc is not None:
            raise self.exc
        if self.result_factory is not None:
            return self.result_factory(job)
        if self.result is not None:
            return self.result
        return BrowserJobResult(
            ok=True,
            action=job.action,
            url=job.url,
            final_url=job.url,
            status=200,
            raw_text="Example page",
            title="Example",
            html_excerpt="<html>Example page</html>",
            endpoints=("/api/v2/items", "/static/app.js"),
            dom_summary={"title": "Example", "forms": []},
            sink_findings={"has_eval_sink": False},
            audit_events=({"allowed": True, "url": job.url, "method": "GET", "resource_type": "Document"},),
            engine_used="fake",
        )


class StaticLightHttpEngine(LightHttpEngine):
    def __init__(self, body: str):
        super().__init__()
        self.body = body
        self.fetched: list[str] = []

    async def fetch_html(self, url: str, *, headers=None, timeout: float = 15.0) -> tuple[int, str]:
        self.fetched.append(url)
        return 200, self.body


def make_tools(
    tmp: str,
    *,
    scope=_DEFAULT,
    grant=_DEFAULT,
    runner=None,
    engine=None,
    now: datetime | None = None,
):
    clock_state = {"t": 1000.0}
    sleeps: list[float] = []

    def fake_clock() -> float:
        return clock_state["t"]

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock_state["t"] += seconds

    return SafeTypedTools(
        case_dir=tmp,
        scope=make_scope() if scope is _DEFAULT else scope,
        active_grant=make_grant() if grant is _DEFAULT else grant,
        browser_job_runner=runner,
        browser_engine=engine,
        clock=fake_clock,
        sleep=fake_sleep,
        now=now,
    )


def _run(tools: SafeTypedTools, args: dict):
    out, progress, err = asyncio.run(tools.execute("browser_job", args))
    return json.loads(out), progress, err


class BrowserJobDefinitionTests(unittest.TestCase):
    def test_browser_job_definition_is_bounded_and_excludes_submit_paths(self) -> None:
        defs = {d.name: d for d in SAFE_TYPED_TOOL_DEFINITIONS}
        self.assertIn("browser_job", defs)
        definition = defs["browser_job"]
        self.assertIsInstance(definition, ToolDef)
        payload = definition.to_dict()
        self.assertEqual(payload["name"], "browser_job")
        self.assertTrue(payload["description"])
        self.assertIs(payload["parameters"]["additionalProperties"], False)
        properties = payload["parameters"]["properties"]
        self.assertEqual(set(properties), {"url", "action", "mode", "timeout_seconds"})
        self.assertNotIn("sink_expression", properties)
        self.assertNotIn("form_fields", properties)
        self.assertNotIn("stage_submission_draft", properties["action"]["enum"])
        self.assertNotIn("submit", properties["mode"]["enum"])
        self.assertEqual(set(properties["action"]["enum"]), set(BROWSER_JOB_ACTIONS))
        self.assertEqual(set(properties["mode"]["enum"]), set(BROWSER_JOB_MODES))
        self.assertEqual(properties["timeout_seconds"]["maximum"], MAX_BROWSER_TIMEOUT_SECONDS)
        json.dumps(payload)


class BrowserJobAllowedTests(unittest.TestCase):
    def test_allowed_scoped_inspect_uses_fake_runner_and_proxy_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = FakeBrowserRunner()
            tools = make_tools(tmp, runner=runner)
            payload, progress, err = _run(
                tools,
                {
                    "url": APP_URL + "/api/health",
                    "action": "inspect_dom",
                    "mode": "inspect_and_draft",
                },
            )
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["action"], "inspect_dom")
            self.assertEqual(payload["mode"], "inspect_and_draft")
            self.assertEqual(payload["status"], 200)
            self.assertEqual(payload["endpoints"], ["/api/v2/items", "/static/app.js"])
            self.assertEqual(len(runner.calls), 1)
            call = runner.calls[0]
            job: BrowserJob = call["job"]
            self.assertEqual(job.action, "inspect_dom")
            self.assertEqual(job.mode, "inspect_and_draft")
            self.assertEqual(job.url, APP_URL + "/api/health")
            self.assertEqual(job.proxy_url, "http://127.0.0.1:18080")
            self.assertFalse(job.allow_loopback_http)
            self.assertEqual(job.sink_expression, "")
            self.assertEqual(dict(job.form_fields), {})
            self.assertEqual(job.timeout_seconds, 20.0)
            self.assertEqual(job.scope["required_headers"], {"X-Bug-Bounty": "HackerOne-test"})

    def test_scout_and_active_test_modes_pass_bounded_job_settings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = FakeBrowserRunner()
            tools = make_tools(tmp, runner=runner)

            payload, _progress, err = _run(
                tools,
                {
                    "url": APP_URL + "/api/health",
                    "action": "collect_endpoints",
                    "mode": "scout",
                    "timeout_seconds": 999,
                },
            )
            self.assertTrue(payload["ok"])
            self.assertIsNone(err)
            job = runner.calls[0]["job"]
            self.assertEqual(job.mode, "scout")
            self.assertEqual(job.directory_hosts, ("app.example.test",))
            self.assertEqual(job.directory_paths, ("/api/health",))
            self.assertEqual(job.timeout_seconds, MAX_BROWSER_TIMEOUT_SECONDS)

            payload, _progress, err = _run(
                tools,
                {
                    "url": APP_URL + "/api/health",
                    "action": "verify_client_sink",
                    "mode": "active_test",
                    "timeout_seconds": 0.5,
                },
            )
            self.assertTrue(payload["ok"])
            self.assertIsNone(err)
            job = runner.calls[1]["job"]
            self.assertEqual(job.mode, "active_test")
            self.assertEqual(job.action, "verify_client_sink")
            self.assertEqual(job.timeout_seconds, 0.5)
            self.assertEqual(job.sink_expression, "")

    def test_real_browser_plane_runs_against_fake_engine_without_network(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = StaticLightHttpEngine(
                "<html><head><title>App</title></head><body>"
                "<a href='/api/v2/items'>Items</a>"
                "<script src='/static/app.js'></script>"
                "</body></html>"
            )
            tools = make_tools(tmp, engine=engine)
            payload, progress, err = _run(
                tools,
                {"url": APP_URL + "/api/health", "action": "collect_endpoints"},
            )
            self.assertTrue(payload["ok"], payload)
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(engine.fetched, [APP_URL + "/api/health"])
            self.assertIn("/api/v2/items", payload["endpoints"])
            self.assertIn("/static/app.js", payload["endpoints"])
            self.assertEqual(payload["engine_used"], "lighthttp")


class BrowserJobDenialTests(unittest.TestCase):
    def test_denied_without_grant_missing_scope_or_expired_grant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = FakeBrowserRunner()
            tools = make_tools(tmp, grant=None, runner=runner)
            payload, progress, err = _run(tools, {"url": APP_URL + "/api/health"})
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "no_active_grant")
            self.assertEqual(runner.calls, [])

            tools = make_tools(tmp, scope=None, runner=runner)
            payload, _progress, err = _run(tools, {"url": APP_URL + "/api/health"})
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "missing_scope")
            self.assertEqual(runner.calls, [])

            now = datetime.now(timezone.utc)
            scope = make_scope(verified_at=now)
            expired_doc = {
                "owner_approved": True,
                "granted_at": (now - timedelta(minutes=5)).isoformat(),
                "expires_at": (now - timedelta(minutes=1)).isoformat(),
                "eligible_http_assets": [
                    {
                        "origin": APP_URL,
                        "paths": ["/api/"],
                        "excluded_paths": ["/api/admin/"],
                        "bounty_eligible": True,
                    }
                ],
                "rate_limits": {"requests_per_second": 10},
            }
            tools = make_tools(tmp, scope=scope, grant=expired_doc, runner=runner, now=now)
            payload, _progress, err = _run(tools, {"url": APP_URL + "/api/health"})
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "invalid_grant")
            self.assertEqual(runner.calls, [])

    def test_denied_out_of_scope_excluded_and_non_https_urls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = FakeBrowserRunner()
            tools = make_tools(tmp, runner=runner)
            denied_urls = [
                "https://other.example.test/api/health",
                APP_URL + "/api/admin/users",
                APP_URL + "/private",
                APP_URL.replace("https://", "http://") + "/api/health",
                APP_URL + "/api/health#fragment",
                "https://" "user" ":" "pass" "@app.example.test/api/health",
                "https://app.example.test:8443/api/health",
            ]
            for url in denied_urls:
                payload, progress, err = _run(tools, {"url": url})
                self.assertFalse(payload["ok"], url)
                self.assertFalse(progress, url)
                self.assertEqual(err, 403, url)
                self.assertTrue(payload["error"], url)
            self.assertEqual(runner.calls, [])

    def test_denied_submit_mode_stage_action_and_untrusted_script_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = FakeBrowserRunner()
            tools = make_tools(tmp, runner=runner)
            denied = [
                (
                    {
                        "url": APP_URL + "/api/health",
                        "action": "extract_policy",
                        "mode": "submit",
                    },
                    403,
                    "mode_denied",
                ),
                (
                    {
                        "url": APP_URL + "/api/submit",
                        "action": "stage_submission_draft",
                        "mode": "inspect_and_draft",
                    },
                    403,
                    "action_denied",
                ),
                (
                    {
                        "url": APP_URL + "/api/health",
                        "action": "inspect_dom",
                        "sink_expression": "fetch('https://evil.example')",
                    },
                    400,
                    "invalid_arguments",
                ),
                (
                    {
                        "url": APP_URL + "/api/health",
                        "action": "inspect_dom",
                        "form_fields": {"user": "admin"},
                    },
                    400,
                    "invalid_arguments",
                ),
                (
                    {
                        "url": APP_URL + "/api/health",
                        "action": "unknown",
                    },
                    400,
                    "invalid_arguments",
                ),
                (
                    {
                        "url": APP_URL + "/api/health",
                        "mode": "submit",
                    },
                    403,
                    "mode_denied",
                ),
            ]
            for args, expected_status, expected_code in denied:
                payload, progress, err = _run(tools, args)
                self.assertFalse(payload["ok"], args)
                self.assertFalse(progress, args)
                self.assertEqual(err, expected_status, args)
                self.assertEqual(payload["code"], expected_code, args)
            self.assertEqual(runner.calls, [])

    def test_denied_scout_mode_with_unexpressible_excluded_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = FakeBrowserRunner()
            tools = make_tools(tmp, runner=runner)
            payload, progress, err = _run(
                tools,
                {"url": APP_URL + "/api/", "action": "extract_policy", "mode": "scout"},
            )
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "scope_denied")
            self.assertEqual(runner.calls, [])


class BrowserJobOutputSafetyTests(unittest.TestCase):
    def test_secret_and_cookie_redaction_across_evidence_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = BrowserJobResult(
                ok=True,
                action="inspect_dom",
                url=APP_URL + "/api/health",
                final_url=APP_URL + "/api/health?token=" + SECRET,
                status=200,
                raw_text=f"leaked token={SECRET}\nCookie: session={RAW_COOKIE}",
                title=f"Title {SECRET}",
                html_excerpt=f"<html>Cookie: session={RAW_COOKIE}</html>",
                endpoints=(f"{APP_URL}/api/x?token={SECRET}", f"/path?token={RAW_COOKIE}"),
                dom_summary={
                    "secret": SECRET,
                    "header": f"Cookie: session={RAW_COOKIE}",
                },
                sink_findings={"evidence": f"bearer {SECRET}"},
                audit_events=(
                    {
                        "allowed": True,
                        "url": f"{APP_URL}/api/x?token={SECRET}",
                        "reason": f"Cookie: session={RAW_COOKIE}",
                    },
                ),
                error=f"ignored {SECRET}",
                engine_used="fake",
            )
            tools = make_tools(tmp, runner=FakeBrowserRunner(result=result))
            payload, progress, err = _run(
                tools,
                {"url": APP_URL + "/api/health", "action": "inspect_dom"},
            )
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            encoded = json.dumps(payload)
            self.assertNotIn(SECRET, encoded)
            self.assertNotIn(RAW_COOKIE, encoded)
            self.assertIn("[REDACTED", encoded)

    def test_bounded_output_and_bounded_error_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            big_result = BrowserJobResult(
                ok=True,
                action="inspect_dom",
                url=APP_URL + "/api/health",
                final_url=APP_URL + "/api/health",
                status=200,
                raw_text="A" * (MAX_BROWSER_TEXT_CHARS + 5000),
                title="T" * (MAX_BROWSER_TITLE_CHARS + 100),
                html_excerpt="H" * 10000,
                endpoints=tuple(f"/api/e{idx}" for idx in range(MAX_BROWSER_ENDPOINTS + 50)),
                dom_summary={f"k{idx}": "V" * 1000 for idx in range(50)},
                sink_findings={f"s{idx}": "W" * 1000 for idx in range(50)},
                audit_events=tuple(
                    {"allowed": True, "url": APP_URL + f"/api/e{idx}", "reason": "ok"}
                    for idx in range(MAX_BROWSER_AUDIT_EVENTS + 25)
                ),
                engine_used="fake",
            )
            tools = make_tools(tmp, runner=FakeBrowserRunner(result=big_result))
            payload, _progress, err = _run(
                tools,
                {"url": APP_URL + "/api/health", "action": "inspect_dom"},
            )
            self.assertTrue(payload["ok"])
            self.assertIsNone(err)
            self.assertLessEqual(len(payload["raw_text"]), MAX_BROWSER_TEXT_CHARS)
            self.assertLessEqual(len(payload["title"]), MAX_BROWSER_TITLE_CHARS)
            self.assertLessEqual(len(payload["html_excerpt"]), 2000)
            self.assertEqual(len(payload["endpoints"]), MAX_BROWSER_ENDPOINTS)
            self.assertTrue(payload["endpoints_truncated"])
            self.assertEqual(len(payload["audit_events"]), MAX_BROWSER_AUDIT_EVENTS)
            self.assertTrue(payload["audit_events_truncated"])
            self.assertTrue(payload["truncated"])
            self.assertLessEqual(
                len(json.dumps(payload["dom_summary"], sort_keys=True)),
                MAX_BROWSER_STRUCT_CHARS + 100,
            )
            json.dumps(payload)

            failure_result = BrowserJobResult(
                ok=False,
                action="inspect_dom",
                url=APP_URL + "/api/health",
                final_url=APP_URL + "/api/health",
                status=500,
                raw_text="R" * (MAX_BROWSER_TEXT_CHARS + 1000),
                blocker=BrowserBlocker(
                    kind="engine_error",
                    reason="E" * 5000 + SECRET,
                    url=APP_URL + "/api/health",
                    details={"secret": SECRET},
                ),
                error="X" * 5000 + SECRET,
                audit_events=tuple(
                    {"allowed": False, "url": APP_URL + f"/api/e{idx}", "reason": SECRET}
                    for idx in range(MAX_BROWSER_AUDIT_EVENTS + 5)
                ),
                engine_used="fake",
            )
            tools = make_tools(tmp, runner=FakeBrowserRunner(result=failure_result))
            payload, progress, err = _run(
                tools,
                {"url": APP_URL + "/api/health", "action": "inspect_dom"},
            )
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertEqual(err, 502)
            self.assertEqual(payload["code"], "engine_error")
            self.assertLessEqual(len(payload["raw_text"]), MAX_BROWSER_TEXT_CHARS)
            self.assertLessEqual(len(payload["error"]), 2000)
            self.assertLessEqual(len(payload["blocker"]["reason"]), 1000)
            encoded = json.dumps(payload)
            self.assertNotIn(SECRET, encoded)
            json.dumps(payload)

            # Exception/tool safety failures are redacted and bounded as structured errors.
            tools = make_tools(
                tmp,
                runner=FakeBrowserRunner(exc=ToolSafetyError(f"denied {SECRET} " + "Z" * 5000)),
            )
            payload, _progress, err = _run(tools, {"url": APP_URL + "/api/health"})
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "safety_denied")
            self.assertLessEqual(len(payload["error"]), 2100)
            self.assertNotIn(SECRET, payload["error"])

            tools = make_tools(
                tmp,
                runner=FakeBrowserRunner(exc=RuntimeError(f"boom {SECRET} " + "Q" * 5000)),
            )
            payload, _progress, err = _run(tools, {"url": APP_URL + "/api/health"})
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 500)
            self.assertEqual(payload["code"], "tool_error")
            self.assertLessEqual(len(payload["error"]), 2100)
            self.assertNotIn(SECRET, payload["error"])

            tools = make_tools(
                tmp,
                runner=FakeBrowserRunner(delay=5.0),
            )
            payload, _progress, err = _run(
                tools,
                {"url": APP_URL + "/api/health", "timeout_seconds": 0.1},
            )
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 504)
            self.assertEqual(payload["code"], "timeout")
            self.assertIn("timed out", payload["error"])


if __name__ == "__main__":
    unittest.main()
