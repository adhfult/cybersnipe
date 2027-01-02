"""Offline tests for the stateful, fail-closed multi-identity browser session manager."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from bounty_hunter.browser.actions import BrowserJob, BrowserJobResult
from bounty_hunter.browser.cdp import CDPClient
from bounty_hunter.browser.engine import BrowserEngine, EngineError, EnginePageResult
from bounty_hunter.browser.interceptor import DetectedWall, InterceptDecision
from bounty_hunter.browser.sessions import (
    BrowserIdentity,
    BrowserSessionManager,
    SessionEvidenceError,
    SessionPageResult,
    SessionStep,
    SessionValidationError,
    contains_raw_cookie_evidence,
    redact_cookie_evidence,
    redact_session_text,
    reject_raw_cookie_evidence,
    sanitize_session_evidence,
)


def _active_scope(
    *,
    allow_post: bool = False,
    required_headers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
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
        "notes": "offline browser session test",
        "source_assets": [],
        "cash_paying": True,
        "cash_bounty_verified": True,
        "policy_evidence": "We pay cash bounties up to $5,000 for valid bugs.",
        "required_headers": (
            required_headers
            if required_headers is not None
            else {"X-Bug-Bounty": "HackerOne-tester"}
        ),
        "eligible_http_assets": [
            {
                "origin": "https://app.acme.test",
                "paths": ["/"],
                "excluded_paths": ["/api/admin/"],
                "bounty_eligible": True,
                "methods": methods,
            }
        ],
    }


class RecordingEngine(BrowserEngine):
    """Offline fake BrowserEngine that records per-identity state and emits state changes."""

    name = "recording-fake"

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.stopped = False
        self.cookie_by_path: dict[str, str] = {}
        self.storage_by_path: dict[str, dict[str, str]] = {}
        self.denied_paths: set[str] = set()
        self.error_by_path: dict[str, str] = {}
        self.delay_seconds = 0.0
        self.leak_text = ""

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        self.stopped = True

    async def fetch_page(
        self,
        url: str,
        *,
        scope: Mapping[str, Any] | None = None,
        mode: str = "inspect_and_draft",
        headers: Mapping[str, str] | None = None,
        cookies: Mapping[str, str] | None = None,
        local_storage: Mapping[str, str] | None = None,
        session_storage: Mapping[str, str] | None = None,
        **kwargs: Any,
    ) -> EnginePageResult:
        path = urlsplit(url).path or "/"
        cookies = dict(cookies or {})
        local_storage = dict(local_storage or {})
        session_storage = dict(session_storage or {})
        self.calls.append(
            {
                "url": url,
                "path": path,
                "mode": mode,
                "scope": scope,
                "headers": dict(headers or {}),
                "cookies": cookies,
                "local_storage": local_storage,
                "session_storage": session_storage,
                "timeout": kwargs.get("timeout"),
                "evaluate_js": kwargs.get("evaluate_js"),
                "allowed_loopback_ports": kwargs.get("allowed_loopback_ports"),
            }
        )
        if self.delay_seconds:
            await asyncio.sleep(self.delay_seconds)
        if path in self.error_by_path:
            raise EngineError(self.error_by_path[path])
        decisions: tuple[InterceptDecision, ...] = ()
        if path in self.denied_paths:
            decisions = (
                InterceptDecision(
                    allowed=False,
                    url=url,
                    method="GET",
                    resource_type="Document",
                    reason="denied by fake engine interceptor",
                ),
            )
            return EnginePageResult(
                url=url,
                final_url=url,
                status=403,
                decisions=decisions,
                engine_name=self.name,
                error="scope denied: denied by fake engine interceptor",
            )
        response_headers: dict[str, str] = {}
        if path in self.cookie_by_path:
            response_headers["Set-Cookie"] = self.cookie_by_path[path]
        access = "member" if cookies.get("sid") else "guest"
        text = (
            f"Profile path={path} access={access} "
            f"cookie_sid={cookies.get('sid', 'guest')} "
            f"local_token={local_storage.get('auth_token', 'empty')} "
            f"session_marker={session_storage.get('tab_marker', 'none')}"
        )
        if self.leak_text:
            text += " " + self.leak_text
        return EnginePageResult(
            url=url,
            final_url=url,
            status=200,
            raw_text=text,
            title="Profile",
            html=f"<html><head><title>Profile</title></head><body>{text}</body></html>",
            eval_result=json.dumps(
                {
                    "title": "Profile",
                    "forms": [{"action": "/profile", "method": "GET"}],
                    "headings": ["Profile"],
                }
            ),
            decisions=decisions,
            engine_name=self.name,
            response_headers=response_headers,
            local_storage=self.storage_by_path.get(path, {}).get("local"),
            session_storage=self.storage_by_path.get(path, {}).get("session"),
        )


class MinimalOldEngine(BrowserEngine):
    """Fake with the legacy minimal fetch_page(url) signature."""

    name = "minimal"

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    async def fetch_page(self, url: str) -> EnginePageResult:
        return EnginePageResult(
            url=url,
            final_url=url,
            status=200,
            raw_text="minimal page",
            title="Minimal",
            engine_name=self.name,
        )


class FakeCDPClient:
    """In-memory CDP client sufficient for exercising CDPSessionAdapter navigation."""

    def __init__(self) -> None:
        self.commands: list[dict[str, Any]] = []
        self.handlers: dict[str, list[Any]] = {}
        self._context_seq = 0

    def on(self, method: str, handler: Any) -> None:
        self.handlers.setdefault(method, []).append(handler)

    def off(self, method: str, handler: Any) -> None:
        if handler in self.handlers.get(method, []):
            self.handlers[method].remove(handler)

    async def create_session(
        self,
        url: str = "about:blank",
        *,
        browser_context_id: str | None = None,
        timeout: float = 15.0,
    ) -> str:
        self.commands.append(
            {
                "method": "create_session",
                "url": url,
                "browser_context_id": browser_context_id,
                "timeout": timeout,
            }
        )
        return f"SID-{len([c for c in self.commands if c['method'] == 'create_session'])}"

    async def send(
        self,
        method: str,
        params: Mapping[str, Any] | None = None,
        *,
        session_id: str | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        params = dict(params or {})
        self.commands.append(
            {
                "method": method,
                "params": params,
                "session_id": session_id,
                "timeout": timeout,
            }
        )
        if method == "Target.createBrowserContext":
            self._context_seq += 1
            return {"browserContextId": f"BC-{self._context_seq}"}
        if method == "Page.navigate":
            url = str(params.get("url") or "")
            for handler in list(self.handlers.get("Network.responseReceived", [])):
                handler(
                    {
                        "type": "Document",
                        "response": {
                            "status": 200,
                            "url": url,
                            "headers": {
                                "Set-Cookie": "sid=cdp-server-secret; Path=/; HttpOnly",
                            },
                        },
                    },
                    session_id,
                )
            for handler in list(self.handlers.get("Page.domContentEventFired", [])):
                handler({}, session_id)
            return {"frameId": "FRAME-1"}
        if method == "Runtime.evaluate":
            expr = str(params.get("expression") or "")
            if expr == "document.title || ''":
                value: Any = "CDP Profile"
            elif "document.body" in expr:
                value = "cdp page text"
            elif "document.documentElement" in expr:
                value = "<html><body>cdp page text</body></html>"
            elif "JSON.stringify" in expr:
                value = json.dumps({"forms": [], "headings": ["CDP Profile"]})
            else:
                value = "cdp-eval-result"
            return {"result": {"value": value}}
        return {}


class TestIdentityValidationAndApi(unittest.TestCase):
    def test_supported_labels_and_private_secret_repr(self) -> None:
        for label in ("owner", "non-owner", "anonymous", "empty_account", "admin", "qa_custom"):
            ident = BrowserIdentity(
                label=label,
                role=label,
                cookies={"sid": f"secret-{label}-cookie"},
                headers={"Authorization": f"Bearer secret-{label}-header"},
                local_storage={"auth_token": f"secret-{label}-local"},
                session_storage={"tab_marker": f"secret-{label}-session"},
            )
            dumped = json.dumps(ident.to_dict())
            self.assertIn(label, dumped)
            self.assertNotIn(f"secret-{label}", dumped)
            self.assertNotIn(f"secret-{label}", repr(ident))

    def test_invalid_identity_inputs_fail_closed(self) -> None:
        with self.assertRaises(SessionValidationError):
            BrowserIdentity(label="bad label")
        with self.assertRaises(SessionValidationError):
            BrowserIdentity(label="owner", headers={"Cookie": "sid=abc"})
        with self.assertRaises(SessionValidationError):
            BrowserIdentity(label="owner", cookies={"sid": "bad;value"})
        with self.assertRaises(SessionValidationError):
            BrowserIdentity(label="owner", bootstrap_steps=[{"action": "visit", "url": "https://app.acme.test/", "method": "POST"}])
        manager = BrowserSessionManager(scope=_active_scope(), engine=RecordingEngine(), max_identities=1)
        manager.add_identity("owner", cookies={"sid": "abc"})
        with self.assertRaises(SessionValidationError):
            manager.add_identity("non-owner")
        with self.assertRaises(SessionValidationError):
            manager.add_identity("owner")

    def test_redaction_helpers_reject_and_redact_cookie_evidence(self) -> None:
        raw = {
            "cookie": "sid=raw-cookie-secret; Path=/; HttpOnly",
            "note": "Authorization: Bearer header-secret-123 token=query-secret-456",
        }
        self.assertTrue(contains_raw_cookie_evidence(raw))
        with self.assertRaises(SessionEvidenceError):
            reject_raw_cookie_evidence(raw)
        safe = sanitize_session_evidence(raw, sensitive=("raw-cookie-secret", "header-secret-123"))
        self.assertFalse(contains_raw_cookie_evidence(safe))
        self.assertNotIn("raw-cookie-secret", json.dumps(safe))
        self.assertNotIn("header-secret-123", json.dumps(safe))
        self.assertNotIn("query-secret-456", json.dumps(safe))
        self.assertIn("[REDACTED", redact_cookie_evidence("Cookie: sid=cookie-secret-value"))
        self.assertIn("[REDACTED", redact_session_text("token=some-token-value"))
        rejects = reject_raw_cookie_evidence(safe)
        self.assertEqual(rejects, safe)


class TestIsolationAndPersistence(unittest.TestCase):
    def test_cookie_header_and_storage_isolation_persist_across_pages_and_jobs(self) -> None:
        engine = RecordingEngine()
        engine.cookie_by_path["/owner-login"] = "sid=owner-mutated-cookie; Path=/; HttpOnly"
        engine.storage_by_path["/owner-login"] = {
            "local": {"auth_token": "owner-mutated-local"},
            "session": {"tab_marker": "owner-mutated-session"},
        }
        manager = BrowserSessionManager(_active_scope(), engine=engine)
        manager.add_identity(
            BrowserIdentity(
                label="owner",
                role="owner",
                cookies={"sid": "owner-initial-cookie"},
                headers={"Authorization": "Bearer owner-header-secret", "X-Identity": "owner"},
                local_storage={"auth_token": "owner-initial-local"},
                session_storage={"tab_marker": "owner-initial-session"},
            )
        )
        manager.add_identity(
            BrowserIdentity(
                label="non-owner",
                role="non-owner",
                cookies={"sid": "other-initial-cookie"},
                headers={"X-Identity": "non-owner"},
                local_storage={"auth_token": "other-initial-local"},
            )
        )
        manager.add_identity(BrowserIdentity(label="anonymous", role="anonymous"))

        async def _run() -> None:
            owner_first = await manager.visit("owner", "https://app.acme.test/owner-page")
            self.assertTrue(owner_first.ok)
            owner_call_1 = engine.calls[-1]
            self.assertEqual(owner_call_1["headers"]["X-Identity"], "owner")
            self.assertEqual(owner_call_1["headers"]["Authorization"], "Bearer owner-header-secret")
            self.assertEqual(owner_call_1["cookies"], {"sid": "owner-initial-cookie"})
            self.assertEqual(owner_call_1["local_storage"], {"auth_token": "owner-initial-local"})
            self.assertEqual(owner_call_1["session_storage"], {"tab_marker": "owner-initial-session"})

            owner_login = await manager.visit("owner", "https://app.acme.test/owner-login")
            self.assertTrue(owner_login.ok)
            self.assertIn("sid", owner_login.set_cookie_names)
            owner_second = await manager.visit("owner", "https://app.acme.test/owner-page-2")
            self.assertTrue(owner_second.ok)
            owner_call_2 = engine.calls[-1]
            self.assertEqual(owner_call_2["cookies"]["sid"], "owner-mutated-cookie")
            self.assertEqual(owner_call_2["local_storage"]["auth_token"], "owner-mutated-local")
            self.assertEqual(owner_call_2["session_storage"]["tab_marker"], "owner-mutated-session")

            other_page = await manager.visit("non-owner", "https://app.acme.test/other-page")
            self.assertTrue(other_page.ok)
            other_call = engine.calls[-1]
            self.assertEqual(other_call["cookies"], {"sid": "other-initial-cookie"})
            self.assertEqual(other_call["local_storage"], {"auth_token": "other-initial-local"})
            self.assertEqual(other_call["headers"], {"X-Identity": "non-owner"})
            self.assertNotIn("Authorization", other_call["headers"])

            anon_page = await manager.visit("anonymous", "https://app.acme.test/anon-page")
            self.assertTrue(anon_page.ok)
            anon_call = engine.calls[-1]
            self.assertEqual(anon_call["headers"], {})
            self.assertEqual(anon_call["cookies"], {})
            self.assertEqual(anon_call["local_storage"], {})
            self.assertEqual(anon_call["session_storage"], {})

            # BrowserJob integration keeps the same per-identity context.
            job = BrowserJob(
                action="inspect_dom",
                url="https://app.acme.test/owner-job",
                scope=_active_scope(),
                timeout_seconds=5.0,
            )
            job_result = await manager.run_job("owner", job)
            self.assertTrue(job_result.ok)
            self.assertEqual(job_result.identity, "owner")
            job_call = engine.calls[-1]
            self.assertEqual(job_call["cookies"]["sid"], "owner-mutated-cookie")
            self.assertEqual(job_call["local_storage"]["auth_token"], "owner-mutated-local")
            self.assertEqual(job_call["headers"]["Authorization"], "Bearer owner-header-secret")

        asyncio.run(_run())
        owner_dict = manager.identity_context("owner").to_dict()
        self.assertEqual(owner_dict["cookie_names"], ["sid"])
        self.assertEqual(owner_dict["local_storage_keys"], ["auth_token"])
        self.assertNotIn("owner-mutated-cookie", json.dumps(manager.to_dict()))
        self.assertNotIn("owner-mutated-local", json.dumps(manager.to_dict()))

    def test_multi_step_login_flow_and_bootstrap_state(self) -> None:
        engine = RecordingEngine()
        engine.cookie_by_path["/login"] = "sid=login-session-cookie; Path=/; HttpOnly"
        engine.storage_by_path["/login"] = {"local": {"auth_token": "login-local-token"}}
        manager = BrowserSessionManager(_active_scope(), engine=engine)
        manager.add_identity(
            BrowserIdentity(
                label="owner",
                role="owner",
                bootstrap_steps=(
                    SessionStep(action="visit", url="https://app.acme.test/login"),
                    SessionStep(action="inspect_dom", url="https://app.acme.test/me"),
                ),
            )
        )

        async def _run() -> None:
            flow = await manager.login("owner")
            self.assertTrue(flow.ok)
            self.assertTrue(flow.bootstrap_run)
            self.assertEqual(flow.steps_executed, 2)
            self.assertEqual(len(flow.pages), 2)
            self.assertIn("sid", flow.pages[0].set_cookie_names)
            self.assertEqual(engine.calls[1]["cookies"]["sid"], "login-session-cookie")
            self.assertEqual(engine.calls[1]["local_storage"]["auth_token"], "login-local-token")
            self.assertTrue(manager.identity_context("owner").bootstrap_complete)

            # Subsequent visits reuse the authenticated state without re-running bootstrap.
            before = len(engine.calls)
            page = await manager.visit("owner", "https://app.acme.test/me")
            self.assertTrue(page.ok)
            self.assertEqual(len(engine.calls), before + 1)
            self.assertEqual(engine.calls[-1]["cookies"]["sid"], "login-session-cookie")

            flow2 = await manager.run_flow(
                "owner",
                [
                    {"action": "visit", "url": "https://app.acme.test/step-a"},
                    {"action": "inspect_dom", "url": "https://app.acme.test/step-b"},
                ],
            )
            self.assertTrue(flow2.ok)
            self.assertEqual(len(flow2.pages), 2)
            self.assertFalse(flow2.bootstrap_run)
            self.assertEqual(engine.calls[-1]["cookies"]["sid"], "login-session-cookie")

        asyncio.run(_run())


class TestComparisonRedactionAndSafety(unittest.TestCase):
    def test_cross_identity_semantic_comparison(self) -> None:
        engine = RecordingEngine()
        manager = BrowserSessionManager(_active_scope(), engine=engine)
        manager.add_identity("owner", cookies={"sid": "owner-secret"})
        manager.add_identity("non-owner")
        manager.add_identity("anonymous")

        async def _run() -> None:
            comparison = await manager.compare(
                "owner",
                "non-owner",
                "https://app.acme.test/profile",
                action="inspect_dom",
            )
            self.assertTrue(comparison.ok)
            self.assertTrue(comparison.different)
            self.assertIn("text_digest", comparison.differences)
            self.assertLess(comparison.text_similarity, 1.0)
            dumped = json.dumps(comparison.to_dict())
            self.assertNotIn("owner-secret", dumped)
            self.assertIn("owner", dumped)
            self.assertIn("non-owner", dumped)
            self.assertEqual(comparison.summary_a["status"], 200)
            self.assertEqual(comparison.summary_b["status"], 200)

            same = await manager.compare(
                "anonymous",
                "anonymous",
                "https://app.acme.test/profile",
            )
            self.assertFalse(same.ok)
            self.assertEqual(same.blocker_a.kind, "invalid_comparison")

            missing = await manager.compare("owner", "ghost", "https://app.acme.test/profile")
            self.assertFalse(missing.ok)
            self.assertEqual(missing.blocker_b.kind, "unknown_identity")

        asyncio.run(_run())

    def test_raw_cookie_tokens_redacted_from_results_traces_and_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit_path = Path(td) / "session-audit.jsonl"
            engine = RecordingEngine()
            engine.leak_text = (
                "Set-Cookie: leaked=raw-set-cookie-secret; Path=/; HttpOnly "
                "Authorization: Bearer header-secret-xyz "
                "token=query-token-secret-xyz "
                "ghp_" "1234567890abcdefghijklmnopqrstuvwxyz"
            )
            engine.cookie_by_path["/leak"] = "ephemeral=response-cookie-secret; Path=/; HttpOnly"
            engine.storage_by_path["/leak"] = {
                "local": {"auth_token": "local-storage-secret-xyz"},
                "session": {"tab_marker": "session-storage-secret-xyz"},
            }
            manager = BrowserSessionManager(_active_scope(), engine=engine, audit_path=audit_path)
            manager.add_identity(
                BrowserIdentity(
                    label="owner",
                    role="owner",
                    cookies={"sid": "identity-cookie-secret-xyz"},
                    headers={"Authorization": "Bearer header-secret-xyz"},
                    local_storage={"auth_token": "local-storage-secret-xyz"},
                    session_storage={"tab_marker": "session-storage-secret-xyz"},
                )
            )

            async def _run() -> tuple[SessionPageResult, BrowserJobResult]:
                page = await manager.visit("owner", "https://app.acme.test/leak?token=query-token-secret-xyz")
                job = BrowserJob(
                    action="inspect_dom",
                    url="https://app.acme.test/leak",
                    scope=_active_scope(),
                )
                job_result = await manager.run_job("owner", job)
                return page, job_result

            page, job_result = asyncio.run(_run())
            secret_markers = (
                "identity-cookie-secret-xyz",
                "header-secret-xyz",
                "local-storage-secret-xyz",
                "session-storage-secret-xyz",
                "response-cookie-secret",
                "raw-set-cookie-secret",
                "query-token-secret-xyz",
                "ghp_1234567890",
            )
            blobs = [
                json.dumps(page.to_dict()),
                page.raw_text,
                page.html_excerpt,
                page.title,
                page.error,
                json.dumps(dict(page.dom_summary)),
                json.dumps(list(page.audit_events)),
                json.dumps(page.eval_result),
                json.dumps(job_result.to_dict()),
                job_result.raw_text,
                job_result.html_excerpt,
                json.dumps(dict(job_result.dom_summary)),
                json.dumps(dict(job_result.sink_findings)),
                json.dumps(dict(job_result.staged_draft)),
                json.dumps(manager.to_dict()),
                json.dumps(manager.trace()),
                repr(manager),
                repr(page),
                repr(job_result),
                audit_path.read_text(encoding="utf-8"),
            ]
            for blob in blobs:
                for marker in secret_markers:
                    self.assertNotIn(marker, blob, f"{marker} leaked in {blob[:200]!r}")
            self.assertFalse(contains_raw_cookie_evidence(page.to_dict()))
            self.assertFalse(contains_raw_cookie_evidence(job_result.to_dict()))
            self.assertFalse(contains_raw_cookie_evidence(manager.to_dict()))
            audit_lines = [
                json.loads(line)
                for line in audit_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertGreaterEqual(len(audit_lines), 2)
            for line in audit_lines:
                self.assertFalse(contains_raw_cookie_evidence(line))

    def test_scope_denial_blocker_propagation_and_submit_rejection(self) -> None:
        engine = RecordingEngine()
        engine.denied_paths.add("/engine-denied")
        manager = BrowserSessionManager(_active_scope(), engine=engine)
        manager.add_identity("owner")

        async def _run() -> None:
            out_of_scope = await manager.visit("owner", "https://evil.attacker.test/collect")
            self.assertFalse(out_of_scope.ok)
            self.assertEqual(out_of_scope.blocker.kind, "scope_denied")
            self.assertEqual(out_of_scope.status, 403)
            self.assertEqual(len(engine.calls), 0)

            excluded = await manager.visit("owner", "https://app.acme.test/api/admin/users")
            self.assertFalse(excluded.ok)
            self.assertEqual(excluded.blocker.kind, "scope_denied")
            self.assertEqual(len(engine.calls), 0)

            engine_blocked = await manager.visit("owner", "https://app.acme.test/engine-denied")
            self.assertFalse(engine_blocked.ok)
            self.assertIn(engine_blocked.blocker.kind, ("scope_denied", "engine_error"))

            submit_job = BrowserJob(
                action="inspect_dom",
                url="https://app.acme.test/profile",
                mode="submit",
                scope=_active_scope(),
            )
            submit_result = await manager.run_job("owner", submit_job)
            self.assertFalse(submit_result.ok)
            self.assertEqual(submit_result.blocker.kind, "submit_denied")

            draft_job = BrowserJob(
                action="stage_submission_draft",
                url="https://app.acme.test/profile",
                scope=_active_scope(),
            )
            draft_result = await manager.run_job("owner", draft_job)
            self.assertFalse(draft_result.ok)
            self.assertEqual(draft_result.blocker.kind, "action_denied")

            submit_manager = BrowserSessionManager(_active_scope(), mode="submit", engine=engine)
            submit_manager.add_identity("owner")
            submit_page = await submit_manager.visit("owner", "https://app.acme.test/profile")
            self.assertFalse(submit_page.ok)
            self.assertEqual(submit_page.blocker.kind, "submit_denied")
            self.assertEqual(len(engine.calls), 1)  # only the engine-denied call above

            mutate = await manager.visit(
                "owner", "https://app.acme.test/profile", method="POST"
            )
            self.assertFalse(mutate.ok)
            self.assertEqual(mutate.blocker.kind, "method_denied")
            self.assertEqual(len(engine.calls), 1)  # mutating request never reached engine

            closed = await manager.cleanup()
            self.assertTrue(closed["ok"])
            after_close = await manager.visit("owner", "https://app.acme.test/profile")
            self.assertFalse(after_close.ok)
            self.assertEqual(after_close.blocker.kind, "session_closed")

        asyncio.run(_run())

    def test_bounded_steps_pages_timeouts_and_output_sizes(self) -> None:
        engine = RecordingEngine()
        manager = BrowserSessionManager(
            _active_scope(),
            engine=engine,
            max_steps=2,
            max_pages_per_identity=2,
            max_timeout_seconds=0.25,
            max_text_chars=64,
            max_html_chars=64,
        )
        manager.add_identity("owner")

        async def _run() -> None:
            too_many = await manager.run_flow(
                "owner",
                [
                    {"action": "visit", "url": "https://app.acme.test/a"},
                    {"action": "visit", "url": "https://app.acme.test/b"},
                    {"action": "visit", "url": "https://app.acme.test/c"},
                ],
            )
            self.assertFalse(too_many.ok)
            self.assertEqual(too_many.blocker.kind, "step_limit_exceeded")
            self.assertEqual(len(engine.calls), 0)

            first = await manager.visit("owner", "https://app.acme.test/a", timeout=999)
            self.assertTrue(first.ok)
            self.assertLessEqual(engine.calls[-1]["timeout"], 0.25)
            self.assertLessEqual(len(first.raw_text), 64)
            self.assertLessEqual(len(first.html_excerpt), 64)
            self.assertTrue(first.truncated)

            second = await manager.visit("owner", "https://app.acme.test/b")
            self.assertTrue(second.ok)
            third = await manager.visit("owner", "https://app.acme.test/c")
            self.assertFalse(third.ok)
            self.assertEqual(third.blocker.kind, "page_limit_exceeded")

            slow_manager = BrowserSessionManager(
                _active_scope(),
                engine=RecordingEngine(),
                max_timeout_seconds=0.15,
                default_timeout_seconds=0.15,
            )
            slow_manager.add_identity("owner")
            slow_manager.engine.delay_seconds = 1.0
            timed_out = await slow_manager.visit("owner", "https://app.acme.test/slow")
            self.assertFalse(timed_out.ok)
            self.assertEqual(timed_out.blocker.kind, "timeout")

        asyncio.run(_run())


class TestAdaptersAndCleanup(unittest.TestCase):
    def test_legacy_minimal_engine_signature_is_supported(self) -> None:
        manager = BrowserSessionManager(_active_scope(), engine=MinimalOldEngine())
        manager.add_identity("owner", cookies={"sid": "secret-cookie"})

        async def _run() -> None:
            page = await manager.visit("owner", "https://app.acme.test/minimal")
            self.assertTrue(page.ok)
            self.assertEqual(page.title, "Minimal")
            self.assertNotIn("secret-cookie", json.dumps(page.to_dict()))

        asyncio.run(_run())

    def test_fake_cdp_adapter_isolates_contexts_and_disposes_on_cleanup(self) -> None:
        from bounty_hunter.browser.sessions import CDPSessionAdapter

        client = FakeCDPClient()
        adapter = CDPSessionAdapter(client=client)
        manager = BrowserSessionManager(_active_scope(), adapter=adapter)
        manager.add_identity(
            BrowserIdentity(
                label="owner",
                cookies={"sid": "owner-cdp-cookie"},
                headers={"Authorization": "Bearer owner-cdp-header"},
                local_storage={"auth_token": "owner-cdp-local"},
            )
        )
        manager.add_identity(BrowserIdentity(label="non-owner"))

        async def _run() -> None:
            owner = await manager.visit("owner", "https://app.acme.test/cdp-owner")
            self.assertTrue(owner.ok, owner.error)
            self.assertIn("sid", owner.set_cookie_names)
            non_owner = await manager.visit("non-owner", "https://app.acme.test/cdp-other")
            self.assertTrue(non_owner.ok, non_owner.error)

            create_sessions = [c for c in client.commands if c["method"] == "create_session"]
            self.assertEqual(len(create_sessions), 2)
            contexts = {c["browser_context_id"] for c in create_sessions}
            self.assertEqual(len(contexts), 2)
            self.assertNotIn(None, contexts)

            set_cookies = [c for c in client.commands if c["method"] == "Network.setCookies"]
            self.assertTrue(set_cookies)
            self.assertEqual(
                set_cookies[0]["params"]["cookies"][0]["value"], "owner-cdp-cookie"
            )
            extra_headers = [c for c in client.commands if c["method"] == "Network.setExtraHTTPHeaders"]
            self.assertTrue(any(
                c["params"].get("headers", {}).get("Authorization") == "Bearer owner-cdp-header"
                for c in extra_headers
            ))
            scripts = [
                c for c in client.commands if c["method"] == "Page.addScriptToEvaluateOnNewDocument"
            ]
            self.assertTrue(any("owner-cdp-local" in c["params"].get("source", "") for c in scripts))

            self.assertNotIn("owner-cdp-cookie", owner.raw_text)
            self.assertNotIn("cdp-server-secret", owner.raw_text)
            self.assertNotIn("owner-cdp-cookie", json.dumps(manager.to_dict()))

            cleanup = await manager.cleanup()
            self.assertTrue(cleanup["ok"])
            self.assertTrue(cleanup["raw_state_cleared"])
            disposed = [c for c in client.commands if c["method"] == "Target.disposeBrowserContext"]
            self.assertEqual(len(disposed), 2)
            self.assertTrue(manager.closed)
            self.assertTrue(manager.identity_context("owner").closed)
            self.assertNotIn("owner-cdp-cookie", json.dumps(manager.to_dict()))

        asyncio.run(_run())

    def test_cdp_client_create_session_passes_browser_context_id(self) -> None:
        client = CDPClient.__new__(CDPClient)
        calls: list[tuple[str, dict[str, Any]]] = []

        async def fake_send(method: str, params: Mapping[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
            calls.append((method, dict(params or {})))
            if method == "Target.createTarget":
                return {"targetId": "TGT-9"}
            if method == "Target.attachToTarget":
                return {"sessionId": "SID-9"}
            return {}

        client.send = fake_send  # type: ignore[method-assign]
        session_id = asyncio.run(client.create_session(browser_context_id="CTX-1"))
        self.assertEqual(session_id, "SID-9")
        self.assertEqual(calls[0][0], "Target.createTarget")
        self.assertEqual(calls[0][1]["browserContextId"], "CTX-1")
        self.assertEqual(calls[1][0], "Target.attachToTarget")


if __name__ == "__main__":
    unittest.main()
