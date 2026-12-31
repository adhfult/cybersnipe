"""Offline loopback tests for Wave 2A LLM providers, cost tracker, and router."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from unittest import mock

from bounty_hunter.core.models import CaseRecord, ProgramDetail, ProgramSummary, Role
from bounty_hunter.core.store import Store
from bounty_hunter.llm import (
    AnthropicProvider,
    AuthLLMError,
    BudgetCaps,
    BudgetExceededError,
    ChatMessage,
    Completion,
    CostTracker,
    FamilyExclusionError,
    GeminiProvider,
    InsufficientConsensusError,
    LLMRouter,
    LiteLLMProvider,
    OpenAICompatProvider,
    PermanentLLMError,
    ProviderConfig,
    ToolCall,
    ToolDef,
    TransientLLMError,
    UsageCost,
)


class _RecordedRequest:
    def __init__(self, method: str, path: str, headers: dict[str, str], body: Any) -> None:
        self.method = method
        self.path = path
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.body = body


class _LoopbackServer:
    """Thread-backed local HTTP test server with request capture."""

    def __init__(
        self,
        handler_fn: Callable[[_RecordedRequest], tuple[int, dict[str, str], Any]],
    ) -> None:
        self.requests: list[_RecordedRequest] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    parsed = json.loads(raw.decode("utf-8")) if raw else None
                except json.JSONDecodeError:
                    parsed = raw.decode("utf-8", errors="replace")
                req = _RecordedRequest(method, self.path, dict(self.headers.items()), parsed)
                outer.requests.append(req)
                status, resp_headers, payload = handler_fn(req)
                body_bytes = (
                    payload.encode("utf-8")
                    if isinstance(payload, str)
                    else json.dumps(payload).encode("utf-8")
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                for k, v in resp_headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body_bytes)))
                self.end_headers()
                self.wfile.write(body_bytes)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_port
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.05),
            daemon=True,
        )
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class ProviderAdapterTests(unittest.TestCase):
    def test_llama_cpp_chat_completions_health_and_zero_cost(self) -> None:
        health_state = {"status": "ok", "code": 200}

        def handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            if req.path == "/health":
                return health_state["code"], {}, {"status": health_state["status"]}
            if req.path == "/v1/chat/completions":
                return (
                    200,
                    {},
                    {
                        "id": "chatcmpl-local-1",
                        "model": "qwen2.5-coder-7b",
                        "choices": [
                            {
                                "index": 0,
                                "finish_reason": "tool_calls",
                                "message": {
                                    "role": "assistant",
                                    "content": "Running grep",
                                    "tool_calls": [
                                        {
                                            "id": "call_1",
                                            "type": "function",
                                            "function": {
                                                "name": "ripgrep",
                                                "arguments": '{"pattern": "pickle.loads"}',
                                            },
                                        }
                                    ],
                                },
                            }
                        ],
                        "usage": {
                            "prompt_tokens": 120,
                            "completion_tokens": 35,
                            "prompt_tokens_details": {"cached_tokens": 64},
                        },
                    },
                )
            return 404, {}, {"error": "not found"}

        srv = _LoopbackServer(handler)
        self.addCleanup(srv.close)

        cfg = ProviderConfig(
            name="local_llama_server",
            provider_type="openai_compat",
            base_url=f"{srv.base_url}/v1",
            health_url=f"{srv.base_url}/health",
            family="llama_cpp",
            local=True,
        )
        provider = OpenAICompatProvider(cfg)

        self.assertTrue(asyncio.run(provider.health_check()))
        health_state["code"] = 503
        health_state["status"] = "loading model"
        self.assertFalse(asyncio.run(provider.health_check()))

        completion = asyncio.run(
            provider.complete(
                [ChatMessage(role="user", content="Find unsafe deserialization")],
                tools=[
                    ToolDef(
                        name="ripgrep",
                        description="Search code",
                        parameters={"type": "object", "properties": {"pattern": {"type": "string"}}},
                    )
                ],
                model="default",
                metadata={"id_slot": 2, "cache_prompt": True},
            )
        )
        self.assertEqual(completion.content, "Running grep")
        self.assertEqual(completion.finish_reason, "tool_calls")
        self.assertEqual(completion.family, "llama_cpp")
        self.assertEqual(completion.usage.input_tokens, 120)
        self.assertEqual(completion.usage.output_tokens, 35)
        self.assertEqual(completion.usage.cached_tokens, 64)
        self.assertEqual(completion.usage.cost_usd, 0.0)
        self.assertEqual(completion.tool_calls[0].name, "ripgrep")
        self.assertEqual(completion.tool_calls[0].arguments, {"pattern": "pickle.loads"})

        post_req = [r for r in srv.requests if r.path == "/v1/chat/completions"][0]
        self.assertEqual(post_req.body.get("id_slot"), 2)
        self.assertTrue(post_req.body.get("cache_prompt"))
        self.assertNotIn("authorization", post_req.headers)

    def test_opencode_go_injects_persistent_session_header_and_openrouter_headers(self) -> None:
        def handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            return (
                200,
                {},
                {
                    "model": "test-model",
                    "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "cost": 0.0012},
                },
            )

        srv = _LoopbackServer(handler)
        self.addCleanup(srv.close)

        with mock.patch.dict(os.environ, {"TEST_OC_KEY": "secret-oc-key", "TEST_OR_KEY": "secret-or-key"}):
            oc = OpenAICompatProvider(
                ProviderConfig(
                    name="opencode_go",
                    provider_type="openai_compat",
                    base_url=f"{srv.base_url}/zen/go/v1",
                    api_key_env="TEST_OC_KEY",
                    family="opencode",
                )
            )
            asyncio.run(oc.complete([ChatMessage(role="user", content="one")], model="glm-5"))
            asyncio.run(oc.complete([ChatMessage(role="user", content="two")], model="glm-5"))

            or_prov = OpenAICompatProvider(
                ProviderConfig(
                    name="openrouter",
                    provider_type="openai_compat",
                    base_url=f"{srv.base_url}/api/v1",
                    api_key_env="TEST_OR_KEY",
                    family="openrouter",
                )
            )
            asyncio.run(
                or_prov.complete(
                    [ChatMessage(role="user", content="hi")],
                    model="qwen/qwen3-coder",
                    metadata={"provider_prefs": {"order": ["DeepInfra"], "allow_fallbacks": False}},
                )
            )

        oc_reqs = [r for r in srv.requests if r.path.startswith("/zen/go/v1")]
        self.assertEqual(len(oc_reqs), 2)
        sess_0 = oc_reqs[0].headers.get("x-opencode-session")
        sess_1 = oc_reqs[1].headers.get("x-opencode-session")
        self.assertTrue(sess_0)
        self.assertEqual(sess_0, sess_1)
        self.assertEqual(oc_reqs[0].headers.get("authorization"), "Bearer secret-oc-key")

        or_req = [r for r in srv.requests if r.path.startswith("/api/v1")][0]
        self.assertIn("http-referer", or_req.headers)
        self.assertIn("x-title", or_req.headers)
        self.assertEqual(or_req.body.get("provider"), {"order": ["DeepInfra"], "allow_fallbacks": False})

    def test_opencode_zen_preset_injects_session_header_and_bearer_auth(self) -> None:
        def handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            return (
                200,
                {},
                {
                    "model": "test-model",
                    "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "ok"}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                },
            )

        srv = _LoopbackServer(handler)
        self.addCleanup(srv.close)

        with mock.patch.dict(os.environ, {"TEST_OC_ZEN_KEY": "secret-oc-zen-key"}):
            provider = OpenAICompatProvider(
                ProviderConfig(
                    name="opencode",
                    provider_type="openai_compat",
                    base_url=f"{srv.base_url}/zen/v1",
                    api_key_env="TEST_OC_ZEN_KEY",
                    family="opencode",
                )
            )
            asyncio.run(provider.complete([ChatMessage(role="user", content="one")], model="test-model"))
            asyncio.run(provider.complete([ChatMessage(role="user", content="two")], model="test-model"))

        reqs = [r for r in srv.requests if r.path.startswith("/zen/v1")]
        self.assertEqual(len(reqs), 2)
        sess_0 = reqs[0].headers.get("x-opencode-session")
        sess_1 = reqs[1].headers.get("x-opencode-session")
        self.assertTrue(sess_0)
        self.assertEqual(sess_0, sess_1)
        self.assertEqual(reqs[0].headers.get("authorization"), "Bearer secret-oc-zen-key")
        self.assertEqual(reqs[1].headers.get("authorization"), "Bearer secret-oc-zen-key")

    def test_anthropic_prompt_caching_and_tool_calling(self) -> None:
        def handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            if req.path == "/v1/models":
                return 200, {}, {"data": [{"id": "claude-sonnet-4-5"}]}
            if req.path == "/v1/messages":
                return (
                    200,
                    {},
                    {
                        "id": "msg_1",
                        "model": "claude-sonnet-4-5",
                        "stop_reason": "tool_use",
                        "content": [
                            {"type": "text", "text": "Inspecting file."},
                            {
                                "type": "tool_use",
                                "id": "toolu_123",
                                "name": "read_file",
                                "input": {"path": "app.py"},
                            },
                        ],
                        "usage": {
                            "input_tokens": 200,
                            "output_tokens": 40,
                            "cache_read_input_tokens": 150,
                        },
                    },
                )
            return 404, {}, {"error": "unknown"}

        srv = _LoopbackServer(handler)
        self.addCleanup(srv.close)

        with mock.patch.dict(os.environ, {"TEST_ANTHROPIC_KEY": "ant-secret-xyz"}):
            provider = AnthropicProvider(
                ProviderConfig(
                    name="anthropic",
                    provider_type="anthropic",
                    base_url=srv.base_url,
                    api_key_env="TEST_ANTHROPIC_KEY",
                    family="anthropic",
                )
            )
            self.assertTrue(asyncio.run(provider.health_check()))
            comp = asyncio.run(
                provider.complete(
                    [
                        ChatMessage(role="system", content="You are a security reviewer."),
                        ChatMessage(role="user", content="Check app.py"),
                        ChatMessage(
                            role="assistant",
                            content="",
                            tool_calls=(ToolCall(id="t0", name="list_dir", arguments={"dir": "."}),),
                        ),
                        ChatMessage(role="tool", tool_call_id="t0", name="list_dir", content="app.py"),
                    ],
                    tools=[
                        ToolDef(
                            name="read_file",
                            description="Read a source file",
                            parameters={"type": "object", "properties": {"path": {"type": "string"}}},
                        )
                    ],
                    model="claude-sonnet-4-5",
                )
            )

        self.assertEqual(comp.content, "Inspecting file.")
        self.assertEqual(comp.finish_reason, "tool_calls")
        self.assertEqual(comp.tool_calls[0].id, "toolu_123")
        self.assertEqual(comp.tool_calls[0].arguments, {"path": "app.py"})
        self.assertEqual(comp.usage.cached_tokens, 150)

        msg_req = [r for r in srv.requests if r.path == "/v1/messages"][0]
        self.assertEqual(msg_req.headers.get("x-api-key"), "ant-secret-xyz")
        self.assertEqual(msg_req.headers.get("anthropic-version"), "2023-06-01")
        self.assertEqual(msg_req.body["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(msg_req.body["tools"][-1]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(msg_req.body["messages"][-1]["role"], "user")
        self.assertEqual(msg_req.body["messages"][-1]["content"][0]["type"], "tool_result")

    def test_gemini_tool_calling_and_structured_json_output(self) -> None:
        def handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            if req.path == "/v1beta/models":
                return 200, {}, {"models": []}
            if req.path == "/v1beta/models/gemini-2.5-pro:generateContent":
                return (
                    200,
                    {},
                    {
                        "candidates": [
                            {
                                "finishReason": "STOP",
                                "content": {
                                    "role": "model",
                                    "parts": [
                                        {"text": '{"verdict": "PASS"}'},
                                        {
                                            "functionCall": {
                                                "name": "verify_fix",
                                                "args": {"patch": "fix.patch"},
                                            }
                                        },
                                    ],
                                },
                            }
                        ],
                        "usageMetadata": {
                            "promptTokenCount": 90,
                            "candidatesTokenCount": 25,
                            "cachedContentTokenCount": 30,
                        },
                    },
                )
            return 404, {}, {"error": "unknown"}

        srv = _LoopbackServer(handler)
        self.addCleanup(srv.close)

        with mock.patch.dict(os.environ, {"TEST_GEMINI_KEY": "gem-secret-123"}):
            provider = GeminiProvider(
                ProviderConfig(
                    name="gemini",
                    provider_type="gemini",
                    base_url=srv.base_url,
                    api_key_env="TEST_GEMINI_KEY",
                    family="gemini",
                )
            )
            self.assertTrue(asyncio.run(provider.health_check()))
            comp = asyncio.run(
                provider.complete(
                    [
                        ChatMessage(role="system", content="Return strict JSON."),
                        ChatMessage(role="user", content="Verify the patch."),
                    ],
                    tools=[
                        ToolDef(
                            name="verify_fix",
                            description="Verify fix patch",
                            parameters={"type": "object", "properties": {"patch": {"type": "string"}}},
                        )
                    ],
                    model="gemini-2.5-pro",
                    response_format={
                        "type": "json_schema",
                        "json_schema": {
                            "schema": {
                                "type": "object",
                                "properties": {"verdict": {"type": "string"}},
                            }
                        },
                    },
                )
            )

        self.assertEqual(comp.content, '{"verdict": "PASS"}')
        self.assertEqual(comp.tool_calls[0].name, "verify_fix")
        self.assertEqual(comp.tool_calls[0].arguments, {"patch": "fix.patch"})
        self.assertEqual(comp.usage.input_tokens, 90)
        self.assertEqual(comp.usage.output_tokens, 25)
        self.assertEqual(comp.usage.cached_tokens, 30)

        gen_req = [r for r in srv.requests if ":generateContent" in r.path][0]
        self.assertEqual(gen_req.headers.get("x-goog-api-key"), "gem-secret-123")
        self.assertNotIn("gem-secret-123", gen_req.path)
        self.assertEqual(gen_req.body["generationConfig"]["responseMimeType"], "application/json")
        self.assertEqual(
            gen_req.body["generationConfig"]["responseSchema"],
            {"type": "object", "properties": {"verdict": {"type": "string"}}},
        )

    def test_litellm_optional_adapter_and_clean_degradation(self) -> None:
        cfg = ProviderConfig(
            name="litellm_proxy",
            provider_type="litellm",
            base_url="",
            api_key_env="MISSING_LITELLM_KEY",
            family="litellm_custom",
        )
        # Without litellm installed and without injected acompletion_fn: clean degradation
        with mock.patch.dict("sys.modules", {"litellm": None}):
            prov = LiteLLMProvider(cfg)
            self.assertFalse(asyncio.run(prov.health_check()))
            with self.assertRaises(PermanentLLMError) as ctx:
                asyncio.run(prov.complete([ChatMessage(role="user", content="hi")], model="openai/gpt-4o"))
            self.assertIn("litellm", str(ctx.exception).lower())

        # With injected acompletion_fn: works seamlessly
        async def fake_acompletion(**kwargs: Any) -> dict[str, Any]:
            return {
                "model": kwargs["model"],
                "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "litellm-ok"}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 4},
            }

        prov_ok = LiteLLMProvider(
            ProviderConfig(name="litellm_ok", provider_type="litellm", base_url="", family="together"),
            acompletion_fn=fake_acompletion,
        )
        self.assertTrue(asyncio.run(prov_ok.health_check()))
        comp = asyncio.run(prov_ok.complete([ChatMessage(role="user", content="hi")], model="together_ai/qwen"))
        self.assertEqual(comp.content, "litellm-ok")
        self.assertEqual(comp.family, "together")

    def test_missing_api_key_and_secret_redaction(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            prov = OpenAICompatProvider(
                ProviderConfig(
                    name="deepseek",
                    provider_type="openai_compat",
                    base_url="https://api.deepseek.com/v1",
                    api_key_env="DEEPSEEK_API_KEY",
                    family="deepseek",
                )
            )
            with self.assertRaises(AuthLLMError) as ctx:
                asyncio.run(prov.complete([ChatMessage(role="user", content="hi")], model="deepseek-reasoner"))
            self.assertIn("DEEPSEEK_API_KEY", str(ctx.exception))

        with self.assertRaises(PermanentLLMError):
            OpenAICompatProvider(
                ProviderConfig(
                    name="bad",
                    provider_type="openai_compat",
                    base_url="file:///etc/passwd",
                    family="bad",
                )
            )

        with mock.patch.dict(os.environ, {"TEST_GEMINI_KEY": "gem-key"}):
            gem = GeminiProvider(
                ProviderConfig(
                    name="gemini",
                    provider_type="gemini",
                    base_url="https://generativelanguage.googleapis.com",
                    api_key_env="TEST_GEMINI_KEY",
                    family="gemini",
                )
            )
            with self.assertRaises(PermanentLLMError):
                asyncio.run(gem.complete([ChatMessage(role="user", content="hi")], model="../secret"))

            oc = OpenAICompatProvider(
                ProviderConfig(
                    name="local",
                    provider_type="openai_compat",
                    base_url="http://127.0.0.1:8080/v1",
                    family="llama_cpp",
                    local=True,
                )
            )
            with self.assertRaises(PermanentLLMError):
                asyncio.run(
                    oc.complete(
                        [ChatMessage(role="user", content="hi")],
                        model="default",
                        extra_headers={"X-Injected": "ok\r\nEvil: 1"},
                    )
                )


class CostTrackerAndBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="bh-cost-")
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "pipeline.db")
        self.addCleanup(self.store.close)
        self.store.upsert_program(
            ProgramDetail(
                summary=ProgramSummary(
                    platform="hackerone",
                    handle="acme",
                    name="Acme",
                    program_url="https://hackerone.com/acme",
                    policy_url="https://hackerone.com/acme",
                    offers_bounties=True,
                ),
                policy_text="We pay USD",
                policy_evidence="We pay USD",
                cash_paying=True,
                cash_bounty_verified=True,
                scope_hash="sh-1",
            )
        )
        self.store.upsert_case(
            CaseRecord(
                case_id="case-1",
                program_key="hackerone:acme",
                workspace_path=self.tmp.name,
                scope_hash="sh-1",
            )
        )

    def test_enforces_stage_case_and_daily_usd_and_token_caps(self) -> None:
        tracker = CostTracker(
            store=self.store,
            caps=BudgetCaps(
                per_stage_usd=0.50,
                per_case_usd=0.80,
                daily_usd=1.00,
                per_case_tokens=500,
            ),
        )
        # Local $0.00 llama.cpp call records telemetry without tripping USD cap
        local_comp = Completion(
            content="ok",
            model="default",
            provider="local_llama_server",
            family="llama_cpp",
            usage=UsageCost(input_tokens=100, output_tokens=50, cost_usd=0.0, latency_ms=42.5),
        )
        tracker.check_budget(case_id="case-1", stage="researcher")
        entry_local = tracker.record(
            case_id="case-1",
            task_id="t1",
            role=Role.RESEARCHER.value,
            completion=local_comp,
            stage="researcher",
            local=True,
        )
        self.assertEqual(entry_local.cost_usd, 0.0)
        self.assertEqual(self.store.get_case_spend("case-1"), 0.0)
        self.assertEqual(tracker.get_case_tokens("case-1"), 150)

        # Record a paid planner call ($0.50) -> hits per_stage_usd=0.50
        paid_comp = Completion(
            content="plan",
            model="deepseek-reasoner",
            provider="deepseek",
            family="deepseek",
            usage=UsageCost(input_tokens=100, output_tokens=50, cost_usd=0.50, latency_ms=100.0),
        )
        tracker.record(
            case_id="case-1",
            task_id="t2",
            role=Role.PLANNER.value,
            completion=paid_comp,
            stage="planner",
        )
        with self.assertRaises(BudgetExceededError):
            tracker.check_budget(case_id="case-1", stage="planner")

        # Another stage can still run until per_case_usd=0.80 or per_case_tokens=500
        tracker.check_budget(case_id="case-1", stage="fixer")
        tracker.record(
            case_id="case-1",
            task_id="t3",
            role=Role.FIXER.value,
            completion=Completion(
                content="fix",
                model="claude-sonnet-4-5",
                provider="anthropic",
                family="anthropic",
                usage=UsageCost(input_tokens=150, output_tokens=50, cost_usd=0.35),
            ),
            stage="fixer",
        )
        # Total case spend = 0.85 >= 0.80, total tokens = 500 >= 500
        with self.assertRaises(BudgetExceededError):
            tracker.check_budget(case_id="case-1", stage="reviewer")

        # Daily cap check on a second case
        self.store.upsert_case(
            CaseRecord(
                case_id="case-2",
                program_key="hackerone:acme",
                workspace_path=self.tmp.name,
                scope_hash="sh-1",
            )
        )
        tracker.record(
            case_id="case-2",
            task_id="t4",
            role=Role.SCOUT.value,
            completion=Completion(
                content="scout",
                model="m",
                provider="p",
                family="f",
                usage=UsageCost(input_tokens=10, output_tokens=10, cost_usd=0.20),
            ),
            stage="scout",
        )
        with self.assertRaises(BudgetExceededError):
            tracker.check_budget(case_id="case-2", stage="planner")


class RouterFailoverCircuitBreakerAndConsensusTests(unittest.TestCase):
    def test_pricing_per_million_supports_provider_qualified_and_mapping_rates(self) -> None:
        tracker = CostTracker(
            pricing_per_million={
                "shared-model": (1.0, 2.0),
                "prov-a/shared-model": (0.5, 1.5),
                "col:colon-model": (2.0, 4.0),
            }
        )
        qualified = Completion(
            content="ok",
            model="shared-model",
            provider="prov-a",
            family="fam",
            usage=UsageCost(input_tokens=1_000_000, output_tokens=500_000),
        )
        entry = tracker.record(case_id="c1", task_id="t1", role="researcher", completion=qualified)
        self.assertAlmostEqual(entry.cost_usd, 1.25)

        fallback = Completion(
            content="ok",
            model="shared-model",
            provider="other",
            family="fam",
            usage=UsageCost(input_tokens=1_000_000, output_tokens=500_000),
        )
        entry2 = tracker.record(case_id="c1", task_id="t2", role="researcher", completion=fallback)
        self.assertAlmostEqual(entry2.cost_usd, 2.0)

        colon = Completion(
            content="ok",
            model="colon-model",
            provider="col",
            family="fam",
            usage=UsageCost(input_tokens=500_000, output_tokens=250_000),
        )
        entry3 = tracker.record(case_id="c1", task_id="t3", role="researcher", completion=colon)
        self.assertAlmostEqual(entry3.cost_usd, 2.0)

        reported = Completion(
            content="ok",
            model="shared-model",
            provider="prov-a",
            family="fam",
            usage=UsageCost(input_tokens=1_000_000, output_tokens=500_000, cost_usd=0.25),
        )
        entry4 = tracker.record(case_id="c1", task_id="t4", role="researcher", completion=reported)
        self.assertAlmostEqual(entry4.cost_usd, 0.25)

        mapping_router = LLMRouter.from_dict(
            {
                "providers": {},
                "roles": {},
                "pricing_per_million": {
                    "mapped-model": {"input": 1.5, "output": 3.0},
                    "list-model": [0.25, 0.75],
                    "malformed": "ignored",
                },
            }
        )
        self.assertEqual(mapping_router.cost_tracker.pricing_per_million["mapped-model"], (1.5, 3.0))
        self.assertEqual(mapping_router.cost_tracker.pricing_per_million["list-model"], (0.25, 0.75))
        self.assertNotIn("malformed", mapping_router.cost_tracker.pricing_per_million)

    def test_request_json_sets_default_user_agent_without_httpx(self) -> None:
        import sys

        from bounty_hunter import __version__
        from bounty_hunter.llm.providers.base import request_json

        def handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            return 200, {}, {"ok": True}

        srv = _LoopbackServer(handler)
        self.addCleanup(srv.close)

        with mock.patch.dict(sys.modules, {"httpx": None}):
            status, _, data, _ = asyncio.run(
                request_json("GET", f"{srv.base_url}/models", raise_for_status=False)
            )
            self.assertEqual(status, 200)
            self.assertEqual(data, {"ok": True})
            self.assertEqual(srv.requests[-1].headers.get("user-agent"), f"CyberSnipe/{__version__}")

            status, _, _, _ = asyncio.run(
                request_json(
                    "GET",
                    f"{srv.base_url}/models",
                    headers={"User-Agent": "CustomClient/1.0"},
                    raise_for_status=False,
                )
            )
            self.assertEqual(status, 200)
            self.assertEqual(srv.requests[-1].headers.get("user-agent"), "CustomClient/1.0")

        status, _, _, _ = asyncio.run(
            request_json("GET", f"{srv.base_url}/models", raise_for_status=False)
        )
        self.assertEqual(status, 200)
        self.assertEqual(srv.requests[-1].headers.get("user-agent"), f"CyberSnipe/{__version__}")

    def test_failover_on_429_500_and_circuit_breaker_transitions(self) -> None:
        primary_calls = 0
        fallback_calls = 0

        def primary_handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            nonlocal primary_calls
            primary_calls += 1
            if primary_calls == 1:
                return 429, {"Retry-After": "0"}, {"error": "rate limited"}
            return 500, {}, {"error": "internal server error"}

        def fallback_handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            nonlocal fallback_calls
            fallback_calls += 1
            return (
                200,
                {},
                {
                    "model": "qwen-fallback",
                    "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "from-fallback"}}],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 10},
                },
            )

        p_srv = _LoopbackServer(primary_handler)
        f_srv = _LoopbackServer(fallback_handler)
        self.addCleanup(p_srv.close)
        self.addCleanup(f_srv.close)

        now = [100.0]

        async def noop_sleep(_: float) -> None:
            return None

        cfg = {
            "providers": {
                "primary": {
                    "type": "openai_compat",
                    "base_url": f"{p_srv.base_url}/v1",
                    "family": "deepseek",
                    "local": True,
                },
                "fallback": {
                    "type": "openai_compat",
                    "base_url": f"{f_srv.base_url}/v1",
                    "family": "qwen",
                    "local": True,
                },
            },
            "roles": {
                "researcher": {
                    "provider": "primary",
                    "model": "m-primary",
                    "fallbacks": [{"provider": "fallback", "model": "m-fallback"}],
                }
            },
            "circuit_breaker": {
                "failure_threshold": 2,
                "cooldown_seconds": 30,
                "max_cooldown_seconds": 120,
            },
        }
        router = LLMRouter.from_dict(cfg, clock=lambda: now[0], sleep_fn=noop_sleep, max_retries=1)

        # Call 1: primary fails twice (429 then 500), trips breaker OPEN, fails over to fallback
        comp1 = asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="go")]))
        self.assertEqual(comp1.content, "from-fallback")
        self.assertEqual(primary_calls, 2)
        self.assertEqual(fallback_calls, 1)
        self.assertEqual(router.circuit_state("primary", "m-primary"), "OPEN")

        # Call 2 while OPEN: primary is skipped completely (0 new requests to primary)
        comp2 = asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="go2")]))
        self.assertEqual(comp2.content, "from-fallback")
        self.assertEqual(primary_calls, 2)
        self.assertEqual(fallback_calls, 2)

        # Advance clock past cooldown (30s) -> HALF_OPEN probe fails -> re-OPEN with doubled cooldown (60s)
        now[0] += 31.0
        comp3 = asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="go3")]))
        self.assertEqual(comp3.content, "from-fallback")
        self.assertEqual(primary_calls, 3)  # 1 probe hit primary
        self.assertEqual(router.circuit_state("primary", "m-primary"), "OPEN")

        # At +35s (< 60s doubled cooldown), still OPEN
        now[0] += 35.0
        asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="go4")]))
        self.assertEqual(primary_calls, 3)

        # Advance past 60s doubled cooldown and make primary succeed -> HALF_OPEN -> CLOSED
        now[0] += 30.0
        def healthy_primary(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            nonlocal primary_calls
            primary_calls += 1
            return (
                200,
                {},
                {
                    "model": "m-primary",
                    "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "recovered"}}],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 5},
                },
            )
        p_srv_ok = _LoopbackServer(healthy_primary)
        self.addCleanup(p_srv_ok.close)
        router.register_provider(
            OpenAICompatProvider(
                ProviderConfig(
                    name="primary",
                    provider_type="openai_compat",
                    base_url=f"{p_srv_ok.base_url}/v1",
                    family="deepseek",
                    local=True,
                )
            )
        )
        comp_rec = asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="go5")]))
        self.assertEqual(comp_rec.content, "recovered")
        self.assertEqual(router.circuit_state("primary", "m-primary"), "CLOSED")

    def test_escalate_route_health_check_and_secret_redaction_on_401(self) -> None:
        def ok_handler(text: str) -> Callable[[_RecordedRequest], tuple[int, dict[str, str], Any]]:
            def _h(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
                if req.path in ("/health", "/v1/models"):
                    return 200, {}, {"status": "ok"}
                return (
                    200,
                    {},
                    {
                        "model": "m",
                        "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
                        "usage": {"prompt_tokens": 8, "completion_tokens": 4},
                    },
                )
            return _h

        def unauth_handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            return 401, {}, {"error": "Invalid token Bearer super-secret-xyz-999"}

        srv_local = _LoopbackServer(ok_handler("local-fast"))
        srv_esc = _LoopbackServer(ok_handler("escalated-strong"))
        srv_401 = _LoopbackServer(unauth_handler)
        self.addCleanup(srv_local.close)
        self.addCleanup(srv_esc.close)
        self.addCleanup(srv_401.close)

        with mock.patch.dict(os.environ, {"TEST_401_KEY": "super-secret-xyz-999"}):
            router = LLMRouter.from_dict(
                {
                    "providers": {
                        "local": {
                            "type": "openai_compat",
                            "base_url": f"{srv_local.base_url}/v1",
                            "health_url": f"{srv_local.base_url}/health",
                            "family": "llama_cpp",
                            "local": True,
                        },
                        "escalated": {
                            "type": "openai_compat",
                            "base_url": f"{srv_esc.base_url}/v1",
                            "family": "anthropic",
                            "local": True,
                        },
                        "bad_auth": {
                            "type": "openai_compat",
                            "base_url": f"{srv_401.base_url}/v1",
                            "api_key_env": "TEST_401_KEY",
                            "family": "openai",
                            "local": False,
                        },
                    },
                    "roles": {
                        "researcher": {
                            "provider": "local",
                            "model": "default",
                            "escalate_to": "researcher_escalate",
                        },
                        "researcher_escalate": {
                            "provider": "escalated",
                            "model": "claude-sonnet-4-5",
                        },
                        "auth_fail": {
                            "provider": "bad_auth",
                            "model": "gpt-5",
                        },
                    },
                    "cost_caps": {"per_case_usd": 0.0},
                }
            )
            health = asyncio.run(router.health_check())
            self.assertTrue(health["local"])
            self.assertFalse(health["bad_auth"])

            c_local = asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="scan")]))
            self.assertEqual(c_local.content, "local-fast")

            c_esc = asyncio.run(
                router.complete("researcher", [ChatMessage(role="user", content="complex")], escalate=True)
            )
            self.assertEqual(c_esc.content, "escalated-strong")

            with self.assertRaises(AuthLLMError) as ctx:
                asyncio.run(router.complete("auth_fail", [ChatMessage(role="user", content="hi")]))
            self.assertNotIn("super-secret-xyz-999", str(ctx.exception))
            self.assertIn("[REDACTED]", str(ctx.exception))

    def test_family_exclusion_and_parallel_second_opinion_fail_closed(self) -> None:
        def ok_handler(text: str) -> Callable[[_RecordedRequest], tuple[int, dict[str, str], Any]]:
            def _h(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
                return (
                    200,
                    {},
                    {
                        "model": "m",
                        "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                    },
                )

            return _h

        def fail_handler(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
            return 500, {}, {"error": "down"}

        srv_a = _LoopbackServer(ok_handler("opinion-A"))
        srv_b = _LoopbackServer(ok_handler("opinion-B"))
        srv_fail = _LoopbackServer(fail_handler)
        self.addCleanup(srv_a.close)
        self.addCleanup(srv_b.close)
        self.addCleanup(srv_fail.close)

        async def noop_sleep(_: float) -> None:
            return None

        cfg = {
            "providers": {
                "prov_a": {"type": "openai_compat", "base_url": f"{srv_a.base_url}/v1", "family": "anthropic", "local": True},
                "prov_b": {"type": "openai_compat", "base_url": f"{srv_b.base_url}/v1", "family": "gemini", "local": True},
                "prov_c": {"type": "openai_compat", "base_url": f"{srv_fail.base_url}/v1", "family": "deepseek", "local": True},
            },
            "roles": {
                "researcher": {"provider": "prov_a", "model": "claude-sonnet"},
                "reviewer_bad": {
                    "provider": "prov_a",
                    "model": "claude-sonnet",
                    "exclude_family_of_role": "researcher",
                },
                "reviewer": {
                    "provider": "prov_b",
                    "model": "gemini-2.5-pro",
                    "exclude_family_of_role": "researcher",
                },
                "second_opinion": {
                    "candidates": [
                        {"provider": "prov_a", "model": "claude-sonnet"},
                        {"provider": "prov_b", "model": "gemini-2.5-pro"},
                        {"provider": "prov_c", "model": "deepseek-reasoner"},
                    ],
                    "exclude_family_of_role": "reviewer",
                    "min_distinct_families": 2,
                },
            },
        }
        router = LLMRouter.from_dict(cfg, sleep_fn=noop_sleep, max_retries=0)

        # Reviewer mechanically refuses same family as researcher
        with self.assertRaises(FamilyExclusionError):
            asyncio.run(router.complete("reviewer_bad", [ChatMessage(role="user", content="review")]))

        # second_opinion excludes reviewer (gemini), leaving anthropic (prov_a) and deepseek (prov_c, failing 500)
        # Only 1 family answers -> MUST FAIL CLOSED with InsufficientConsensusError!
        with self.assertRaises(InsufficientConsensusError):
            asyncio.run(router.parallel_second_opinion([ChatMessage(role="user", content="challenge")]))

        # Also fail closed when caller excludes both remaining families
        with self.assertRaises(InsufficientConsensusError):
            asyncio.run(
                router.parallel_second_opinion(
                    [ChatMessage(role="user", content="challenge")],
                    exclude_families=["anthropic", "deepseek"],
                    min_families=2,
                )
            )

    def test_parallel_second_opinion_succeeds_with_two_distinct_healthy_families(self) -> None:
        def ok_handler(text: str) -> Callable[[_RecordedRequest], tuple[int, dict[str, str], Any]]:
            def _h(req: _RecordedRequest) -> tuple[int, dict[str, str], Any]:
                return (
                    200,
                    {},
                    {
                        "model": "m",
                        "choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                    },
                )

            return _h

        srv_ds = _LoopbackServer(ok_handler("CONCUR-deepseek"))
        srv_qw = _LoopbackServer(ok_handler("CONCUR-qwen"))
        srv_gem = _LoopbackServer(ok_handler("reviewer-gemini"))
        self.addCleanup(srv_ds.close)
        self.addCleanup(srv_qw.close)
        self.addCleanup(srv_gem.close)

        cfg = {
            "providers": {
                "gemini": {"type": "openai_compat", "base_url": f"{srv_gem.base_url}/v1", "family": "gemini", "local": True},
                "deepseek": {"type": "openai_compat", "base_url": f"{srv_ds.base_url}/v1", "family": "deepseek", "local": True},
                "qwen": {"type": "openai_compat", "base_url": f"{srv_qw.base_url}/v1", "family": "qwen", "local": True},
            },
            "roles": {
                "reviewer": {"provider": "gemini", "model": "gemini-2.5-pro"},
                "second_opinion": {
                    "candidates": [
                        {"provider": "gemini", "model": "gemini-2.5-pro"},
                        {"provider": "deepseek", "model": "deepseek-reasoner"},
                        {"provider": "qwen", "model": "qwen3-coder"},
                    ],
                    "exclude_family_of_role": "reviewer",
                    "min_distinct_families": 2,
                },
            },
        }
        router = LLMRouter.from_dict(cfg)
        opinions = asyncio.run(
            router.parallel_second_opinion([ChatMessage(role="user", content="challenge PASS")])
        )
        self.assertEqual(len(opinions), 2)
        families = {c.family for c in opinions}
        self.assertEqual(families, {"deepseek", "qwen"})

    def test_from_yaml_loads_routing_example_config(self) -> None:
        example = Path(__file__).resolve().parent.parent / "config" / "routing.example.yaml"
        router = LLMRouter.from_yaml(example)
        for role in (
            "scout",
            "browser_worker",
            "lead_analyst",
            "planner",
            "researcher",
            "researcher_escalate",
            "fixer",
            "report_writer",
            "reviewer",
            "second_opinion",
        ):
            self.assertIn(role, router.roles)
        self.assertEqual(router.providers, {})
        self.assertEqual(router.roles["researcher"].provider, "")
        self.assertEqual(router.roles["researcher"].model, "")
        self.assertEqual(
            router.cost_tracker.pricing_per_million["deepseek-v4.1-flash"], (0.30, 1.20)
        )
        self.assertEqual(router.cost_tracker.pricing_per_million["glm-5.3"], (1.40, 4.40))
        self.assertEqual(router.cost_tracker.pricing_per_million["mimo-v2.6-pro"], (0.435, 0.87))

    def test_half_open_probe_releases_on_permanent_error_cancelled_and_missing_provider(self) -> None:
        now = [100.0]

        async def noop_sleep(_: float) -> None:
            return None

        class FlakyProbeProvider:
            def __init__(self, name: str, family: str) -> None:
                self.provider_name = name
                self.family = family
                self.is_local = True
                self.mode = "transient"

            async def complete(self, *args: Any, **kwargs: Any) -> Completion:
                if self.mode == "transient":
                    raise TransientLLMError("500 down", provider=self.provider_name, model="m")
                if self.mode == "permanent":
                    raise PermanentLLMError("400 bad schema", provider=self.provider_name, model="m")
                if self.mode == "cancel":
                    raise asyncio.CancelledError()
                return Completion(content="ok", model="m", provider=self.provider_name, family=self.family)

            async def health_check(self) -> bool:
                return True

        prov = FlakyProbeProvider("p1", "deepseek")
        router = LLMRouter.from_dict(
            {
                "providers": {},
                "roles": {"researcher": {"provider": "p1", "model": "m", "family": "deepseek"}},
                "circuit_breaker": {"failure_threshold": 1, "cooldown_seconds": 10},
            },
            clock=lambda: now[0],
            sleep_fn=noop_sleep,
            max_retries=0,
        )
        router.register_provider(prov)  # type: ignore[arg-type]

        # Trip breaker OPEN
        with self.assertRaises(TransientLLMError):
            asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="1")]))
        self.assertEqual(router.circuit_state("p1", "m"), "OPEN")

        # Advance to HALF_OPEN, raise PermanentLLMError -> probe_in_flight must reset
        now[0] += 11.0
        prov.mode = "permanent"
        with self.assertRaises(PermanentLLMError):
            asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="2")]))
        self.assertTrue(router.circuit_breaker.can_attempt("p1", "m"))

        # Raise CancelledError during HALF_OPEN probe -> probe_in_flight must reset
        prov.mode = "cancel"
        with self.assertRaises(asyncio.CancelledError):
            asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="3")]))
        self.assertTrue(router.circuit_breaker.can_attempt("p1", "m"))

        # Missing provider during HALF_OPEN probe -> probe_in_flight must reset
        router.providers.pop("p1")
        with self.assertRaises(PermanentLLMError):
            asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="4")]))
        self.assertTrue(router.circuit_breaker.can_attempt("p1", "m"))

        # Re-register healthy provider -> probe succeeds and closes breaker
        prov.mode = "ok"
        router.register_provider(prov)  # type: ignore[arg-type]
        comp = asyncio.run(router.complete("researcher", [ChatMessage(role="user", content="5")]))
        self.assertEqual(comp.content, "ok")
        self.assertEqual(router.circuit_state("p1", "m"), "CLOSED")

    def test_parallel_second_opinion_rejects_excluded_completion_family(self) -> None:
        class SpoofedFamilyProvider:
            def __init__(self, name: str, config_family: str, returned_family: str) -> None:
                self.provider_name = name
                self.family = config_family
                self.returned_family = returned_family
                self.is_local = True

            async def complete(self, *args: Any, **kwargs: Any) -> Completion:
                return Completion(
                    content="ok",
                    model="m",
                    provider=self.provider_name,
                    family=self.returned_family,
                )

            async def health_check(self) -> bool:
                return True

        router = LLMRouter.from_dict(
            {
                "providers": {},
                "roles": {
                    "reviewer": {"provider": "rev", "model": "g", "family": "gemini"},
                    "second_opinion": {
                        "candidates": [
                            {"provider": "ds", "model": "m1", "family": "deepseek"},
                            {"provider": "qw", "model": "m2", "family": "qwen"},
                        ],
                        "exclude_family_of_role": "reviewer",
                        "min_distinct_families": 2,
                    },
                },
            }
        )
        router.register_provider(SpoofedFamilyProvider("rev", "gemini", "gemini"))  # type: ignore[arg-type]
        router.register_provider(SpoofedFamilyProvider("ds", "deepseek", "deepseek"))  # type: ignore[arg-type]
        # Candidate claims qwen in config, but response reports excluded reviewer family "gemini"
        router.register_provider(SpoofedFamilyProvider("qw", "qwen", "gemini"))  # type: ignore[arg-type]

        with self.assertRaises(InsufficientConsensusError):
            asyncio.run(router.parallel_second_opinion([ChatMessage(role="user", content="check")]))


if __name__ == "__main__":
    unittest.main()
