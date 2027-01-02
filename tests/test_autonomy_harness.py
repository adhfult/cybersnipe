"""Offline integration tests for NativeHarness autonomy wiring."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.autonomy.context import SessionStore  # noqa: E402
from bounty_hunter.autonomy.memory import WorkspaceMemory  # noqa: E402
from bounty_hunter.autonomy.operator_inbox import OperatorInbox  # noqa: E402
from bounty_hunter.harnesses.base import WorkerRequest  # noqa: E402
from bounty_hunter.harnesses.native import NativeHarness  # noqa: E402
from bounty_hunter.llm.types import Completion, ToolCall  # noqa: E402


class _FakeRouter:
    def __init__(self, completions):
        self._completions = list(completions)
        self.calls = []
        self.cost_tracker = SimpleNamespace(
            get_case_spend=lambda case_id: 0.0,
            get_case_tokens=lambda case_id: 0,
        )

    async def complete(self, role, messages, tools, **kwargs):
        self.calls.append(
            {
                "role": role,
                "messages": list(messages),
                "tools": list(tools),
                **kwargs,
            }
        )
        if self._completions:
            return self._completions.pop(0)
        return Completion(
            content="done",
            model="mock",
            provider="mock",
            family="llama_cpp",
        )


class _FakeSandbox:
    def __init__(self, spec):
        self.spec = spec
        self.cleaned = False

    def preflight(self):
        return SimpleNamespace(ok=True, details="ok")

    async def aexecute(self, *args, **kwargs):
        raise AssertionError("unexpected sandbox execution")

    def cleanup(self):
        self.cleaned = True


class NativeHarnessAutonomyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()
        config_dir = self.ws / "config"
        config_dir.mkdir()
        (config_dir / "pipeline.yaml").write_text(
            "autonomy:\n"
            "  skills_enabled: true\n"
            "  memory_enabled: true\n"
            "  context_compaction_enabled: true\n"
            "  context_max_tokens: 48000\n"
            "  operator_inbox_enabled: true\n"
            "  typed_tools_enabled: false\n",
            encoding="utf-8",
        )
        skill_dir = self.ws / "skills" / "demo-runbook"
        skill_dir.mkdir(parents=True)
        (skill_dir / "SKILL.md").write_text(
            "---\nname: demo-runbook\ndescription: Demo methodology checklist\n---\n\nCheck ids carefully.\n",
            encoding="utf-8",
        )
        WorkspaceMemory(self.ws).remember(
            "billing rejects duplicate X-Org header",
            key="billing-note",
            tags=["billing"],
        )
        self.case_dir = self.ws / "cases" / "c1"
        self.case_dir.mkdir(parents=True)
        self.case_dir.joinpath("scope.json").write_text(
            json.dumps(
                {
                    "platform": "hackerone",
                    "handle": "example",
                    "program_name": "Example",
                    "status": "active",
                    "verified_at": "2027-01-01T00:00:00Z",
                    "in_scope": ["app.example.test"],
                    "out_of_scope": [],
                }
            ),
            encoding="utf-8",
        )

    def test_skills_memory_steering_tools_and_resumed_checkpoint(self) -> None:
        task_id = "task-autonomy-1"
        OperatorInbox(self.ws).add_steering(
            "Check tenant B for cross-tenant access",
            case_id="c1",
            task_id=task_id,
        )
        router = _FakeRouter(
            [
                Completion(content="first pass complete", model="mock", provider="mock", family="llama_cpp"),
                Completion(content="second pass complete", model="mock", provider="mock", family="llama_cpp"),
            ]
        )
        harness = NativeHarness(router=router, sandbox_factory=_FakeSandbox)
        req = WorkerRequest(
            task_id=task_id,
            case_id="c1",
            role="researcher",
            prompt="Investigate billing IDOR.",
            case_dir=self.case_dir,
            workspace_dir=self.ws,
        )

        outcome = asyncio.run(harness.execute(req))
        self.assertEqual(outcome.status, "completed")
        self.assertEqual(len(router.calls), 1)
        call = router.calls[0]
        system = call["messages"][0].content
        self.assertIn("demo-runbook", system)
        self.assertIn("UNTRUSTED REFERENCE DATA", system)
        self.assertIn("billing rejects duplicate X-Org header", system)
        self.assertTrue(
            any("Check tenant B for cross-tenant access" in m.content for m in call["messages"])
        )
        tool_names = {tool.name for tool in call["tools"]}
        for expected in ("park", "remember", "recall", "list_skills", "load_skill"):
            self.assertIn(expected, tool_names)

        # Session checkpoint was written after the turn.
        session_store = SessionStore(self.ws)
        saved = session_store.load_session(task_id)
        self.assertIsNotNone(saved)
        self.assertGreaterEqual(len(saved.get("messages", [])), 2)

        # A follow-up run resumes the saved transcript and does not receive
        # the already-consumed steering message again.
        follow = WorkerRequest(
            task_id=task_id,
            case_id="c1",
            role="researcher",
            prompt="Continue investigating billing IDOR.",
            case_dir=self.case_dir,
            workspace_dir=self.ws,
        )
        outcome2 = asyncio.run(harness.execute(follow))
        self.assertEqual(outcome2.status, "completed")
        self.assertEqual(len(router.calls), 2)
        resumed_messages = router.calls[1]["messages"]
        self.assertIn("Investigate billing IDOR.", str([m.content for m in resumed_messages]))
        steering_hits = [
            m.content
            for m in resumed_messages
            if "Check tenant B for cross-tenant access" in str(m.content)
        ]
        self.assertEqual(len(steering_hits), 1)

    def test_park_tool_records_operator_handoff_without_executing(self) -> None:
        router = _FakeRouter(
            [
                Completion(
                    content="",
                    model="mock",
                    provider="mock",
                    family="llama_cpp",
                    tool_calls=[
                        ToolCall(
                            id="call-1",
                            name="park",
                            arguments={
                                "title": "Need owner approval for submission",
                                "kind": "submit",
                                "action_needed": "Review report",
                            },
                        )
                    ],
                ),
                Completion(content="parked and stopping", model="mock", provider="mock", family="llama_cpp"),
            ]
        )
        harness = NativeHarness(router=router, sandbox_factory=_FakeSandbox)
        req = WorkerRequest(
            task_id="task-park-1",
            case_id="c1",
            role="researcher",
            prompt="Try a finding and park submission.",
            case_dir=self.case_dir,
            workspace_dir=self.ws,
        )
        outcome = asyncio.run(harness.execute(req))
        self.assertEqual(outcome.status, "completed")
        items = OperatorInbox(self.ws).list_items(status="open")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].kind, "submit")
        self.assertEqual(items[0].status, "open")
        self.assertNotEqual(getattr(items[0], "decision", None), "approve")

    def test_online_autonomy_prompt_injects_rules_and_cues(self) -> None:
        router = _FakeRouter(
            [
                Completion(content="done", model="mock", provider="mock", family="llama_cpp")
            ]
        )
        harness = NativeHarness(router=router, sandbox_factory=_FakeSandbox)
        req = WorkerRequest(
            task_id="task-rules-1",
            case_id="c1",
            role="researcher",
            prompt="Hunt online inside the active grant.",
            case_dir=self.case_dir,
            workspace_dir=self.ws,
        )
        outcome = asyncio.run(harness.execute(req))
        self.assertEqual(outcome.status, "completed")
        system = router.calls[0]["messages"][0].content
        self.assertIn("Security-check methodology rules", system)
        self.assertIn("web-authorization-differential", system)
        self.assertIn("without waiting for per-request approval", system)
        cues = harness._playbook_cue_suffix(
            {"url": "https://app.example.test/api"},
            "JSESSIONID=abc com.alibaba.fastjson.JSONException",
            {"playbook_cues_enabled": True},
        )
        self.assertIn("METHODOLOGY CUES", cues)
        self.assertIn("fastjson-deserialization", cues)
        disabled = harness._playbook_cue_suffix(
            {"url": "https://app.example.test/api"},
            "JSESSIONID=abc com.alibaba.fastjson.JSONException",
            {"playbook_cues_enabled": False},
        )
        self.assertEqual(disabled, "")


if __name__ == "__main__":
    unittest.main()
