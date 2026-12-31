"""Regression tests for per-turn watchdog stagnation accounting and harness progress signals."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

import yaml

from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import Hypothesis, Role, WatchdogAction
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.harnesses.base import WorkerRequest
from bounty_hunter.harnesses.mcp_server import MCPServer
from bounty_hunter.harnesses.native import NativeHarness
from bounty_hunter.llm.cost_tracker import CostTracker
from bounty_hunter.llm.providers.base import LLMProvider
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage, Completion, LLMRoute, ToolCall, ToolDef
from bounty_hunter.sandboxes.base import CommandResult, ExecutionSandbox, PreflightResult, SandboxSpec

WORKSPACE = Path(__file__).resolve().parents[1]


class _ScriptedProvider(LLMProvider):
    """Deterministic async mock LLMProvider returning scripted Completions."""

    def __init__(self, responses: Sequence[Completion], *, name: str = "mock_local", family: str = "llama_cpp") -> None:
        self._name = name
        self._family = family
        self._responses = list(responses)
        self.calls: list[tuple[list[ChatMessage], list[ToolDef]]] = []

    @property
    def provider_name(self) -> str:
        return self._name

    @property
    def family(self) -> str:
        return self._family

    @property
    def is_local(self) -> bool:
        return True

    async def health_check(self) -> bool:
        return True

    async def complete(
        self,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolDef] = (),
        *,
        model: str,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        response_format: Optional[Mapping[str, Any]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Completion:
        self.calls.append((list(messages), list(tools)))
        if not self._responses:
            return Completion(content="done", model=model, provider=self._name, family=self._family)
        comp = self._responses.pop(0)
        return Completion(
            content=comp.content,
            tool_calls=comp.tool_calls,
            finish_reason=comp.finish_reason,
            model=comp.model or model,
            provider=comp.provider or self._name,
            family=comp.family or self._family,
            usage=comp.usage,
        )


def _make_router(responses: Sequence[Completion]) -> tuple[LLMRouter, _ScriptedProvider]:
    prov = _ScriptedProvider(responses)
    routes = {
        role: LLMRoute(role=role, provider="mock_local", model="local-test", family="llama_cpp")
        for role in (
            "scout",
            "lead_analyst",
            "planner",
            "researcher",
            "fixer",
            "report_writer",
            "reviewer",
            "second_opinion",
            "submitter",
        )
    }
    router = LLMRouter({"mock_local": prov}, routes, cost_tracker=CostTracker())
    return router, prov


class _ScriptedSandbox(ExecutionSandbox):
    """Offline sandbox whose command results are deterministic functions of the request."""

    def __init__(
        self,
        spec: SandboxSpec,
        responder: Callable[[str, Optional[str]], CommandResult],
    ) -> None:
        self._spec = spec
        self._responder = responder
        self.commands: list[str] = []
        self.requests: list[tuple[str, Optional[str]]] = []

    @property
    def spec(self) -> SandboxSpec:
        return self._spec

    @property
    def is_isolated(self) -> bool:
        return True

    def preflight(self) -> PreflightResult:
        return PreflightResult(ok=True)

    def execute(
        self,
        command: str,
        *,
        cwd: Optional[str] = None,
        timeout: Optional[int] = None,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        self.commands.append(command)
        self.requests.append((command, stdin_data))
        return self._responder(command, stdin_data)

    def cleanup(self) -> None:
        return None


def _make_case_dir(tmp: str, case_id: str) -> Path:
    case_dir = Path(tmp).resolve()
    HypothesisChecklist(
        case_id=case_id,
        hypotheses=[Hypothesis(id="H1", statement="Only branch", status="testing", branch_id="br-1")],
    ).save(case_dir)
    return case_dir


def _run_native(
    case_dir: Path,
    responses: Sequence[Completion],
    responder: Callable[[str, Optional[str]], CommandResult],
    watchdog: Watchdog,
    *,
    events: Optional[list[Any]] = None,
) -> tuple[Any, _ScriptedSandbox]:
    sandbox = _ScriptedSandbox(SandboxSpec(task_id="t-progress", workspace=case_dir), responder)
    router, _ = _make_router(responses)
    harness = NativeHarness(
        router=router,
        sandbox_factory=lambda spec: sandbox,
        watchdog=watchdog,
        budget_scaler=BudgetScaler(),
    )
    outcome = asyncio.run(
        harness.execute(
            WorkerRequest(
                task_id="t-progress",
                case_id=case_dir.name,
                role=Role.RESEARCHER,
                prompt="Investigate H1.",
                case_dir=case_dir,
                branch_id="br-1",
                hypothesis_id="H1",
            ),
            on_event=events.append if events is not None else None,
        )
    )
    return outcome, sandbox


class WatchdogTurnProgressTests(unittest.TestCase):
    def test_watchdog_defaults_deferred_idle_and_turn_accounting(self):
        self.assertEqual(Watchdog().max_idle_turns, 12)

        wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=4)
        ev1 = wd.record_action(
            "t1", "b-loop", "sandbox_exec", {"command": "id"}, "same",
            has_progress=False, advance_idle=False,
        )
        ev2 = wd.record_action(
            "t1", "b-loop", "sandbox_exec", {"command": "id"}, "same",
            has_progress=False, advance_idle=False,
        )
        ev3 = wd.record_action(
            "t1", "b-loop", "sandbox_exec", {"command": "id"}, "same",
            has_progress=False, advance_idle=False,
        )
        self.assertEqual(ev1.action, WatchdogAction.ALLOW)
        self.assertEqual(ev2.action, WatchdogAction.WARN)
        self.assertEqual(ev3.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("action loop", ev3.reason.lower())
        self.assertEqual(ev3.layer, 1)
        self.assertEqual(wd.idle_turns("b-loop"), 0)
        self.assertTrue(all(ev.idle_turns == 0 for ev in (ev1, ev2, ev3)))

        for expected in (1, 2, 3):
            ev = wd.record_turn("t1", "b-turn", has_progress=False)
            self.assertEqual(ev.action, WatchdogAction.ALLOW)
            self.assertEqual(ev.idle_turns, expected)
        ev_progress = wd.record_turn("t1", "b-turn", has_progress=True)
        self.assertEqual(ev_progress.action, WatchdogAction.ALLOW)
        self.assertEqual(ev_progress.idle_turns, 0)
        self.assertEqual(wd.idle_turns("b-turn"), 0)

        for expected in (1, 2, 3):
            self.assertEqual(wd.record_turn("t1", "b-turn", has_progress=False).idle_turns, expected)
        ev_kill = wd.record_turn("t1", "b-turn", has_progress=False)
        self.assertEqual(ev_kill.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("stagnation", ev_kill.reason.lower())
        self.assertEqual(ev_kill.idle_turns, 4)

    def test_native_counts_idle_per_model_turn_not_per_tool_call(self):
        def responder(command: str, stdin_data: Optional[str]) -> CommandResult:
            return CommandResult(returncode=1, output="failed")

        with tempfile.TemporaryDirectory(prefix="bh-idle-turns-") as tmp:
            case_dir = _make_case_dir(tmp, "c-idle-turns")
            responses = [
                Completion(tool_calls=tuple(
                    ToolCall(id=f"f{i}", name="sandbox_exec", arguments={"command": f"false-{i}"})
                    for i in range(5)
                )),
                Completion(content="done"),
            ]
            outcome, sandbox = _run_native(
                case_dir,
                responses,
                responder,
                Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=3),
            )
            self.assertEqual(outcome.status, "completed")
            self.assertEqual(len(sandbox.commands), 5)
            self.assertFalse(any(ev.action == WatchdogAction.KILL_BRANCH for ev in outcome.watchdog_events))
            self.assertEqual(max(ev.idle_turns for ev in outcome.watchdog_events), 1)

    def test_native_new_success_output_resets_idle_and_duplicate_output_does_not(self):
        def reset_responder(command: str, stdin_data: Optional[str]) -> CommandResult:
            if "fail" in command:
                return CommandResult(returncode=1, output="ERR")
            return CommandResult(returncode=0, output="FRESH-OUTPUT")

        with tempfile.TemporaryDirectory(prefix="bh-reset-") as tmp:
            case_dir = _make_case_dir(tmp, "c-reset")
            events: list[Any] = []
            responses = [
                Completion(tool_calls=(ToolCall(id="r1", name="sandbox_exec", arguments={"command": "fail-a"}),)),
                Completion(tool_calls=(ToolCall(id="r2", name="sandbox_exec", arguments={"command": "scan"}),)),
                Completion(tool_calls=(ToolCall(id="r3", name="sandbox_exec", arguments={"command": "fail-b"}),)),
                Completion(content="done"),
            ]
            outcome, _ = _run_native(
                case_dir,
                responses,
                reset_responder,
                Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=2),
                events=events,
            )
            self.assertEqual(outcome.status, "completed")
            self.assertFalse(any(ev.action == WatchdogAction.KILL_BRANCH for ev in outcome.watchdog_events))
            scan_events = [
                ev for ev in events
                if ev.tool == "sandbox_exec" and ev.arguments.get("command") == "scan"
            ]
            self.assertEqual(len(scan_events), 1)
            self.assertTrue(scan_events[0].has_progress)

        def same_output_responder(command: str, stdin_data: Optional[str]) -> CommandResult:
            return CommandResult(returncode=0, output="SAME-OUTPUT")

        with tempfile.TemporaryDirectory(prefix="bh-dup-output-") as tmp:
            case_dir = _make_case_dir(tmp, "c-dup-output")
            events = []
            responses = [
                Completion(tool_calls=(ToolCall(id="d1", name="sandbox_exec", arguments={"command": "cmd-a"}),)),
                Completion(tool_calls=(ToolCall(id="d2", name="sandbox_exec", arguments={"command": "cmd-b"}),)),
                Completion(tool_calls=(ToolCall(id="d3", name="sandbox_exec", arguments={"command": "cmd-c"}),)),
            ]
            outcome, _ = _run_native(
                case_dir,
                responses,
                same_output_responder,
                Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=2),
                events=events,
            )
            self.assertEqual(outcome.status, "killed_by_watchdog")
            self.assertTrue(any("stagnation" in ev.reason.lower() for ev in outcome.watchdog_events))
            tool_events = [ev for ev in events if ev.tool == "sandbox_exec"]
            self.assertEqual([ev.has_progress for ev in tool_events], [True, False, False])

        with tempfile.TemporaryDirectory(prefix="bh-loop-output-") as tmp:
            case_dir = _make_case_dir(tmp, "c-loop-output")
            responses = [
                Completion(tool_calls=(ToolCall(id="l1", name="sandbox_exec", arguments={"command": "same-cmd"}),)),
                Completion(tool_calls=(ToolCall(id="l2", name="sandbox_exec", arguments={"command": "same-cmd"}),)),
                Completion(tool_calls=(ToolCall(id="l3", name="sandbox_exec", arguments={"command": "same-cmd"}),)),
            ]
            outcome, sandbox = _run_native(
                case_dir,
                responses,
                same_output_responder,
                Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=12),
            )
            self.assertEqual(outcome.status, "killed_by_watchdog")
            self.assertEqual(len(sandbox.commands), 2)
            kill_events = [ev for ev in outcome.watchdog_events if ev.action == WatchdogAction.KILL_BRANCH]
            self.assertTrue(kill_events)
            self.assertIn("action loop", kill_events[-1].reason.lower())

    def test_native_search_files_match_counts_as_progress_once(self):
        def responder(command: str, stdin_data: Optional[str]) -> CommandResult:
            req = json.loads(stdin_data or "{}")
            if req.get("pattern") == "nomatch":
                return CommandResult(returncode=0, output="NO_MATCHES")
            return CommandResult(returncode=0, output="target.py:2: return eval(x)")

        with tempfile.TemporaryDirectory(prefix="bh-search-progress-") as tmp:
            case_dir = _make_case_dir(tmp, "c-search-progress")
            events = []
            responses = [
                Completion(tool_calls=(ToolCall(
                    id="s1", name="search_files", arguments={"pattern": "hit", "path": "."},
                ),)),
                Completion(tool_calls=(ToolCall(
                    id="s2", name="search_files", arguments={"pattern": "hit-again", "path": "."},
                ),)),
                Completion(tool_calls=(ToolCall(
                    id="s3", name="search_files", arguments={"pattern": "nomatch", "path": "."},
                ),)),
            ]
            outcome, sandbox = _run_native(
                case_dir,
                responses,
                responder,
                Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=2),
                events=events,
            )
            self.assertEqual(len(sandbox.commands), 3)
            search_events = [ev for ev in events if ev.tool == "search_files"]
            self.assertEqual([ev.has_progress for ev in search_events], [True, False, False])
            self.assertEqual(outcome.status, "killed_by_watchdog")
            self.assertTrue(any("stagnation" in ev.reason.lower() for ev in outcome.watchdog_events))

    def test_mcp_sandbox_exec_progress_resets_idle_and_repeated_output_loops(self):
        def _call(srv: MCPServer, req_id: int, command: str) -> dict[str, Any]:
            raw = srv.handle_json_line(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "method": "tools/call",
                        "params": {"name": "sandbox_exec", "arguments": {"command": command}},
                    }
                )
            )
            assert raw is not None
            return json.loads(raw)["result"]

        def reset_responder(command: str, stdin_data: Optional[str]) -> CommandResult:
            if command == "ok-one":
                return CommandResult(returncode=0, output="FRESH-1")
            return CommandResult(returncode=1, output=f"ERR:{command}")

        with tempfile.TemporaryDirectory(prefix="bh-mcp-progress-") as tmp:
            case_dir = _make_case_dir(tmp, "c-mcp-progress")
            sandbox = _ScriptedSandbox(
                SandboxSpec(task_id="mcp-progress", workspace=case_dir),
                reset_responder,
            )
            wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=2)
            srv = MCPServer(
                case_dir=case_dir,
                sandbox=sandbox,
                watchdog=wd,
                task_id="mcp-progress",
                branch_id="br-1",
            )
            r1 = _call(srv, 1, "fail-one")
            self.assertFalse(r1["isError"])
            self.assertEqual(wd.idle_turns("br-1"), 1)

            r2 = _call(srv, 2, "ok-one")
            self.assertFalse(r2["isError"])
            parsed2 = json.loads(r2["content"][0]["text"])
            self.assertEqual(parsed2["output"], "FRESH-1")
            self.assertEqual(parsed2["watchdog"], "allow")
            self.assertEqual(wd.idle_turns("br-1"), 0)

            r3 = _call(srv, 3, "fail-two")
            self.assertFalse(r3["isError"])
            self.assertEqual(wd.idle_turns("br-1"), 1)

        def static_responder(command: str, stdin_data: Optional[str]) -> CommandResult:
            return CommandResult(returncode=0, output="STATIC")

        with tempfile.TemporaryDirectory(prefix="bh-mcp-loop-") as tmp:
            case_dir = _make_case_dir(tmp, "c-mcp-loop")
            sandbox = _ScriptedSandbox(
                SandboxSpec(task_id="mcp-loop", workspace=case_dir),
                static_responder,
            )
            wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=12)
            srv = MCPServer(
                case_dir=case_dir,
                sandbox=sandbox,
                watchdog=wd,
                task_id="mcp-loop",
                branch_id="br-1",
            )
            first = _call(srv, 1, "id")
            second = _call(srv, 2, "id")
            third = _call(srv, 3, "id")
            self.assertFalse(first["isError"])
            self.assertFalse(second["isError"])
            self.assertEqual(json.loads(second["content"][0]["text"])["watchdog"], "warn")
            self.assertTrue(third["isError"])
            self.assertIn("KILL_BRANCH", third["content"][0]["text"])
            self.assertIn("action loop", third["content"][0]["text"].lower())
            self.assertEqual(len(sandbox.commands), 2)

    def test_example_pipeline_config_uses_twelve_idle_turns(self):
        cfg = yaml.safe_load((WORKSPACE / "config" / "pipeline.example.yaml").read_text(encoding="utf-8"))
        self.assertEqual(cfg["watchdog"]["max_idle_turns"], 12)


if __name__ == "__main__":
    unittest.main()
