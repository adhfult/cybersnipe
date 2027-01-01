"""Focused tests for reasoning replay, length continuation, and context edges."""

from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace
from typing import Any, Callable

from bounty_hunter.autonomy import context as ctx
from bounty_hunter.harnesses.base import WorkerRequest
from bounty_hunter.harnesses.native import NativeHarness
from bounty_hunter.llm.providers.base import messages_to_openai_dicts
from bounty_hunter.llm.providers.openai_compat import OpenAICompatProvider
from bounty_hunter.llm.types import ChatMessage, Completion, ProviderConfig, ToolCall


class _LoopbackServer:
    def __init__(self, handler: Callable[[dict[str, Any]], Any]) -> None:
        self.requests: list[dict[str, Any]] = []
        outer = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                body = json.loads(raw.decode("utf-8")) if raw else {}
                outer.requests.append({"path": self.path, "body": body})
                response = handler(body)
                encoded = json.dumps(response).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.05),
            daemon=True,
        )
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def _chat_response(message: dict[str, Any], finish_reason: str = "stop") -> dict[str, Any]:
    return {
        "model": "local-model",
        "choices": [{"index": 0, "finish_reason": finish_reason, "message": message}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


class _FakeRouter:
    def __init__(self, completions: list[Completion]) -> None:
        self._completions = list(completions)
        self.calls: list[dict[str, Any]] = []
        self.cost_tracker = SimpleNamespace(
            get_case_spend=lambda case_id: 0.0,
            get_case_tokens=lambda case_id: 0,
        )

    async def complete(self, role: str, messages: Any, tools: Any, **kwargs: Any) -> Completion:
        self.calls.append({"role": role, "messages": list(messages), "tools": list(tools), **kwargs})
        if not self._completions:
            raise AssertionError("router ran out of scripted completions")
        return self._completions.pop(0)


class _CountingSandbox:
    def __init__(self, spec: Any) -> None:
        self.spec = spec
        self.commands: list[str] = []
        self.cleaned = False

    def preflight(self) -> Any:
        return SimpleNamespace(ok=True, details="ok")

    async def aexecute(self, command: str, **kwargs: Any) -> Any:
        self.commands.append(command)
        return SimpleNamespace(
            returncode=0,
            output=f"RAN:{command}\n",
            timed_out=False,
        )

    def cleanup(self) -> None:
        self.cleaned = True


def _make_case(tmp_path: Any) -> Any:
    case_dir = tmp_path / "case"
    case_dir.mkdir()
    return case_dir


def _run_harness(
    tmp_path: Any,
    completions: list[Completion],
    *,
    autonomy: dict[str, Any] | None = None,
    events: list[Any] | None = None,
) -> tuple[Any, _FakeRouter, _CountingSandbox]:
    case_dir = _make_case(tmp_path)
    router = _FakeRouter(completions)
    sandbox = _CountingSandbox(None)
    cfg = {
        "typed_tools_enabled": False,
        "history_enabled": False,
        "notes_enabled": False,
        "operator_inbox_enabled": False,
    }
    if autonomy:
        cfg.update(autonomy)
    harness = NativeHarness(
        router=router,
        sandbox_factory=lambda spec: sandbox,
        autonomy_config=cfg,
    )
    req = WorkerRequest(
        task_id="task-r",
        case_id="case-r",
        role="researcher",
        prompt="Investigate the target.",
        case_dir=case_dir,
        workspace_dir=tmp_path,
    )
    outcome = asyncio.run(harness.execute(req, on_event=(events.append if events is not None else None)))
    return outcome, router, sandbox


def test_openai_compat_parses_reasoning_and_replays_reasoning_content() -> None:
    responses = [
        _chat_response(
            {
                "role": "assistant",
                "content": "answer one",
                "reasoning_content": "  think step by step  ",
            }
        ),
        _chat_response(
            {
                "role": "assistant",
                "content": "answer two",
                "reasoning": {"text": "mapping thought"},
            }
        ),
        _chat_response({"role": "assistant", "content": "plain answer"}),
    ]
    server = _LoopbackServer(lambda _body: responses.pop(0))
    try:
        provider = OpenAICompatProvider(
            ProviderConfig(
                name="local_llama",
                provider_type="openai_compat",
                base_url=f"{server.base_url}/v1",
                family="llama_cpp",
                local=True,
            )
        )
        first = asyncio.run(
            provider.complete([ChatMessage(role="user", content="q1")], model="default")
        )
        assert first.reasoning == "think step by step"
        assert first.to_dict()["reasoning"] == "think step by step"

        replay_messages = [
            ChatMessage(role="user", content="q1", metadata={"reasoning_content": "user leak"}),
            ChatMessage(
                role="assistant",
                content="answer one",
                metadata={"reasoning_content": first.reasoning, "secret_key": "do-not-send"},
            ),
            ChatMessage(role="user", content="q2", metadata={"reasoning_content": "must not leak"}),
            ChatMessage(
                role="tool",
                name="sandbox_exec",
                tool_call_id="c1",
                content="result",
                metadata={"reasoning": "tool must not leak"},
            ),
        ]
        second = asyncio.run(provider.complete(replay_messages, model="default"))
        assert second.reasoning == "mapping thought"

        wire = server.requests[1]["body"]["messages"]
        assert "reasoning_content" not in wire[0]
        assert wire[1]["reasoning_content"] == "think step by step"
        assert "secret_key" not in wire[1]
        assert "metadata" not in wire[1]
        assert "reasoning_content" not in wire[2]
        assert "reasoning_content" not in wire[3]

        fallback_messages = [
            ChatMessage(role="user", content="q3"),
            ChatMessage(
                role="assistant",
                content="prior",
                metadata={"reasoning": "fallback thought"},
            ),
        ]
        third = asyncio.run(provider.complete(fallback_messages, model="default"))
        assert third.reasoning == ""
        assert "reasoning" not in third.to_dict()
        wire3 = server.requests[2]["body"]["messages"]
        assert wire3[1]["reasoning_content"] == "fallback thought"
        assert "reasoning" not in wire3[1]

        # Mapping/list reasoning shapes are safely normalized.
        list_reasoning = provider._parse_response(
            {
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "role": "assistant",
                            "content": "ok",
                            "reasoning": [{"type": "reasoning", "text": "one"}, {"text": "two"}],
                        },
                    }
                ]
            },
            "default",
            1.0,
        )
        assert list_reasoning.reasoning == "one\ntwo"
    finally:
        server.close()


def test_messages_to_openai_dicts_only_replays_assistant_reasoning() -> None:
    messages = [
        ChatMessage(role="system", content="sys", metadata={"reasoning_content": "no"}),
        ChatMessage(role="user", content="hello", metadata={"reasoning_content": "no"}),
        ChatMessage(
            role="assistant",
            content="hi",
            metadata={"reasoning_content": "assistant thought", "extra": "hidden"},
        ),
        ChatMessage(role="tool", tool_call_id="c1", content="ok", metadata={"reasoning": "no"}),
        ChatMessage(role="assistant", content="plain"),
    ]
    wire = messages_to_openai_dicts(messages)
    assert all("reasoning_content" not in entry for entry in (wire[0], wire[1], wire[3], wire[4]))
    assert wire[2]["reasoning_content"] == "assistant thought"
    assert "extra" not in wire[2]
    assert "metadata" not in wire[2]


def test_native_harness_replays_reasoning_metadata_on_tool_turn(tmp_path: Any) -> None:
    outcome, router, sandbox = _run_harness(
        tmp_path,
        [
            Completion(
                content="",
                tool_calls=(
                    ToolCall(
                        id="call-1",
                        name="sandbox_exec",
                        arguments={"command": "echo hi"},
                        raw_arguments='{"command":"echo hi"}',
                    ),
                ),
                reasoning="reason before tool",
            ),
            Completion(content="done"),
        ],
    )
    assert outcome.status == "completed"
    assert sandbox.commands == ["echo hi"]
    assert len(router.calls) == 2
    second_messages = router.calls[1]["messages"]
    assistant_turns = [m for m in second_messages if m.role == "assistant" and m.tool_calls]
    assert len(assistant_turns) == 1
    assert assistant_turns[0].metadata == {"reasoning_content": "reason before tool"}
    wire = messages_to_openai_dicts(second_messages)
    assistant_wire = [m for m in wire if m["role"] == "assistant"]
    assert assistant_wire[0]["reasoning_content"] == "reason before tool"


def test_truncated_no_tool_output_requests_bounded_continuation(tmp_path: Any) -> None:
    events: list[Any] = []
    outcome, router, _sandbox = _run_harness(
        tmp_path,
        [
            Completion(content="partial answer ", finish_reason="length", reasoning="partial reasoning"),
            Completion(content="final answer", finish_reason="stop"),
        ],
        events=events,
    )
    assert outcome.status == "completed"
    assert outcome.summary == "final answer"
    assert outcome.turns_used == 1
    assert len(router.calls) == 2

    second_messages = router.calls[1]["messages"]
    assistant_partial = [
        m
        for m in second_messages
        if m.role == "assistant" and m.content == "partial answer "
    ]
    assert len(assistant_partial) == 1
    assert assistant_partial[0].metadata == {"reasoning_content": "partial reasoning"}
    continuation = second_messages[-1]
    assert continuation.role == "user"
    assert "[CONTINUATION:" in continuation.content
    assert "without repeating" in continuation.content.lower()
    warnings = [ev for ev in events if ev.kind == "warning"]
    assert warnings
    assert any("continuation 1/2" in ev.message for ev in warnings)


def test_truncated_output_continuation_budget_exhaustion_returns_error(tmp_path: Any) -> None:
    events: list[Any] = []
    outcome, router, _sandbox = _run_harness(
        tmp_path,
        [Completion(content=f"part {i}", finish_reason="length") for i in range(10)],
        autonomy={"max_length_continuations": 2},
        events=events,
    )
    assert outcome.status == "error"
    assert "truncated" in outcome.summary.lower()
    assert "continuation" in outcome.summary.lower()
    assert outcome.error == outcome.summary
    assert outcome.turns_used == 1
    assert len(router.calls) == 3  # initial response + 2 bounded continuations
    assert any(ev.kind == "warning" and "exhausted" in ev.message.lower() for ev in events)
    # Continuation requests never emit a complete event for truncated output.
    assert not any(ev.kind == "complete" for ev in events)


def test_truncated_invalid_tool_call_is_not_executed_and_requests_continuation(tmp_path: Any) -> None:
    outcome, router, sandbox = _run_harness(
        tmp_path,
        [
            Completion(
                content="",
                finish_reason="length",
                tool_calls=(
                    ToolCall(
                        id="bad-1",
                        name="sandbox_exec",
                        arguments={},
                        raw_arguments='{"command": "echo partial',
                    ),
                ),
                reasoning="about to call sandbox",
            ),
            Completion(content="recovered without tool"),
        ],
    )
    assert outcome.status == "completed"
    assert outcome.summary == "recovered without tool"
    assert sandbox.commands == []
    assert len(router.calls) == 2
    second_messages = router.calls[1]["messages"]
    assert not any(m.tool_calls for m in second_messages)
    partial = [m for m in second_messages if m.role == "assistant"]
    assert partial and partial[-1].metadata == {"reasoning_content": "about to call sandbox"}
    continuation = second_messages[-1]
    assert "[CONTINUATION:" in continuation.content
    assert "invalid or incomplete JSON" in continuation.content
    assert "NOT executed" in continuation.content


def test_truncated_valid_tool_call_executes_normally(tmp_path: Any) -> None:
    outcome, router, sandbox = _run_harness(
        tmp_path,
        [
            Completion(
                content="",
                finish_reason="length",
                tool_calls=(
                    ToolCall(
                        id="ok-1",
                        name="sandbox_exec",
                        arguments={"command": "echo ok"},
                        raw_arguments='{"command":"echo ok"}',
                    ),
                ),
            ),
            Completion(content="done"),
        ],
    )
    assert outcome.status == "completed"
    assert sandbox.commands == ["echo ok"]
    assert len(router.calls) == 2
    second_messages = router.calls[1]["messages"]
    assert any(m.role == "tool" and m.tool_call_id == "ok-1" for m in second_messages)
    assert not any("[CONTINUATION:" in m.content for m in second_messages if m.role == "user")


def test_context_checkpoint_resume_preserves_reasoning_metadata(tmp_path: Any) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    tool_call = ToolCall(
        id="call-42",
        name="sandbox_exec",
        arguments={"command": "echo hi"},
        raw_arguments='{"command":"echo hi"}',
    )
    messages = [
        ChatMessage(role="system", content="sys"),
        ChatMessage(role="user", content="go"),
        ChatMessage(
            role="assistant",
            content="",
            tool_calls=(tool_call,),
            metadata={"reasoning_content": "tool choice reasoning"},
        ),
        ChatMessage(role="tool", name="sandbox_exec", tool_call_id="call-42", content="hi"),
        ChatMessage(
            role="assistant",
            content="partial",
            metadata={"reasoning_content": "second reasoning"},
        ),
    ]
    payload = ctx.checkpoint_from_messages(messages, task_id="reason-task", turn=2)
    ctx.save_session(workspace, "reason-task", payload)
    loaded = ctx.load_session(workspace, "reason-task")
    assert loaded is not None
    assert loaded["messages"][2]["metadata"] == {"reasoning_content": "tool choice reasoning"}
    resumed = ctx.resume_messages(loaded)
    assert resumed[2].metadata["reasoning_content"] == "tool choice reasoning"
    assert resumed[4].metadata["reasoning_content"] == "second reasoning"

    # SessionStore resume path matches, and wire conversion replays it.
    store = ctx.SessionStore(workspace)
    via_store = store.resume("reason-task")
    assert via_store[2].metadata["reasoning_content"] == "tool choice reasoning"
    wire = messages_to_openai_dicts(via_store)
    assert wire[2]["reasoning_content"] == "tool choice reasoning"
    wire_assistant = [m for m in wire if m["role"] == "assistant"]
    assert wire_assistant[1]["reasoning_content"] == "second reasoning"


def test_compact_to_windows_preserves_pairing_and_reasoning_metadata(tmp_path: Any) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    tool_call = ToolCall(
        id="call-keep",
        name="sandbox_exec",
        arguments={"command": "cat file"},
        raw_arguments='{"command":"cat file"}',
    )
    messages = [
        ChatMessage(role="system", content="sys"),
        ChatMessage(role="user", content="old " + "x" * 1200),
        ChatMessage(
            role="assistant",
            content="",
            tool_calls=(tool_call,),
            metadata={"reasoning_content": "kept reasoning"},
        ),
        ChatMessage(role="tool", name="sandbox_exec", tool_call_id="call-keep", content="file contents"),
    ]
    compacted, result = ctx.compact_to_windows(
        workspace,
        "compact-task",
        messages,
        max_tokens=140,
        keep_last=1,
        summarizer=lambda _text: "SUMMARY",
    )
    assert result.compacted
    assert result.after_tokens <= 140
    assistant = [m for m in compacted if getattr(m, "role", "") == "assistant"]
    tools = [m for m in compacted if getattr(m, "role", "") == "tool"]
    assert len(assistant) == 1
    assert assistant[0].tool_calls[0].id == "call-keep"
    assert assistant[0].metadata["reasoning_content"] == "kept reasoning"
    assert len(tools) == 1 and tools[0].tool_call_id == "call-keep"

    closed = ctx.list_history_windows(workspace, "compact-task", include_current=False)
    assert [w["window_id"] for w in closed] == [1]
    archived = ctx.read_history_item(workspace, "compact-task", 1, 0)
    assert archived["role"] == "user"


def test_compaction_bounds_oversized_metadata_and_repairs_orphan_tools(tmp_path: Any) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    messages = [
        ChatMessage(role="system", content="sys"),
        ChatMessage(role="user", content="latest question"),
        ChatMessage(
            role="assistant",
            content="",
            metadata={"reasoning_content": "R" * 6000},
        ),
    ]
    result = ctx.compact_messages(messages, max_tokens=80, keep_last=2)
    assert result.compacted
    assert result.after_tokens <= 80

    zero = ctx.compact_messages(messages, max_tokens=0)
    assert zero.compacted
    assert zero.messages == []
    assert zero.after_tokens == 0
    negative = ctx.compact_messages(messages, max_tokens=-10)
    assert negative.messages == [] and negative.after_tokens == 0

    # Session save/drop and resume repair orphan tool results and dangling calls.
    saved = ctx.save_session(
        workspace,
        "pair-task",
        {
            "messages": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "go"},
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "name": "sandbox_exec", "arguments": {}, "raw_arguments": "{}"}
                    ],
                },
                {"role": "tool", "tool_call_id": "c1", "content": "ok"},
                {"role": "tool", "tool_call_id": "orphan", "content": "bad"},
                {"role": "user", "content": "next"},
            ]
        },
    )
    roles = [m["role"] for m in saved["messages"]]
    assert roles == ["system", "user", "assistant", "tool", "user"]
    assert saved["messages"][3]["tool_call_id"] == "c1"

    resumed = ctx.resume_messages(
        {
            "messages": [
                {"role": "user", "content": "go"},
                {
                    "role": "assistant",
                    "content": "dangling",
                    "tool_calls": [
                        {"id": "c2", "name": "sandbox_exec", "arguments": {}, "raw_arguments": "{}"}
                    ],
                },
                {"role": "user", "content": "next"},
            ]
        }
    )
    assert [m.role for m in resumed] == ["user", "assistant", "user"]
    assert resumed[1].tool_calls == ()
