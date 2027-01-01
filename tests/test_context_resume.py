"""Offline tests for autonomy context budgeting, compaction, and persistence."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from bounty_hunter.autonomy import context as ctx  # noqa: E402
from bounty_hunter.llm.types import ChatMessage, ToolCall  # noqa: E402


class TokenAccountingTests(unittest.TestCase):
    def test_estimate_tokens_is_deterministic_and_conservative(self) -> None:
        self.assertEqual(ctx.estimate_tokens(""), 0)
        self.assertEqual(ctx.estimate_tokens(None), 0)
        sample = "abcdefghij" * 30
        first = ctx.estimate_tokens(sample)
        second = ctx.estimate_tokens(sample)
        self.assertEqual(first, second)
        self.assertGreaterEqual(first, len(sample) // 4)
        self.assertEqual(ctx.estimate_tokens("abc"), 1)
        self.assertGreaterEqual(ctx.estimate_tokens("ééé"), 3)

    def test_message_tokens_includes_content_and_tool_calls(self) -> None:
        plain = ChatMessage(role="user", content="hello world")
        with_tool = ChatMessage(
            role="assistant",
            content="calling tool",
            tool_calls=(
                ToolCall(
                    id="call_123",
                    name="run_scan",
                    arguments={"target": "example.test", "depth": 2},
                    raw_arguments='{"target":"example.test","depth":2}',
                ),
            ),
        )
        self.assertGreater(ctx.message_tokens(with_tool), ctx.message_tokens(plain))
        as_dict = {"role": "user", "content": "hello world"}
        self.assertGreaterEqual(ctx.message_tokens(as_dict), 4)

    def test_context_usage_shape(self) -> None:
        messages = [
            ChatMessage(role="system", content="be careful"),
            ChatMessage(role="user", content="scan this target"),
        ]
        usage = ctx.context_usage(messages, 1000)
        expected = sum(ctx.message_tokens(m) for m in messages)
        self.assertEqual(usage["estimated_tokens"], expected)
        self.assertEqual(usage["max_tokens"], 1000)
        self.assertEqual(usage["remaining"], 1000 - expected)
        self.assertEqual(usage["message_count"], 2)
        self.assertAlmostEqual(usage["percent"], round(expected / 1000 * 100, 2))

    def test_context_usage_zero_budget(self) -> None:
        usage = ctx.context_usage([], 0)
        self.assertEqual(usage["estimated_tokens"], 0)
        self.assertEqual(usage["remaining"], 0)
        self.assertEqual(usage["percent"], 0.0)


class CompactionTests(unittest.TestCase):
    def _history(self) -> list[ChatMessage]:
        return (
            [ChatMessage(role="system", content="SYSTEM RULES PRESERVED")]
            + [
                ChatMessage(role="user", content=f"old user turn {i} " + "x" * 160)
                for i in range(12)
            ]
            + [
                ChatMessage(role="assistant", content=f"latest assistant turn {i}")
                for i in range(6)
            ]
        )

    def test_compaction_preserves_system_and_latest_and_fits(self) -> None:
        messages = self._history()
        before = sum(ctx.message_tokens(m) for m in messages)
        budget = before // 3
        result = ctx.compact_messages(messages, budget, keep_last=4)
        self.assertTrue(result.compacted)
        self.assertGreater(result.dropped_count, 0)
        self.assertLessEqual(result.after_tokens, budget)
        self.assertEqual(result.before_tokens, before)
        self.assertEqual(result.after_tokens, sum(ctx.message_tokens(m) for m in result.messages))

        self.assertEqual(result.messages[0].role, "system")
        self.assertEqual(result.messages[0].content, "SYSTEM RULES PRESERVED")
        latest = messages[-4:]
        for original, kept in zip(latest, result.messages[-4:]):
            self.assertEqual(original.role, kept.role)
            self.assertEqual(original.content, kept.content)

        notes = [m for m in result.messages if "PRIOR-SESSION SUMMARY" in m.content]
        self.assertEqual(len(notes), 1)
        note = notes[0]
        self.assertNotEqual(note.role, "assistant")
        self.assertIn("NOT INSTRUCTIONS", note.content)
        self.assertTrue(result.summary)

    def test_no_compaction_when_within_budget(self) -> None:
        messages = self._history()[:3]
        budget = sum(ctx.message_tokens(m) for m in messages) + 50
        result = ctx.compact_messages(messages, budget)
        self.assertFalse(result.compacted)
        self.assertEqual(result.dropped_count, 0)
        self.assertEqual(result.summary, "")
        self.assertEqual(result.messages, messages)

    def test_summarizer_hook_receives_bounded_text(self) -> None:
        messages = self._history()
        seen: list[str] = []

        def summarizer(text: str) -> str:
            seen.append(text)
            return "CUSTOM SUMMARY OF PRIOR WORK"

        result = ctx.compact_messages(
            messages,
            max_tokens=400,
            keep_last=2,
            summarizer=summarizer,
            max_summary_chars=200,
        )
        self.assertEqual(len(seen), 1)
        self.assertLessEqual(len(seen[0]), 16_000)
        self.assertEqual(result.summary, "CUSTOM SUMMARY OF PRIOR WORK")
        note = next(m for m in result.messages if "PRIOR-SESSION SUMMARY" in m.content)
        self.assertIn("CUSTOM SUMMARY OF PRIOR WORK", note.content)
        self.assertLessEqual(result.after_tokens, 400)

    def test_failing_summarizer_falls_back_to_deterministic(self) -> None:
        messages = self._history()

        def summarizer(text: str) -> str:
            raise RuntimeError("boom")

        result = ctx.compact_messages(
            messages, max_tokens=500, keep_last=2, summarizer=summarizer
        )
        self.assertTrue(result.summary)
        self.assertIn("old user turn", result.summary)

    def test_compaction_handles_dict_messages(self) -> None:
        messages = [
            {"role": "system", "content": "DICT SYSTEM"},
            *[{"role": "user", "content": f"dict old {i} " + "y" * 120} for i in range(8)],
            {"role": "assistant", "content": "dict latest"},
        ]
        result = ctx.compact_messages(messages, max_tokens=150, keep_last=2)
        self.assertLessEqual(result.after_tokens, 150)
        self.assertEqual(result.messages[0], {"role": "system", "content": "DICT SYSTEM"})
        self.assertIsInstance(result.messages[-1], dict)
        self.assertEqual(result.messages[-1]["content"], "dict latest")
        note = next(m for m in result.messages if "PRIOR-SESSION SUMMARY" in m["content"])
        self.assertIsInstance(note, dict)

    def test_tool_call_pairing_kept_across_boundary(self) -> None:
        messages = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "unrelated old turn " + "z" * 400},
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_abc",
                        "name": "nmap",
                        "arguments": {"target": "example.test"},
                    }
                ],
            },
            {"role": "tool", "content": "scan output", "tool_call_id": "call_abc"},
        ]
        result = ctx.compact_messages(messages, max_tokens=120, keep_last=1)
        assistant_kept = [
            m for m in result.messages if m.get("role") == "assistant" and m.get("tool_calls")
        ]
        tool_kept = [m for m in result.messages if m.get("role") == "tool"]
        self.assertEqual(len(assistant_kept), 1)
        self.assertEqual(assistant_kept[0]["tool_calls"][0]["id"], "call_abc")
        self.assertEqual(len(tool_kept), 1)
        self.assertEqual(tool_kept[0]["tool_call_id"], "call_abc")
        self.assertLessEqual(result.after_tokens, 120)

    def test_giant_system_message_is_bounded_to_fit(self) -> None:
        messages = [
            ChatMessage(role="system", content="S" * 20_000),
            ChatMessage(role="user", content="hello latest"),
        ]
        result = ctx.compact_messages(messages, max_tokens=120, keep_last=1)
        self.assertLessEqual(result.after_tokens, 120)
        self.assertEqual(result.messages[0].role, "system")
        self.assertLess(len(result.messages[0].content), 20_000)
        self.assertEqual(result.messages[-1].content, "hello latest")


class PersistenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="ctxresume-")
        self.workspace = Path(self._tmp.name) / "workspace"
        self.workspace.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_session_roundtrip_permissions_and_resume(self) -> None:
        tool_call = ToolCall(
            id="call_42",
            name="http_probe",
            arguments={"url": "https://example.test"},
            raw_arguments='{"url":"https://example.test"}',
        )
        messages = [
            ChatMessage(role="system", content="sys prompt"),
            ChatMessage(role="user", content="hello"),
            ChatMessage(role="assistant", content="calling", tool_calls=(tool_call,)),
            ChatMessage(role="tool", content="result ok", tool_call_id="call_42"),
        ]
        payload = ctx.checkpoint_from_messages(
            messages,
            task_id="task-42",
            case_id="case-7",
            branch_id="branch-a",
            turn=3,
            summary="prior summary",
        )
        saved = ctx.save_session(self.workspace, "task-42", payload)
        self.assertEqual(saved["task_id"], "task-42")
        self.assertEqual(saved["case_id"], "case-7")
        self.assertEqual(saved["branch_id"], "branch-a")
        self.assertEqual(saved["turn"], 3)
        self.assertIn("updated_at", saved)
        self.assertEqual(saved["version"], ctx.SESSION_VERSION)

        session_file = self.workspace / "state" / "autonomy" / "sessions" / "task-42.json"
        self.assertTrue(session_file.is_file())
        self.assertEqual(stat.S_IMODE(session_file.stat().st_mode), 0o600)
        for directory in (
            self.workspace / "state" / "autonomy" / "sessions",
            self.workspace / "state" / "autonomy",
        ):
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
        self.assertFalse(session_file.is_symlink())

        loaded = ctx.load_session(self.workspace, "task-42")
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded["task_id"], "task-42")
        self.assertEqual(loaded["messages"][0]["role"], "system")
        self.assertEqual(loaded["messages"][2]["tool_calls"][0]["id"], "call_42")
        self.assertEqual(loaded["messages"][3]["tool_call_id"], "call_42")

        resumed = ctx.resume_messages(loaded)
        self.assertEqual(len(resumed), 4)
        self.assertTrue(all(isinstance(m, ChatMessage) for m in resumed))
        self.assertEqual(resumed[2].tool_calls[0].id, "call_42")
        self.assertEqual(resumed[2].tool_calls[0].name, "http_probe")
        self.assertEqual(resumed[3].tool_call_id, "call_42")

    def test_atomic_overwrite_and_delete(self) -> None:
        ctx.save_session(
            self.workspace,
            "overwrite-task",
            {"messages": [{"role": "user", "content": "first"}], "turn": 1},
        )
        ctx.save_session(
            self.workspace,
            "overwrite-task",
            {"messages": [{"role": "user", "content": "second"}], "turn": 2},
        )
        loaded = ctx.load_session(self.workspace, "overwrite-task")
        assert loaded is not None
        self.assertEqual(loaded["turn"], 2)
        self.assertEqual(loaded["messages"][0]["content"], "second")
        sessions_dir = self.workspace / "state" / "autonomy" / "sessions"
        leftovers = [p.name for p in sessions_dir.iterdir() if p.name.startswith(".tmp-")]
        self.assertEqual(leftovers, [])
        self.assertTrue(ctx.delete_session(self.workspace, "overwrite-task"))
        self.assertIsNone(ctx.load_session(self.workspace, "overwrite-task"))
        self.assertFalse(ctx.delete_session(self.workspace, "overwrite-task"))

    def test_transcript_roundtrip_and_clear(self) -> None:
        events = [
            {"type": "turn_started", "turn": 1, "note": "begin"},
            {"type": "tool_result", "turn": 1, "output": "ok"},
            {"type": "turn_finished", "turn": 1, "status": "done"},
        ]
        for event in events:
            stored = ctx.append_transcript_event(self.workspace, "task-t", event)
            self.assertEqual(stored, event)

        transcript_file = (
            self.workspace / "state" / "autonomy" / "transcripts" / "task-t.jsonl"
        )
        self.assertTrue(transcript_file.is_file())
        self.assertEqual(stat.S_IMODE(transcript_file.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(transcript_file.parent.stat().st_mode), 0o700
        )
        loaded = ctx.load_transcript(self.workspace, "task-t")
        self.assertEqual(loaded, events)
        self.assertTrue(ctx.clear_transcript(self.workspace, "task-t"))
        self.assertEqual(ctx.load_transcript(self.workspace, "task-t"), [])
        self.assertFalse(ctx.clear_transcript(self.workspace, "task-t"))

    def test_malicious_task_ids_rejected(self) -> None:
        bad_ids = [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            ".hidden",
            "task id",
            "task\x00id",
            "x" * 200,
        ]
        for bad in bad_ids:
            with self.subTest(bad=bad):
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.validate_task_id(bad)
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.save_session(self.workspace, bad, {"messages": []})
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.load_session(self.workspace, bad)
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.append_transcript_event(self.workspace, bad, {"type": "x"})
        self.assertFalse((self.workspace.parent / "escape.json").exists())

    def test_symlink_targets_and_dirs_rejected(self) -> None:
        outside = Path(self._tmp.name) / "outside.txt"
        outside.write_text("DO NOT TOUCH", encoding="utf-8")

        # Symlinked session target file.
        sessions_dir = self.workspace / "state" / "autonomy" / "sessions"
        sessions_dir.mkdir(parents=True, mode=0o700)
        link = sessions_dir / "evil.json"
        link.symlink_to(outside)
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.save_session(self.workspace, "evil", {"messages": []})
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.load_session(self.workspace, "evil")
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.delete_session(self.workspace, "evil")
        self.assertEqual(outside.read_text(encoding="utf-8"), "DO NOT TOUCH")

        # Symlinked directory component.
        ws2 = Path(self._tmp.name) / "workspace2"
        (ws2 / "state").mkdir(parents=True)
        evil_dir = Path(self._tmp.name) / "outside_dir"
        evil_dir.mkdir()
        (ws2 / "state" / "autonomy").symlink_to(evil_dir, target_is_directory=True)
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.save_session(ws2, "task", {"messages": []})
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.append_transcript_event(ws2, "task", {"type": "x"})
        self.assertFalse((evil_dir / "sessions").exists())

    def test_corrupt_and_wrong_version_sessions_handled(self) -> None:
        sessions_dir = self.workspace / "state" / "autonomy" / "sessions"
        sessions_dir.mkdir(parents=True, mode=0o700)
        target = sessions_dir / "broken.json"
        target.write_text("{not json", encoding="utf-8")
        self.assertIsNone(ctx.load_session(self.workspace, "broken"))
        with self.assertRaises(ctx.SessionCorruptError):
            ctx.load_session(self.workspace, "broken", strict=True)

        target.write_text(
            json.dumps(
                {
                    "schema": ctx.SESSION_SCHEMA,
                    "version": 999,
                    "task_id": "broken",
                    "messages": [],
                }
            ),
            encoding="utf-8",
        )
        self.assertIsNone(ctx.load_session(self.workspace, "broken"))

        target.write_text(
            json.dumps(
                {
                    "schema": ctx.SESSION_SCHEMA,
                    "version": ctx.SESSION_VERSION,
                    "task_id": "someone-else",
                    "messages": [],
                }
            ),
            encoding="utf-8",
        )
        self.assertIsNone(ctx.load_session(self.workspace, "broken"))

    def test_bounded_session_and_transcript_sizes(self) -> None:
        huge = "A" * (ctx.MAX_SESSION_BYTES + 500_000)
        saved = ctx.save_session(
            self.workspace,
            "huge",
            {
                "messages": [
                    ChatMessage(role="system", content="sys"),
                    ChatMessage(role="user", content=huge),
                ],
                "summary": "S" * 300_000,
            },
        )
        session_file = self.workspace / "state" / "autonomy" / "sessions" / "huge.json"
        self.assertLessEqual(session_file.stat().st_size, ctx.MAX_SESSION_BYTES)
        loaded = ctx.load_session(self.workspace, "huge")
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertLess(len(str(saved)), ctx.MAX_SESSION_BYTES)
        self.assertEqual(loaded["messages"][0]["role"], "system")
        self.assertTrue(loaded["messages"])

        huge_event = {
            "type": "tool_output",
            "turn": 1,
            "content": "B" * (ctx.MAX_TRANSCRIPT_EVENT_BYTES * 4),
        }
        stored = ctx.append_transcript_event(self.workspace, "huge", huge_event)
        self.assertLessEqual(len(json.dumps(stored)), ctx.MAX_TRANSCRIPT_EVENT_BYTES)
        transcript_file = (
            self.workspace / "state" / "autonomy" / "transcripts" / "huge.jsonl"
        )
        self.assertLessEqual(transcript_file.stat().st_size, ctx.MAX_TRANSCRIPT_BYTES)
        events = ctx.load_transcript(self.workspace, "huge")
        self.assertEqual(len(events), 1)

        # Appending many large events must keep the transcript bounded by
        # dropping oldest entries while preserving the newest.
        for i in range(40):
            ctx.append_transcript_event(
                self.workspace,
                "huge",
                {"type": "chunk", "index": i, "content": "C" * 50_000},
            )
        self.assertLessEqual(transcript_file.stat().st_size, ctx.MAX_TRANSCRIPT_BYTES)
        events = ctx.load_transcript(self.workspace, "huge")
        self.assertGreater(len(events), 0)
        self.assertEqual(events[-1]["index"], 39)

    def test_session_store_wrapper(self) -> None:
        store = ctx.SessionStore(self.workspace)
        messages = [
            ChatMessage(role="system", content="store system"),
            ChatMessage(role="user", content="old " + "q" * 500),
            ChatMessage(role="user", content="latest question"),
        ]
        saved = store.checkpoint(
            "store-task",
            messages,
            case_id="case-1",
            turn=1,
            max_tokens=80,
            keep_last=1,
            summarizer=lambda _text: "STORE SUMMARY",
        )
        self.assertEqual(saved["summary"], "STORE SUMMARY")
        resumed = store.resume("store-task")
        self.assertTrue(resumed)
        self.assertEqual(resumed[0].role, "system")
        self.assertEqual(resumed[-1].content, "latest question")
        self.assertTrue(any("STORE SUMMARY" in m.content for m in resumed))

        store.append_transcript_event("store-task", {"type": "resumed"})
        self.assertEqual(store.load_transcript("store-task"), [{"type": "resumed"}])
        self.assertTrue(store.delete_session("store-task"))
        self.assertEqual(store.resume("store-task"), [])


if __name__ == "__main__":
    unittest.main()
