"""Offline tests for long-run history windows and per-task scratchpad notes."""

from __future__ import annotations

import asyncio
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from bounty_hunter.autonomy import context as ctx  # noqa: E402
from bounty_hunter.autonomy.history_tools import HistoryTools  # noqa: E402
from bounty_hunter.llm.types import ChatMessage, ToolCall  # noqa: E402


class _WorkspaceCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="historywin-")
        self.workspace = Path(self._tmp.name) / "workspace"
        self.workspace.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def windows_path(self, task_id: str) -> Path:
        return self.workspace / "state" / "autonomy" / "windows" / f"{task_id}.json"

    def notes_path(self, task_id: str) -> Path:
        return self.workspace / "state" / "autonomy" / "notes" / f"{task_id}.json"


class HistoryWindowCompactionTests(_WorkspaceCase):
    def _history(self, marker: str) -> list[ChatMessage]:
        messages: list[ChatMessage] = [ChatMessage(role="system", content="SYSTEM RULES")]
        for i in range(10):
            messages.append(
                ChatMessage(
                    role="user",
                    content=f"old user turn {i} " + "x" * 600 + f" {marker}-{i}",
                )
            )
        messages.append(ChatMessage(role="assistant", content="latest answer one"))
        messages.append(ChatMessage(role="assistant", content="latest answer two"))
        return messages

    def test_compact_to_windows_archives_closed_window_and_keeps_open_session(self) -> None:
        marker = "VERBATIM_MARKER_ALPHA"
        messages = self._history(marker)
        compacted, result = ctx.compact_to_windows(
            self.workspace,
            "task-a",
            messages,
            max_tokens=200,
            keep_last=2,
            summarizer=lambda _text: "COMPACT SUMMARY",
            turn=5,
            branch_id="branch-1",
            case_id="case-1",
        )
        self.assertTrue(result.compacted)
        self.assertEqual(result.dropped_count, 10)
        self.assertLessEqual(result.after_tokens, 200)
        self.assertEqual(compacted[0].role, "system")
        self.assertEqual(compacted[-1].content, "latest answer two")
        self.assertNotIn(marker, json.dumps([ctx._wire_message(m) for m in compacted]))
        self.assertTrue(self.windows_path("task-a").is_file())

        ctx.save_session(
            self.workspace,
            "task-a",
            ctx.checkpoint_from_messages(
                compacted,
                task_id="task-a",
                case_id="case-1",
                branch_id="branch-1",
                turn=6,
                summary=result.summary,
            ),
        )

        windows = ctx.list_history_windows(self.workspace, "task-a")
        self.assertEqual([w["window_id"] for w in windows], [1, 2])
        closed, open_window = windows
        self.assertEqual(closed["status"], "closed")
        self.assertEqual(closed["message_count"], 10)
        self.assertEqual(closed["turn_start"], 5)
        self.assertEqual(closed["turn_end"], 5)
        self.assertEqual(closed["summary"], "COMPACT SUMMARY")
        self.assertEqual(closed["case_id"], "case-1")
        self.assertEqual(closed["branch_id"], "branch-1")
        self.assertIn("old user turn 0", closed["snippet"])
        self.assertNotIn("messages", closed)
        self.assertEqual(open_window["status"], "open")
        self.assertEqual(open_window["message_count"], len(compacted))
        self.assertEqual(open_window["window_id"], 2)
        self.assertEqual(open_window["summary"], "COMPACT SUMMARY")

        # Closed-only listing excludes the open window.
        self.assertEqual(
            [w["window_id"] for w in ctx.list_history_windows(self.workspace, "task-a", include_current=False)],
            [1],
        )

        # The marker exists verbatim only in the archived closed window.
        hits = ctx.search_history(self.workspace, "task-a", f"{marker}-3")
        self.assertEqual(len(hits), 1)
        hit = hits[0]
        self.assertEqual(hit["window_id"], 1)
        self.assertEqual(hit["item"], 3)
        self.assertEqual(hit["role"], "user")
        self.assertIn(f"{marker}-3", hit["snippet"])
        self.assertTrue(hit["truncated"])
        self.assertLessEqual(len(hit["snippet"]), 220)
        self.assertEqual(
            ctx.search_history(self.workspace, "task-a", marker, window_id=1)[0]["window_id"],
            1,
        )
        self.assertEqual(ctx.search_history(self.workspace, "task-a", marker, window_id=2), [])
        self.assertEqual(len(ctx.search_history(self.workspace, "task-a", marker, limit=100)), 10)

        original_content = messages[1 + 3].content
        read = ctx.read_history_item(self.workspace, "task-a", 1, 3)
        self.assertEqual(read["content"], original_content)
        self.assertEqual(read["role"], "user")
        self.assertEqual(read["window_id"], 1)
        self.assertEqual(read["item"], 3)
        self.assertEqual(read["offset"], 0)
        self.assertEqual(read["returned_chars"], len(original_content))
        self.assertEqual(read["total_chars"], len(original_content))
        self.assertIsNone(read["next_offset"])
        self.assertFalse(read["truncated"])
        json.dumps(read)

        # Private permissions on windows dirs/files.
        windows_dir = self.workspace / "state" / "autonomy" / "windows"
        self.assertEqual(stat.S_IMODE(windows_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.windows_path("task-a").stat().st_mode), 0o600)
        self.assertFalse(self.windows_path("task-a").is_symlink())

    def test_no_compaction_writes_no_window(self) -> None:
        messages = [
            ChatMessage(role="system", content="sys"),
            ChatMessage(role="user", content="short question"),
        ]
        compacted, result = ctx.compact_to_windows(
            self.workspace, "no-compact", messages, max_tokens=100_000
        )
        self.assertFalse(result.compacted)
        self.assertEqual(result.dropped_count, 0)
        self.assertEqual(compacted, messages)
        self.assertFalse(self.windows_path("no-compact").exists())
        self.assertEqual(ctx.list_history_windows(self.workspace, "no-compact"), [])

    def test_multiple_compactions_create_increasing_window_ids(self) -> None:
        for round_no in range(1, 4):
            messages = [ChatMessage(role="system", content="sys")]
            for i in range(8):
                messages.append(
                    ChatMessage(
                        role="user",
                        content=f"round{round_no}-old-{i} " + "z" * 500,
                    )
                )
            messages.append(ChatMessage(role="assistant", content=f"round{round_no} latest"))
            compacted, result = ctx.compact_to_windows(
                self.workspace,
                "multi",
                messages,
                max_tokens=150,
                keep_last=2,
                summarizer=lambda _text, n=round_no: f"SUMMARY {n}",
                turn=round_no,
            )
            self.assertTrue(result.compacted)
            self.assertGreater(result.dropped_count, 0)
            ctx.save_session(
                self.workspace,
                "multi",
                ctx.checkpoint_from_messages(
                    compacted,
                    task_id="multi",
                    turn=round_no + 1,
                    summary=result.summary,
                ),
            )

        windows = ctx.list_history_windows(self.workspace, "multi")
        self.assertEqual([w["window_id"] for w in windows], [1, 2, 3, 4])
        self.assertEqual([w["status"] for w in windows], ["closed", "closed", "closed", "open"])
        self.assertEqual([w["turn_start"] for w in windows[:3]], [1, 2, 3])
        self.assertEqual(windows[2]["summary"], "SUMMARY 3")
        hits = ctx.search_history(self.workspace, "multi", "round2-old-3")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["window_id"], 2)
        self.assertEqual(hits[0]["item"], 3)
        read = ctx.read_history_item(self.workspace, "multi", 2, 3)
        self.assertIn("round2-old-3", read["content"])

        # SessionStore wrappers expose the same behavior.
        store = ctx.SessionStore(self.workspace)
        self.assertEqual(len(store.list_history_windows("multi")), 4)
        self.assertEqual(store.search_history("multi", "round3-old-1")[0]["window_id"], 3)
        self.assertIn("round1-old-0", store.read_history_item("multi", 1, 0)["content"])

    def test_old_session_schema_still_loads_and_lists_open_window(self) -> None:
        self.assertEqual(ctx.SESSION_VERSION, 1)
        sessions_dir = self.workspace / "state" / "autonomy" / "sessions"
        sessions_dir.mkdir(parents=True, mode=0o700)
        old_doc = {
            "schema": ctx.SESSION_SCHEMA,
            "version": ctx.SESSION_VERSION,
            "task_id": "old-task",
            "messages": [
                {"role": "system", "content": "old system"},
                {"role": "user", "content": "old question"},
            ],
        }
        (sessions_dir / "old-task.json").write_text(json.dumps(old_doc), encoding="utf-8")
        loaded = ctx.load_session(self.workspace, "old-task")
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded["messages"][1]["content"], "old question")

        windows = ctx.list_history_windows(self.workspace, "old-task")
        self.assertEqual(len(windows), 1)
        self.assertEqual(windows[0]["status"], "open")
        self.assertEqual(windows[0]["window_id"], 1)
        self.assertEqual(windows[0]["message_count"], 2)
        read = ctx.read_history_item(self.workspace, "old-task", 1, 1)
        self.assertEqual(read["content"], "old question")
        self.assertEqual(read["status"], "open")
        self.assertEqual(ctx.search_history(self.workspace, "old-task", "old question")[0]["window_id"], 1)


class HistorySearchReadTests(_WorkspaceCase):
    def test_search_tool_calls_non_string_content_and_case(self) -> None:
        messages = [
            {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "call_1",
                        "name": "http_probe",
                        "arguments": {"url": "https://tool-marker.test/path"},
                        "raw_arguments": '{"url":"https://tool-marker.test/path"}',
                    }
                ],
            },
            {
                "role": "user",
                "content": {"nested": "NESTED_MARKER_VALUE"},
            },
            {"role": "assistant", "content": "MixedCaseToken here"},
        ]
        ctx.archive_compacted_window(
            self.workspace, "search-task", messages, summary="s", turn=2
        )
        hits = ctx.search_history(self.workspace, "search-task", "tool-marker.test")
        self.assertEqual(hits[0]["window_id"], 1)
        self.assertEqual(hits[0]["item"], 0)
        self.assertEqual(hits[0]["role"], "assistant")
        self.assertIn("tool-marker.test", hits[0]["snippet"])

        nested = ctx.search_history(self.workspace, "search-task", "NESTED_MARKER_VALUE")
        self.assertEqual(nested[0]["item"], 1)
        read = ctx.read_history_item(self.workspace, "search-task", 1, 1)
        self.assertIn("NESTED_MARKER_VALUE", read["content"])
        json.dumps(read)

        tc_read = ctx.read_history_item(self.workspace, "search-task", 1, 0)
        self.assertEqual(tc_read["tool_calls"][0]["id"], "call_1")
        self.assertEqual(tc_read["tool_calls"][0]["arguments"]["url"], "https://tool-marker.test/path")
        self.assertEqual(tc_read["tool_calls"][0]["name"], "http_probe")

        self.assertEqual(len(ctx.search_history(self.workspace, "search-task", "mixedcasetoken")), 1)
        self.assertEqual(
            ctx.search_history(
                self.workspace, "search-task", "mixedcasetoken", case_sensitive=True
            ),
            [],
        )
        self.assertEqual(
            len(
                ctx.search_history(
                    self.workspace, "search-task", "MixedCaseToken", case_sensitive=True
                )
            ),
            1,
        )
        # Multi-term all-tokens match.
        self.assertEqual(
            len(ctx.search_history(self.workspace, "search-task", "https path")),
            1,
        )
        self.assertEqual(ctx.search_history(self.workspace, "search-task", "https missing"), [])
        # Unknown window filter is an empty result, not another task's data.
        self.assertEqual(
            ctx.search_history(self.workspace, "search-task", "MixedCaseToken", window_id=99),
            [],
        )

    def test_search_validation_and_limit_bounds(self) -> None:
        for bad in ("", "   ", None, 123):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ctx.search_history(self.workspace, "limit-task", bad)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ctx.search_history(self.workspace, "limit-task", "x", limit=True)
        with self.assertRaises(ValueError):
            ctx.search_history(self.workspace, "limit-task", "x", limit="5")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ctx.search_history(self.workspace, "limit-task", "x", case_sensitive="yes")  # type: ignore[arg-type]

        bulk = [{"role": "user", "content": f"BULK_MATCH item {i}"} for i in range(120)]
        ctx.archive_compacted_window(self.workspace, "limit-task", bulk)
        self.assertEqual(len(ctx.search_history(self.workspace, "limit-task", "BULK_MATCH", limit=5)), 5)
        self.assertEqual(
            len(ctx.search_history(self.workspace, "limit-task", "BULK_MATCH", limit=1000)),
            ctx.MAX_HISTORY_SEARCH_LIMIT,
        )
        self.assertEqual(
            len(ctx.search_history(self.workspace, "limit-task", "BULK_MATCH", limit=0)),
            1,
        )
        results = ctx.search_history(self.workspace, "limit-task", "BULK_MATCH", limit=3)
        self.assertEqual([r["item"] for r in results], [0, 1, 2])

    def test_read_history_item_pages_multibyte_utf8_safely(self) -> None:
        big = ("🦀aé中✨" * 3000)
        self.assertEqual(len(big), 15000)
        ctx.archive_compacted_window(
            self.workspace,
            "utf8-task",
            [{"role": "tool", "content": big, "tool_call_id": "call_utf8"}],
        )
        first = ctx.read_history_item(self.workspace, "utf8-task", 1, 0, limit=100_000)
        self.assertEqual(first["returned_chars"], ctx.MAX_HISTORY_READ_CHARS)
        self.assertEqual(len(first["content"]), ctx.MAX_HISTORY_READ_CHARS)
        self.assertEqual(first["total_chars"], len(big))
        self.assertEqual(first["next_offset"], ctx.MAX_HISTORY_READ_CHARS)
        self.assertTrue(first["truncated"])
        self.assertTrue(big.startswith(first["content"]))
        self.assertEqual(first["tool_call_id"], "call_utf8")
        first["content"].encode("utf-8")
        json.dumps(first)

        offset = 0
        parts: list[str] = []
        pages = 0
        while offset < len(big):
            page = ctx.read_history_item(
                self.workspace, "utf8-task", 1, 0, offset=offset, limit=7
            )
            pages += 1
            self.assertLessEqual(page["returned_chars"], 7)
            self.assertEqual(page["offset"], offset)
            self.assertEqual(page["returned_chars"], len(page["content"]))
            page["content"].encode("utf-8")
            parts.append(page["content"])
            if page["next_offset"] is None:
                self.assertEqual(offset + page["returned_chars"], len(big))
                break
            self.assertEqual(page["next_offset"], offset + page["returned_chars"])
            offset = page["next_offset"]
        self.assertEqual("".join(parts), big)
        self.assertGreater(pages, 1000)

        beyond = ctx.read_history_item(
            self.workspace, "utf8-task", 1, 0, offset=len(big) + 100, limit=10
        )
        self.assertEqual(beyond["content"], "")
        self.assertEqual(beyond["returned_chars"], 0)
        self.assertEqual(beyond["offset"], len(big))
        self.assertIsNone(beyond["next_offset"])
        self.assertFalse(beyond["truncated"])

        with self.assertRaises(ctx.HistoryNotFoundError):
            ctx.read_history_item(self.workspace, "utf8-task", 99, 0)
        with self.assertRaises(ctx.HistoryNotFoundError):
            ctx.read_history_item(self.workspace, "utf8-task", 1, 5)
        with self.assertRaises(ValueError):
            ctx.read_history_item(self.workspace, "utf8-task", 1, 0, offset=-1)
        with self.assertRaises(ValueError):
            ctx.read_history_item(self.workspace, "utf8-task", 1, 0, limit=0)
        with self.assertRaises(ValueError):
            ctx.read_history_item(self.workspace, "utf8-task", 0, 0)
        with self.assertRaises(ValueError):
            ctx.read_history_item(self.workspace, "utf8-task", 1, True)

    def test_history_window_size_bounds_and_oldest_drop(self) -> None:
        huge = "H" * (ctx.MAX_HISTORY_WINDOWS_BYTES + 500_000)
        meta = ctx.archive_compacted_window(
            self.workspace, "huge-task", [{"role": "user", "content": huge}]
        )
        self.assertEqual(meta["window_id"], 1)
        path = self.windows_path("huge-task")
        self.assertLessEqual(path.stat().st_size, ctx.MAX_HISTORY_WINDOWS_BYTES)
        windows = ctx.list_history_windows(self.workspace, "huge-task")
        self.assertEqual([w["window_id"] for w in windows], [1])
        self.assertEqual(windows[0]["message_count"], 1)
        read = ctx.read_history_item(self.workspace, "huge-task", 1, 0, limit=50)
        self.assertEqual(read["content"], "H" * 50)
        self.assertEqual(read["next_offset"], 50)
        self.assertTrue(read["truncated"])

        with mock.patch.object(ctx, "MAX_HISTORY_WINDOWS_BYTES", 700):
            for i in range(6):
                ctx.archive_compacted_window(
                    self.workspace,
                    "bounded-task",
                    [{"role": "user", "content": f"window-{i} " + "B" * 700}],
                    turn=i,
                )
            bounded_path = self.windows_path("bounded-task")
            self.assertLessEqual(bounded_path.stat().st_size, 700)
            listed = ctx.list_history_windows(self.workspace, "bounded-task")
            self.assertTrue(listed)
            self.assertEqual(listed[-1]["window_id"], 6)
            self.assertLess(len(listed), 6)
            self.assertGreater(listed[0]["window_id"], 1)

    def test_corrupt_windows_and_notes_fail_closed(self) -> None:
        windows_dir = self.workspace / "state" / "autonomy" / "windows"
        windows_dir.mkdir(parents=True, mode=0o700)
        (windows_dir / "broken.json").write_text("{not json", encoding="utf-8")
        with self.assertRaises(ctx.SessionCorruptError):
            ctx.list_history_windows(self.workspace, "broken")
        with self.assertRaises(ctx.SessionCorruptError):
            ctx.archive_compacted_window(
                self.workspace, "broken", [{"role": "user", "content": "x"}]
            )

        notes_dir = self.workspace / "state" / "autonomy" / "notes"
        notes_dir.mkdir(parents=True, mode=0o700)
        (notes_dir / "broken.json").write_text("[]", encoding="utf-8")
        with self.assertRaises(ctx.SessionCorruptError):
            ctx.list_notes(self.workspace, "broken")
        with self.assertRaises(ctx.SessionCorruptError):
            ctx.write_note(self.workspace, "broken", "key", "value")


class NotesPersistenceTests(_WorkspaceCase):
    def test_note_write_append_read_list_search_and_compaction_survival(self) -> None:
        tools = HistoryTools(self.workspace, "notes-task")
        out, progress, err = tools.execute_sync(
            "note_write", {"key": "endpoints", "content": "https://example.test/login"}
        )
        self.assertIsNone(err)
        self.assertTrue(progress)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["tool"], "note_write")
        self.assertEqual(payload["key"], "endpoints")
        self.assertEqual(payload["chars"], len("https://example.test/login"))

        out, _, err = tools.execute_sync(
            "note_append", {"key": "endpoints", "content": "ADMIN_SECRET_MARKER"}
        )
        self.assertIsNone(err)
        appended = json.loads(out)
        self.assertFalse(appended["created"])
        self.assertTrue(appended["chars"] > 0)

        out, _, err = tools.execute_sync(
            "note_append", {"key": "endpoints", "content": "\nsecond line"}
        )
        self.assertIsNone(err)

        out, _, err = tools.execute_sync("note_read", {"key": "endpoints"})
        self.assertIsNone(err)
        note = json.loads(out)
        self.assertEqual(
            note["content"],
            "https://example.test/login\nADMIN_SECRET_MARKER\nsecond line",
        )
        self.assertEqual(note["key"], "endpoints")

        out, _, err = tools.execute_sync("note_search", {"query": "admin_secret_marker"})
        self.assertIsNone(err)
        matches = json.loads(out)
        self.assertEqual(matches["matches"][0]["key"], "endpoints")
        self.assertIn("ADMIN_SECRET_MARKER", matches["matches"][0]["snippet"])

        # Overwrite preserves created_at and replaces content.
        created_before = note["created_at"]
        tools.execute_sync("note_write", {"key": "endpoints", "content": "fresh"})
        out, _, _ = tools.execute_sync("note_read", {"key": "endpoints"})
        overwritten = json.loads(out)
        self.assertEqual(overwritten["content"], "fresh")
        self.assertEqual(overwritten["created_at"], created_before)

        tools.execute_sync("note_write", {"key": "plan-a", "content": "recon steps"})
        tools.execute_sync("note_write", {"key": "plan-b", "content": "exploit hypothesis"})
        tools.execute_sync("note_write", {"key": "other", "content": "misc"})
        out, _, _ = tools.execute_sync("note_list", {"prefix": "plan-"})
        listed = json.loads(out)
        self.assertEqual([item["key"] for item in listed["notes"]], ["plan-a", "plan-b"])
        self.assertEqual(listed["count"], 2)
        out, _, _ = tools.execute_sync("note_list", {})
        self.assertEqual(json.loads(out)["count"], 4)

        tools.execute_sync("note_write", {"key": "terms", "content": "one two three"})
        out, _, _ = tools.execute_sync("note_search", {"query": "one three"})
        self.assertEqual([m["key"] for m in json.loads(out)["matches"]], ["terms"])

        # Notes survive context compaction of the session.
        messages = [ChatMessage(role="system", content="sys")]
        messages.extend(
            ChatMessage(role="user", content=f"old {i} " + "y" * 500) for i in range(8)
        )
        messages.append(ChatMessage(role="assistant", content="latest"))
        compacted, result = ctx.compact_to_windows(
            self.workspace,
            "notes-task",
            messages,
            max_tokens=150,
            keep_last=1,
            summarizer=lambda _t: "S",
        )
        self.assertTrue(result.compacted)
        out, _, _ = tools.execute_sync("note_read", {"key": "endpoints"})
        self.assertEqual(json.loads(out)["content"], "fresh")
        out, _, _ = tools.execute_sync("note_search", {"query": "fresh"})
        self.assertEqual(json.loads(out)["count"], 1)

        notes_dir = self.workspace / "state" / "autonomy" / "notes"
        self.assertEqual(stat.S_IMODE(notes_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.notes_path("notes-task").stat().st_mode), 0o600)
        leftovers = [p.name for p in notes_dir.iterdir() if p.name.startswith(".tmp-")]
        self.assertEqual(leftovers, [])

    def test_read_only_omits_and_denies_note_writes(self) -> None:
        writer = HistoryTools(self.workspace, "ro-task")
        writer.execute_sync("note_write", {"key": "saved", "content": "keep me"})
        reader = HistoryTools(self.workspace, "ro-task", read_only=True)
        names = {d.name for d in reader.definitions()}
        self.assertNotIn("note_write", names)
        self.assertNotIn("note_append", names)
        self.assertEqual(
            names,
            {
                "history_list_windows",
                "history_search",
                "history_read_item",
                "note_list",
                "note_read",
                "note_search",
            },
        )
        self.assertEqual(len(writer.definitions()), 8)

        for name in ("note_write", "note_append"):
            out, progress, err = reader.execute_sync(
                name, {"key": "saved", "content": "x"}
            )
            self.assertFalse(progress)
            self.assertEqual(err, 403)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["code"], "read_only")

        out, _, err = reader.execute_sync("note_read", {"key": "saved"})
        self.assertIsNone(err)
        self.assertEqual(json.loads(out)["content"], "keep me")
        out, _, err = reader.execute_sync("note_search", {"query": "keep"})
        self.assertIsNone(err)
        self.assertEqual(json.loads(out)["count"], 1)
        out, _, err = reader.execute_sync("note_list", {})
        self.assertIsNone(err)
        self.assertEqual(json.loads(out)["count"], 1)
        # History tools remain read-only.
        out, _, err = reader.execute_sync("history_list_windows", {})
        self.assertIsNone(err)
        self.assertTrue(json.loads(out)["ok"])

    def test_note_key_validation_and_bounds(self) -> None:
        for bad in (
            "",
            "   ",
            ".hidden",
            "..",
            "a/b",
            "a b",
            "a..b",
            "bad\nkey",
            "x" * (ctx.MAX_NOTE_KEY_CHARS + 1),
            123,
            None,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ctx.validate_note_key(bad)
        with self.assertRaises(ValueError):
            ctx.write_note(self.workspace, "bounds", "a/b", "value")
        with self.assertRaises(ValueError):
            ctx.write_note(self.workspace, "bounds", "key", 123)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            ctx.append_note(self.workspace, "bounds", "key", None)  # type: ignore[arg-type]
        with self.assertRaises(ctx.HistoryLimitError):
            ctx.write_note(
                self.workspace,
                "bounds",
                "key",
                "V" * (ctx.MAX_NOTE_VALUE_CHARS + 1),
            )

        with mock.patch.object(ctx, "MAX_NOTES_PER_TASK", 2):
            ctx.write_note(self.workspace, "count-task", "a", "1")
            ctx.write_note(self.workspace, "count-task", "b", "2")
            with self.assertRaises(ctx.HistoryLimitError):
                ctx.write_note(self.workspace, "count-task", "c", "3")
            # Overwriting existing notes stays allowed.
            ctx.write_note(self.workspace, "count-task", "a", "updated")
            self.assertEqual(ctx.read_note(self.workspace, "count-task", "a")["content"], "updated")

        with mock.patch.object(ctx, "MAX_NOTES_BYTES", 400):
            ctx.write_note(self.workspace, "byte-task", "a", "small")
            with self.assertRaises(ctx.HistoryLimitError):
                ctx.write_note(self.workspace, "byte-task", "b", "X" * 500)
            # Failed write must not corrupt or replace the previous record.
            self.assertEqual(ctx.read_note(self.workspace, "byte-task", "a")["content"], "small")

    def test_note_append_join_rules(self) -> None:
        ctx.append_note(self.workspace, "join", "k", "first")
        ctx.append_note(self.workspace, "join", "k", "second")
        self.assertEqual(ctx.read_note(self.workspace, "join", "k")["content"], "first\nsecond")
        ctx.append_note(self.workspace, "join", "k", "\nthird")
        self.assertEqual(
            ctx.read_note(self.workspace, "join", "k")["content"],
            "first\nsecond\nthird",
        )
        ctx.append_note(self.workspace, "join", "k", "")
        self.assertEqual(
            ctx.read_note(self.workspace, "join", "k")["content"],
            "first\nsecond\nthird",
        )


class HistoryIsolationAndSecurityTests(_WorkspaceCase):
    def test_per_task_isolation_for_windows_and_notes(self) -> None:
        ctx.archive_compacted_window(
            self.workspace,
            "task-a",
            [{"role": "user", "content": "TOP_SECRET_TASK_A_WINDOW"}],
        )
        ctx.write_note(self.workspace, "task-a", "vault", "TOP_SECRET_TASK_A_NOTE")
        ctx.save_session(
            self.workspace,
            "task-a",
            {"messages": [{"role": "user", "content": "TOP_SECRET_TASK_A_OPEN"}], "turn": 1},
        )

        self.assertEqual(ctx.list_history_windows(self.workspace, "task-b"), [])
        self.assertEqual(ctx.search_history(self.workspace, "task-b", "TOP_SECRET_TASK_A"), [])
        with self.assertRaises(ctx.HistoryNotFoundError):
            ctx.read_history_item(self.workspace, "task-b", 1, 0)
        self.assertEqual(ctx.list_notes(self.workspace, "task-b"), [])
        self.assertIsNone(ctx.read_note(self.workspace, "task-b", "vault"))
        self.assertEqual(ctx.search_notes(self.workspace, "task-b", "TOP_SECRET"), [])

        tools_b = HistoryTools(self.workspace, "task-b")
        out, _, _ = tools_b.execute_sync("history_search", {"query": "TOP_SECRET"})
        self.assertEqual(json.loads(out)["count"], 0)
        out, progress, err = tools_b.execute_sync(
            "history_read_item", {"window_id": 1, "item": 0}
        )
        self.assertFalse(progress)
        self.assertEqual(err, 404)
        self.assertFalse(json.loads(out)["ok"])
        out, _, _ = tools_b.execute_sync("note_read", {"key": "vault"})
        self.assertEqual(json.loads(out)["code"], "not_found")
        out, _, _ = tools_b.execute_sync("note_search", {"query": "TOP_SECRET"})
        self.assertEqual(json.loads(out)["count"], 0)

        # Writing task B notes with the same key does not affect task A.
        tools_b.execute_sync("note_write", {"key": "vault", "content": "task-b-only"})
        self.assertEqual(
            ctx.read_note(self.workspace, "task-a", "vault")["content"],
            "TOP_SECRET_TASK_A_NOTE",
        )
        self.assertEqual(
            ctx.read_note(self.workspace, "task-b", "vault")["content"],
            "task-b-only",
        )
        self.assertEqual(
            ctx.search_history(self.workspace, "task-b", "TOP_SECRET_TASK_A"), []
        )
        self.assertTrue(self.windows_path("task-a").is_file())
        self.assertFalse(self.windows_path("task-b").exists())

    def test_invalid_task_ids_rejected_across_all_apis(self) -> None:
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
                    ctx.archive_compacted_window(
                        self.workspace, bad, [{"role": "user", "content": "x"}]
                    )
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.list_history_windows(self.workspace, bad)
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.search_history(self.workspace, bad, "x")
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.read_history_item(self.workspace, bad, 1, 0)
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.compact_to_windows(
                        self.workspace, bad, [{"role": "user", "content": "x"}], 10
                    )
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.write_note(self.workspace, bad, "k", "v")
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.list_notes(self.workspace, bad)
                with self.assertRaises(ctx.InvalidTaskIdError):
                    ctx.search_notes(self.workspace, bad, "x")
                with self.assertRaises(ctx.InvalidTaskIdError):
                    HistoryTools(self.workspace, bad)
        self.assertFalse((self.workspace.parent / "escape.json").exists())

    def test_symlink_targets_and_directories_rejected(self) -> None:
        outside = Path(self._tmp.name) / "outside.txt"
        outside.write_text("DO NOT TOUCH", encoding="utf-8")

        windows_dir = self.workspace / "state" / "autonomy" / "windows"
        windows_dir.mkdir(parents=True, mode=0o700)
        (windows_dir / "evil.json").symlink_to(outside)
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.archive_compacted_window(
                self.workspace, "evil", [{"role": "user", "content": "x"}]
            )
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.list_history_windows(self.workspace, "evil")
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.search_history(self.workspace, "evil", "x")
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.read_history_item(self.workspace, "evil", 1, 0)

        notes_dir = self.workspace / "state" / "autonomy" / "notes"
        notes_dir.mkdir(parents=True, mode=0o700)
        (notes_dir / "evil.json").symlink_to(outside)
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.write_note(self.workspace, "evil", "k", "v")
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.read_note(self.workspace, "evil", "k")
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.list_notes(self.workspace, "evil")
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.search_notes(self.workspace, "evil", "x")
        self.assertEqual(outside.read_text(encoding="utf-8"), "DO NOT TOUCH")

        # Symlinked windows subdirectory.
        ws2 = Path(self._tmp.name) / "workspace2"
        (ws2 / "state" / "autonomy").mkdir(parents=True)
        outside_dir = Path(self._tmp.name) / "outside_dir"
        outside_dir.mkdir()
        (ws2 / "state" / "autonomy" / "windows").symlink_to(
            outside_dir, target_is_directory=True
        )
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.archive_compacted_window(
                ws2, "task", [{"role": "user", "content": "x"}]
            )
        self.assertFalse((outside_dir / "task.json").exists())

        # Symlinked notes subdirectory.
        ws3 = Path(self._tmp.name) / "workspace3"
        (ws3 / "state" / "autonomy").mkdir(parents=True)
        (ws3 / "state" / "autonomy" / "notes").symlink_to(
            outside_dir, target_is_directory=True
        )
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.write_note(ws3, "task", "k", "v")
        self.assertFalse((outside_dir / "task.json").exists())

        # Symlinked autonomy directory component.
        ws4 = Path(self._tmp.name) / "workspace4"
        (ws4 / "state").mkdir(parents=True)
        (ws4 / "state" / "autonomy").symlink_to(
            outside_dir, target_is_directory=True
        )
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.list_history_windows(ws4, "task")
        with self.assertRaises(ctx.SessionSecurityError):
            ctx.write_note(ws4, "task", "k", "v")
        self.assertFalse((outside_dir / "windows").exists())
        self.assertFalse((outside_dir / "notes").exists())


class HistoryToolsContractTests(_WorkspaceCase):
    def test_definitions_and_no_io_on_construction(self) -> None:
        tools = HistoryTools(self.workspace, "contract-task")
        self.assertFalse((self.workspace / "state").exists())
        definitions = tools.definitions()
        self.assertEqual(len(definitions), 8)
        names = [d.name for d in definitions]
        self.assertEqual(
            names,
            [
                "history_list_windows",
                "history_search",
                "history_read_item",
                "note_list",
                "note_read",
                "note_write",
                "note_append",
                "note_search",
            ],
        )
        by_name = {d.name: d for d in definitions}
        self.assertEqual(by_name["history_list_windows"].parameters["properties"], {})
        self.assertFalse(by_name["history_list_windows"].parameters["additionalProperties"])
        self.assertEqual(by_name["history_search"].parameters["required"], ["query"])
        self.assertIn("window_id", by_name["history_search"].parameters["properties"])
        self.assertIn("case_sensitive", by_name["history_search"].parameters["properties"])
        self.assertEqual(
            by_name["history_read_item"].parameters["required"], ["window_id", "item"]
        )
        self.assertEqual(by_name["note_read"].parameters["required"], ["key"])
        self.assertEqual(by_name["note_write"].parameters["required"], ["key", "content"])
        self.assertEqual(by_name["note_append"].parameters["required"], ["key", "content"])
        self.assertEqual(by_name["note_search"].parameters["required"], ["query"])
        self.assertFalse(by_name["note_list"].parameters["additionalProperties"])
        for definition in definitions:
            self.assertIsInstance(definition.to_dict(), dict)
            self.assertFalse(definition.parameters.get("additionalProperties", True))

    def test_execute_sync_and_async_contract_and_error_statuses(self) -> None:
        tools = HistoryTools(self.workspace, "tool-task")
        out, progress, err = tools.execute_sync("note_write", {"key": "k", "content": "hello"})
        self.assertIsInstance(out, str)
        self.assertIsInstance(progress, bool)
        self.assertIsNone(err)
        parsed = json.loads(out)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["tool"], "note_write")

        async_out, async_progress, async_err = asyncio.run(
            tools.execute("note_read", {"key": "k"})
        )
        self.assertEqual(async_err, None)
        self.assertTrue(async_progress)
        self.assertEqual(json.loads(async_out)["content"], "hello")

        # Unknown tool / non-object args / unknown args / missing required.
        cases = [
            ("no_such_tool", {}, 400),
            ("note_list", ["bad"], 400),
            ("note_list", {"unknown": 1}, 400),
            ("history_list_windows", {"extra": True}, 400),
            ("history_search", {}, 400),
            ("history_search", {"query": ""}, 400),
            ("history_search", {"query": "   "}, 400),
            ("history_search", {"query": "x", "bogus": 1}, 400),
            ("history_search", {"query": "x", "window_id": 0}, 400),
            ("history_search", {"query": "x", "limit": "5"}, 400),
            ("history_read_item", {"window_id": 1}, 400),
            ("history_read_item", {"window_id": 0, "item": 0}, 400),
            ("history_read_item", {"window_id": 1, "item": -1}, 400),
            ("history_read_item", {"window_id": 1, "item": 0}, 404),
            ("note_read", {}, 400),
            ("note_read", {"key": "missing"}, 404),
            ("note_read", {"key": "../bad"}, 400),
            ("note_write", {"key": "k"}, 400),
            ("note_write", {"key": "bad/key", "content": "x"}, 400),
            ("note_write", {"key": "k", "content": "x", "extra": 1}, 400),
            ("note_search", {"query": ""}, 400),
            ("note_search", {"query": "x", "extra": 1}, 400),
            ("note_list", {"prefix": 5}, 400),
        ]
        for name, args, expected_status in cases:
            with self.subTest(name=name, args=args):
                out, progress, err = tools.execute_sync(name, args)  # type: ignore[arg-type]
                self.assertFalse(progress)
                self.assertEqual(err, expected_status)
                payload = json.loads(out)
                self.assertFalse(payload["ok"])
                self.assertEqual(payload["status"], expected_status)
                self.assertTrue(payload["error"])
                self.assertEqual(payload["tool"], name)

    def test_tool_history_roundtrip_with_archived_window(self) -> None:
        ctx.archive_compacted_window(
            self.workspace,
            "tool-history",
            [
                {"role": "user", "content": "first old " + "A" * 100},
                {"role": "tool", "content": "TOOL_FINDING exact payload", "tool_call_id": "c1"},
            ],
            summary="window summary",
            turn=1,
        )
        ctx.save_session(
            self.workspace,
            "tool-history",
            {"messages": [{"role": "user", "content": "current open"}], "turn": 2},
        )
        tools = HistoryTools(self.workspace, "tool-history")

        out, _, err = tools.execute_sync("history_list_windows", {})
        self.assertIsNone(err)
        listed = json.loads(out)
        self.assertEqual(listed["count"], 2)
        self.assertEqual(
            [(w["window_id"], w["status"]) for w in listed["windows"]],
            [(1, "closed"), (2, "open")],
        )

        out, _, err = tools.execute_sync(
            "history_search", {"query": "TOOL_FINDING", "window_id": 1}
        )
        self.assertIsNone(err)
        search = json.loads(out)
        self.assertEqual(search["count"], 1)
        hit = search["matches"][0]
        self.assertEqual(hit["window_id"], 1)
        self.assertEqual(hit["item"], 1)

        out, _, err = tools.execute_sync(
            "history_read_item", {"window_id": 1, "item": 1, "offset": 0, "limit": 8}
        )
        self.assertIsNone(err)
        item = json.loads(out)
        self.assertEqual(item["content"], "TOOL_FIN")
        self.assertEqual(item["next_offset"], 8)
        self.assertTrue(item["truncated"])
        self.assertEqual(item["tool_call_id"], "c1")

        out, _, err = tools.execute_sync(
            "history_read_item", {"window_id": 1, "item": 1, "offset": 8}
        )
        self.assertIsNone(err)
        item2 = json.loads(out)
        self.assertEqual(item2["content"], "DING exact payload")
        self.assertIsNone(item2["next_offset"])
        self.assertFalse(item2["truncated"])

        out, _, err = tools.execute_sync(
            "history_read_item", {"window_id": 2, "item": 0}
        )
        self.assertIsNone(err)
        self.assertEqual(json.loads(out)["content"], "current open")


if __name__ == "__main__":
    unittest.main()
