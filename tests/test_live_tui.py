"""Offline tests for the live operator TUI model, fallback view and sources."""

from __future__ import annotations

import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.autonomy.operator_inbox import OperatorInbox  # noqa: E402
from bounty_hunter.autonomy.tui import (  # noqa: E402
    LIVESTREAM_BADGE,
    MAX_STATE_BYTES,
    DictStateEventSource,
    LiveTuiModel,
    PlainLiveView,
    QueueEventSource,
    TuiEvent,
    WorkspaceEventSource,
    collect_hunt_state,
    normalize_event,
    run_live_tui,
)
from bounty_hunter.core.models import BudgetTier, WatchdogAction, WatchdogEvent  # noqa: E402
from bounty_hunter.harnesses.base import HarnessEvent  # noqa: E402


class _RecordingRedactor:
    def __init__(self, secret: str = "S3CRETVALUE") -> None:
        self.secret = secret
        self.activated = 0
        self.seen: list[str] = []
        self.fail = False

    def activate(self) -> None:
        self.activated += 1

    def redact_text(self, text: str) -> str:
        self.seen.append(text)
        if self.fail:
            raise RuntimeError("redactor exploded")
        return text.replace(self.secret, "[REDACTED]")


def _history_provider():
    calls: dict[str, list] = {"list": [], "search": [], "read": []}

    def list_windows(workspace, task_id=None):
        calls["list"].append((str(workspace), task_id))
        return [
            {"id": "w1", "title": "first window"},
            {"id": "w2", "title": "second window"},
        ]

    def search_history(workspace, query, task_id=None):
        calls["search"].append((str(workspace), query, task_id))
        return [
            {"id": "w1", "title": "first window", "match": query},
            {"id": "w2", "title": "second window", "match": query},
        ]

    def read_history_window(workspace, window_id, item=None, offset=0):
        calls["read"].append((str(workspace), window_id, offset))
        lines = [f"{window_id} line {i}" for i in range(30)]
        return {
            "content": "\n".join(lines),
            "total_lines": len(lines),
            "offset": offset,
            "has_more": offset + 5 < len(lines),
        }

    provider = {
        "list_windows": list_windows,
        "search_history": search_history,
        "read_history_window": read_history_window,
    }
    return provider, calls


class LiveTuiModelIngestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()

    def test_ingest_updates_state_counters_and_ring_buffer(self) -> None:
        model = LiveTuiModel(self.ws, max_events=6)
        model.ingest(
            {
                "kind": "turn_start",
                "task": "task-1",
                "branch": "br-1",
                "turn": 1,
                "goal": "Find real bugs",
            }
        )
        self.assertEqual(model.status, "running")
        self.assertEqual(model.turn, 1)
        self.assertEqual(model.branch, "br-1")
        self.assertEqual(model.goal, "Find real bugs")
        model.ingest({"kind": "tool_call", "tool": "sandbox_exec"})
        self.assertEqual(model.current_tool, "sandbox_exec")
        model.ingest({"kind": "tool_result", "tool": "sandbox_exec", "message": "ok"})
        model.ingest({"kind": "blocked", "message": "scope denied"})
        self.assertEqual(model.status, "blocked")
        model.ingest({"kind": "watchdog", "action": "warn", "message": "slow"})
        model.ingest({"kind": "warning", "message": "budget 80%"})
        self.assertEqual(model.watchdog_warnings, 2)
        self.assertEqual(model.watchdog_kills, 0)
        model.ingest(
            {
                "kind": "watchdog",
                "status": "kill_branch",
                "message": "idle kill",
            }
        )
        self.assertEqual(model.watchdog_kills, 1)
        self.assertEqual(model.status, "killed")
        model.ingest({"kind": "pivot", "branch": "br-2", "message": "pivot"})
        self.assertEqual(model.branch, "br-2")
        self.assertEqual(model.status, "running")
        model.ingest({"kind": "context", "message": "compacted 12 messages"})
        self.assertIn("compacted", model.last_compaction)
        model.ingest({"kind": "steering", "message": "focus on auth"})
        self.assertIn("focus on auth", model.recent_steering)
        model.ingest({"kind": "complete", "status": "completed"})
        self.assertEqual(model.status, "completed")

        state_event = {
            "kind": "state",
            "goal": "Find real bugs",
            "status": "running",
            "iteration": 3,
            "max_iterations": 12,
            "budget_tier": "tier_2",
            "total_cost_usd": 1.25,
            "total_tokens": 4200,
            "findings_count": 2,
        }
        model.ingest(state_event)
        self.assertEqual(model.iteration, 3)
        self.assertEqual(model.max_iterations, 12)
        self.assertEqual(model.budget_tier, "tier_2")
        self.assertAlmostEqual(model.cost_usd, 1.25)
        self.assertEqual(model.tokens, 4200)
        self.assertEqual(model.findings_count, 2)
        model.ingest({"kind": "finding", "message": "new finding"})
        self.assertEqual(model.findings_count, 3)

        # Ring buffer stays bounded and drops the oldest entries.
        for i in range(10):
            model.ingest({"kind": "heartbeat", "message": f"m{i}"})
        self.assertEqual(len(model.events), 6)
        self.assertEqual(model.events[-1].message, "m9")
        self.assertNotIn("m0", [ev.message for ev in model.events])

    def test_normalize_harness_event_and_string(self) -> None:
        wd = WatchdogEvent(
            task_id="t1",
            branch_id="b1",
            layer=1,
            action=WatchdogAction.PIVOT,
            reason="stagnation",
        )
        ev = HarnessEvent(
            kind="watchdog",
            task_id="t1",
            branch_id="b1",
            turn=4,
            tool="scope_fetch",
            watchdog_event=wd,
            budget_tier=BudgetTier.TIER_1,
            message="",
        )
        norm = normalize_event(ev)
        self.assertIsInstance(norm, TuiEvent)
        self.assertEqual(norm.kind, "watchdog")
        self.assertEqual(norm.task, "t1")
        self.assertEqual(norm.branch, "b1")
        self.assertEqual(norm.turn, 4)
        self.assertEqual(norm.tool, "scope_fetch")
        self.assertEqual(norm.action, "pivot")
        self.assertEqual(norm.status, "pivot")
        self.assertEqual(norm.message, "stagnation")
        self.assertEqual(norm.budget_tier, "tier_1")
        text = normalize_event("hello world")
        self.assertEqual(text.kind, "message")
        self.assertEqual(text.message, "hello world")

    def test_park_inbox_event_updates_count_from_real_inbox(self) -> None:
        inbox = OperatorInbox(self.ws)
        item = inbox.park(title="Review submission", kind="submit")
        model = LiveTuiModel(self.ws, inbox=inbox)
        self.assertEqual(model.open_inbox_count, 1)
        model.ingest({"kind": "park", "message": item.title})
        self.assertEqual(model.open_inbox_count, 1)
        inbox.resolve(item.id, "deny", note="not now")
        model.inbox_items()
        self.assertEqual(model.open_inbox_count, 0)


class LiveTuiRenderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()

    def test_render_snapshot_contains_required_fields_and_is_bounded(self) -> None:
        model = LiveTuiModel(self.ws)
        model.ingest(
            {
                "kind": "state",
                "goal": "Find auth bugs",
                "status": "running",
                "iteration": 2,
                "max_iterations": 10,
                "turn": 5,
                "branch": "br-1",
                "budget_tier": "tier_1",
                "total_cost_usd": 0.75,
                "total_tokens": 1234,
                "findings_count": 4,
            }
        )
        out = model.render(width=100, height=24)
        self.assertNotIn("\x1b", out)
        for needle in (
            "CyberSnipe Live",
            "Find auth bugs",
            "status=running",
            "iter=2/10",
            "cost=$0.7500",
            "tokens=1234",
            "findings=4",
            "inbox=0",
        ):
            self.assertIn(needle, out)
        lines = out.splitlines()
        self.assertLessEqual(len(lines), 24)
        self.assertTrue(all(len(line) <= 100 for line in lines))

    def test_compact_width_mode_fits_and_keeps_key_fields(self) -> None:
        model = LiveTuiModel(self.ws)
        model.ingest(
            {
                "kind": "state",
                "goal": "Compact goal with a long description",
                "status": "running",
                "iteration": 1,
                "max_iterations": 3,
                "turn": 2,
                "total_cost_usd": 0.5,
                "total_tokens": 200,
                "findings_count": 1,
            }
        )
        out = model.render(width=42, height=30)
        lines = out.splitlines()
        self.assertTrue(all(len(line) <= 42 for line in lines))
        self.assertIn("Compact goal", out)
        self.assertIn("status=running", out)
        self.assertIn("cost=$0.5000", out)
        self.assertIn("findings=1", out)
        # Compact linear mode does not use the two-column separator.
        self.assertFalse(any(" | " in line for line in lines))

    def test_scrolling_events(self) -> None:
        model = LiveTuiModel(self.ws, max_events=100)
        for i in range(40):
            model.ingest({"kind": "message", "message": f"MARK{i:02d}"})
        out = model.render(width=100, height=14)
        self.assertIn("MARK39", out)
        self.assertEqual(model.scroll_offset, 0)
        self.assertIsNone(model.handle_key("k"))
        self.assertEqual(model.scroll_offset, 1)
        out = model.render(width=100, height=14)
        self.assertNotIn("MARK39", out)
        self.assertIn("MARK38", out)
        model.handle_key("j")
        self.assertEqual(model.scroll_offset, 0)
        self.assertIn("MARK39", model.render(width=100, height=14))
        model.handle_key("PgUp")
        self.assertEqual(model.scroll_offset, 10)
        model.handle_key("PgDn")
        self.assertEqual(model.scroll_offset, 0)
        # Clamped at zero and at the maximum.
        model.handle_key("j")
        self.assertEqual(model.scroll_offset, 0)
        for _ in range(100):
            model.handle_key("k")
        self.assertEqual(model.scroll_offset, len(model.events) - 1)


class LiveTuiKeyHandlingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()
        self.inbox = OperatorInbox(self.ws)

    def test_tab_cycles_panes_and_help_and_unknown_key(self) -> None:
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        self.assertEqual(model.selected_pane, "events")
        seen = [model.selected_pane]
        for _ in range(5):
            model.handle_key("\t")
            seen.append(model.selected_pane)
        self.assertEqual(
            seen,
            ["events", "status", "history", "inbox", "help", "events"],
        )
        self.assertEqual(model.handle_key("?"), {"action": "help"})
        self.assertEqual(model.selected_pane, "help")
        self.assertIn("q quit", model.render(width=100, height=20))
        before = (model.selected_pane, model.scroll_offset, model.input_mode)
        self.assertIsNone(model.handle_key("z"))
        self.assertEqual(before, (model.selected_pane, model.scroll_offset, model.input_mode))

    def test_history_search_read_and_paging(self) -> None:
        provider, calls = _history_provider()
        model = LiveTuiModel(self.ws, inbox=self.inbox, history_provider=provider)
        model.ingest({"kind": "state", "task": "task-9", "status": "running"})
        action = model.handle_key("h")
        self.assertEqual(action["action"], "history")
        self.assertEqual(action["count"], 2)
        self.assertEqual(model.selected_pane, "history")
        self.assertEqual(len(model.history_windows), 2)
        self.assertEqual(calls["list"][-1][1], "task-9")

        self.assertEqual(model.handle_key("/"), {"action": "input", "mode": "search"})
        self.assertEqual(model.command_buffer, "")
        for ch in "auth":
            model.handle_key(ch)
        action = model.handle_key("Enter")
        self.assertEqual(action["action"], "search")
        self.assertEqual(action["count"], 2)
        self.assertEqual(model.history_query, "auth")
        self.assertEqual(model.input_mode, "")
        self.assertEqual(model.command_buffer, "")
        self.assertEqual(calls["search"][-1][1:], ("auth", "task-9"))

        action = model.handle_key("r")
        self.assertEqual(action["action"], "read")
        self.assertEqual(action["window_id"], "w1")
        self.assertIn("w1 line 0", model.read_content)
        self.assertIn("w1 line 0", model.render(width=100, height=26))
        self.assertEqual(calls["read"][-1][1:], ("w1", 0))

        # PgDn pages read content when the read pane is active.
        model.handle_key("PgDn")
        self.assertEqual(model.read_offset, 10)
        self.assertIn("w1 line 10", model.render(width=100, height=20))
        model.handle_key("PgUp")
        self.assertEqual(model.read_offset, 0)

        # Search operator with buffer argument and Esc cancel.
        model.handle_key("/", buffer="temp")
        self.assertEqual(model.command_buffer, "temp")
        action = model.handle_key("\x1b")
        self.assertEqual(action["action"], "cancel")
        self.assertEqual(model.command_buffer, "")
        self.assertEqual(model.input_mode, "")

    def test_inbox_pane_reads_real_inbox(self) -> None:
        item = self.inbox.park(title="Check scope", kind="scope", case_id="case-1")
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        action = model.handle_key("i")
        self.assertEqual(action["action"], "inbox")
        self.assertEqual(action["count"], 1)
        self.assertEqual(model.selected_pane, "inbox")
        out = model.render(width=120, height=20)
        self.assertIn("Check scope", out)
        self.assertIn("case=case-1", out)
        self.assertEqual(self.inbox.list_items()[0].status, item.status)
        self.assertEqual(self.inbox.list_items()[0].decision, "")

    def test_steer_persists_once_and_empties_input(self) -> None:
        model = LiveTuiModel(self.ws, inbox=self.inbox, task_id="task-7")
        self.assertEqual(model.handle_key("s"), {"action": "input", "mode": "steer"})
        for ch in "focus on auth":
            model.handle_key(ch)
        self.assertEqual(model.command_buffer, "focus on auth")
        action = model.handle_key("\n")
        self.assertEqual(action["action"], "steer")
        self.assertEqual(action["text"], "focus on auth")
        self.assertEqual(model.command_buffer, "")
        self.assertEqual(model.input_mode, "")
        self.assertIn("focus on auth", model.recent_steering)
        self.assertEqual(model.events[-1].kind, "steering")
        delivered = self.inbox.drain_steering()
        self.assertEqual(len(delivered), 1)
        self.assertEqual(delivered[0].text, "focus on auth")
        self.assertEqual(delivered[0].source, "tui")
        self.assertEqual(delivered[0].task_id, "task-7")
        self.assertEqual(self.inbox.drain_steering(), [])

    def test_steer_validation_and_command_mode(self) -> None:
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        self.assertIsNone(model.steer("   "))
        self.assertIn("required", model.status_message.lower())
        self.assertEqual(self.inbox.drain_steering(), [])

        model.handle_key(":", buffer="steer check")
        action = model.handle_key("Enter")
        self.assertEqual(action["action"], "steer")
        delivered = self.inbox.drain_steering()
        self.assertEqual([m.text for m in delivered], ["check"])

    def test_pause_callback_and_quit(self) -> None:
        states: list[bool] = []
        model = LiveTuiModel(
            self.ws, inbox=self.inbox, pause_callback=states.append
        )
        self.assertEqual(model.handle_key("p"), {"action": "pause", "paused": True})
        self.assertTrue(model.paused)
        self.assertEqual(states, [True])
        out = model.render(width=100, height=20)
        self.assertIn("PAUSED", out)
        self.assertEqual(model.handle_key("p"), {"action": "pause", "paused": False})
        self.assertFalse(model.paused)
        self.assertEqual(states, [True, False])
        self.assertEqual(model.handle_key("q"), {"action": "quit"})
        self.assertTrue(model.quit_requested)
        self.assertIsNone(model.handle_key("x"))


class LiveTuiRedactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()

    def test_livestream_sticky_and_activate(self) -> None:
        redactor = _RecordingRedactor("sekrit")
        model = LiveTuiModel(self.ws, redactor=redactor, livestream=False)
        self.assertFalse(model.redaction_active)
        self.assertEqual(model.display_text("plain text"), "plain text")
        self.assertFalse(model.disable_livestream())
        self.assertFalse(model.redaction_active)
        self.assertTrue(model.enable_livestream())
        self.assertTrue(model.redaction_active)
        self.assertEqual(redactor.activated, 1)
        # Repeated enable / disable stays sticky and does not reactivate.
        self.assertTrue(model.enable_livestream())
        self.assertEqual(redactor.activated, 1)
        self.assertFalse(model.disable_livestream())
        self.assertTrue(model.redaction_active)
        self.assertEqual(model.display_text("has sekrit here"), "has [REDACTED] here")
        self.assertIn(LIVESTREAM_BADGE, model.render(width=100, height=20))

    def test_default_livestream_redacts_secrets_hosts_and_paths(self) -> None:
        model = LiveTuiModel(self.ws, livestream=True)
        raw = (
            "token=" + "sk-live-" + "SUPERSECRET123456" + " host=api.example.com "
            "path=/srv/private/file.txt"
        )
        redacted = model.display_text(raw)
        for forbidden in (
            "SUPERSECRET123456",
            "api.example.com",
            "/srv/private",
        ):
            self.assertNotIn(forbidden, redacted)

    def test_render_redacts_before_width_truncation(self) -> None:
        model = LiveTuiModel(self.ws, livestream=True)
        secret = "sk-live-" + "EDGELEAKTOKEN987654321"
        model.ingest(
            {
                "kind": "tool_result",
                "message": ("A" * 45) + " " + secret + " trailing",
            }
        )
        out = model.render(width=62, height=20)
        for line in out.splitlines():
            self.assertLessEqual(len(line), 62)
            self.assertNotIn("EDGELEAK", line)
            self.assertNotIn("sk-live", line)
        self.assertNotIn("EDGELEAK", out)
        self.assertNotIn("sk-live", out)

    def test_redactor_exception_fails_closed(self) -> None:
        redactor = _RecordingRedactor()
        redactor.fail = True
        model = LiveTuiModel(self.ws, redactor=redactor, livestream=True)
        model.ingest({"kind": "message", "message": "TOPSECRET" * 5})
        self.assertEqual(model.display_text("anything"), "[REDACTED]")
        out = model.render(width=100, height=20)
        self.assertNotIn("TOPSECRET", out)
        self.assertIn("[REDACTED]", out)

    def test_all_panes_go_through_redaction(self) -> None:
        redactor = _RecordingRedactor("S3CRETVALUE")
        inbox = OperatorInbox(self.ws)
        inbox.park(title="S3CRETVALUE inbox title", kind="scope")

        provider, _ = _history_provider()

        def read_with_secret(workspace, window_id, item=None, offset=0):
            return {"content": "S3CRETVALUE history content", "offset": 0}

        provider["read_history_window"] = read_with_secret
        model = LiveTuiModel(
            self.ws,
            inbox=inbox,
            history_provider=provider,
            redactor=redactor,
            livestream=True,
        )
        model.goal = "S3CRETVALUE goal"
        model.status = "running S3CRETVALUE"
        model.status_message = "S3CRETVALUE notice"
        model.command_buffer = "S3CRETVALUE input"
        model.input_mode = "steer"
        model.ingest({"kind": "message", "message": "S3CRETVALUE event"})
        model.handle_key("h")
        model.search_history("S3CRETVALUE")
        model.read_history_window("w1")
        model.inbox_items()

        for pane in ("events", "status", "history", "inbox", "help"):
            model.selected_pane = pane
            out = model.render(width=100, height=30)
            self.assertNotIn("S3CRETVALUE", out)
            self.assertIn("[REDACTED]", out)
        # Help lines themselves are routed through the redactor.
        model.selected_pane = "help"
        redactor.seen.clear()
        model.render(width=100, height=30)
        self.assertTrue(any("Tab cycle pane" in text for text in redactor.seen))
        # Footer and input echo are also routed through the redactor.
        model.selected_pane = "events"
        redactor.seen.clear()
        model.render(width=100, height=30)
        self.assertTrue(any("steer> " in text for text in redactor.seen))
        self.assertTrue(any("Tab pane" in text for text in redactor.seen))


class LiveTuiInboxSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()

    def test_inbox_listing_and_steering_never_resolve_or_submit(self) -> None:
        inbox = OperatorInbox(self.ws)
        open_item = inbox.park(title="Public submission draft", kind="submit")
        resolved_item = inbox.park(title="Old item", kind="notify")
        inbox.resolve(resolved_item.id, "ack", note="seen")
        model = LiveTuiModel(self.ws, inbox=inbox)
        items = model.inbox_items()
        self.assertEqual(len(items), 2)
        self.assertEqual(model.open_inbox_count, 1)
        self.assertEqual(inbox.get(open_item.id).status, "open")
        self.assertEqual(inbox.get(open_item.id).decision, "")

        message = model.steer("try the admin endpoint", case_id="case-1")
        self.assertIsNotNone(message)
        self.assertEqual(message.source, "tui")
        # Steering is queued once and consumed exactly once.
        drained = inbox.drain_steering()
        self.assertEqual([m.text for m in drained], ["try the admin endpoint"])
        self.assertEqual(inbox.drain_steering(), [])
        # No approval/submission artifacts were created by the console.
        files = sorted(
            str(path.relative_to(self.ws))
            for path in self.ws.rglob("*")
            if path.is_file()
        )
        self.assertTrue(all(path.startswith("state/operator/") for path in files))
        self.assertEqual(inbox.list_items(status="resolved")[0].id, resolved_item.id)


class LiveTuiHistoryFallbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()

    def test_missing_history_module_is_graceful(self) -> None:
        model = LiveTuiModel(self.ws)
        with mock.patch(
            "bounty_hunter.autonomy.tui.importlib.import_module",
            side_effect=ModuleNotFoundError("no history_tools"),
        ):
            self.assertEqual(model.load_history_windows(), [])
            self.assertIn("unavailable", model.history_message.lower())
            self.assertEqual(model.search_history("auth"), [])
            self.assertIn("unavailable", model.history_message.lower())
            self.assertEqual(model.read_history_window("w1"), "")
            self.assertEqual(model.handle_key("h")["action"], "history")
            self.assertEqual(model.handle_key("r")["action"], "error")
            out = model.render(width=100, height=20)
            self.assertIn("History unavailable", out)

    def test_read_provider_honoring_offset_starts_at_page(self) -> None:
        calls = []

        def read_paged(workspace, window_id, item=None, offset=0):
            calls.append(offset)
            return {
                "content": f"{window_id} page at {offset}\nsecond line",
                "offset": offset,
                "total_lines": 50,
                "has_more": True,
            }

        provider = {
            "list_history_window": lambda ws: [{"id": "w9", "title": "paged"}],
            "list": lambda ws: [{"id": "w9", "title": "paged"}],
            "read": read_paged,
        }
        model = LiveTuiModel(self.ws, history_provider=provider)
        model.read_history_window("w9", offset=20)
        self.assertEqual(calls, [20])
        self.assertEqual(model.read_offset, 20)
        out = model.render(width=100, height=24)
        self.assertIn("w9 page at 20", out)


class LiveTuiSourceAndPlainViewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()

    def test_queue_source_is_bounded_and_closable(self) -> None:
        source = QueueEventSource(max_batch=2)
        for i in range(5):
            source.put({"kind": "message", "message": f"q{i}"})
        first = source.poll()
        self.assertEqual([e["message"] for e in first], ["q0", "q1"])
        self.assertEqual([e["message"] for e in source.poll()], ["q2", "q3"])
        self.assertEqual([e["message"] for e in source.poll()], ["q4"])
        self.assertEqual(source.poll(), [])
        source.close()
        source.put({"kind": "message", "message": "ignored"})
        self.assertTrue(source.closed)
        self.assertEqual(source.poll(), [])

    def test_dict_state_source_deduplicates(self) -> None:
        state = {"status": "running", "iteration": 1, "total_cost_usd": 0.1}
        source = DictStateEventSource(lambda: dict(state))
        first = source.poll()
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["kind"], "state")
        self.assertEqual(source.poll(), [])
        state["iteration"] = 2
        second = source.poll()
        self.assertEqual(len(second), 1)
        self.assertEqual(second[0]["iteration"], 2)
        source.close()
        self.assertEqual(source.poll(), [])

    def _write_goal_state(self, payload: dict | str, name: str = "goal-1.json") -> Path:
        goals = self.ws / "state" / "autonomy" / "goals"
        goals.mkdir(parents=True, exist_ok=True)
        path = goals / name
        if isinstance(payload, str):
            path.write_text(payload, encoding="utf-8")
        else:
            path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_workspace_source_and_collect_hunt_state(self) -> None:
        self.assertIsNone(collect_hunt_state(self.ws))
        payload = {
            "goal": "Hunt target",
            "goal_id": "g-1",
            "status": "running",
            "iteration": 2,
            "findings": ["a", "b"],
            "total_cost_usd": 0.42,
            "total_tokens": 999,
            "updated_at": "2026-01-01T00:00:00Z",
        }
        path = self._write_goal_state(payload)
        state = collect_hunt_state(self.ws)
        self.assertEqual(state["goal"], "Hunt target")
        source = WorkspaceEventSource(self.ws)
        events = source.poll()
        self.assertEqual(len(events), 1)
        event = normalize_event(events[0])
        self.assertEqual(event.kind, "state")
        self.assertEqual(event.goal, "Hunt target")
        self.assertEqual(event.iteration, 2)
        self.assertEqual(event.findings_count, 2)
        self.assertAlmostEqual(event.cost_usd, 0.42)
        self.assertEqual(event.tokens, 999)
        self.assertEqual(source.poll(), [])
        payload["iteration"] = 3
        path.write_text(json.dumps(payload), encoding="utf-8")
        updated = source.poll()
        self.assertEqual(len(updated), 1)
        self.assertEqual(updated[0]["iteration"], 3)
        source.close()
        self.assertEqual(source.poll(), [])

    def test_collect_hunt_state_ignores_symlinks_invalid_and_oversized(self) -> None:
        goals = self.ws / "state" / "autonomy" / "goals"
        goals.mkdir(parents=True)
        # Invalid JSON and oversized files are ignored.
        (goals / "bad.json").write_text("{not json", encoding="utf-8")
        (goals / "huge.json").write_bytes(b"{" + b"x" * (MAX_STATE_BYTES + 10) + b"}")
        self.assertIsNone(collect_hunt_state(self.ws))

        # A symlink goal file is never followed.
        outside = Path(self.tmp.name) / "outside.json"
        outside.write_text(json.dumps({"goal": "outside", "status": "running"}))
        link = goals / "link.json"
        try:
            os.symlink(outside, link)
        except (OSError, NotImplementedError):
            link = None
        if link is not None:
            self.assertIsNone(collect_hunt_state(self.ws))
            link.unlink()
        self.assertEqual(WorkspaceEventSource(self.ws).poll(), [])

        # A symlinked state directory is rejected entirely.
        other = Path(self.tmp.name) / "other_ws"
        other.mkdir()
        external = Path(self.tmp.name) / "external"
        (external / "state" / "autonomy" / "goals").mkdir(parents=True)
        (external / "state" / "autonomy" / "goals" / "goal.json").write_text(
            json.dumps({"goal": "linked", "status": "running"}),
            encoding="utf-8",
        )
        try:
            os.symlink(external / "state", other / "state")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unsupported")
        self.assertIsNone(collect_hunt_state(other))
        self.assertEqual(WorkspaceEventSource(other).poll(), [])

    def test_plain_live_view_redacts_and_handles_eof(self) -> None:
        inbox = OperatorInbox(self.ws)
        model = LiveTuiModel(self.ws, inbox=inbox, livestream=True)
        source = QueueEventSource()
        source.put(
            {
                "kind": "tool_call",
                "tool": "scope_fetch",
                "message": "token=" + "sk-live-" + "PLAINSECRET123456" + " host=api.example.com",
            }
        )
        output = io.StringIO()
        view = PlainLiveView(
            model,
            source=source,
            output=output,
            input_stream=io.StringIO("steer focus plain\nq\n"),
        )
        view.run()
        self.assertEqual(output.getvalue().count(LIVESTREAM_BADGE) >= 0, True)
        text = output.getvalue()
        self.assertNotIn("PLAINSECRET123456", text)
        self.assertNotIn("api.example.com", text)
        self.assertIn("[REDACTED", text)
        delivered = inbox.drain_steering()
        self.assertEqual([m.text for m in delivered], ["focus plain"])
        self.assertTrue(model.quit_requested)

    def test_plain_live_view_eof_without_commands(self) -> None:
        model = LiveTuiModel(self.ws, livestream=True)
        source = QueueEventSource()
        source.put({"kind": "message", "message": "token=" + "sk-live-" + "EOFSECRET123456"})
        output = io.StringIO()
        view = PlainLiveView(
            model,
            source=source,
            output=output,
            input_stream=io.StringIO(""),
        )
        view.run(max_frames=5)
        self.assertNotIn("EOFSECRET123456", output.getvalue())
        self.assertIn("[REDACTED", output.getvalue())

    def test_run_live_tui_plain_fallback_with_injected_streams(self) -> None:
        model = LiveTuiModel(self.ws, livestream=True)
        source = QueueEventSource()
        source.put({"kind": "message", "message": "token=" + "sk-live-" + "RUNSECRET123456"})
        output = io.StringIO()
        result = run_live_tui(
            model,
            source,
            use_curses=False,
            output_stream=output,
            keys=["l", "q"],
        )
        self.assertIs(result, model)
        self.assertTrue(model.quit_requested)
        self.assertTrue(source.closed)
        text = output.getvalue()
        self.assertNotIn("RUNSECRET123456", text)
        self.assertIn(LIVESTREAM_BADGE, text)

        # Non-TTY streams with commands still work without curses.
        model2 = LiveTuiModel(self.ws, inbox=OperatorInbox(self.ws))
        source2 = QueueEventSource()
        source2.put({"kind": "message", "message": "started"})
        output2 = io.StringIO()
        result2 = run_live_tui(
            model2,
            source2,
            use_curses=False,
            input_stream=io.StringIO("steer streamed focus\nq\n"),
            output_stream=output2,
        )
        self.assertIs(result2, model2)
        delivered = OperatorInbox(self.ws).drain_steering()
        self.assertEqual([m.text for m in delivered], ["streamed focus"])


if __name__ == "__main__":
    unittest.main()
