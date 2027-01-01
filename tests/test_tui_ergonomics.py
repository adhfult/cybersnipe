"""Offline tests for live TUI ergonomics: filtering, tail, errors, diagnostics."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.autonomy.operator_inbox import OperatorInbox  # noqa: E402
from bounty_hunter.autonomy.tui import (  # noqa: E402
    LiveTuiModel,
    PlainLiveView,
    QueueEventSource,
)


class _RecordingRedactor:
    def __init__(self, secret: str = "S3CRETVALUE") -> None:
        self.secret = secret
        self.seen: list[str] = []
        self.activated = 0

    def activate(self) -> None:
        self.activated += 1

    def redact_text(self, text: str) -> str:
        self.seen.append(text)
        return text.replace(self.secret, "[REDACTED]")


class _BaseCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()

    def _ingest_sample(self, model: LiveTuiModel) -> None:
        model.ingest(
            {
                "kind": "turn_start",
                "task": "task-auth",
                "branch": "br-auth",
                "turn": 2,
                "message": "start review",
            }
        )
        model.ingest(
            {"kind": "error", "message": "auth check exploded", "status": "error"}
        )
        model.ingest(
            {"kind": "tool_call", "tool": "scope_fetch", "message": "fetch scope"}
        )
        model.ingest({"kind": "blocked", "message": "scope denied for auth"})
        model.ingest(
            {
                "kind": "watchdog",
                "action": "kill_branch",
                "message": "idle branch killed",
            }
        )
        model.ingest({"kind": "message", "message": "all good now"})


class EventFilterTests(_BaseCase):
    def test_filter_by_kind_and_text_and_clear_restores(self) -> None:
        model = LiveTuiModel(self.ws)
        self._ingest_sample(model)
        total = len(model.events)

        model.set_event_filter(kind="errors")
        self.assertEqual([ev.kind for ev in model.filtered_events()], ["error", "blocked"])
        self.assertEqual(len(model.events), total)

        model.set_event_filter(text="AUTH")
        self.assertTrue(any("auth" in ev.message.lower() for ev in model.filtered_events()))
        self.assertEqual(len(model.events), total)

        model.set_event_filter(kind="error", text="exploded")
        filtered = model.filtered_events()
        self.assertEqual(len(filtered), 1)
        self.assertEqual(filtered[0].kind, "error")
        self.assertEqual(len(model.events), total)

        out = model.render(width=120, height=24)
        self.assertIn("filter=kind:error,text:exploded", out)
        self.assertIn("exploded", out)
        self.assertNotIn("all good now", out)
        self.assertIn("/1", out)

        model.clear_event_filter()
        self.assertEqual(len(model.filtered_events()), total)
        out = model.render(width=120, height=24)
        self.assertIn("all good now", out)
        self.assertNotIn("filter=", out)

    def test_filter_via_key_input_command_and_no_matches(self) -> None:
        model = LiveTuiModel(self.ws)
        self._ingest_sample(model)
        self.assertEqual(model.handle_key("f"), {"action": "input", "mode": "filter"})
        self.assertEqual(model.input_mode, "filter")
        for ch in "kind=error exploded":
            model.handle_key(ch)
        action = model.handle_key("Enter")
        self.assertEqual(action["action"], "filter")
        self.assertEqual(action["kind"], "error")
        self.assertEqual(action["text"], "exploded")
        self.assertEqual(action["count"], 1)
        self.assertEqual(model.input_mode, "")
        self.assertEqual(model.command_buffer, "")

        model.handle_key(":", buffer="filter all good")
        action = model.handle_key("Enter")
        self.assertEqual(action["action"], "filter")
        self.assertEqual(action["text"], "all good")
        self.assertEqual([ev.message for ev in model.filtered_events()], ["all good now"])

        model.handle_key(":", buffer="filter clear")
        action = model.handle_key("Enter")
        self.assertEqual(action["action"], "filter")
        self.assertFalse(action["active"])
        self.assertEqual(model.filtered_events(), model.events)
        self.assertFalse(model.event_filter_kind)
        self.assertFalse(model.event_filter_text)

        model.handle_key("f")
        for ch in "no-such-event-needle":
            model.handle_key(ch)
        action = model.handle_key("Enter")
        self.assertEqual(action["count"], 0)
        self.assertIn("no events match", model.status_message.lower())
        out = model.render(width=120, height=24)
        self.assertIn("(no events match filter)", out)
        self.assertIn("0/0", out)
        self.assertEqual(model.scroll_offset, 0)

    def test_filter_scroll_is_bounded_by_filtered_rows(self) -> None:
        model = LiveTuiModel(self.ws, max_events=100)
        for i in range(20):
            model.ingest(
                {
                    "kind": "error" if i % 2 == 0 else "message",
                    "message": f"M{i:02d}",
                }
            )
        model.set_event_filter(kind="error")
        self.assertEqual(len(model.filtered_events()), 10)
        for _ in range(50):
            model.handle_key("k")
        self.assertEqual(model.scroll_offset, 9)
        out = model.render(width=120, height=14)
        self.assertIn("M00", out)
        self.assertIn("scroll=9", out)
        for _ in range(50):
            model.handle_key("j")
        self.assertEqual(model.scroll_offset, 0)


class FollowTailTests(_BaseCase):
    def test_scroll_up_disables_follow_and_toggle_re_enables(self) -> None:
        model = LiveTuiModel(self.ws, max_events=100)
        for i in range(30):
            model.ingest({"kind": "message", "message": f"TAIL{i:02d}"})
        self.assertTrue(model.follow_tail)
        self.assertEqual(model.scroll_offset, 0)

        model.handle_key("k")
        self.assertEqual(model.scroll_offset, 1)
        self.assertFalse(model.follow_tail)
        out = model.render(width=120, height=16)
        self.assertNotIn("TAIL29", out)
        self.assertIn("TAIL28", out)
        self.assertNotIn("tail=on", out)

        model.ingest({"kind": "message", "message": "NEWEST30"})
        self.assertEqual(model.scroll_offset, 1)
        out = model.render(width=120, height=16)
        self.assertNotIn("NEWEST30", out)
        self.assertIn("tail=off", out)

        action = model.handle_key("t")
        self.assertEqual(action, {"action": "tail", "follow": True})
        self.assertTrue(model.follow_tail)
        self.assertEqual(model.scroll_offset, 0)
        out = model.render(width=120, height=16)
        self.assertIn("NEWEST30", out)
        self.assertIn("tail=on", out)

        self.assertEqual(model.handle_key("t"), {"action": "tail", "follow": False})
        self.assertFalse(model.follow_tail)

    def test_tail_command_and_paging(self) -> None:
        model = LiveTuiModel(self.ws, max_events=100)
        for i in range(30):
            model.ingest({"kind": "message", "message": f"P{i:02d}"})
        model.handle_key("PgUp")
        self.assertEqual(model.scroll_offset, 10)
        self.assertFalse(model.follow_tail)
        model.handle_key("PgDn")
        self.assertEqual(model.scroll_offset, 0)
        self.assertTrue(model.follow_tail)

        self.assertEqual(model._run_command("tail off"), {"action": "tail", "follow": False})
        self.assertFalse(model.follow_tail)
        self.assertEqual(model._run_command("tail on"), {"action": "tail", "follow": True})
        self.assertTrue(model.follow_tail)
        self.assertEqual(model.scroll_offset, 0)
        model.handle_key(":")
        model.command_buffer = "tail"
        action = model.handle_key("Enter")
        self.assertEqual(action, {"action": "tail", "follow": False})


class ErrorJumpTests(_BaseCase):
    def test_error_jump_cycles_and_renders_target(self) -> None:
        model = LiveTuiModel(self.ws)
        self._ingest_sample(model)
        self.assertEqual(model.error_indices(), [1, 3, 4])

        first = model.handle_key("e")
        self.assertEqual(first["action"], "jump")
        self.assertEqual(first["count"], 3)
        self.assertEqual(first["index"], 4)
        self.assertFalse(model.follow_tail)
        out = model.render(width=120, height=24)
        self.assertIn("idle branch killed", out)

        second = model.handle_key("e")
        self.assertEqual(second["action"], "jump")
        self.assertEqual(second["index"], 1)
        self.assertIn("auth check exploded", model.render(width=120, height=24))

        third = model.handle_key("e")
        self.assertEqual(third["index"], 3)
        self.assertIn("scope denied", model.render(width=120, height=24))

        prev_action = model.handle_key("E")
        self.assertEqual(prev_action["action"], "jump")
        self.assertEqual(prev_action["index"], 1)

        prev_cmd = model._run_command("errors prev")
        self.assertEqual(prev_cmd["action"], "jump")
        self.assertEqual(prev_cmd["index"], 4)

        next_cmd = model._run_command("next-error")
        self.assertEqual(next_cmd["action"], "jump")
        self.assertEqual(next_cmd["index"], 1)

        model.handle_key(":", buffer="errors next")
        action = model.handle_key("Enter")
        self.assertEqual(action["action"], "jump")

    def test_error_jump_handles_no_errors_and_status_killed(self) -> None:
        model = LiveTuiModel(self.ws)
        self.assertEqual(
            model.handle_key("e"),
            {"action": "error", "message": "No error events"},
        )
        self.assertIn("no error", model.status_message.lower())
        self.assertEqual(model._run_command("errors prev")["action"], "error")

        model.ingest({"kind": "state", "status": "killed", "message": "killed state"})
        action = model.handle_key("e")
        self.assertEqual(action["action"], "jump")
        self.assertEqual(action["count"], 1)
        self.assertIn("killed state", model.render(width=120, height=24))


class DiagnosticsTests(_BaseCase):
    def test_diagnostics_action_and_status_pane_rendering(self) -> None:
        redactor = _RecordingRedactor("S3CRETVALUE")
        inbox = OperatorInbox(self.ws)
        inbox.park(title="Review gate", kind="submit")
        history_provider = {
            "list_windows": lambda ws: [{"id": "w1", "title": "window"}],
            "search": lambda ws, q: [],
            "read": lambda ws, wid, **kw: "content",
        }
        model = LiveTuiModel(
            self.ws,
            inbox=inbox,
            history_provider=history_provider,
            redactor=redactor,
            livestream=True,
        )
        self._ingest_sample(model)
        model.ingest({"kind": "context", "message": "compacted S3CRETVALUE"})
        model.load_history_windows()
        model.status_message = "notice S3CRETVALUE"
        model.set_event_filter(kind="errors", text="auth")
        model.handle_key("k")

        action = model.handle_key("d")
        self.assertEqual(action["action"], "diagnostics")
        self.assertTrue(action["visible"])
        self.assertTrue(model.diagnostics_visible)
        diag = action["diagnostics"]
        self.assertEqual(diag["events_total"], len(model.events))
        self.assertEqual(diag["events_filtered"], len(model.filtered_events()))
        self.assertEqual(diag["errors"], 2)
        self.assertEqual(diag["filter_kind"], "errors")
        self.assertEqual(diag["filter_text"], "auth")
        self.assertFalse(diag["follow_tail"])
        self.assertTrue(diag["livestream"])
        self.assertTrue(diag["history_available"])
        self.assertEqual(diag["history_windows"], 1)
        self.assertEqual(diag["inbox_open"], 1)
        self.assertIn("compacted", diag["last_compaction"])
        self.assertEqual(diag["task"], "task-auth")
        self.assertEqual(diag["branch"], "br-auth")
        self.assertEqual(diag["watchdog_kills"], 1)
        self.assertNotIn("S3CRETVALUE", json.dumps(action))

        model.selected_pane = "status"
        model.status_message = "notice S3CRETVALUE"
        out = model.render(width=120, height=40)
        for needle in (
            "Diagnostics:",
            "events total=",
            "filter active=true",
            "tail=off",
            "livestream=ON",
            "history available=true",
            "inbox open=1",
            "compaction=compacted",
            "notice=notice",
        ):
            self.assertIn(needle, out)
        self.assertNotIn("S3CRETVALUE", out)

        compact = model.render(width=46, height=120)
        self.assertIn("Diagnostics:", compact)
        self.assertNotIn("S3CRETVALUE", compact)

        action = model._run_command("diagnostics off")
        self.assertEqual(action["action"], "diagnostics")
        self.assertFalse(action["visible"])
        self.assertFalse(model.diagnostics_visible)
        self.assertNotIn("Diagnostics:", model.render(width=120, height=24))

    def test_help_and_footer_mention_new_keys(self) -> None:
        model = LiveTuiModel(self.ws)
        help_out = model.handle_key("?")
        self.assertEqual(help_out, {"action": "help"})
        out = model.render(width=120, height=30)
        for needle in (
            "Tab cycle pane",
            "f filter",
            "t follow tail",
            "e errors",
            "d toggle diagnostics",
        ):
            self.assertIn(needle, out)
        model.selected_pane = "events"
        out = model.render(width=120, height=30)
        self.assertIn("Tab pane", out)
        for needle in ("f filter", "t tail", "e errors", "d diagnostics"):
            self.assertIn(needle, out)


class PlainLiveViewErgonomicsTests(_BaseCase):
    def test_plain_handles_new_commands_actions_and_redaction(self) -> None:
        redactor = _RecordingRedactor("S3CRETVALUE")
        model = LiveTuiModel(self.ws, redactor=redactor, livestream=False)
        model.enable_livestream()
        source = QueueEventSource()
        source.put(
            {
                "kind": "error",
                "message": "boom S3CRETVALUE",
                "status": "error",
            }
        )
        source.put({"kind": "message", "message": "normal S3CRETVALUE"})
        output = io.StringIO()
        view = PlainLiveView(
            model,
            source=source,
            output=output,
            width=120,
        )

        view.poll_once()
        initial = output.getvalue()
        self.assertIn("boom", initial)
        self.assertNotIn("S3CRETVALUE", initial)
        self.assertIn("[REDACTED]", initial)
        output.seek(0)
        output.truncate(0)

        action = view.handle_line("filter kind=errors")
        self.assertEqual(action["action"], "filter")
        self.assertEqual(action["count"], 1)
        self.assertEqual(action["kind"], "errors")
        out = output.getvalue()
        self.assertIn("boom", out)
        self.assertNotIn("normal", out)
        self.assertNotIn("S3CRETVALUE", out)
        self.assertIn("[REDACTED]", out)

        tail_action = view.handle_line("tail")
        self.assertEqual(tail_action["action"], "tail")
        self.assertIn("tail=", output.getvalue())

        jump_action = view.handle_line("errors")
        self.assertEqual(jump_action["action"], "jump")
        out = output.getvalue()
        self.assertIn("jump index=", out)
        self.assertNotIn("S3CRETVALUE", out)

        diag_action = view.handle_line("diagnostics")
        self.assertEqual(diag_action["action"], "diagnostics")
        self.assertTrue(diag_action["visible"])
        out = output.getvalue()
        self.assertIn("Diagnostics:", out)
        self.assertIn("events total=", out)
        self.assertNotIn("S3CRETVALUE", out)

        clear_action = view.handle_line(":filter clear")
        self.assertEqual(clear_action["action"], "filter")
        self.assertFalse(clear_action["active"])
        self.assertNotIn("S3CRETVALUE", output.getvalue())
        self.assertNotIn("S3CRETVALUE", json.dumps(diag_action))

    def test_plain_action_emission_for_jump_and_tail(self) -> None:
        model = LiveTuiModel(self.ws)
        self._ingest_sample(model)
        output = io.StringIO()
        view = PlainLiveView(model, output=output, width=100)
        jump = model.jump_to_error("next")
        view.emit_action(jump)
        view.emit_action({"action": "tail", "follow": False})
        view.emit_action({"action": "diagnostics", "visible": True})
        text = output.getvalue()
        self.assertIn("jump index=", text)
        self.assertIn("tail=off", text)
        self.assertIn("Diagnostics:", text)


if __name__ == "__main__":
    unittest.main()
