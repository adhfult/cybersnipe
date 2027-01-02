"""Offline tests for live TUI operator commands: status, findings, scope, pause/resume."""

from __future__ import annotations

import io
import json
import os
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
    PANES,
    LiveTuiModel,
    PlainLiveView,
)


class _RecordingRedactor:
    def __init__(self, secret: str = "S3CRETVALUE") -> None:
        self.secret = secret
        self.activated = 0
        self.seen: list[str] = []

    def activate(self) -> None:
        self.activated += 1

    def redact_text(self, text: str) -> str:
        self.seen.append(text)
        return text.replace(self.secret, "[REDACTED]")


class _BaseTuiCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()
        self.inbox = OperatorInbox(self.ws)

    def _write_json(self, path: Path, payload: object) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")

    def _write_finding(
        self,
        case_id: str,
        finding_dir: str,
        *,
        title: str,
        severity: str = "high",
        asset: str = "https://api.example.test/",
        finding_id: str | None = None,
        report_ready: bool = False,
    ) -> Path:
        base = self.ws / "cases" / case_id / "findings" / finding_dir
        payload = {
            "id": finding_id or finding_dir,
            "case_id": case_id,
            "title": title,
            "severity": severity,
            "asset": asset,
        }
        self._write_json(base / "finding.json", payload)
        if report_ready:
            (base / "report.md").write_text("# report\n", encoding="utf-8")
        return base

    def _write_scope(self, path: Path, **overrides: object) -> None:
        payload: dict[str, object] = {
            "program_name": "Acme Program",
            "platform": "hackerone",
            "program_key": "hackerone:acme",
            "status": "active",
            "allow_active_testing": True,
            "verified_at": "2027-01-01T00:00:00Z",
            "expires_at": "2027-01-02T00:00:00Z",
            "cash_paying": True,
            "cash_bounty_verified": True,
            "in_scope": ["api.example.test"],
            "eligible_http_assets": [
                {"origin": "https://api.example.test", "paths": ["/"]}
            ],
            "policy_text": "PRIVATE POLICY TEXT DO NOT SHOW",
            "notes": "SECRET_NOTE",
        }
        payload.update(overrides)
        self._write_json(path, payload)


class StatusCommandTests(_BaseTuiCase):
    def test_status_snapshot_fields_pane_and_no_secrets(self) -> None:
        redactor = _RecordingRedactor("S3CRETVALUE")
        model = LiveTuiModel(
            self.ws, inbox=self.inbox, redactor=redactor, livestream=True
        )
        model.ingest(
            {
                "kind": "state",
                "status": "running",
                "iteration": 3,
                "max_iterations": 10,
                "turn": 2,
                "findings_count": 4,
            }
        )
        self.inbox.park(title="Review gate", kind="submit")
        model.open_inbox_count = 1
        model.status_message = "S3CRETVALUE notice"

        action = model._run_command("status")
        self.assertEqual(action["action"], "status")
        self.assertEqual(model.selected_pane, "status")
        self.assertEqual(model.status_message, "Status snapshot ready")
        self.assertEqual(action["status"], "running")
        self.assertFalse(action["paused"])
        self.assertEqual(action["iteration"], 3)
        self.assertEqual(action["max_iterations"], 10)
        self.assertEqual(action["turn"], 2)
        self.assertEqual(action["findings"], 4)
        self.assertEqual(action["inbox"], 1)
        self.assertTrue(action["redaction_active"])
        self.assertTrue(action["follow_tail"])

        # Status itself can contain a secret and must be redacted in action + render.
        model.status = "running S3CRETVALUE"
        action = model._run_command("status")
        self.assertNotIn("S3CRETVALUE", json.dumps(action))
        out = model.render(width=110, height=30)
        self.assertIn("Status: running", out)
        self.assertNotIn("S3CRETVALUE", out)

    def test_status_render_reflects_paused_and_running(self) -> None:
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        model.ingest({"kind": "state", "status": "running"})
        model._run_command("status")
        out = model.render(width=100, height=30)
        self.assertIn("Status: running", out)
        self.assertNotIn("[PAUSED]", out)
        model.set_paused(True)
        out = model.render(width=100, height=30)
        self.assertIn("PAUSED", out)


class PauseResumeTests(_BaseTuiCase):
    def test_set_paused_and_resume_callback_semantics(self) -> None:
        states: list[bool] = []
        model = LiveTuiModel(
            self.ws, inbox=self.inbox, pause_callback=states.append
        )
        self.assertTrue(model.set_paused(True))
        self.assertTrue(model.paused)
        self.assertEqual(states, [True])

        self.assertFalse(model.resume())
        self.assertFalse(model.paused)
        self.assertEqual(states, [True, False])
        self.assertEqual(model.status_message, "Hunt resumed")

        # Already running: no duplicate callback, helpful status message.
        self.assertFalse(model.resume())
        self.assertEqual(states, [True, False])
        self.assertEqual(model.status_message, "Hunt already running")

    def test_toggle_pause_key_semantics_unchanged(self) -> None:
        states: list[bool] = []
        model = LiveTuiModel(
            self.ws, inbox=self.inbox, pause_callback=states.append
        )
        self.assertEqual(
            model.handle_key("p"), {"action": "pause", "paused": True}
        )
        self.assertEqual(states, [True])
        self.assertEqual(
            model.handle_key("p"), {"action": "pause", "paused": False}
        )
        self.assertEqual(states, [True, False])

    def test_pause_callback_exception_is_captured_and_rolled_back(self) -> None:
        def boom(_paused: bool) -> None:
            raise RuntimeError("nope")

        model = LiveTuiModel(self.ws, inbox=self.inbox, pause_callback=boom)
        self.assertFalse(model.set_paused(True))
        self.assertFalse(model.paused)
        self.assertIn("Pause callback failed: RuntimeError", model.status_message)

        # A resume callback failure leaves the hunt paused and reports failure.
        def fail_on_resume(paused: bool) -> None:
            if paused is False:
                raise RuntimeError("cannot resume")

        model = LiveTuiModel(
            self.ws, inbox=self.inbox, pause_callback=fail_on_resume
        )
        self.assertTrue(model.set_paused(True))
        view = PlainLiveView(model, output=io.StringIO(), width=100)
        action = view.handle_line(":resume")
        self.assertEqual(action["action"], "resume")
        self.assertTrue(action["paused"])
        self.assertFalse(action["changed"])
        self.assertIn("Pause callback failed", action["error"])
        self.assertTrue(model.paused)
        out = view.output.getvalue()
        self.assertIn("paused=true resumed=false", out)
        self.assertIn("error: Pause callback failed", out)

    def test_resume_command_action_and_plain_output(self) -> None:
        states: list[bool] = []
        model = LiveTuiModel(
            self.ws, inbox=self.inbox, pause_callback=states.append
        )
        view = PlainLiveView(model, output=io.StringIO(), width=100)

        action = view.handle_line(":resume")
        self.assertEqual(
            action, {"action": "resume", "paused": False, "changed": False}
        )
        self.assertEqual(states, [])
        self.assertEqual(model.status_message, "Hunt already running")
        self.assertIn("paused=false resumed=false", view.output.getvalue())

        view.output.seek(0)
        view.output.truncate(0)
        model.handle_key("p")
        self.assertEqual(states, [True])
        action = view.handle_line(":resume")
        self.assertEqual(
            action, {"action": "resume", "paused": False, "changed": True}
        )
        self.assertEqual(states, [True, False])
        self.assertEqual(model.status_message, "Hunt resumed")
        out = view.output.getvalue()
        self.assertIn("paused=false resumed=true", out)

        # Direct word and unpause alias.
        self.assertTrue(model.set_paused(True))
        action = view.handle_line("unpause")
        self.assertEqual(action["action"], "resume")
        self.assertEqual(action["changed"], True)
        self.assertFalse(model.paused)

        # :pause remains a toggle.
        view.handle_line(":pause")
        self.assertTrue(model.paused)
        view.handle_line("pause")
        self.assertFalse(model.paused)


class FindingsCommandTests(_BaseTuiCase):
    def test_findings_load_filter_render_and_ignore_unsafe(self) -> None:
        self._write_finding(
            "case-1",
            "f-auth",
            title="Auth bypass on API",
            severity="critical",
            report_ready=True,
        )
        self._write_finding(
            "case-1",
            "f-idor",
            title="IDOR in profile",
            severity="medium",
        )
        # Malformed JSON is ignored.
        bad = self.ws / "cases" / "case-1" / "findings" / "f-bad"
        bad.mkdir(parents=True)
        (bad / "finding.json").write_text("{not json", encoding="utf-8")
        # Symlinked finding.json pointing outside the workspace is ignored.
        outside = Path(self.tmp.name) / "outside.json"
        self._write_json(outside, {"id": "f-sym", "title": "SYMLINK TITLE"})
        sym = self.ws / "cases" / "case-1" / "findings" / "f-sym"
        sym.mkdir(parents=True)
        os.symlink(outside, sym / "finding.json")

        model = LiveTuiModel(self.ws, inbox=self.inbox)
        action = model._run_command("findings")
        self.assertEqual(action["action"], "findings")
        self.assertEqual(action["count"], 2)
        self.assertEqual(action["total"], 2)
        self.assertEqual(model.selected_pane, "findings")
        self.assertEqual(len(model.findings_items), 2)
        self.assertIn("loaded=2", action["message"])
        for item in model.findings_items:
            self.assertNotIn("path", item)
            self.assertTrue(item["durable"])
            self.assertTrue(item["finding_json"].startswith("cases/"))

        out = model.render(width=130, height=30)
        self.assertIn("FINDINGS (2)", out)
        self.assertIn("Auth bypass on API", out)
        self.assertIn("case=case-1", out)
        self.assertIn("report=ready", out)
        self.assertNotIn("SYMLINK TITLE", out)
        self.assertNotIn("f-sym", out)

        filtered = model._run_command("findings AUTH")
        self.assertEqual(filtered["action"], "findings")
        self.assertEqual(filtered["count"], 1)
        self.assertEqual(filtered["total"], 2)
        self.assertEqual(len(model.findings_items), 1)
        out = model.render(width=130, height=30)
        self.assertIn("FINDINGS (1)", out)
        self.assertIn("Auth bypass on API", out)
        self.assertNotIn("IDOR in profile", out)

    def test_findings_missing_cases_dir_is_empty_without_error(self) -> None:
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        action = model._run_command("findings")
        self.assertEqual(action["action"], "findings")
        self.assertEqual(action["count"], 0)
        self.assertEqual(action["total"], 0)
        self.assertEqual(model.findings_items, [])
        self.assertEqual(model.selected_pane, "findings")
        out = model.render(width=120, height=30)
        self.assertIn("FINDINGS (0)", out)
        self.assertIn("(no findings)", out)


class ScopeCommandTests(_BaseTuiCase):
    def test_scope_summary_loads_bounded_safe_fields_and_render(self) -> None:
        self._write_scope(self.ws / "scope.json")
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        action = model._run_command("scope")
        self.assertEqual(action["action"], "scope")
        self.assertTrue(action["available"])
        self.assertEqual(model.selected_pane, "scope")
        summary = model.scope_summary
        assert summary is not None
        self.assertTrue(summary["available"])
        self.assertEqual(summary["path"], "scope.json")
        self.assertEqual(summary["program_name"], "Acme Program")
        self.assertEqual(summary["platform"], "hackerone")
        self.assertEqual(summary["program_key"], "hackerone:acme")
        self.assertEqual(summary["status"], "active")
        self.assertTrue(summary["allow_active_testing"])
        self.assertEqual(summary["verified_at"], "2027-01-01T00:00:00Z")
        self.assertEqual(summary["expires_at"], "2027-01-02T00:00:00Z")
        self.assertTrue(summary["cash_paying"])
        self.assertTrue(summary["cash_bounty_verified"])
        self.assertEqual(summary["in_scope_count"], 1)
        self.assertEqual(summary["eligible_http_assets_count"], 1)
        self.assertEqual(summary["error"], "")
        blob = json.dumps({"action": action, "summary": summary})
        for forbidden in ("PRIVATE POLICY TEXT", "SECRET_NOTE", "policy_text"):
            self.assertNotIn(forbidden, blob)
        out = model.render(width=130, height=30)
        self.assertIn("SCOPE", out)
        self.assertIn("Acme Program", out)
        self.assertIn("hackerone", out)
        self.assertIn("active", out)
        self.assertIn("allow_active_testing: true", out)
        self.assertNotIn("PRIVATE POLICY TEXT", out)
        self.assertNotIn("SECRET_NOTE", out)

    def test_scope_ambiguity_missing_and_symlink_fail_closed(self) -> None:
        # Root scope + case scope => ambiguous.
        self._write_scope(self.ws / "scope.json")
        self._write_scope(
            self.ws / "cases" / "case-2" / "scope.json",
            program_name="Other Program",
        )
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        action = model._run_command("scope")
        self.assertEqual(action["action"], "scope")
        self.assertFalse(action["available"])
        self.assertIn("ambiguous", action["message"].lower())
        self.assertFalse(model.scope_summary["available"])
        self.assertIn("unavailable", model.render(width=120, height=30).lower())

        # Missing scope.
        empty_ws = Path(self.tmp.name) / "empty"
        empty_ws.mkdir()
        model = LiveTuiModel(empty_ws, inbox=OperatorInbox(empty_ws))
        action = model._run_command("scope")
        self.assertFalse(action["available"])
        self.assertIn("no scope", action["message"].lower())
        self.assertNotIn("Traceback", action["message"])

        # Symlinked scope file is rejected.
        outside = Path(self.tmp.name) / "outside-scope.json"
        self._write_scope(outside, program_name="OUTSIDE PROGRAM")
        link_ws = Path(self.tmp.name) / "linkws"
        link_ws.mkdir()
        os.symlink(outside, link_ws / "scope.json")
        model = LiveTuiModel(link_ws, inbox=OperatorInbox(link_ws))
        action = model._run_command("scope")
        self.assertFalse(action["available"])
        self.assertIn("symlink", action["message"].lower())
        out = model.render(width=120, height=30)
        self.assertIn("SCOPE", out)
        self.assertNotIn("OUTSIDE PROGRAM", out)

    def test_scope_symlink_cases_dir_rejected(self) -> None:
        outside_cases = Path(self.tmp.name) / "outside-cases"
        outside_cases.mkdir()
        os.symlink(outside_cases, self.ws / "cases")
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        action = model._run_command("scope")
        self.assertFalse(action["available"])
        self.assertIn("cases directory", action["message"].lower())

    def test_scope_malformed_objects_fail_closed(self) -> None:
        malformed_payloads = (
            {},
            {"program_name": 123},
            {"program_name": "Acme", "in_scope": "api.example.test"},
            {"program_name": "Acme", "allow_active_testing": "yes"},
            {"program_name": "Acme", "eligible_http_assets": ["not-an-object"]},
        )
        for idx, payload in enumerate(malformed_payloads):
            ws = Path(self.tmp.name) / f"malformed-{idx}"
            ws.mkdir()
            self._write_json(ws / "scope.json", payload)
            model = LiveTuiModel(ws, inbox=OperatorInbox(ws))
            action = model._run_command("scope")
            self.assertFalse(action["available"], payload)
            self.assertIn("malformed", action["message"].lower(), payload)
            self.assertFalse(model.scope_summary["available"])


class RedactionAndErgonomicsTests(_BaseTuiCase):
    def test_livestream_redacts_findings_and_scope_everywhere(self) -> None:
        redactor = _RecordingRedactor("S3CRETVALUE")
        self._write_finding(
            "case-1",
            "f-secret",
            title="S3CRETVALUE finding title",
            severity="high",
        )
        self._write_scope(
            self.ws / "scope.json",
            program_name="S3CRETVALUE Program",
            policy_text="S3CRETVALUE policy text",
        )
        model = LiveTuiModel(
            self.ws,
            inbox=self.inbox,
            redactor=redactor,
            livestream=True,
        )
        model.status = "running S3CRETVALUE"
        findings_action = model._run_command("findings")
        self.assertNotIn("S3CRETVALUE", json.dumps(findings_action))
        out = model.render(width=120, height=30)
        self.assertNotIn("S3CRETVALUE", out)
        self.assertIn("[REDACTED]", out)

        scope_action = model._run_command("scope")
        self.assertNotIn("S3CRETVALUE", json.dumps(scope_action))
        out = model.render(width=120, height=30)
        self.assertNotIn("S3CRETVALUE", out)
        self.assertIn("[REDACTED]", out)

        output = io.StringIO()
        view = PlainLiveView(model, output=output, width=120)
        view.emit_action(findings_action)
        view.emit_action(scope_action)
        view.emit_action(model._run_command("status"))
        emitted = output.getvalue()
        self.assertNotIn("S3CRETVALUE", emitted)
        self.assertIn("[REDACTED]", emitted)

    def test_help_lists_new_commands_and_tab_cycle_preserved(self) -> None:
        self.assertEqual(
            PANES, ("events", "status", "history", "inbox", "help")
        )
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        self.assertEqual(model.handle_key("?"), {"action": "help"})
        help_lines = model._help_lines(120)
        joined = "\n".join(help_lines)
        self.assertIn(
            "Tab cycle pane (events/status/history/inbox/help)", joined
        )
        for needle in (
            ":status",
            ":findings [query]",
            ":scope",
            ":resume",
            ":pause",
        ):
            self.assertIn(needle, joined)
        out = model.render(width=120, height=30)
        for needle in (":status", ":findings", ":scope", ":resume", ":pause"):
            self.assertIn(needle, out)

        model.selected_pane = "events"
        seen = [model.selected_pane]
        for _ in range(5):
            model.handle_key("Tab")
            seen.append(model.selected_pane)
        self.assertEqual(
            seen,
            ["events", "status", "history", "inbox", "help", "events"],
        )

        # Unknown custom panes fall back to the first pane on Tab.
        model.selected_pane = "findings"
        action = model.handle_key("Tab")
        self.assertEqual(action, {"action": "pane", "pane": "events"})
        model.selected_pane = "scope"
        action = model.handle_key("Tab")
        self.assertEqual(action, {"action": "pane", "pane": "events"})

    def test_plain_handle_line_new_commands_and_output(self) -> None:
        self._write_finding(
            "case-1",
            "f-auth",
            title="Auth bypass",
            severity="high",
            report_ready=True,
        )
        self._write_scope(self.ws / "scope.json")
        model = LiveTuiModel(self.ws, inbox=self.inbox)
        output = io.StringIO()
        view = PlainLiveView(model, output=output, width=120)

        status_action = view.handle_line("status")
        self.assertEqual(status_action["action"], "status")
        self.assertIn("status=", output.getvalue())
        self.assertIn("paused=", output.getvalue())

        output.seek(0)
        output.truncate(0)
        findings_action = view.handle_line("findings auth")
        self.assertEqual(findings_action["action"], "findings")
        self.assertEqual(findings_action["count"], 1)
        out = output.getvalue()
        self.assertIn("findings match=1", out)
        self.assertIn("Auth bypass", out)

        output.seek(0)
        output.truncate(0)
        scope_action = view.handle_line("scope")
        self.assertEqual(scope_action["action"], "scope")
        self.assertTrue(scope_action["available"])
        out = output.getvalue()
        self.assertIn("Acme Program", out)
        self.assertIn("hackerone", out)

        output.seek(0)
        output.truncate(0)
        view.handle_line("pause")
        self.assertTrue(model.paused)
        resume_action = view.handle_line(":resume")
        self.assertEqual(resume_action["action"], "resume")
        self.assertTrue(resume_action["changed"])
        self.assertIn("paused=false resumed=true", output.getvalue())

        output.seek(0)
        output.truncate(0)
        colon_status = view.handle_line(":status")
        self.assertEqual(colon_status["action"], "status")
        colon_findings = view.handle_line(":findings")
        self.assertEqual(colon_findings["action"], "findings")
        colon_scope = view.handle_line(":scope")
        self.assertEqual(colon_scope["action"], "scope")

        # Unknown plain text still steers the inbox.
        output.seek(0)
        output.truncate(0)
        steer_action = view.handle_line("focus on auth")
        self.assertEqual(steer_action["action"], "steer")


if __name__ == "__main__":
    unittest.main()
