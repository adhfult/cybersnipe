"""Offline tests for deterministic stored-rendering marker workflow."""

from __future__ import annotations

import html
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.discovery.stored_markers import (  # noqa: E402
    MARKER_KINDS,
    MarkerSafetyError,
    RenderCleanup,
    RenderObservation,
    RenderPolicy,
    StoredMarkerError,
    StoredMarkerPolicyError,
    StoredMarkerTester,
    build_surface_inventory,
    classify_render_context,
    compact_report,
    csp_mitigates_inline,
    evaluate_render,
    generate_marker,
    get_surface,
    list_surfaces,
    redact_evidence,
    render_fixture,
    validate_marker_payload,
)
from bounty_hunter.tools.sdk.base import ToolSafetyError  # noqa: E402


class InventoryAndMarkerTests(unittest.TestCase):
    def test_surface_catalog_covers_required_surfaces(self):
        names = {s.name for s in list_surfaces()}
        expected = {
            "profile", "display_name", "comment", "leaderboard", "ticket", "filename",
            "email_template", "chat_linkifier", "admin_preview", "export", "pdf", "email",
        }
        self.assertTrue(expected.issubset(names))
        inv = build_surface_inventory(fields=["custom_bio", "comment_body"])
        self.assertIn("comment_body", inv.stored_fields)
        self.assertIn("custom_bio", inv.custom_fields)
        self.assertEqual(get_surface("email").mail_client, True)
        with self.assertRaises(StoredMarkerError):
            get_surface("unknown_surface")

    def test_marker_generation_unique_deterministic_and_safe(self):
        first = generate_marker("seed-1", kind="template", label="profile")
        again = generate_marker("seed-1", kind="template", label="profile")
        other = generate_marker("seed-2", kind="template", label="profile")
        self.assertEqual(first, again)
        self.assertNotEqual(first.marker_id, other.marker_id)
        self.assertIn("{{7*7}}", first.payload)
        self.assertEqual(first.expected, "49-" + first.marker_id)

        xss = generate_marker("seed-1", kind="xss")
        self.assertIn("<cs-canary", xss.payload)
        self.assertIn("data-cs=", xss.payload)
        self.assertNotIn("onerror", xss.payload.lower())
        self.assertNotIn("script", xss.payload.lower())
        for kind in MARKER_KINDS:
            marker = generate_marker("safe-seed", kind=kind)
            self.assertTrue(marker.safe)
            validate_marker_payload(marker.payload)
        link = generate_marker("seed-1", kind="link")
        self.assertIn(".example.invalid/", link.payload)

    def test_marker_safety_rejects_theft_or_script_payloads(self):
        bad_payloads = [
            "<script>alert(1)</script>",
            '<img src=x onerror="fetch(1)">',
            "javascript:alert(1)",
            "document.cookie",
            "<svg onload=alert(1)>",
            "https://evil.example/exfil",
            "data:text/html,<script>",
        ]
        for payload in bad_payloads:
            with self.assertRaises(MarkerSafetyError):
                validate_marker_payload(payload)
        with self.assertRaises(StoredMarkerError):
            generate_marker("", kind="xss")
        with self.assertRaises(StoredMarkerError):
            generate_marker("seed", kind="unknown")


class ContextAndEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.xss = generate_marker("ctx-seed", kind="xss")
        self.template = generate_marker("ctx-seed", kind="template")
        self.text = generate_marker("ctx-seed", kind="text")
        self.link = generate_marker("ctx-seed", kind="link")

    def test_context_classification_all_required_contexts(self):
        p = self.xss.payload
        self.assertEqual(classify_render_context(f"<p>{p}</p>", self.xss), "unsafe_tag")
        self.assertEqual(classify_render_context(f'<div title="{p}"></div>', self.xss), "html_attribute")
        self.assertEqual(classify_render_context(f"<script>var x='{p}';</script>", self.xss), "script")
        self.assertEqual(classify_render_context(f"<!-- {p} -->", self.xss), "html_comment")
        self.assertEqual(classify_render_context(f"<p>{self.text.payload}</p>", self.text), "html_text")
        self.assertEqual(classify_render_context(f"<p>{html.escape(p)}</p>", self.xss), "escaped")
        self.assertEqual(classify_render_context("<p></p>", self.xss), "absent_or_stripped")
        self.assertEqual(classify_render_context(f"<p>{self.template.expected}</p>", self.template), "template_evaluated")
        self.assertEqual(classify_render_context(f'<a href="{self.link.payload}">x</a>', self.link), "linkified")

    def _eval(self, surface, marker, rendered, **kw):
        return evaluate_render(RenderObservation(surface=surface, marker=marker, rendered=rendered, **kw))

    def test_template_evaluation_reportable_and_self_only_downgraded(self):
        ev = self._eval("profile", self.template, f"<p>{self.template.expected}</p>")
        self.assertEqual(ev.decision, "reportable")
        self.assertEqual(ev.reason, "template_evaluation_observed")
        self_only = self._eval("profile", self.template, f"<p>{self.template.expected}</p>", self_only=True)
        self.assertEqual(self_only.decision, "downgraded")
        raw = self._eval("profile", self.template, f"<p>{self.template.payload}</p>")
        self.assertEqual(raw.decision, "killed_false_positive")
        self.assertEqual(raw.reason, "template_not_evaluated")
        email_tpl = self._eval("email_template", self.template, f"<p>{self.template.expected}</p>")
        self.assertEqual(email_tpl.decision, "reportable")

    def test_xss_render_rules(self):
        p = self.xss.payload
        unsafe = self._eval("comment", self.xss, f"<p>{p}</p>")
        self.assertEqual(unsafe.decision, "reportable")
        self.assertEqual(unsafe.context, "unsafe_tag")
        attr = self._eval("profile", self.xss, f'<div title="{p}"></div>')
        self.assertEqual(attr.decision, "reportable")
        self.assertEqual(attr.context, "html_attribute")
        script = self._eval("comment", self.xss, f"<script>var x='{p}';</script>")
        self.assertEqual(script.decision, "reportable")
        self.assertEqual(script.context, "script")

        escaped = self._eval("comment", self.xss, f"<p>{html.escape(p)}</p>")
        self.assertEqual(escaped.decision, "killed_false_positive")
        self.assertEqual(escaped.reason, "escaped_output")
        sanitized = self._eval("comment", self.xss, "<p></p>", sanitizer="sanitized")
        self.assertEqual(sanitized.decision, "killed_false_positive")
        self.assertIn("sanitized", sanitized.reason)
        stripped = self._eval("email", self.xss, f"<p>{p}</p>", sanitizer="stripped")
        self.assertEqual(stripped.decision, "killed_false_positive")
        self.assertEqual(stripped.reason, "stripped_by_mail_client")
        self_only = self._eval("comment", self.xss, f"<p>{p}</p>", self_only=True)
        self.assertEqual(self_only.decision, "downgraded")
        self.assertEqual(self_only.reason, "self_only_reflection")
        comment = self._eval("comment", self.xss, f"<!-- {p} -->")
        self.assertEqual(comment.decision, "downgraded")
        self.assertEqual(comment.reason, "html_comment_context")
        text_ctx = self._eval("comment", self.xss, f"<p>{p}</p>", context="html_text")
        self.assertEqual(text_ctx.decision, "downgraded")

    def test_csp_and_trusted_types_downgrade(self):
        p = self.xss.payload
        self.assertTrue(csp_mitigates_inline(["default-src 'self'; script-src 'none'"]))
        self.assertFalse(csp_mitigates_inline(["script-src 'unsafe-inline'"]))
        self.assertFalse(csp_mitigates_inline([]))
        csp_ev = self._eval("comment", self.xss, f"<p>{p}</p>", csp=("script-src 'none'",))
        self.assertEqual(csp_ev.decision, "half_finding")
        self.assertEqual(csp_ev.reason, "csp_mitigates_inline_script")
        tt_ev = self._eval("comment", self.xss, f"<p>{p}</p>", trusted_types="enforced")
        self.assertEqual(tt_ev.decision, "downgraded")
        self.assertEqual(tt_ev.reason, "trusted_types_enforced")

    def test_link_and_text_markers_are_not_reportable_by_default(self):
        link_ev = self._eval("chat_linkifier", self.link, f'<a href="{self.link.payload}">x</a>')
        self.assertEqual(link_ev.decision, "downgraded")
        self.assertEqual(link_ev.reason, "benign_linkification_only")
        text_ev = self._eval("profile", self.text, f"<p>{self.text.payload}</p>")
        self.assertEqual(text_ev.decision, "killed_false_positive")
        self.assertEqual(text_ev.reason, "no_unsafe_render")

    def test_cleanup_failure_downgrades_and_compact_report_redacts(self):
        p = self.xss.payload
        ev = self._eval(
            "comment", self.xss, f"<p>{p}</p>",
            cleanup=RenderCleanup(attempted=True, ok=False, detail="cleanup token=supersecretvalue"),
        )
        self.assertEqual(ev.decision, "half_finding")
        self.assertIn("cleanup_failed", ev.reason)
        report = compact_report([ev])
        blob = json.dumps(report)
        self.assertNotIn("supersecretvalue", blob)
        self.assertNotIn(p, blob)
        self.assertEqual(report["counts"]["half_finding"], 1)
        self.assertEqual(ev.to_tip_fields()["half_finding"], True)

    def test_redaction_helper_scrubs_email_and_secret(self):
        text = redact_evidence("sent to user@example.com with token=supersecretvalue")
        self.assertNotIn("user@example.com", text)
        self.assertNotIn("supersecretvalue", text)


class PolicyAndFixtureTests(unittest.TestCase):
    def test_default_local_fixture_rendering_works_without_live_auth(self):
        marker = generate_marker("fixture", kind="xss")
        tester = StoredMarkerTester()
        ev = tester.test_surface("comment", marker, template="<div>{marker}</div>")
        self.assertEqual(ev.decision, "reportable")
        rendered = render_fixture("<p>{marker}</p>", marker, mode="escaped")
        ev2 = tester.test_surface("comment", marker, rendered=rendered)
        self.assertEqual(ev2.decision, "killed_false_positive")
        self.assertEqual(ev2.reason, "escaped_output")

    def test_live_rendering_requires_auth_owner_and_ownership(self):
        marker = generate_marker("live", kind="xss")
        html_output = f"<div>{marker.payload}</div>"
        # Default policy denies live.
        with self.assertRaises(StoredMarkerPolicyError):
            StoredMarkerTester().test_surface("profile", marker, rendered=html_output, live=True)
        # Missing owner reference / authorization.
        half = RenderPolicy(live=True, authorized=True, owner_approved=False, tester_owned_workspace=True)
        with self.assertRaises(StoredMarkerPolicyError):
            StoredMarkerTester(half).test_surface("profile", marker, rendered=html_output, live=True)
        # Workspace owned but email/mailbox surface needs owned mailbox.
        workspace_only = RenderPolicy(
            live=True, authorized=True, owner_approved=True, owner_reference="TICKET-123",
            tester_owned_workspace=True, tester_owned_mailbox=False,
        )
        with self.assertRaises(StoredMarkerPolicyError):
            StoredMarkerTester(workspace_only).test_surface("email", marker, rendered=html_output, live=True)
        # Fully authorized + owned workspace passes using injected renderer (offline).
        ok = RenderPolicy(
            live=True, authorized=True, owner_approved=True, owner_reference="TICKET-123",
            tester_owned_workspace=True, tester_owned_mailbox=True,
        )
        tester = StoredMarkerTester(ok, renderer=lambda surface, m: f"<section>{m.payload}</section>")
        ev = tester.test_surface("profile", marker, live=True)
        self.assertEqual(ev.decision, "reportable")
        self.assertIsInstance(ev.reason, str)

    def test_cleanup_callback_failure_downgrades_fixture_result(self):
        marker = generate_marker("fixture", kind="xss")
        tester = StoredMarkerTester(cleanup_callback=lambda ctx: {"attempted": True, "ok": False, "detail": "token=supersecretvalue"})
        ev = tester.test_surface("comment", marker, template="<div>{marker}</div>")
        self.assertEqual(ev.decision, "half_finding")
        self.assertNotIn("supersecretvalue", json.dumps(ev.to_dict()))


if __name__ == "__main__":
    unittest.main()
