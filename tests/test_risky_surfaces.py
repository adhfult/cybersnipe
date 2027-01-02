"""Offline tests for detection-only high-risk surface handling."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.discovery.risky_surfaces import (  # noqa: E402
    ForbiddenActionError,
    RiskySurface,
    RiskySurfaceError,
    SURFACE_KINDS,
    assert_no_forbidden_actions,
    build_canary_plan,
    classify_trust_boundary,
    detect_surface,
    detect_surfaces,
    detect_text_surfaces,
    evaluate_promotion,
    find_forbidden_actions,
    safe_recommendation,
    validate_canary_plan,
)
from bounty_hunter.tools.sdk.base import ToolSafetyError  # noqa: E402


class DetectionTests(unittest.TestCase):
    def test_all_surface_categories_detected(self):
        cases = [
            ({"name": "cmd", "value": "ping"}, "command_injection"),
            ({"name": "profile", "context": "pickle.loads"}, "unsafe_deserialization"),
            ({"name": "runner", "context": "sandbox escape inside container"}, "sandbox_escape"),
            ({"name": "run_code"}, "code_runner"),
            ({"name": "template", "value": "jinja2"}, "template_engine"),
            ({"name": "file", "value": "upload"}, "file_parser"),
            ({"name": "state"}, "opaque_field"),
        ]
        for spec, kind in cases:
            surface = detect_surface(spec)
            self.assertIsNotNone(surface, spec)
            self.assertEqual(surface.kind, kind)
            self.assertTrue(surface.promotion_blocked)
            self.assertIn(surface.kind, SURFACE_KINDS)

    def test_kind_hint_bounds_and_text_detection(self):
        surface = detect_surface({"name": "x", "kind_hint": "command_injection"})
        self.assertEqual(surface.kind, "command_injection")
        with self.assertRaises(RiskySurfaceError):
            detect_surface({"name": "x", "kind_hint": "evil"})
        with self.assertRaises(RiskySurfaceError):
            detect_surface({"name": "x" * 2000})
        found = detect_text_surfaces("uses child_process execSync and yaml.load")
        kinds = {s.kind for s in found}
        self.assertIn("command_injection", kinds)
        self.assertIn("unsafe_deserialization", kinds)
        multi = detect_surfaces([{"name": "cmd"}, {"name": "template", "context": "jinja"}], text="pickle.loads")
        self.assertGreaterEqual(len(multi), 3)
        with self.assertRaises(RiskySurfaceError):
            detect_surfaces([{"name": "cmd", "unknown_key": 1}])
        with self.assertRaises(RiskySurfaceError):
            detect_surfaces([{"name": "cmd"}] * 101)

    def test_trust_boundary_classification(self):
        self.assertEqual(classify_trust_boundary(cross_tenant=True, authenticated=True), "cross_tenant")
        self.assertEqual(classify_trust_boundary(privileged=True, authenticated=True), "remote_privileged")
        self.assertEqual(classify_trust_boundary(public=True), "remote_unauthenticated")
        self.assertEqual(classify_trust_boundary(authenticated=True), "remote_authenticated")
        self.assertEqual(classify_trust_boundary(local=True), "local_user")
        self.assertEqual(classify_trust_boundary(internal=True), "internal_service")
        self.assertEqual(classify_trust_boundary(), "unknown")
        surface = detect_surface({"name": "cmd", "public": True, "location": "/admin/diag"})
        self.assertEqual(surface.trust_boundary, "remote_unauthenticated")
        self.assertEqual(surface.likely_impact, "remote_code_execution")
        with self.assertRaises(RiskySurfaceError):
            classify_trust_boundary(public="yes")


class ForbiddenActionTests(unittest.TestCase):
    def test_metadata_service_refused_unless_explicitly_allowed_with_minimal_proof(self):
        for config in (
            {"url": "http://169.254.169.254/latest/meta-data/iam/"},
            {"host": "metadata.google.internal"},
            {"target": "http://169.254.170.2/v2/credentials"},
        ):
            reasons = find_forbidden_actions(config)
            self.assertIn("metadata_service_access_forbidden", reasons)
            with self.assertRaises(ForbiddenActionError) as ctx:
                assert_no_forbidden_actions(config)
            self.assertIn("metadata_service_access_forbidden", str(ctx.exception))
        self.assertEqual(
            find_forbidden_actions({"url": "http://169.254.169.254/", "program_allows_metadata": True}),
            ("metadata_service_access_forbidden",),
        )
        allowed = {"url": "http://169.254.169.254/", "program_allows_metadata": True, "proof_minimal": True}
        self.assertEqual(find_forbidden_actions(allowed), ())

    def test_target_web_root_write_refused(self):
        for config in (
            {"write_to_target": True, "output_path": "/var/www/html/probe.txt"},
            {"note": "write output file to /srv/www/public_html"},
            {"web_root": "/var/www"},
        ):
            reasons = find_forbidden_actions(config)
            self.assertIn("target_web_root_write_forbidden", reasons)
            with self.assertRaises(ForbiddenActionError) as ctx:
                assert_no_forbidden_actions(config)
            self.assertIn("target_web_root_write_forbidden", str(ctx.exception))

    def test_stolen_credentials_refused(self):
        for config in (
            {"stolen_credentials": ["session=abc"]},
            {"use_stolen_session": True},
            {"note": "reuse stolen session cookie for testing"},
        ):
            reasons = find_forbidden_actions(config)
            self.assertIn("stolen_credentials_forbidden", reasons)
            with self.assertRaises(ToolSafetyError):
                assert_no_forbidden_actions(config)

    def test_exploitation_enablement_refused(self):
        for config in (
            {"enable_exploitation": True},
            {"exploit_payload": "anything"},
            {"shell_command": "id"},
            {"note": "test ; id"},
            {"note": "$(whoami)"},
            {"note": "cat /etc/passwd"},
        ):
            reasons = find_forbidden_actions(config)
            self.assertTrue(
                "exploitation_not_permitted" in reasons or "exploitation_payload_forbidden" in reasons,
                (config, reasons),
            )
            with self.assertRaises(ForbiddenActionError):
                assert_no_forbidden_actions(config)
        self.assertEqual(find_forbidden_actions({"note": "benign local fixture marker cs-canary-1"}), ())


class CanaryAndPromotionTests(unittest.TestCase):
    def test_canary_plan_is_benign_loopback_only(self):
        for kind in sorted(SURFACE_KINDS):
            plan = build_canary_plan(kind)
            self.assertEqual(plan.target_scope, "local_fixture")
            self.assertEqual(plan.bind_host, "127.0.0.1")
            self.assertFalse(plan.payload_executed)
            self.assertIs(validate_canary_plan(plan), plan)
            blob = str(plan.to_dict()).lower()
            for forbidden in ("169.254.169.254", "/etc/passwd", "; id", "reverse_shell"):
                self.assertNotIn(forbidden, blob)
            self.assertIn("fixture", " ".join(plan.steps).lower())
        self.assertEqual(build_canary_plan("command_injection", bind_host="::1").bind_host, "::1")
        self.assertEqual(build_canary_plan("command_injection", bind_host="localhost").bind_host, "localhost")
        for host in ("169.254.169.254", "0.0.0.0", "example.com", "", "8.8.8.8"):
            with self.assertRaises(RiskySurfaceError):
                build_canary_plan("command_injection", bind_host=host)
        with self.assertRaises(RiskySurfaceError):
            build_canary_plan("command_injection", marker="bad marker;id")
        with self.assertRaises(RiskySurfaceError):
            build_canary_plan("unknown_kind")

    def test_recommendation_requires_manual_authorized_benign_fixture(self):
        surface = detect_surface({"name": "cmd", "public": True})
        rec = safe_recommendation(surface)
        lower = rec.lower()
        self.assertIn("manual", lower)
        self.assertIn("authorized", lower)
        self.assertIn("local fixture", lower)
        self.assertIn("benign", lower)
        self.assertNotIn("; id", lower)

    def test_promotion_blocked_until_program_approved_proof(self):
        surface = detect_surface({"name": "run_code", "authenticated": True})
        blocked = evaluate_promotion(surface)
        self.assertFalse(blocked.promotable)
        self.assertEqual(blocked.decision, "blocked")
        self.assertIn("promotion_blocked:program_approved_proof_required", blocked.reasons)
        manual = evaluate_promotion(surface, manual_validation_complete=True)
        self.assertFalse(manual.promotable)
        self.assertIn("manual_validation_alone_insufficient", manual.reasons)
        proof = {
            "program_approved": True,
            "authorization_reference": "PROGRAM-APPROVAL-42",
            "manual_validation_complete": True,
            "benign_canary_only": True,
            "no_exploitation": True,
            "result_summary": "Benign local fixture marker recorded; no execution.",
        }
        missing = evaluate_promotion(surface, proof={"program_approved": True}, program_approved_proof=True)
        self.assertFalse(missing.promotable)
        self.assertTrue(any(r.startswith("proof_missing:") for r in missing.reasons))
        allowed = evaluate_promotion(surface, proof=proof, program_approved_proof=True)
        self.assertTrue(allowed.promotable)
        self.assertEqual(allowed.decision, "reportable")
        self.assertEqual(allowed.to_dict()["surface"]["promotion_blocked"], True)
        with self.assertRaises(ForbiddenActionError):
            evaluate_promotion(surface, proof={**proof, "payload": "id"}, program_approved_proof=True)


if __name__ == "__main__":
    unittest.main()
