"""Offline tests for structured tip-evidence validation and gate rules."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bounty_hunter.discovery.fp_ledger import (
    MAX_TIP_EVIDENCE_BYTES,
    MAX_TIP_TEXT_CHARS,
    PROMOTION_DECISIONS,
    TIP_EVIDENCE_FIELDS,
    FalsePositiveLedger,
    TipEvidenceError,
    extract_tip_evidence,
    normalize_tip_evidence,
    tip_evidence_summary,
    validate_tip_evidence,
)
from bounty_hunter.harnesses.native import NATIVE_TOOLS, NativeHarness
from bounty_hunter.llm.types import ToolCall
from bounty_hunter.roles.finding_gate import evaluate_finding
from bounty_hunter.roles.finding_packet import synthesize_finding


def base_finding(**overrides):
    finding = {
        "title": "IDOR exposes record via id parameter",
        "severity": "medium",
        "summary": "An authenticated user can read a record by changing the numeric id.",
        "confirmed_impact": "Limited to a single test account; limitation: only tested two objects.",
        "reproduction_steps": ["Send GET /api/records/2 as test user"],
        "evidence": ["evidence/static.txt"],
        "poc_command": "curl https://example.test/api/records/2",
        "duplicate_check": {
            "status": "completed",
            "queries": ["site:example.test idor record"],
            "sources": "public report archive",
            "results": "no matching report found",
        },
    }
    finding.update(overrides)
    return finding


def valid_tip(**overrides):
    tip = {
        "authorization_basis": {
            "program": "acme",
            "scope_asset": "https://example.test",
            "active_grant_reference": "grant-123",
            "test_account_labels": ["label-owner", "label-other"],
        },
        "identity_matrix": {
            "owner": "label-owner",
            "non_owner": "label-other",
            "anonymous": "label-anon",
            "empty_account": "label-empty",
            "roles": ["owner", "non-owner", "anonymous", "empty-account"],
        },
        "semantic_diff": {
            "fields_gained": ["email"],
            "fields_lost": [],
            "record_count_delta": 1,
            "owner_marker_result": "mismatch",
            "error_class": "none",
        },
        "public_or_shared_explanation_ruled_out": (
            "Verified shared/guest/public paths return 403; only the owner can read the record."
        ),
        "state_change": {"kind": "none", "cleanup_result": ""},
        "data_minimization": {
            "third_party_data_encountered": False,
            "stopped_at_first_proof": True,
            "redaction_method": "labels and redacted body fields",
        },
        "duplicate_search": {
            "platform_disclosed_feed": "no match",
            "ghsa": "no match",
            "osv": "no match",
            "internal_checklist": ["H1"],
        },
        "promotion_decision": "reportable",
    }
    tip.update(overrides)
    return tip


class TipEvidenceValidationTests(unittest.TestCase):
    def test_valid_tip_evidence_accepts_all_fields_and_top_level_keys(self):
        normalized, errors = validate_tip_evidence(valid_tip())
        self.assertEqual(errors, [])
        self.assertEqual(set(normalized), set(TIP_EVIDENCE_FIELDS))
        self.assertEqual(normalized["promotion_decision"], "reportable")
        self.assertEqual(PROMOTION_DECISIONS, ("note", "half-finding", "reportable", "downgraded", "killed_false_positive"))

        # Top-level individual keys and nested object are both accepted.
        finding = {
            "title": "IDOR",
            "promotion_decision": "reportable",
            "semantic_diff": {"fields_gained": ["email"]},
            "identity_matrix": {"owner": "label-owner", "non_owner": "label-other"},
        }
        extracted, errors = extract_tip_evidence(finding)
        self.assertEqual(errors, [])
        self.assertEqual(extracted["promotion_decision"], "reportable")
        self.assertIn("semantic_diff", extracted)

        merged = normalize_tip_evidence(
            {"promotion_decision": "half-finding", "semantic_diff": {"fields_gained": ["email"]}},
            extras={"state_change": {"kind": "none"}},
        )
        self.assertEqual(merged["promotion_decision"], "half-finding")
        self.assertEqual(merged["state_change"], {"kind": "none"})
        self.assertEqual(normalize_tip_evidence(None), {})

    def test_validation_rejects_unknown_promotion_decision_missing_and_malformed(self):
        for bad in ("maybe", "confirmed", "", 123, None):
            normalized, errors = validate_tip_evidence(
                {"promotion_decision": bad, "semantic_diff": {"fields_gained": ["email"]}}
            )
            self.assertTrue(errors, bad)
            if bad != "":
                self.assertTrue(
                    any("promotion" in e for e in errors), (bad, errors)
                )

        normalized, errors = validate_tip_evidence({"semantic_diff": {"fields_gained": ["email"]}})
        self.assertTrue(any("promotion_missing" in e for e in errors), errors)

        normalized, errors = validate_tip_evidence({"promotion_decision": "note", "unknown_key": 1})
        self.assertTrue(any("unknown_field" in e for e in errors), errors)

        for payload in (
            "not-an-object",
            [],
            {"promotion_decision": "reportable", "authorization_basis": 7},
            {"promotion_decision": "reportable", "identity_matrix": 7},
            {"promotion_decision": "reportable", "semantic_diff": 7},
            {"promotion_decision": "reportable", "state_change": ["none"]},
            {"promotion_decision": "reportable", "data_minimization": {"third_party_data_encountered": "maybe"}},
            {"promotion_decision": "reportable", "semantic_diff": {"record_count_delta": float("nan")}},
        ):
            _norm, errs = validate_tip_evidence(payload)
            self.assertTrue(errs, payload)

        with self.assertRaises(TipEvidenceError):
            normalize_tip_evidence({"promotion_decision": "reportable", "authorization_basis": 7})

    def test_validation_rejects_oversized_shapes(self):
        _norm, errors = validate_tip_evidence(
            {
                "promotion_decision": "note",
                "semantic_diff": "x" * (MAX_TIP_TEXT_CHARS + 100),
            }
        )
        self.assertTrue(any("oversized" in e for e in errors), errors)

        bulky = valid_tip(
            duplicate_search=[
                ("search-result-" + str(i) + " " + "x" * 950)[:1000]
                for i in range(24)
            ]
        )
        encoded = json.dumps(bulky).encode("utf-8")
        self.assertGreater(len(encoded), MAX_TIP_EVIDENCE_BYTES)
        _norm, errors = validate_tip_evidence(bulky)
        self.assertTrue(any("oversized" in e for e in errors), errors)

        _norm, errors = validate_tip_evidence(
            {"promotion_decision": "note", "duplicate_search": [f"item-{i}" for i in range(80)]}
        )
        self.assertTrue(any("oversized" in e for e in errors), errors)

    def test_validation_rejects_raw_cookies_tokens_and_secrets(self):
        cases = [
            {
                "promotion_decision": "reportable",
                "authorization_basis": "Authorization: Bearer raw-bearer-token-value",
            },
            {
                "promotion_decision": "reportable",
                "identity_matrix": {"owner": "sessionid=raw-session-value"},
            },
            {
                "promotion_decision": "reportable",
                "semantic_diff": {"owner_marker_result": "cookie: raw-cookie-value"},
            },
            {
                "promotion_decision": "reportable",
                "semantic_diff": {"cookie": "raw-cookie-value"},
            },
            {
                "promotion_decision": "reportable",
                "semantic_diff": {"note": "ghp_" + "a" * 30},
            },
            {
                "promotion_decision": "reportable",
                "semantic_diff": {"note": "password=supersecretpw"},
            },
            {
                "promotion_decision": "reportable",
                "semantic_diff": {"note": "jwt " + ".".join([
                    "eyJhbGciOiJIUzI1NiJ9",
                    "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
                    "signaturevalue",
                ])},
            },
        ]
        for payload in cases:
            _norm, errors = validate_tip_evidence(payload)
            self.assertTrue(
                any("raw_secret" in e for e in errors),
                (payload, errors),
            )

        # Labels and redacted placeholders remain allowed.
        norm, errors = validate_tip_evidence(
            valid_tip(
                identity_matrix={
                    "owner": "label-owner",
                    "non_owner": "label-other",
                    "cookie": "[REDACTED]",
                }
            )
        )
        self.assertEqual(errors, [])
        self.assertEqual(norm["identity_matrix"]["cookie"], "[REDACTED]")

    def test_tip_summary_is_compact(self):
        summary = tip_evidence_summary(valid_tip())
        self.assertEqual(summary["promotion_decision"], "reportable")
        self.assertTrue(summary["has_authorization_basis"])
        self.assertEqual(
            summary["identity_roles"],
            ["anonymous", "empty_account", "non-owner", "owner"],
        )
        self.assertFalse(summary["third_party_data_encountered"])


class TipEvidenceGateRuleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.evidence = self.root / "static.txt"
        self.evidence.write_text("response sample: record 2 returned\n", encoding="utf-8")

    def test_existing_findings_without_tip_evidence_are_unchanged(self):
        result = evaluate_finding(base_finding(), evidence_paths=[self.evidence])
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.promotion_decision, "")
        self.assertEqual(result.tip_evidence, {})
        self.assertEqual(result.false_positive_matches, [])

    def test_valid_reportable_and_half_finding_tips_pass_gate(self):
        reportable = evaluate_finding(
            base_finding(tip_evidence=valid_tip()),
            evidence_paths=[self.evidence],
        )
        self.assertTrue(reportable.ok, reportable.errors)
        self.assertEqual(reportable.promotion_decision, "reportable")
        self.assertEqual(reportable.tip_evidence["promotion_decision"], "reportable")

        half = evaluate_finding(
            base_finding(
                tip_evidence={
                    "promotion_decision": "half-finding",
                    "identity_matrix": {"owner": "label-owner", "anonymous": "label-anon"},
                }
            ),
            evidence_paths=[self.evidence],
        )
        self.assertTrue(half.ok, half.errors)
        self.assertEqual(half.promotion_decision, "half-finding")

        bad_half = evaluate_finding(
            base_finding(tip_evidence={"promotion_decision": "half-finding"}),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(bad_half.ok)
        self.assertTrue(any("tip_evidence_insufficient" in e for e in bad_half.errors))

    def test_status_alone_and_non_promoting_decisions_are_blocked(self):
        status_only = evaluate_finding(
            base_finding(
                tip_evidence={
                    "promotion_decision": "reportable",
                    "authorization_basis": {"program": "acme"},
                    "identity_matrix": {"owner": "label-owner", "non_owner": "label-other"},
                    "semantic_diff": "status 200 vs 403",
                }
            ),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(status_only.ok)
        self.assertTrue(
            any("tip_evidence_status_only" in e for e in status_only.errors),
            status_only.errors,
        )

        for decision in ("note", "downgraded", "killed_false_positive"):
            result = evaluate_finding(
                base_finding(tip_evidence={"promotion_decision": decision}),
                evidence_paths=[self.evidence],
            )
            self.assertFalse(result.ok)
            self.assertTrue(
                any("promotion_blocked" in e for e in result.errors),
                (decision, result.errors),
            )

        # Top-level promotion_decision without a full packet is also blocked.
        top_level = evaluate_finding(
            base_finding(promotion_decision="reportable"),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(top_level.ok)
        self.assertTrue(any("tip_evidence_" in e for e in top_level.errors), top_level.errors)

    def test_reportable_requires_authorization_identity_and_semantic_diff(self):
        for overrides, expected in (
            ({"authorization_basis": ""}, "tip_evidence_missing_authorization"),
            ({"identity_matrix": {}}, "tip_evidence_identity_missing"),
            (
                {"identity_matrix": {"owner": "label-owner"}},
                "tip_evidence_identity_incomplete",
            ),
            ({"semantic_diff": ""}, "tip_evidence_missing_semantic_diff"),
        ):
            result = evaluate_finding(
                base_finding(tip_evidence=valid_tip(**overrides)),
                evidence_paths=[self.evidence],
            )
            self.assertFalse(result.ok, overrides)
            self.assertTrue(
                any(expected in e for e in result.errors),
                (overrides, expected, result.errors),
            )

    def test_cleanup_required_for_reversible_state_changes(self):
        missing = evaluate_finding(
            base_finding(
                tip_evidence=valid_tip(
                    state_change={"kind": "reversible", "change": "created tester-owned record"}
                )
            ),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(missing.ok)
        self.assertTrue(
            any("tip_evidence_cleanup_missing" in e for e in missing.errors),
            missing.errors,
        )

        failed = evaluate_finding(
            base_finding(
                tip_evidence=valid_tip(
                    state_change={
                        "kind": "reversible",
                        "change": "updated tester-owned record",
                        "cleanup_result": "cleanup failed",
                    }
                )
            ),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(failed.ok)
        self.assertTrue(
            any("tip_evidence_cleanup_failed" in e for e in failed.errors),
            failed.errors,
        )

        cleaned = evaluate_finding(
            base_finding(
                tip_evidence=valid_tip(
                    state_change={
                        "kind": "reversible",
                        "change": "updated tester-owned record",
                        "cleanup_result": "deleted tester-owned record and verified removal",
                    }
                )
            ),
            evidence_paths=[self.evidence],
        )
        self.assertTrue(cleaned.ok, cleaned.errors)

    def test_public_shared_explanation_required_when_semantic_diff_suggests_it(self):
        tip = valid_tip(
            semantic_diff={
                "fields_gained": ["email"],
                "record_count_delta": 1,
                "note": "non-owner response looks like a public directory listing",
            },
            public_or_shared_explanation_ruled_out="",
        )
        missing = evaluate_finding(
            base_finding(tip_evidence=tip), evidence_paths=[self.evidence]
        )
        self.assertFalse(missing.ok)
        self.assertTrue(
            any("public_shared_explanation_missing" in e for e in missing.errors),
            missing.errors,
        )

        explained = evaluate_finding(
            base_finding(
                tip_evidence=valid_tip(
                    semantic_diff={
                        "fields_gained": ["email"],
                        "record_count_delta": 1,
                        "note": "non-owner response looks like a public directory listing",
                    },
                    public_or_shared_explanation_ruled_out=(
                        "Checked the public directory and shared workspace endpoints; "
                        "both return 403 for this record."
                    ),
                )
            ),
            evidence_paths=[self.evidence],
        )
        self.assertTrue(explained.ok, explained.errors)

    def test_third_party_data_requires_stop_and_redaction(self):
        missing_stop = evaluate_finding(
            base_finding(
                tip_evidence=valid_tip(
                    data_minimization={
                        "third_party_data_encountered": True,
                        "redaction_method": "labels only",
                    }
                )
            ),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(missing_stop.ok)
        self.assertTrue(
            any("tip_evidence_data_minimization" in e for e in missing_stop.errors),
            missing_stop.errors,
        )

        missing_redaction = evaluate_finding(
            base_finding(
                tip_evidence=valid_tip(
                    data_minimization={
                        "third_party_data_encountered": True,
                        "stopped_at_first_proof": True,
                    }
                )
            ),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(missing_redaction.ok)
        self.assertTrue(
            any("tip_evidence_data_minimization" in e for e in missing_redaction.errors),
            missing_redaction.errors,
        )

        safe = evaluate_finding(
            base_finding(
                tip_evidence=valid_tip(
                    data_minimization={
                        "third_party_data_encountered": True,
                        "stopped_at_first_proof": True,
                        "redaction_method": "labels only, third-party fields replaced with [REDACTED]",
                    }
                )
            ),
            evidence_paths=[self.evidence],
        )
        self.assertTrue(safe.ok, safe.errors)

    def test_duplicate_search_match_blocks_promotion(self):
        duplicate = evaluate_finding(
            base_finding(
                tip_evidence=valid_tip(
                    duplicate_search={
                        "platform_disclosed_feed": "found matching public report",
                        "ghsa": "no match",
                        "osv": "no match",
                        "internal_checklist": ["H1"],
                    }
                )
            ),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(duplicate.ok)
        self.assertTrue(
            any("tip_evidence_duplicate_found" in e for e in duplicate.errors),
            duplicate.errors,
        )

    def test_gate_rejects_unsafe_tip_shapes_without_breaking_old_findings(self):
        result = evaluate_finding(
            base_finding(tip_evidence={"promotion_decision": "reportable", "cookie": "raw-cookie"}),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("tip_evidence_unknown_field" in e for e in result.errors))

        result = evaluate_finding(
            base_finding(tip_evidence=["not", "an", "object"]),
            evidence_paths=[self.evidence],
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("tip_evidence_invalid_type" in e for e in result.errors))


class NativeTipEvidenceTests(unittest.TestCase):
    def test_finding_draft_schema_and_passthrough(self):
        tool = next(tool for tool in NATIVE_TOOLS if tool.name == "finding_draft")
        props = tool.parameters["properties"]
        for field in TIP_EVIDENCE_FIELDS:
            self.assertIn(field, props)
        self.assertIn("tip_evidence", props)
        self.assertEqual(
            props["promotion_decision"]["enum"],
            ["note", "half-finding", "reportable", "downgraded", "killed_false_positive"],
        )

    def test_finding_draft_passes_tip_evidence_to_packet_and_gate_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_dir = root / "case-1"
            workspace = root / "workspace"
            workspace.mkdir()
            (case_dir / "evidence").mkdir(parents=True)
            (case_dir / "evidence" / "repro.txt").write_text("confirmed\n", encoding="utf-8")
            harness = NativeHarness()
            call = ToolCall(
                id="t1",
                name="finding_draft",
                arguments={
                    "finding_id": "F-001",
                    "title": "Private record exposed by id",
                    "summary": "Non-owner receives owner record fields.",
                    "confirmed_impact": "Private email exposed to non-owner test account.",
                    "reproduction_steps": ["GET /api/records/2 as label-other"],
                    "evidence": ["evidence/repro.txt"],
                    "severity": "medium",
                    "duplicate_check": {
                        "status": "completed",
                        "queries": ["q"],
                        "sources": "offline",
                        "results": "none",
                    },
                    "tip_evidence": valid_tip(),
                },
            )
            output, progress, err_status = asyncio.run(
                harness._run_tool(
                    call,
                    sandbox=None,
                    case_dir=case_dir,
                    bridge=None,
                    seen_reads=set(),
                    workspace=workspace,
                )
            )
            self.assertTrue(progress)
            self.assertIsNone(err_status)
            payload = json.loads(output)
            self.assertEqual(
                set(payload),
                {"finding_id", "path", "evidence", "bounty_eligible"},
            )
            self.assertEqual(payload["finding_id"], "F-001")
            fdir = case_dir / "findings" / "F-001"
            raw = json.loads((fdir / "finding.json").read_text(encoding="utf-8"))
            self.assertEqual(raw["tip_evidence"]["promotion_decision"], "reportable")
            gate_doc = json.loads((fdir / "gate.json").read_text(encoding="utf-8"))
            self.assertIn("ok", gate_doc)
            self.assertEqual(gate_doc["promotion_decision"], "reportable")
            self.assertEqual(gate_doc["tip_evidence"]["promotion_decision"], "reportable")

            # A killed false positive is written to the workspace ledger.
            killed_call = ToolCall(
                id="t2",
                name="finding_draft",
                arguments={
                    "finding_id": "F-002",
                    "title": "Public directory listing mistaken for IDOR",
                    "summary": "Public directory listing mistaken for IDOR on orders.",
                    "confirmed_impact": "Record is already visible in the public directory.",
                    "reproduction_steps": ["View public directory"],
                    "evidence": ["evidence/repro.txt"],
                    "severity": "low",
                    "duplicate_check": {
                        "status": "completed",
                        "queries": ["q"],
                        "sources": "offline",
                        "results": "none",
                    },
                    "tip_evidence": {
                        "promotion_decision": "killed_false_positive",
                        "semantic_diff": {"note": "Public directory listing, not private data"},
                    },
                },
            )
            out2, progress2, err2 = asyncio.run(
                harness._run_tool(
                    killed_call,
                    sandbox=None,
                    case_dir=case_dir,
                    bridge=None,
                    seen_reads=set(),
                    workspace=workspace,
                )
            )
            self.assertTrue(progress2)
            self.assertIsNone(err2)
            self.assertEqual(json.loads(out2)["finding_id"], "F-002")
            gate2 = json.loads(
                (case_dir / "findings" / "F-002" / "gate.json").read_text(encoding="utf-8")
            )
            self.assertFalse(gate2["ok"])
            self.assertTrue(any("promotion_blocked" in e for e in gate2["errors"]))
            entries = FalsePositiveLedger(workspace).list_entries()
            self.assertTrue(entries)
            self.assertTrue(
                any(entry.promotion_decision == "killed_false_positive" for entry in entries)
            )

            # Unsafe tip evidence fails closed before creating a finding directory.
            bad_out, bad_progress, _ = asyncio.run(
                harness._run_tool(
                    ToolCall(
                        id="t3",
                        name="finding_draft",
                        arguments={
                            "finding_id": "F-003",
                            "title": "Bad",
                            "evidence": ["evidence/repro.txt"],
                            "tip_evidence": {
                                "promotion_decision": "reportable",
                                "semantic_diff": "status 200 vs 403",
                            },
                        },
                    ),
                    sandbox=None,
                    case_dir=case_dir,
                    bridge=None,
                    seen_reads=set(),
                    workspace=workspace,
                )
            )
            # Packet synthesis accepts structurally valid evidence; the deterministic
            # gate rejects status-only promotion via the sidecar.
            self.assertTrue(bad_progress)
            gate3 = json.loads(
                (case_dir / "findings" / "F-003" / "gate.json").read_text(encoding="utf-8")
            )
            self.assertFalse(gate3["ok"])
            self.assertTrue(any("tip_evidence_status_only" in e for e in gate3["errors"]))

            malformed_out, malformed_progress, _ = asyncio.run(
                harness._run_tool(
                    ToolCall(
                        id="t4",
                        name="finding_draft",
                        arguments={
                            "finding_id": "F-004",
                            "title": "Bad shape",
                            "evidence": ["evidence/repro.txt"],
                            "tip_evidence": "not-an-object",
                        },
                    ),
                    sandbox=None,
                    case_dir=case_dir,
                    bridge=None,
                    seen_reads=set(),
                    workspace=workspace,
                )
            )
            self.assertFalse(malformed_progress)
            self.assertTrue(malformed_out.startswith("finding_draft failed:"))
            self.assertFalse((case_dir / "findings" / "F-004").exists())


if __name__ == "__main__":
    unittest.main()
