"""Offline tests for deterministic finding gate (P1) and chain preservation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from bounty_hunter.autonomy.chain import (
    ChainError,
    failed_hypotheses_to_notes,
    record_failure_note,
    validate_chains,
)
from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import Hypothesis
from bounty_hunter.roles.finding_gate import (
    duplicate_scan,
    evaluate_finding,
    resolve_evidence_paths,
)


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


class FindingGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.finding_dir = self.root / "finding"
        (self.finding_dir / "evidence").mkdir(parents=True)
        self.static_path = self.finding_dir / "evidence" / "static.txt"
        self.static_path.write_text("response sample: record 2 returned\n", encoding="utf-8")
        self.poc_path = self.finding_dir / "evidence" / "poc.txt"
        self.poc_path.write_text("HTTP/1.1 200 OK\n{'id': 2}\n", encoding="utf-8")

    def test_valid_static_finding_passes_tier1(self):
        result = evaluate_finding(base_finding(), evidence_paths=[self.static_path])
        self.assertTrue(result.ok, result.errors)
        self.assertEqual(result.errors, [])
        self.assertEqual(result.evidence_tier, 1)
        self.assertEqual(result.claimed_severity, "medium")
        self.assertEqual(result.effective_severity, "medium")
        self.assertEqual(result.severity_cap, "medium")
        self.assertTrue(result.duplicate_ok)
        self.assertGreaterEqual(result.score, 0)
        self.assertLessEqual(result.score, 100)

    def test_severity_overclaim_rejected_not_upgraded(self):
        result = evaluate_finding(
            base_finding(severity="high"), evidence_paths=[self.static_path]
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("severity_overclaim" in e for e in result.errors))
        self.assertEqual(result.claimed_severity, "high")
        self.assertEqual(result.effective_severity, "medium")
        self.assertEqual(result.evidence_tier, 1)

        critical = evaluate_finding(
            base_finding(severity="critical"), evidence_paths=[self.static_path]
        )
        self.assertFalse(critical.ok)
        self.assertTrue(any("severity_overclaim" in e for e in critical.errors))
        self.assertEqual(critical.effective_severity, "medium")

    def test_tier0_caps_at_info_and_rejects_higher(self):
        result = evaluate_finding(base_finding(severity="low"))
        self.assertFalse(result.ok)
        self.assertEqual(result.evidence_tier, 0)
        self.assertEqual(result.effective_severity, "info")
        self.assertEqual(result.severity_cap, "info")
        self.assertTrue(any("severity_overclaim" in e for e in result.errors))

        info = evaluate_finding(base_finding(severity="info"))
        self.assertTrue(info.ok, info.errors)
        self.assertEqual(info.evidence_tier, 0)
        self.assertEqual(info.effective_severity, "info")

    def test_severity_allowlist_is_strict(self):
        for bad in ("P1", "severe", "moderate", "", None):
            result = evaluate_finding(
                base_finding(severity=bad), evidence_paths=[self.static_path]
            )
            self.assertFalse(result.ok, bad)
            self.assertTrue(
                any("severity" in e for e in result.errors), result.errors
            )
        invalid = evaluate_finding(
            base_finding(severity="urgent"), evidence_paths=[self.static_path]
        )
        self.assertTrue(any("invalid_severity" in e for e in invalid.errors))

    def test_self_rated_title_labels_rejected(self):
        for title in (
            "[P1] IDOR exposes record",
            "P0: IDOR exposes record",
            "Critical: IDOR exposes record",
            "High - IDOR exposes record",
            "P1 IDOR exposes record",
        ):
            result = evaluate_finding(
                base_finding(title=title), evidence_paths=[self.static_path]
            )
            self.assertFalse(result.ok, title)
            self.assertTrue(
                any("self_rated_title" in e for e in result.errors), (title, result.errors)
            )

    def test_missing_and_invalid_core_fields_rejected(self):
        missing = evaluate_finding(None)
        self.assertFalse(missing.ok)
        self.assertEqual(missing.score, 0)
        self.assertTrue(any("missing_finding" in e for e in missing.errors))

        result = evaluate_finding(base_finding(evidence=[]), evidence_paths=[self.static_path])
        self.assertFalse(result.ok)
        self.assertTrue(any("missing_evidence" in e for e in result.errors))

        result = evaluate_finding(base_finding(evidence="evidence/static.txt"))
        self.assertFalse(result.ok)
        self.assertTrue(any("invalid_evidence" in e for e in result.errors))

        result = evaluate_finding(
            base_finding(reproduction_steps=[]), evidence_paths=[self.static_path]
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("missing_reproduction_steps" in e for e in result.errors))

        result = evaluate_finding(
            base_finding(confirmed_impact=" "), evidence_paths=[self.static_path]
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("missing_confirmed_impact" in e for e in result.errors))

        result = evaluate_finding(base_finding(summary=""), evidence_paths=[self.static_path])
        self.assertFalse(result.ok)
        self.assertTrue(any("missing_summary" in e for e in result.errors))

    def test_duplicate_check_required_and_duplicates_rejected(self):
        incomplete_cases = [
            {},
            {"status": "incomplete", "queries": ["q"], "sources": "s", "results": "r"},
            {"status": "completed", "queries": [], "sources": "s", "results": "r"},
            {"status": "completed", "queries": ["q"], "sources": "", "results": "r"},
            {"status": "completed", "queries": ["q"], "sources": "s", "results": ""},
            {
                "status": "completed",
                "queries": ["q"],
                "sources": "s",
                "results": "r",
                "errors": {"source": "missing"},
            },
        ]
        for dup in incomplete_cases:
            result = evaluate_finding(
                base_finding(duplicate_check=dup), evidence_paths=[self.static_path]
            )
            self.assertFalse(result.ok, dup)
            self.assertFalse(result.duplicate_ok)
            self.assertTrue(
                any("duplicate_check_incomplete" in e for e in result.errors), result.errors
            )

        duplicate_true = evaluate_finding(
            base_finding(
                duplicate_check={
                    "status": "completed",
                    "queries": ["q"],
                    "sources": "s",
                    "results": "r",
                    "duplicate": True,
                }
            ),
            evidence_paths=[self.static_path],
        )
        self.assertFalse(duplicate_true.ok)
        self.assertFalse(duplicate_true.duplicate_ok)
        self.assertTrue(any("duplicate_found" in e for e in duplicate_true.errors))

        # Explicit duplicate_check argument overrides the finding field.
        override = evaluate_finding(
            base_finding(duplicate_check={}),
            evidence_paths=[self.static_path],
            duplicate_check={
                "status": "completed",
                "queries": ["q"],
                "sources": "s",
                "results": "r",
            },
        )
        self.assertTrue(override.ok, override.errors)
        self.assertTrue(override.duplicate_ok)

    def test_tier_progression_and_caps(self):
        tier0 = evaluate_finding(base_finding(severity="info"))
        self.assertEqual(tier0.evidence_tier, 0)
        self.assertTrue(tier0.ok, tier0.errors)

        tier1 = evaluate_finding(base_finding(), evidence_paths=[self.static_path])
        self.assertEqual(tier1.evidence_tier, 1)
        self.assertTrue(tier1.ok)
        self.assertEqual(tier1.severity_cap, "medium")

        non_marker = base_finding(
            severity="high",
            summary="Response contains the requested record.",
            confirmed_impact="The endpoint returns a record object.",
        )
        with_poc = dict(non_marker, poc_output="HTTP/1.1 200 OK\n{'id': 2}\n")
        tier2 = evaluate_finding(with_poc, evidence_paths=[self.static_path])
        self.assertEqual(tier2.evidence_tier, 2)
        self.assertTrue(tier2.ok, tier2.errors)
        self.assertEqual(tier2.effective_severity, "high")
        self.assertEqual(tier2.severity_cap, "high")

        tier3_finding = base_finding(
            severity="critical",
            summary="Recovered unauthorized object belonging to another user.",
            confirmed_impact="Recovered unauthorized object; measured 5 of 5 records read.",
            poc_output="HTTP/1.1 200 OK\n{'id': 2, 'owner': 'victim'}\n",
        )
        tier3 = evaluate_finding(tier3_finding, evidence_paths=[self.static_path])
        self.assertEqual(tier3.evidence_tier, 3)
        self.assertTrue(tier3.ok, tier3.errors)
        self.assertEqual(tier3.effective_severity, "critical")
        self.assertEqual(tier3.severity_cap, "critical")

    def test_tagged_command_output_evidence_reaches_tier2(self):
        tagged = base_finding(
            severity="high",
            summary="Response contains the requested record.",
            confirmed_impact="The endpoint returns a record object.",
            evidence=[{"path": "evidence/poc.txt", "kind": "command_output"}],
        )
        result = evaluate_finding(tagged, finding_dir=self.finding_dir)
        self.assertEqual(result.evidence_tier, 2)
        self.assertTrue(result.ok, result.errors)

        with_poc_and_false_repro = evaluate_finding(
            dict(base_finding(severity="info"), poc_output="HTTP/1.1 200 OK"),
            evidence_paths=[self.static_path],
            has_reproduction=False,
        )
        self.assertEqual(with_poc_and_false_repro.evidence_tier, 1)
        self.assertTrue(
            any("reproduction_unverified" in w for w in with_poc_and_false_repro.warnings)
        )

    def test_resolve_evidence_paths_safe(self):
        paths = resolve_evidence_paths(self.finding_dir, base_finding())
        self.assertEqual(paths, [self.static_path.resolve()])
        with self.assertRaises(ValueError):
            resolve_evidence_paths(
                self.finding_dir,
                base_finding(evidence=["../escape.txt"], ),
            )
        with self.assertRaises(ValueError):
            resolve_evidence_paths(
                self.finding_dir,
                base_finding(evidence=["evidence/missing.txt"]),
            )
        # Traversal through finding_dir argument is reported as gate error.
        result = evaluate_finding(
            base_finding(evidence=["../escape.txt"]), finding_dir=self.finding_dir
        )
        self.assertFalse(result.ok)
        self.assertTrue(any("invalid_evidence" in e for e in result.errors))

    def test_denominator_warning_and_strict_mode(self):
        finding = base_finding(
            summary="Affects 10,000 users through the id parameter.",
            confirmed_impact="Read access to 10,000 user accounts. Limitation: one endpoint only.",
        )
        relaxed = evaluate_finding(finding, evidence_paths=[self.static_path])
        self.assertTrue(relaxed.ok, relaxed.errors)
        self.assertTrue(
            any("denominator" in w for w in relaxed.warnings),
            relaxed.warnings,
        )

        strict = evaluate_finding(
            finding, evidence_paths=[self.static_path], strict=True
        )
        self.assertFalse(strict.ok)
        self.assertTrue(
            any("denominator" in e for e in strict.errors),
            strict.errors,
        )
        self.assertEqual(strict.warnings, [])

        with_denominator = base_finding(
            summary="Affects 10,000 users out of 50,000 tested accounts.",
            confirmed_impact="Read access to accounts. Limitation: one endpoint only.",
        )
        ok = evaluate_finding(with_denominator, evidence_paths=[self.static_path])
        self.assertFalse(any("denominator" in w for w in ok.warnings), ok.warnings)

    def test_hedge_limitations_and_poc_lint_warnings(self):
        finding = base_finding(
            title="IDOR maybe exposes records",
            summary="This might allow reading records.",
            confirmed_impact="Possibly returns data for another id.",
            poc_command="",
        )
        result = evaluate_finding(finding, evidence_paths=[self.static_path])
        self.assertTrue(result.ok, result.errors)
        warnings = " | ".join(result.warnings)
        self.assertIn("hedge_language", warnings)
        self.assertIn("missing_limitations", warnings)
        self.assertIn("missing_poc_liveness", warnings)

        strict = evaluate_finding(finding, evidence_paths=[self.static_path], strict=True)
        self.assertFalse(strict.ok)

    def test_score_deterministic_and_monotonic(self):
        good = evaluate_finding(base_finding(), evidence_paths=[self.static_path])
        bad = evaluate_finding(
            base_finding(title="[P1] x", severity="critical", summary=""),
            evidence_paths=[self.static_path],
        )
        again = evaluate_finding(
            base_finding(title="[P1] x", severity="critical", summary=""),
            evidence_paths=[self.static_path],
        )
        self.assertEqual(bad.score, again.score)
        self.assertLess(bad.score, good.score)
        self.assertEqual(set(bad.errors), set(again.errors))

    def test_duplicate_scan_normalized_title_and_asset(self):
        existing = [
            {
                "finding_id": "F-001",
                "title": "[P1] IDOR Exposes Record via ID Parameter!",
                "asset": "https://www.example.test/api/records",
            },
            {
                "finding_id": "F-002",
                "title": "Open redirect on login",
                "asset": "https://example.test/login",
            },
        ]
        finding = base_finding(
            title="IDOR exposes record via id parameter",
            asset="https://example.test/api/records/",
        )
        matches = duplicate_scan(finding, existing)
        self.assertEqual([m["finding_id"] for m in matches], ["F-001"])
        self.assertEqual(matches[0]["similarity"], 1.0)
        again = duplicate_scan(finding, existing)
        self.assertEqual(matches, again)

        no_dup = duplicate_scan(
            base_finding(
                title="Server-side request forgery in importer",
                asset="https://example.test/import",
            ),
            existing,
        )
        self.assertEqual(no_dup, [])

        same_asset = duplicate_scan(
            {
                "title": "IDOR exposes record in api",
                "asset": "https://www.example.test/api/records",
            },
            existing,
        )
        self.assertEqual(same_asset[0]["finding_id"], "F-001")
        self.assertEqual(
            duplicate_scan({"title": "x"}, []),
            [],
        )


class ChainTests(unittest.TestCase):
    def test_validate_chains_ready_half_finding_chain(self):
        chk = HypothesisChecklist(
            case_id="case-1",
            hypotheses=[
                Hypothesis(id="H1", statement="partial leak", status="half_finding", chain_refs=["H2"]),
                Hypothesis(id="H2", statement="token sink", status="confirmed"),
            ],
        )
        result = validate_chains(chk)
        self.assertTrue(result.ok, result.issues)
        self.assertEqual(len(result.preserved_chains), 1)
        chain = result.preserved_chains[0]
        self.assertEqual(chain["members"], ["H1", "H2"])
        self.assertTrue(chain["has_half_finding"])
        self.assertTrue(chain["has_confirmed"])
        self.assertFalse(chain["has_falsified"])
        self.assertTrue(chain["ready"])
        self.assertEqual(chain["readiness"], "ready")
        self.assertEqual(len(result.ready_chains), 1)
        self.assertEqual(len(result.half_finding_chains), 1)

    def test_validate_chains_blocked_half_finding_with_falsified(self):
        chk = HypothesisChecklist(
            hypotheses=[
                Hypothesis(id="H1", statement="partial leak", status="half_finding", chain_refs=["H2"]),
                Hypothesis(id="H2", statement="failed sink", status="falsified"),
            ],
        )
        result = validate_chains(chk)
        self.assertTrue(result.ok, result.issues)
        chain = result.preserved_chains[0]
        self.assertTrue(chain["has_falsified"])
        self.assertFalse(chain["ready"])
        self.assertEqual(chain["readiness"], "blocked")
        self.assertTrue(chain["preserved"])
        self.assertEqual(chain["states"]["H2"], "falsified")
        self.assertEqual(result.ready_chains, [])

    def test_validate_chains_dangling_and_cycle_detection(self):
        dangling = validate_chains(
            {
                "hypotheses": [
                    {"id": "H1", "statement": "a", "status": "half_finding", "chain_refs": ["H9"]},
                ]
            }
        )
        self.assertFalse(dangling.ok)
        self.assertTrue(any("dangling_chain_ref" in issue for issue in dangling.issues))
        self.assertEqual(dangling.dangling_refs, [{"from": "H1", "to": "H9"}])
        chain = dangling.preserved_chains[0]
        self.assertFalse(chain["ready"])
        self.assertEqual(chain["readiness"], "invalid")

        cycle = validate_chains(
            {
                "hypotheses": [
                    {"id": "H1", "statement": "a", "status": "half_finding", "chain_refs": ["H2"]},
                    {"id": "H2", "statement": "b", "status": "confirmed", "chain_refs": ["H1"]},
                ]
            }
        )
        self.assertFalse(cycle.ok)
        self.assertTrue(any("cycle:" in issue for issue in cycle.issues))
        self.assertTrue(cycle.cycles)
        self.assertTrue(any(cycle_nodes[0] == "H1" for cycle_nodes in cycle.cycles))
        self.assertFalse(cycle.preserved_chains[0]["ready"])
        self.assertEqual(cycle.preserved_chains[0]["readiness"], "invalid")

        self_cycle = validate_chains(
            {"hypotheses": [{"id": "H1", "statement": "a", "chain_refs": ["H1"]}]}
        )
        self.assertFalse(self_cycle.ok)
        self.assertTrue(any("cycle:" in issue for issue in self_cycle.issues))

        with self.assertRaises(ChainError):
            validate_chains("not a checklist")  # type: ignore[arg-type]

    def test_validate_chains_from_checklist_dict(self):
        result = validate_chains(
            {
                "case_id": "c",
                "hypotheses": [
                    {"id": "H1", "statement": "a", "status": "note", "chain_refs": ["H2"]},
                    {"id": "H2", "statement": "b", "status": "confirmed"},
                ],
            }
        )
        self.assertTrue(result.ok, result.issues)
        self.assertEqual(result.to_dict()["ok"], True)
        self.assertEqual(result["preserved_chains"][0]["members"], ["H1", "H2"])

    def test_record_failure_note_preserves_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            chk = HypothesisChecklist(
                case_id="case-f",
                hypotheses=[
                    Hypothesis(id="H1", statement="SQLi in login", status="testing"),
                    Hypothesis(id="H2", statement="IDOR in profile", status="testing"),
                ],
            )
            chk.save(case_dir)

            note = record_failure_note(
                case_dir,
                "H1",
                "Parameterized query blocks payload\nwith control\x00chars",
                evidence_refs=["evidence/a.txt", " evidence/a.txt ", ""],
                next_step="Try H2 instead",
                status="note",
            )
            self.assertEqual(note.id, "H1-note")
            self.assertEqual(note.status, "note")
            self.assertIn("H1", note.chain_refs)
            self.assertNotIn("\x00", note.statement)
            self.assertNotIn("\n", note.statement)

            reloaded = HypothesisChecklist.from_case_dir(case_dir)
            source = reloaded.get_hypothesis("H1")
            self.assertIsNotNone(source)
            self.assertEqual(source.status, "falsified")
            self.assertEqual(source.next_step, "Try H2 instead")
            self.assertEqual(source.evidence_refs, ["evidence/a.txt"])
            durable = reloaded.get_hypothesis("H1-note")
            self.assertIsNotNone(durable)
            self.assertEqual(durable.evidence_refs, ["evidence/a.txt"])
            self.assertEqual(durable.chain_refs, ["H1"])

            # Durable note remains visible in preserved notes; source not deleted.
            self.assertEqual([h.id for h in reloaded.notes()], ["H1-note"])

            # Duplicate call mutates the same note and does not duplicate data.
            note2 = record_failure_note(
                case_dir,
                "H1",
                "Parameterized query blocks payload with control chars",
                evidence_refs=["evidence/a.txt", "evidence/b.txt"],
                next_step="Try H2 instead",
                status="note",
            )
            self.assertEqual(note2.id, "H1-note")
            reloaded2 = HypothesisChecklist.from_case_dir(case_dir)
            self.assertEqual([h.id for h in reloaded2.hypotheses], ["H1", "H2", "H1-note"])
            durable2 = reloaded2.get_hypothesis("H1-note")
            self.assertEqual(durable2.chain_refs, ["H1"])
            self.assertEqual(durable2.evidence_refs, ["evidence/a.txt", "evidence/b.txt"])
            self.assertEqual(durable2.statement, "Parameterized query blocks payload with control chars")

            # half_finding failure notes preserve partial leads too.
            record_failure_note(
                case_dir,
                "H2",
                "Needs paired endpoint",
                status="half_finding",
                next_step="Combine with H3",
            )
            reloaded3 = HypothesisChecklist.from_case_dir(case_dir)
            half = reloaded3.get_hypothesis("H2-note")
            self.assertIsNotNone(half)
            self.assertEqual(half.status, "half_finding")
            self.assertEqual([h.id for h in reloaded3.half_findings()], ["H2-note"])
            self.assertIn("H2", half.chain_refs)
            self.assertEqual(reloaded3.get_hypothesis("H2").status, "falsified")

            validation = validate_chains(reloaded3)
            self.assertTrue(validation.ok, validation.issues)
            blocked = [c for c in validation.preserved_chains if "H1" in c["members"]]
            self.assertTrue(blocked)
            self.assertTrue(blocked[0]["has_falsified"])
            self.assertFalse(blocked[0]["ready"])

    def test_record_failure_note_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            HypothesisChecklist(
                hypotheses=[Hypothesis(id="H1", statement="x", status="untested")]
            ).save(case_dir)
            with self.assertRaises(ChainError):
                record_failure_note(case_dir, "H9", "unknown")
            with self.assertRaises(ChainError):
                record_failure_note(case_dir, "H1", "reason", status="confirmed")
            with self.assertRaises(ChainError):
                record_failure_note(case_dir, "H1", "   ")

    def test_failed_hypotheses_to_notes(self):
        chk = HypothesisChecklist(
            hypotheses=[
                Hypothesis(id="H1", statement="failed a", status="falsified", next_step="dead end"),
                Hypothesis(id="H2", statement="ok", status="confirmed"),
                Hypothesis(id="H3", statement="blocked c", status="blocked"),
            ]
        )
        notes = failed_hypotheses_to_notes(chk)
        self.assertEqual([n.id for n in notes], ["H1-note", "H3-note"])
        self.assertEqual(notes[0].chain_refs, ["H1"])
        self.assertEqual(notes[0].status, "note")
        self.assertIn(notes[0].statement, ("dead end", "failed a"))
        # Source hypotheses are preserved.
        self.assertEqual([h.id for h in chk.hypotheses], ["H1", "H2", "H3"])
        self.assertEqual(len(chk.hypotheses), 3)


if __name__ == "__main__":
    unittest.main()
