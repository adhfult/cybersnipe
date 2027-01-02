"""Offline tests for deterministic CVSS v3.1 scoring and gate integration."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.roles.finding_gate import evaluate_finding  # noqa: E402
from bounty_hunter.security import cvss  # noqa: E402
from bounty_hunter.tools.safe_agent import SafeTypedTools  # noqa: E402


class CvssTests(unittest.TestCase):
    def test_known_base_scores_and_severity_labels(self) -> None:
        cases = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "critical"),
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": (8.8, "high"),
            "CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": (6.1, "medium"),
            "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": (2.0, "low"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": (0.0, "none"),
        }
        for vector, (score, severity) in cases.items():
            result = cvss.evaluate_cvss(vector=vector)
            self.assertEqual(result["score"], score, vector)
            self.assertEqual(result["severity"], severity, vector)
            self.assertFalse(result["clipped"], vector)

    def test_parse_metrics_aliases_and_invalid_values(self) -> None:
        metrics = cvss.parse_cvss_metrics(
            {
                "attack_vector": "network",
                "attack_complexity": "low",
                "privileges_required": "none",
                "user_interaction": "none",
                "scope": "unchanged",
                "confidentiality": "high",
                "integrity": "high",
                "availability": "high",
            }
        )
        self.assertEqual(metrics.vector(), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        parsed = cvss.parse_cvss_metrics({"cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"})
        self.assertEqual(parsed.s, "C")

        self.assertIsNone(cvss.parse_cvss_vector("CVSS:3.1/AV:N/AC:L"))
        self.assertIsNone(cvss.parse_cvss_vector("CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        self.assertIsNone(cvss.parse_cvss_vector("CVSS:3.1/AV:N/AC:Z/PR:N/UI:N/S:U/C:H/I:H/A:H"))
        with self.assertRaises(ValueError):
            cvss.parse_cvss_metrics({"av": "N", "ac": "L"})
        with self.assertRaises(ValueError):
            cvss.evaluate_cvss(vector="bad")
        with self.assertRaises(ValueError):
            cvss.evaluate_cvss(vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", max_score=11)
        with self.assertRaises(ValueError):
            cvss.evaluate_cvss(
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                capabilities={"read": "everything"},
            )

    def test_capability_clipping_only_lowers_scores(self) -> None:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        result = cvss.evaluate_cvss(
            vector=vector,
            capabilities={"read": "partial", "write": False, "down": False, "cross": False},
        )
        self.assertTrue(result["clipped"])
        self.assertTrue(result["capabilities_applied"])
        self.assertEqual(result["base_score"], 10.0)
        self.assertEqual(result["metrics"], {
            "av": "N", "ac": "L", "pr": "N", "ui": "N", "s": "U",
            "c": "L", "i": "N", "a": "N",
        })
        self.assertLess(result["score"], result["base_score"])
        self.assertEqual(result["severity"], "medium")

        unchanged = cvss.evaluate_cvss(
            vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            capabilities={"read": "total", "write": True, "down": True, "cross": True},
        )
        self.assertFalse(unchanged["clipped"])

    def test_dubious_and_max_score_caps_rewrite_vector_consistently(self) -> None:
        high = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        dubious = cvss.evaluate_cvss(vector=high, dubious=True)
        self.assertTrue(dubious["dubious"])
        self.assertTrue(dubious["clipped"])
        self.assertLessEqual(dubious["score"], cvss.DUBIOUS_MAX_SCORE)
        self.assertEqual(dubious["severity"], "medium")
        self.assertEqual(cvss.evaluate_cvss(vector=dubious["vector"])["score"], dubious["score"])

        medium = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
        untouched = cvss.evaluate_cvss(vector=medium, dubious=True)
        self.assertFalse(untouched["clipped"])
        self.assertEqual(untouched["base_score"], untouched["score"])

        capped = cvss.evaluate_cvss(vector=high, max_score=3.9)
        self.assertLessEqual(capped["score"], 3.9)
        self.assertEqual(cvss.evaluate_cvss(vector=capped["vector"])["score"], capped["score"])
        # Only impact axes are reduced, so a high-exploitability vector may only
        # be able to reach 0.0 under a very low cap.
        self.assertEqual(capped["severity"], "none")

        mid_cap = cvss.evaluate_cvss(vector=high, max_score=5.9)
        self.assertLessEqual(mid_cap["score"], 5.9)
        self.assertGreater(mid_cap["score"], 0.0)
        self.assertEqual(mid_cap["severity"], "medium")

    def test_finding_gate_computes_cvss_and_rejects_invalid_vector(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            evidence = base / "evidence.txt"
            evidence.write_text("recovered record for other user", encoding="utf-8")
            finding = {
                "title": "IDOR exposes record via id parameter",
                "severity": "critical",
                "summary": "An authenticated user can read another user's record.",
                "confirmed_impact": "Recovered another user's record with limitation: single test object.",
                "reproduction_steps": ["Send GET /api/records/2 as test user"],
                "evidence": ["evidence.txt"],
                "poc_command": "curl https://example.test/api/records/2",
                "poc_output": "HTTP 200 recovered other user's record",
                "duplicate_check": {
                    "status": "completed",
                    "queries": ["site:example.test idor record"],
                    "sources": "public report archive",
                    "results": "no matching report found",
                },
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
            }
            gate = evaluate_finding(finding, evidence_paths=[evidence])
            self.assertTrue(gate.ok, gate.errors)
            self.assertEqual(gate.evidence_tier, 3)
            self.assertEqual(gate.cvss_score, 6.5)
            self.assertEqual(gate.cvss_severity, "medium")
            self.assertEqual(gate.cvss_vector, finding["cvss_vector"])
            # Computed severity differs from claimed/effective severity -> warning, not silent upgrade.
            self.assertTrue(any("cvss_severity_mismatch" in w for w in gate.warnings))

            invalid = dict(finding, cvss_vector="CVSS:3.1/not-a-vector")
            bad = evaluate_finding(invalid, evidence_paths=[evidence])
            self.assertFalse(bad.ok)
            self.assertTrue(any(err.startswith("invalid_cvss:") for err in bad.errors))

            dubious = dict(finding, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", cvss_dubious=True)
            capped = evaluate_finding(dubious, evidence_paths=[evidence])
            self.assertLessEqual(capped.cvss_score, cvss.DUBIOUS_MAX_SCORE)
            self.assertEqual(capped.cvss_severity, "medium")

    def test_safe_tool_cvss_score(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = SafeTypedTools(case_dir=tmp)
            output, _progress, err = asyncio.run(
                tools.execute("cvss_score", {"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
            )
            self.assertIsNone(err)
            payload = json.loads(output)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["score"], 9.8)
            self.assertEqual(payload["tool"], "cvss_score")


if __name__ == "__main__":
    unittest.main()
