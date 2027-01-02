"""Offline tests for the deterministic methodology tip-class benchmark."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.autonomy import methodology_benchmark  # noqa: E402


class MethodologyBenchmarkTests(unittest.TestCase):
    def test_benchmark_runs_all_scenarios_offline_with_explicit_labels(self) -> None:
        report = methodology_benchmark.run_methodology_benchmark()
        meta = report["metadata"]
        self.assertEqual(meta["evidence_kind"], methodology_benchmark.EVIDENCE_KIND)
        self.assertEqual(meta["evidence_kind"], "offline_loopback_scenario")
        self.assertIs(meta["live_target_validated"], False)
        self.assertIs(meta["loopback_only"], True)
        self.assertIs(meta["target_stopped"], True)
        self.assertIs(meta["workspace_left_clean"], True)
        self.assertTrue(meta["disclaimer"])

        self.assertEqual(report["scenario_count"], 9)
        self.assertEqual(report["passed_scenarios"], 9)
        self.assertEqual(report["failed_scenarios"], 0)
        self.assertEqual(report["expected_findings"], 9)
        self.assertEqual(report["detected"], 9)
        self.assertEqual(report["missed"], 0)
        self.assertEqual(report["false_positives"], 0)
        self.assertEqual(report["detection_rate"], 1.0)
        self.assertEqual(report["false_positive_rate"], 0.0)
        self.assertEqual(report["scenario_pass_rate"], 1.0)
        self.assertGreaterEqual(report["requests"], 1)

        for scenario in report["scenarios"]:
            self.assertTrue(scenario["passed"], scenario)
            self.assertEqual(scenario["missed"], 0)
            self.assertEqual(scenario["false_positives"], 0)
            self.assertIn("scenario_id", scenario)
            self.assertIn("tip_class", scenario)

    def test_benchmark_is_deterministic_and_never_leaks_fixture_secrets(self) -> None:
        first = methodology_benchmark.run_methodology_benchmark()
        second = methodology_benchmark.run_methodology_benchmark()
        for key in (
            "scenario_count",
            "passed_scenarios",
            "expected_findings",
            "detected",
            "false_positives",
            "detection_rate",
            "false_positive_rate",
            "requests",
        ):
            self.assertEqual(first[key], second[key], key)
        import json

        encoded = json.dumps(first, sort_keys=True)
        self.assertNotIn("SECRETCODE", encoded)
        self.assertNotIn("FIXTURE_TOKEN", encoded)
        self.assertNotIn("ghp_", encoded)


if __name__ == "__main__":
    unittest.main()
