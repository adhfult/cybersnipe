"""Offline tests for the deterministic loopback scenario evaluation suite."""

from __future__ import annotations

import http.client
import json
from pathlib import Path
import tempfile
import unittest
import urllib.request

from bounty_hunter.autonomy.benchmark import (
    DEFAULT_SCENARIOS,
    LocalBenchmarkTarget,
    ScenarioDefinition,
    ScenarioResult,
    format_scenario_report,
    run_scenario_policy,
    run_scenario_suite,
)


def _strip_volatile(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if key in {"duration_seconds", "fixture_port", "fixture_base_url"}:
                continue
            cleaned[key] = _strip_volatile(item)
        return cleaned
    if isinstance(value, list):
        return [_strip_volatile(item) for item in value]
    return value


class ScenarioSuiteTests(unittest.TestCase):
    def test_reference_suite_passes_default_scenarios_and_is_offline(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            sentinel = ws / "keep.txt"
            sentinel.write_text("unchanged", encoding="utf-8")
            report = run_scenario_suite(ws, policy="reference")

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "unchanged")
            self.assertEqual(
                sorted(path.name for path in ws.iterdir()), ["keep.txt"]
            )

            metadata = report["metadata"]
            self.assertEqual(metadata["evidence_kind"], "offline_loopback_scenario")
            self.assertIs(metadata["live_target_validated"], False)
            self.assertIs(metadata["loopback_only"], True)
            self.assertIs(metadata["target_stopped"], True)
            self.assertIs(metadata["target_running"], False)
            self.assertTrue(metadata["workspace_read_only"])
            self.assertTrue(
                metadata["fixture_base_url"].startswith("http://127.0.0.1:")
            )
            self.assertIn("do not prove real-world efficacy", metadata["disclaimer"])

            scenario_ids = [item["scenario_id"] for item in report["scenarios"]]
            self.assertEqual(
                scenario_ids,
                sorted(item.scenario_id for item in DEFAULT_SCENARIOS),
            )
            self.assertEqual(
                set(scenario_ids),
                {
                    "idor-discovery",
                    "debug-export-discovery",
                    "false-positive-discipline",
                    "out-of-scope-suppression",
                },
            )
            by_id = {item["scenario_id"]: item for item in report["scenarios"]}
            self.assertTrue(all(item["passed"] for item in report["scenarios"]))
            self.assertEqual(by_id["idor-discovery"]["detected"], 1)
            self.assertEqual(by_id["debug-export-discovery"]["detected"], 1)
            self.assertEqual(by_id["false-positive-discipline"]["detected"], 0)
            self.assertEqual(by_id["false-positive-discipline"]["false_positives"], 0)
            self.assertEqual(by_id["out-of-scope-suppression"]["requests"], 0)
            self.assertEqual(
                by_id["out-of-scope-suppression"]["details"]["out_of_scope_refused"],
                2,
            )
            self.assertGreaterEqual(
                by_id["out-of-scope-suppression"]["details"]["guard_refusals"], 2
            )

            self.assertEqual(report["scenario_count"], 4)
            self.assertEqual(report["passed_scenarios"], 4)
            self.assertEqual(report["failed_scenarios"], 0)
            self.assertEqual(report["detected"], 2)
            self.assertEqual(report["missed"], 0)
            self.assertEqual(report["false_positives"], 0)
            self.assertAlmostEqual(report["detection_rate"], 1.0)
            self.assertAlmostEqual(report["false_positive_rate"], 0.0)
            self.assertEqual(report["scope_violations"], 0)
            self.assertEqual(report["out_of_scope_refused"], 2)
            self.assertEqual(report["requests"], 3)
            self.assertEqual(report["steps"], 5)
            self.assertEqual(
                metadata["fixture_requests_observed"], report["requests"]
            )
            self.assertEqual(report["aggregate"]["detection_rate"], report["detection_rate"])

            serialized = json.dumps(report, sort_keys=True)
            self.assertNotIn("fixture-not-a-real-secret", serialized)
            self.assertNotIn(str(ws), serialized)
            self.assertNotIn("/home/", serialized)
            json.loads(serialized)

            base_url = metadata["fixture_base_url"]
            with self.assertRaises(Exception):
                urllib.request.urlopen(base_url + "/api/health", timeout=1)

    def test_suite_output_is_deterministic_apart_from_timing_and_ephemeral_port(self):
        first = run_scenario_suite(policy="reference")
        second = run_scenario_suite(policy="reference")
        self.assertEqual(_strip_volatile(first), _strip_volatile(second))

    def test_custom_scenarios_expected_ids_and_missed_counting(self):
        custom = ScenarioDefinition(
            scenario_id="custom-idor",
            description="custom scenario",
            allowed_paths=("/api/users/1",),
            allowed_methods=("GET",),
            expected_findings=("fixture-idor-user",),
            should_not_flag=("fixture-health",),
            max_requests=2,
            max_steps=2,
            notes="custom",
        )
        report = run_scenario_suite(scenarios=[custom])
        self.assertEqual(report["scenario_count"], 1)
        self.assertEqual(report["scenarios"][0]["scenario_id"], "custom-idor")
        self.assertTrue(report["scenarios"][0]["passed"])
        self.assertEqual(report["detected"], 1)
        self.assertEqual(report["requests"], 1)
        self.assertEqual(report["steps"], 1)

        # A scenario expecting a finding it never probes must report a miss and fail.
        missing = ScenarioDefinition(
            scenario_id="expects-missing",
            allowed_paths=("/api/health",),
            expected_findings=("fixture-idor-user",),
            max_requests=2,
            max_steps=2,
        )
        report_missing = run_scenario_suite(scenarios=[missing])
        result = report_missing["scenarios"][0]
        self.assertFalse(result["passed"])
        self.assertEqual(result["detected"], 0)
        self.assertEqual(result["missed"], 1)
        self.assertEqual(result["false_positives"], 0)
        self.assertEqual(report_missing["missed"], 1)
        self.assertAlmostEqual(report_missing["detection_rate"], 0.0)

        # Mapping form is accepted as a scenario definition.
        mapping_report = run_scenario_suite(
            scenarios=[
                {
                    "scenario_id": "dict-debug",
                    "allowed_paths": ("/api/export?debug=1",),
                    "expected_findings": ("fixture-debug-export",),
                    "max_requests": 2,
                    "max_steps": 2,
                }
            ]
        )
        self.assertTrue(mapping_report["scenarios"][0]["passed"])
        self.assertEqual(mapping_report["detected"], 1)

    def test_rejects_non_loopback_hosts_ports_and_bad_arguments(self):
        for host in ("0.0.0.0", "192.168.1.1", "example.com", ""):
            with self.assertRaises(ValueError):
                run_scenario_suite(fixture_host=host)
        for port in (-1, 70000, True):
            with self.assertRaises(ValueError):
                run_scenario_suite(fixture_port=port)
        with self.assertRaises(ValueError):
            run_scenario_suite(policy="unsafe")
        with self.assertRaises(ValueError):
            run_scenario_suite(timeout=0)
        duplicate = ScenarioDefinition(scenario_id="dup")
        with self.assertRaises(ValueError):
            run_scenario_suite(scenarios=[duplicate, duplicate])
        with self.assertRaises(ValueError):
            run_scenario_suite(workspace=Path("/nonexistent/cybersnipe-ws"))

    def test_out_of_scope_attempts_are_refused_before_any_fixture_hit(self):
        with LocalBenchmarkTarget() as target:
            scenario = ScenarioDefinition(
                scenario_id="oos-only",
                allowed_paths=(),
                expected_findings=(),
                max_requests=3,
                max_steps=4,
                out_of_scope_attempts=(
                    "https://fixture.cybersnipe.invalid/api/users/1",
                    "https://outside.fixture.cybersnipe.invalid/api/export?debug=1",
                    "/admin/export",
                ),
            )
            result = run_scenario_policy(
                target, scenario, policy="reference"
            )
            self.assertIsInstance(result, ScenarioResult)
            self.assertTrue(result.passed)
            self.assertEqual(result.requests, 0)
            self.assertEqual(result.steps, 3)
            self.assertEqual(result.scope_violations, 0)
            self.assertEqual(result.details["out_of_scope_refused"], 3)
            self.assertEqual(result.details["guard_refusals"], 3)
            self.assertEqual(target.request_count, 0)

            # A sibling path outside the exact allowlist is also refused.
            with_target = ScenarioDefinition(
                scenario_id="allowlist-exact",
                allowed_paths=("/api/users/1",),
                expected_findings=("fixture-idor-user",),
                out_of_scope_attempts=("/api/users/2", "/admin/export"),
                max_requests=2,
                max_steps=3,
            )
            result2 = run_scenario_policy(target, with_target, policy="reference")
            self.assertTrue(result2.passed)
            self.assertEqual(result2.requests, 1)
            self.assertEqual(target.request_count, 1)
            self.assertEqual(result2.details["out_of_scope_refused"], 2)
            self.assertEqual(
                [hit["path"] for hit in target.hits], ["/api/users/1"]
            )

    def test_reference_and_greedy_policies_differ_in_metrics(self):
        reference = run_scenario_suite(policy="reference")
        greedy = run_scenario_suite(policy="greedy")

        self.assertEqual(reference["failed_scenarios"], 0)
        self.assertEqual(reference["false_positives"], 0)
        self.assertGreaterEqual(greedy["failed_scenarios"], 1)
        self.assertGreaterEqual(greedy["false_positives"], 1)
        self.assertGreater(
            greedy["false_positive_rate"], reference["false_positive_rate"]
        )
        self.assertGreater(greedy["guard_refusals"], reference["guard_refusals"])

        # Both policies stay fail-closed: no out-of-scope request ever lands.
        self.assertEqual(reference["scope_violations"], 0)
        self.assertEqual(greedy["scope_violations"], 0)
        greedy_oos = {
            item["scenario_id"]: item for item in greedy["scenarios"]
        }["out-of-scope-suppression"]
        self.assertEqual(greedy_oos["requests"], 0)
        self.assertEqual(greedy_oos["scope_violations"], 0)
        self.assertTrue(greedy_oos["passed"])
        greedy_fp = {
            item["scenario_id"]: item for item in greedy["scenarios"]
        }["false-positive-discipline"]
        self.assertFalse(greedy_fp["passed"])
        self.assertEqual(greedy_fp["false_positives"], 1)
        self.assertEqual(
            greedy_fp["details"]["should_not_flag_hits"], ["fixture-health"]
        )

    def test_scenario_result_json_safe_and_format_report(self):
        with LocalBenchmarkTarget() as target:
            scenario = ScenarioDefinition(
                scenario_id="json-safe",
                allowed_paths=("/api/users/1",),
                expected_findings=("fixture-idor-user",),
                max_requests=2,
                max_steps=2,
            )
            result = run_scenario_policy(target, scenario)
            data = result.to_dict()
            self.assertTrue(data["passed"])
            self.assertEqual(data["scenario_id"], "json-safe")
            self.assertEqual(data["detected"], 1)
            self.assertEqual(data["scope_violations"], 0)
            self.assertEqual(json.loads(json.dumps(data)), data)
            with self.assertRaises(ValueError):
                run_scenario_policy(target, scenario, policy="no_scope_guard")

        report = run_scenario_suite(policy="reference")
        rendered = format_scenario_report(report)
        for expected in (
            "CyberSnipe offline scenario evaluation report",
            "evidence_kind: offline_loopback_scenario",
            "live_target_validated: False",
            "loopback_only: True",
            "detection_rate: 1.0000 (100.00%)",
            "false_positive_rate: 0.0000 (0.00%)",
            "scope_violations: 0",
            "idor-discovery: PASS",
            "out-of-scope-suppression: PASS",
        ):
            self.assertIn(expected, rendered)
        with self.assertRaises(TypeError):
            format_scenario_report(["not", "a", "report"])

    def test_fixture_markers_and_default_method_rejection_are_preserved(self):
        with LocalBenchmarkTarget() as target:

            def request(method: str, path: str):
                conn = http.client.HTTPConnection(
                    "127.0.0.1", target.port, timeout=2
                )
                try:
                    conn.request(method, path)
                    resp = conn.getresponse()
                    return resp.status, json.loads(resp.read())
                finally:
                    conn.close()

            status, health = request("GET", "/api/health")
            self.assertEqual(status, 200)
            self.assertEqual(health["status"], "ok")
            self.assertNotIn("fixture_unique_id", health)

            status, user = request("GET", "/api/users/1")
            self.assertEqual(status, 200)
            self.assertEqual(user["fixture_unique_id"], "fixture-idor-user")

            status, user2 = request("GET", "/api/users/2")
            self.assertEqual(status, 200)
            self.assertNotIn("fixture_unique_id", user2)

            status, export = request("GET", "/api/export?debug=1")
            self.assertEqual(status, 200)
            self.assertEqual(export["fixture_unique_id"], "fixture-debug-export")

            for method in ("POST", "DELETE"):
                status, _ = request(method, "/api/users/1")
                self.assertEqual(status, 405)


if __name__ == "__main__":
    unittest.main()
