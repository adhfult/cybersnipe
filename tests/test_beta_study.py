"""Offline study results use only fixed answers and opted-in desktop timings."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from tools import beta_study


BUILD = "abc123456789"
HEADER = "slot,consent,os,outcome,blocker,crash,return_7d,timings\n"
TRIAL = "1,Yes,Linux,Completed unaided,None,No,Yes,Yes\n"


class BetaStudyTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.csv = Path(directory.name) / "responses.csv"

    def summarize(self, rows):
        self.csv.write_text(HEADER + rows, encoding="utf-8")
        return beta_study.summarize(self.csv, 12, BUILD)

    def report(self, slot, **data):
        payload = dict(format="cybersnipe-diagnostics-1", desktop_build=BUILD, os="Linux")
        payload.update(data)
        self.csv.with_name(f"{slot}.json").write_text(json.dumps(payload), encoding="utf-8")
        return payload

    def test_completion_blockers_crashes_and_returns_use_distinct_denominators(self):
        results = self.summarize(
            "1,Yes,Linux,Completed unaided,None,No,Yes,No\n"
            "2,Yes,Windows,Completed with help,Navigation,Yes,No,No\n"
            "3,Yes,macOS,Did not finish,Launch,Unsure,Too early,No\n"
            "4,Yes,Windows,Did not finish,Installation,,,\n"
            "5,Yes,Linux,Did not start,,,,\n"
            "6,No,PRIVATE,PRIVATE,PRIVATE,Yes,Yes,Yes\n"
            "7,,Linux,Did not finish,Launch,Yes,Yes,Yes\n"
        )
        self.assertEqual(results["participation"], {"count": 5, "denominator": 12, "percent": 41.7})
        self.assertEqual(results["without_opted_in_response"], 7)
        self.assertEqual(results["os"], {"Linux": 2, "Windows": 2, "macOS": 1})
        self.assertEqual(results["completed"], {"count": 2, "denominator": 4, "percent": 50})
        self.assertEqual(results["unaided"]["count"], 1)
        self.assertEqual(results["first_blocker"], {"None": 1, "Navigation": 1, "Launch": 1, "Installation": 1})
        self.assertEqual(results["observed_crash"], {"count": 1, "denominator": 2, "percent": 50})
        self.assertEqual(results["crash_unsure_or_missing"], 2)
        self.assertEqual(results["returned_7d"], {"count": 1, "denominator": 2, "percent": 50})
        self.assertEqual(results["return_pending"], 1)
        self.assertEqual(results["return_unknown"], 1)
        self.assertNotIn("PRIVATE", json.dumps(results))

    def test_timing_exports_are_weighted_per_person_and_prose_is_never_reported(self):
        self.report(1, performance=dict(startup_ms=0, navigation_p95_ms=10, navigation_samples=1,
                                        previous_interruption=1, extra="PRIVATE"))
        data = self.report(2, performance=dict(startup_ms=700, navigation_p95_ms=50,
                                              navigation_samples=128, render_p95_ms=7, render_samples=2))
        self.report(2, format="cybersnipe-feedback-1", steps="PRIVATE", diagnostics=data)
        self.report(3)
        results = self.summarize(
            TRIAL + "2,Yes,Linux,Did not finish,Feedback,,Unknown,Yes\n"
            "3,Yes,Linux,Completed with help,,Unsure,,Yes\n"
            "4,Yes,Linux,Completed unaided,None,No,No,No\n"
        )
        self.assertEqual(results["timings_opted_in"]["count"], 3)
        self.assertEqual(results["latency"]["startup_ms"], {"n": 2, "missing": 2, "median": 350})
        self.assertEqual(results["latency"]["navigation_p95_ms"], {"n": 2, "missing": 2, "median": 30})
        self.assertEqual(results["latency"]["render_p95_ms"], {"n": 1, "missing": 3, "median": 7})
        self.assertEqual(results["observed_crash"]["count"], 0)
        self.assertNotIn("PRIVATE", json.dumps(results))

    def test_no_attempts_or_missing_answers_do_not_mean_zero_percent(self):
        for rows in ("", "1,Yes,Windows,Did not start,,,,\n", "1,Yes,Linux,Did not finish,,,,\n"):
            results = self.summarize(rows)
            self.assertIsNone(results["returned_7d"]["percent"])
            self.assertIsNone(results["observed_crash"]["percent"])
            self.assertIsNone(results["latency"]["startup_ms"]["median"])

    def test_duplicate_invalid_or_unrecognized_fields_are_rejected(self):
        row = "1,Yes,Linux,Completed unaided,None,No,Yes,No\n"
        for rows in (row + row, row.replace("Linux", "PRIVATE"), row.replace("1,", "13,"),
                     row.replace("1,", "01,"), row.replace("1,Yes", "1,Y"), row.strip() + ",PRIVATE"):
            with self.assertRaises(ValueError):
                self.summarize(rows)

    def test_bad_reports_never_echo_answers_or_private_paths(self):
        for invalid in ({"desktop_build": "PRIVATE"}, {"os": "Windows"}, {"performance": []},
                        {"format": "unknown"}, {"format": "cybersnipe-feedback-1"},
                        {"performance": {"startup_ms": True}}, {"performance": {"startup_ms": -1}},
                        {"performance": {"render_p95_ms": 2, "render_samples": 0}},
                        {"performance": {"startup_ms": float("nan")}}):
            self.report(1, **invalid)
            with self.assertRaisesRegex(ValueError, "Check report"):
                self.summarize(TRIAL)
        self.csv.with_name("1.json").write_text("PRIVATE" * 10000, encoding="utf-8")
        result = subprocess.run([sys.executable, beta_study.__file__, str(self.csv),
                                 "--invited", "12", "--build", BUILD], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("line 2", result.stderr)
        self.assertNotIn("PRIVATE", result.stderr)
        self.assertNotIn(str(self.csv.parent), result.stderr)
