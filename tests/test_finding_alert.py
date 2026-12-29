"""Tests for the finding-only phone alert.

The whole value of this job is that it stays silent: a notification that fires on negatives is worse
than no notification. So the guarantee tested here is one line per new finding, and nothing twice.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import finding_alert as fa


def make(tmp, case, finding=None, verdict=False):
    d = Path(tmp) / 'cases' / case
    (d / 'finding').mkdir(parents=True, exist_ok=True)
    if finding is not None:
        (d / 'finding' / 'finding.json').write_text(json.dumps(finding))
    if verdict:
        (d / 'verdict.md').write_text('# Verdict\n\n**Result: no findings.**\n')
    return d


class FindingAlertTests(unittest.TestCase):
    def test_a_new_finding_alerts_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            make(tmp, 'research-a', {'title': 'DLS fail-open', 'severity': 'Medium'})
            seen = Path(tmp) / 'seen.json'
            first = fa.new_findings(Path(tmp) / 'cases', seen)
            second = fa.new_findings(Path(tmp) / 'cases', seen)
        self.assertEqual(len(first), 1)
        self.assertIn('DLS fail-open', first[0])
        self.assertEqual(second, [])          # never repeated

    def test_negatives_are_silent(self):
        with tempfile.TemporaryDirectory() as tmp:
            make(tmp, 'research-b', verdict=True)
            self.assertEqual(fa.new_findings(Path(tmp) / 'cases', Path(tmp) / 'seen.json'), [])

    def test_changed_finding_alerts_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = make(tmp, 'research-c', {'title': 'first'})
            seen = Path(tmp) / 'seen.json'
            path = d / 'finding' / 'finding.json'
            earlier = time.time() - 10
            os.utime(path, (earlier, earlier))
            fa.new_findings(Path(tmp) / 'cases', seen)
            path.write_text(json.dumps({'title': 'second'}))
            again = fa.new_findings(Path(tmp) / 'cases', seen)
        self.assertEqual(len(again), 1)
        self.assertIn('second', again[0])

    def test_stale_findings_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = make(tmp, 'research-d', {'title': 'old'})
            old = time.time() - fa.MAX_AGE_S - 60
            os.utime(d / 'finding' / 'finding.json', (old, old))
            self.assertEqual(fa.new_findings(Path(tmp) / 'cases', Path(tmp) / 'seen.json'), [])
