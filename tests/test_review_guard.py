"""A reviewer that finishes without a decision must not count as a review.

The Chainlink review card completed having written only a sha256 pin-check. It did real work,
then marked itself done without judging distinctness, duplicate risk or severity. The board read
"reviewed" and nothing downstream could tell the difference.

These tests pin the gate: no decision, stale decision, empty or malformed decision all refuse.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import review_guard


def case(tmp, *, research=True, verdict=None, name='review.md', age_offset=0.0):
    d = Path(tmp) / 'research-demo'
    d.mkdir(parents=True, exist_ok=True)
    if research:
        (d / 'verdict.md').write_text('# Verdict\n\nconfirmed\n', encoding='utf-8')
    if verdict is not None:
        path = d / name
        path.write_text(verdict, encoding='utf-8')
        if age_offset:
            stamp = time.time() + age_offset
            os.utime(path, (stamp, stamp))
    return d


class ReviewGuardTests(unittest.TestCase):
    def test_missing_verdict_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, msg = review_guard.verify_or_explain(case(tmp))
            self.assertFalse(ok)
            self.assertIn('no review.md', msg)

    def test_pass_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, msg = review_guard.verify_or_explain(
                case(tmp, verdict='DECISION: PASS\n\nreproduced independently\n'))
            self.assertTrue(ok)
            self.assertIn('passed', msg)

    def test_reject_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, msg = review_guard.verify_or_explain(
                case(tmp, verdict='DECISION: REJECT\n\nduplicate of an earlier report\n'))
            self.assertFalse(ok)
            self.assertIn('rejected', msg)

    def test_bold_markdown_decision_is_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, _ = review_guard.verify_or_explain(case(tmp, verdict='**Decision:** pass\n'))
            self.assertTrue(ok)

    def test_heading_decision_is_read(self):
        # A real review shipped "## DECISION: PASS" and the gate read it as no decision at all,
        # so a passed finding gated its own submission.
        with tempfile.TemporaryDirectory() as tmp:
            ok, msg = review_guard.verify_or_explain(
                case(tmp, verdict='## DECISION: PASS\n\nRebuilt the patched tree myself.\n'))
            self.assertTrue(ok, msg)

    def test_heading_and_word_on_separate_lines_is_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, _ = review_guard.verify_or_explain(case(tmp, verdict='## Decision\n\nPASS\n'))
            self.assertTrue(ok)

    def test_list_and_quote_decisions_are_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(review_guard.verify_or_explain(
                case(tmp, verdict='- DECISION: PASS\n'))[0])
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(review_guard.verify_or_explain(
                case(tmp, verdict='> DECISION: REJECT\n')) [0])

    def test_json_verdict_is_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, _ = review_guard.verify_or_explain(
                case(tmp, verdict=json.dumps({'decision': 'pass'}), name='review.json'))
            self.assertTrue(ok)

    def test_undecided_prose_refuses(self):
        # A write-up with no decision line is not a verdict.
        with tempfile.TemporaryDirectory() as tmp:
            ok, msg = review_guard.verify_or_explain(
                case(tmp, verdict='I checked the pin and everything matched.\n'))
            self.assertFalse(ok)
            self.assertIn('no decision', msg)

    def test_empty_file_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, msg = review_guard.verify_or_explain(case(tmp, verdict='   \n'))
            self.assertFalse(ok)
            self.assertIn('empty', msg)

    def test_stale_verdict_refuses(self):
        # A review.md older than the research it judges was never a review of it.
        with tempfile.TemporaryDirectory() as tmp:
            ok, msg = review_guard.verify_or_explain(
                case(tmp, verdict='DECISION: PASS\n', age_offset=-600))
            self.assertFalse(ok)
            self.assertIn('stale', msg)

    def test_missing_case_dir_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            ok, msg = review_guard.verify_or_explain(Path(tmp) / 'nope')
            self.assertFalse(ok)
            self.assertIn('does not exist', msg)

    def test_real_chainlink_case_has_no_verdict(self):
        # The case that exposed this: reviewer wrote review_pincheck.json only.
        import os
        chainlink = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace'))) / 'cases' / 'research-chainlink'
        try:
            present = chainlink.is_dir()
        except OSError:
            present = False
        if not present:
            self.skipTest('chainlink case not present')
        ok, msg = review_guard.verify_or_explain(chainlink)
        self.assertFalse(ok, msg)


if __name__ == '__main__':
    unittest.main()
