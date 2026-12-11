"""Tests for carrying untested leads between research runs.

The point of the loop: a run that ends with honest zeros must hand its open hypotheses to the
next run. Without this, every run starts cold and re-derives the same work.
"""
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('lead_carry', ROOT / 'scripts' / 'lead_carry.py')
lead_carry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lead_carry)

LEDGER = """# Ledger — Example

| hypothesis | approach | outcome | evidence |
|---|---|---|---|
| A1: pprof authorizes as nodes/proxy because isSubpath trims the slash | static trace auth.go:64-135 | **untested** — code path confirmed, exploitability depends on RBAC | src/a.go |
| A2: containerLogs is not UID-bound | static trace server.go:835-938 | **untested** — asymmetry confirmed, needs a live kubelet | src/b.go |
| A3: GetPodByName disagrees for terminating pods | static trace kubelet.go:3504 | **rejected** — no escalation constructible | src/c.go |
| B1: empty allowed-names disables the CN check | static trace x509.go:266 | **rejected** — documented behaviour | src/d.go |

## Best untested leads

1. **A1** — read bootstrappolicy/policy.go to see whether any default role grants
   nodes/proxy to an identity that should not reach pprof.
2. **A2** — determine whether GetPodByName can resolve a pod outside the caller's namespaces.

## Environment facts for the next run

- Source is readable only as GitHub blob HTML.
- git clone cannot use the socket.
"""


def write_ledger(directory, text=LEDGER):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / 'ledger.md').write_text(text, encoding='utf-8')
    return directory


class ParseTests(unittest.TestCase):
    def test_all_hypotheses_are_parsed(self):
        with tempfile.TemporaryDirectory() as temp:
            parsed = lead_carry.parse_ledger(write_ledger(temp) / 'ledger.md')
        self.assertEqual([h['id'] for h in parsed['hypotheses']], ['A1', 'A2', 'A3', 'B1'])
        self.assertEqual(parsed['hypotheses'][0]['id'], 'A1')

    def test_rejected_hypotheses_are_not_carried(self):
        # A settled rejection is not open work; repeating it wastes the next run.
        with tempfile.TemporaryDirectory() as temp:
            parsed = lead_carry.parse_ledger(write_ledger(temp) / 'ledger.md')
        open_ids = [h['id'] for h in lead_carry.untested(parsed)]
        self.assertIn('A1', open_ids)
        self.assertIn('A2', open_ids)
        self.assertNotIn('A3', open_ids)
        self.assertNotIn('B1', open_ids)

    def test_untested_wins_over_the_word_confirmed_in_the_detail(self):
        # "untested — code path confirmed" is still open: the trace was confirmed, not the bug.
        with tempfile.TemporaryDirectory() as temp:
            parsed = lead_carry.parse_ledger(write_ledger(temp) / 'ledger.md')
        a1 = [h for h in lead_carry.untested(parsed) if h['id'] == 'A1'][0]
        self.assertIn('confirmed', a1['outcome'])
        self.assertIn('untested', a1['outcome'])

    def test_wrapped_lead_lines_are_joined(self):
        with tempfile.TemporaryDirectory() as temp:
            parsed = lead_carry.parse_ledger(write_ledger(temp) / 'ledger.md')
        a1 = [l for l in parsed['leads'] if l['id'] == 'A1'][0]
        self.assertIn('bootstrappolicy/policy.go', a1['text'])
        self.assertIn('should not reach pprof', a1['text'])

    def test_environment_facts_are_captured(self):
        with tempfile.TemporaryDirectory() as temp:
            parsed = lead_carry.parse_ledger(write_ledger(temp) / 'ledger.md')
        joined = ' '.join(parsed['environment'])
        self.assertIn('blob HTML', joined)
        self.assertIn('git clone', joined)


class RenderTests(unittest.TestCase):
    def test_continuation_names_the_open_leads(self):
        with tempfile.TemporaryDirectory() as temp:
            block = lead_carry.render_continuation(write_ledger(temp))
        self.assertIn('CONTINUATION', block)
        self.assertIn('A1', block)
        self.assertIn('A2', block)
        self.assertNotIn('A3', block, 'a rejected hypothesis must not be carried')
        self.assertIn('bootstrappolicy', block)

    def test_ledger_priority_order_is_respected(self):
        # The ledger lists A1 then A2 under "best untested leads"; that order is the plan.
        with tempfile.TemporaryDirectory() as temp:
            block = lead_carry.render_continuation(write_ledger(temp))
        self.assertLess(block.index('### A1'), block.index('### A2'))

    def test_no_ledger_yields_nothing(self):
        # Starting cold is correct when there is no prior work; inventing leads is not.
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(lead_carry.render_continuation(Path(temp)), '')

    def test_ledger_with_only_rejections_yields_nothing(self):
        text = ("| hypothesis | approach | outcome | evidence |\n|---|---|---|---|\n"
                "| A1: x | trace | **rejected** — no escalation | src/a.go |\n")
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(lead_carry.render_continuation(write_ledger(temp, text)), '')

    def test_unparseable_ledger_yields_nothing(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(lead_carry.render_continuation(write_ledger(temp, 'garbage\n')), '')

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(lead_carry.main([str(write_ledger(temp))]), 0)
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(lead_carry.main([temp]), 1)


if __name__ == '__main__':
    unittest.main()

class RealLedgerShapeTests(unittest.TestCase):
    """Ledgers as actually written by researchers, not as the docstring imagined them.

    Every shape below was taken from a real run. The parser previously matched only
    "| A1: statement | approach | outcome | evidence |", so a real 18KB ledger with a full
    per-lead verdict table parsed to ZERO hypotheses and the continuation loop silently carried
    nothing -- which is why hourly runs kept starting cold.
    """

    def _parse(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ledger.md'
            path.write_text(text, encoding='utf-8')
            return lead_carry.parse_ledger(path)

    def test_bolded_id_without_colon_is_parsed(self):
        parsed = self._parse(
            '| Lead | Mechanism | PoC | Reachable? | Novel? | Verdict |\n'
            '|---|---|---|---|---|---|\n'
            '| **B2** pre-informer-sync window | **FALSE** | `poc.py` | No | n/a | **Falsified** |\n'
        )
        self.assertEqual(len(parsed['hypotheses']), 1)
        self.assertEqual(parsed['hypotheses'][0]['id'], 'B2')

    def test_verdict_is_read_from_the_last_cell(self):
        parsed = self._parse(
            '| Lead | Mechanism | PoC | Reachable? | Novel? | Verdict |\n'
            '|---|---|---|---|---|---|\n'
            '| **B2** window | **FALSE** | `poc.py` §4 | No | n/a | **Falsified** |\n'
        )
        self.assertEqual(parsed['hypotheses'][0]['outcome'], 'Falsified')

    def test_documented_four_column_form_still_parses(self):
        parsed = self._parse(
            '| A1: header spoof | unit harness | **untested** — needs cluster | none |\n'
        )
        self.assertEqual(parsed['hypotheses'][0]['id'], 'A1')
        self.assertIn('untested', parsed['hypotheses'][0]['outcome'])

    def test_falsified_is_settled_not_carried(self):
        parsed = self._parse(
            '| Lead | Verdict |\n|---|---|\n| **B2** window | **Falsified** |\n'
        )
        self.assertEqual(lead_carry.untested(parsed), [])

    def test_untested_is_carried(self):
        parsed = self._parse(
            '| Lead | Verdict |\n|---|---|\n| **B2** window | **untested** — needs a cluster |\n'
        )
        self.assertEqual(len(lead_carry.untested(parsed)), 1)

    def test_real_verdict_words_are_all_settled(self):
        for word in ('Falsified', 'Rejected', 'Confirmed', 'Not a vulnerability',
                     'No finding', 'Closed', 'Not exploitable', 'Unreproducible'):
            parsed = self._parse(f'| Lead | Verdict |\n|---|---|\n| **A1** x | **{word}** |\n')
            self.assertEqual(lead_carry.untested(parsed), [], f'{word} should be settled')

    def test_header_and_separator_rows_are_ignored(self):
        parsed = self._parse(
            '| Lead | Mechanism | Verdict |\n|---|---|---|\n| **B2** x | y | **Falsified** |\n'
        )
        self.assertEqual([h['id'] for h in parsed['hypotheses']], ['B2'])

class ContinuationSourceTests(unittest.TestCase):
    """open_leads must only read real case dirs.

    A stray `cases/default/` (a sandbox artifact holding an old worker's ledger) sorted by mtime
    among the cases and hijacked the continuation, sending the next Scout run back to a program
    that had already been settled.
    """

    def _module(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', ROOT / 'bounty_scout_tick.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_non_case_directory_is_ignored(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            cases = workspace / 'cases'
            cases.mkdir()
            stray = cases / 'default'
            stray.mkdir()
            (stray / 'ledger.md').write_text(
                '| Lead | Verdict |\n|---|---|\n| **A1** x | **untested** — needs work |\n',
                encoding='utf-8')
            block, program = module.open_leads(workspace)
        self.assertEqual(block, '')
        self.assertEqual(program, '')

    def test_real_research_case_is_used(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            cases = workspace / 'cases'
            cases.mkdir()
            real = cases / 'research-acme'
            real.mkdir()
            (real / 'ledger.md').write_text(
                '| Lead | Verdict |\n|---|---|\n| **A1** x | **untested** — needs work |\n',
                encoding='utf-8')
            block, _ = module.open_leads(workspace)
        self.assertIn('A1', block)

class ProseVerdictTests(unittest.TestCase):
    """Real ledgers write verdicts as prose, not just single words.

    A Kubernetes run settled S3 as "Real defect ... but NOT submittable" and F2 as "Real, not
    security". Neither matched a settled prefix, so both were carried into the next run as open
    leads -- sending it back to a program with nothing left to find.
    """

    def _parse(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ledger.md'
            path.write_text(text, encoding='utf-8')
            return lead_carry.parse_ledger(path)

    def test_real_but_not_submittable_is_settled(self):
        parsed = self._parse(
            '| Lead | Verdict |\n|---|---|\n'
            '| **S3** /flagz | Real defect, default-config reachable, novel — but NOT submittable |\n')
        self.assertEqual(lead_carry.untested(parsed), [])

    def test_real_not_security_is_settled(self):
        parsed = self._parse(
            '| Lead | Verdict |\n|---|---|\n| **F2** /flagz | Real, not security |\n')
        self.assertEqual(lead_carry.untested(parsed), [])

    def test_by_design_and_duplicate_are_settled(self):
        for word in ('By design', 'Intended', 'Duplicate', 'Informational', 'Not payable'):
            parsed = self._parse(f'| Lead | Verdict |\n|---|---|\n| **A1** x | {word} |\n')
            self.assertEqual(lead_carry.untested(parsed), [], f'{word} should be settled')

    def test_genuinely_untested_is_still_carried(self):
        parsed = self._parse(
            '| Lead | Verdict |\n|---|---|\n| **A1** x | untested — needs a cluster |\n')
        self.assertEqual(len(lead_carry.untested(parsed)), 1)

class HeadingVerdictTests(unittest.TestCase):
    """Real ledgers often put the verdict in a heading, not a table.

    Basecamp's ledger used "## 2. H1 — ONCE Campfire authorization — **FALSIFIED**" for all four
    hypotheses. The table-only parser returned zero, so the program looked unaudited and the
    Scout re-created it an hour later.
    """

    def _parse(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ledger.md'
            path.write_text(text, encoding='utf-8')
            return lead_carry.parse_ledger(path)

    def test_heading_verdict_is_parsed(self):
        parsed = self._parse(
            '## 2. H1 — ONCE Campfire authorization — **FALSIFIED**\n\nbody\n')
        self.assertEqual(len(parsed['hypotheses']), 1)
        self.assertEqual(parsed['hypotheses'][0]['id'], 'H1')
        self.assertEqual(parsed['hypotheses'][0]['outcome'], 'FALSIFIED')

    def test_multiple_headings(self):
        parsed = self._parse(
            '## 2. H1 — auth — **FALSIFIED**\n'
            '## 3. H4 — session — **FALSIFIED**\n'
            '## 4. H2 — sanitization — **FALSIFIED**\n')
        self.assertEqual([h['id'] for h in parsed['hypotheses']], ['H1', 'H4', 'H2'])

    def test_falsified_headings_are_settled(self):
        parsed = self._parse('## 2. H1 — auth — **FALSIFIED**\n')
        self.assertEqual(lead_carry.untested(parsed), [])

    def test_untested_heading_is_carried(self):
        parsed = self._parse('## 2. H1 — auth — untested, needs a cluster\n')
        self.assertEqual(len(lead_carry.untested(parsed)), 1)

    def test_non_hypothesis_headings_ignored(self):
        parsed = self._parse(
            '## 1. Pinned refs — verified\n## 6. Duplicate searches\n## 8. Reproduction\n')
        self.assertEqual(parsed['hypotheses'], [])

class HeadingFalsePositiveTests(unittest.TestCase):
    """Section titles must not be read as hypotheses.

    "## 3. Hypothesis (required format)" matched the heading pattern and produced an open lead
    with a garbage verdict, making settled programs look unfinished.
    """

    def _parse(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'ledger.md'
            path.write_text(text, encoding='utf-8')
            return lead_carry.parse_ledger(path)

    def test_section_title_is_not_a_hypothesis(self):
        parsed = self._parse('## 3. Hypothesis (required format)\n\nsome text\n')
        self.assertEqual(parsed['hypotheses'], [])

    def test_other_section_titles_ignored(self):
        parsed = self._parse(
            '## 1. Pinned refs — verified, and a trap worth recording\n'
            '## 2. Policy (re-read in full)\n'
            '## 5. Duplicate searches (recorded, with counts)\n')
        self.assertEqual(parsed['hypotheses'], [])

    def test_real_verdict_heading_still_parses(self):
        parsed = self._parse('## 2. H1 — ONCE Campfire authorization — **FALSIFIED**\n')
        self.assertEqual(len(parsed['hypotheses']), 1)
        self.assertEqual(parsed['hypotheses'][0]['id'], 'H1')

