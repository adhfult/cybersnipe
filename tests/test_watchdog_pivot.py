"""Tests for Wave 1A dynamic budget scaler, 3-layer watchdog, checklist, and branch pivot."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from bounty_hunter.core.budget_scaler import BudgetError, BudgetScaler
from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import BudgetTier, ErrorKind, Hypothesis, StrategyBranch, WatchdogAction
from bounty_hunter.core.watchdog import Watchdog, classify_error


class BudgetScalerTests(unittest.TestCase):
    def test_tier_progression_requires_mechanical_evidence(self):
        scaler = BudgetScaler()
        state = scaler.initial_budget()
        self.assertEqual(state.tier, BudgetTier.TIER_0)
        self.assertGreaterEqual(state.allocated_seconds, 300)
        self.assertLessEqual(state.allocated_seconds, 480)

        # Tier 0 -> Tier 1 refuses without reachable sink + hypothesis
        with self.assertRaises(BudgetError):
            scaler.unlock_tier(state, BudgetTier.TIER_1, reachable_sink=False, has_hypothesis=True)

        state = scaler.unlock_tier(state, BudgetTier.TIER_1, reachable_sink=True, has_hypothesis=True)
        self.assertEqual(state.tier, BudgetTier.TIER_1)
        self.assertEqual(state.allocated_seconds, 420 + 900)

        # Tier 1 -> Tier 2 refuses without PoC signal/evidence
        with self.assertRaises(BudgetError):
            scaler.unlock_tier(state, BudgetTier.TIER_2, poc_confirmed=False)

        state = scaler.unlock_tier(state, BudgetTier.TIER_2, poc_confirmed=True, evidence_refs=["evidence/poc.txt"])
        self.assertEqual(state.tier, BudgetTier.TIER_2)
        self.assertEqual(state.allocated_seconds, 420 + 900 + 2100)

        # Tier 2 -> Tier 3 refuses without non-duplicate & cash-eligible proof
        with self.assertRaises(BudgetError):
            scaler.unlock_tier(state, BudgetTier.TIER_3, reliable_poc=True, non_duplicate=False, cash_eligible=True)

        state = scaler.unlock_tier(state, BudgetTier.TIER_3, reliable_poc=True, non_duplicate=True, cash_eligible=True)
        self.assertEqual(state.tier, BudgetTier.TIER_3)
        self.assertEqual(state.allocated_seconds, 420 + 900 + 2100 + 1800)


class WatchdogAndPivotTests(unittest.TestCase):
    def test_layer1_action_loop_warns_at_2_and_kills_at_3(self):
        wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=6)
        ev1 = wd.record_action("t1", "b1", "rg", {"pattern": "foo"}, "no matches", has_progress=True)
        self.assertEqual(ev1.action, WatchdogAction.ALLOW)
        ev2 = wd.record_action("t1", "b1", "rg", {"pattern": "foo"}, "no matches", has_progress=True)
        self.assertEqual(ev2.action, WatchdogAction.WARN)
        ev3 = wd.record_action("t1", "b1", "rg", {"pattern": "foo"}, "no matches", has_progress=True)
        self.assertEqual(ev3.action, WatchdogAction.KILL_BRANCH)

    def test_layer2_mechanical_stagnation_kills_after_max_idle_turns(self):
        wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=6)
        for idx in range(5):
            ev = wd.record_action("t1", "b1", "read_file", {"line": idx}, f"out-{idx}", has_progress=False)
            self.assertEqual(ev.action, WatchdogAction.ALLOW)
        ev6 = wd.record_action("t1", "b1", "read_file", {"line": 5}, "out-5", has_progress=False)
        self.assertEqual(ev6.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("stagnation", ev6.reason.lower())

        # Progress resets idle counter
        wd.record_action("t1", "b2", "read_file", {"line": 1}, "a", has_progress=False)
        wd.record_action("t1", "b2", "hypothesis_settled", {"id": "H1"}, "ok", has_progress=True)
        self.assertEqual(wd.idle_turns("b2"), 0)

    def test_layer2_turn_accounting_and_loop_checks_are_independent(self):
        self.assertEqual(Watchdog().max_idle_turns, 12)
        wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=3)
        # Per-tool calls with advance_idle=False still detect loops but do not advance idle.
        for idx in range(4):
            ev = wd.record_action(
                "t1", "b1", "sandbox_exec", {"command": f"false-{idx}"}, "failed",
                has_progress=False, advance_idle=False,
            )
            self.assertEqual(ev.action, WatchdogAction.ALLOW)
        self.assertEqual(wd.idle_turns("b1"), 0)
        ev_turn1 = wd.record_turn("t1", "b1", has_progress=False)
        self.assertEqual(ev_turn1.action, WatchdogAction.ALLOW)
        self.assertEqual(wd.idle_turns("b1"), 1)
        # Duplicate loop still kills even when idle accounting is deferred.
        wd.record_action("t1", "b1", "rg", {"p": "x"}, "none", has_progress=True, advance_idle=False)
        wd.record_action("t1", "b1", "rg", {"p": "x"}, "none", has_progress=True, advance_idle=False)
        ev_loop = wd.record_action(
            "t1", "b1", "rg", {"p": "x"}, "none", has_progress=True, advance_idle=False,
        )
        self.assertEqual(ev_loop.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("action loop", ev_loop.reason.lower())
        # Progress resets idle, otherwise the threshold kills on the documented turn.
        for _ in range(2):
            ev = wd.record_turn("t1", "b2", has_progress=False)
            self.assertEqual(ev.action, WatchdogAction.ALLOW)
        ev_kill = wd.record_turn("t1", "b2", has_progress=False)
        self.assertEqual(ev_kill.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("stagnation", ev_kill.reason.lower())
        self.assertEqual(wd.record_turn("t1", "b3", has_progress=True).idle_turns, 0)

    def test_layer3_typed_error_matrix_zero_retries_on_permanent(self):
        wd = Watchdog(transient_max_retries=3, permanent_max_retries=0)
        self.assertEqual(classify_error(status_code=429), ErrorKind.TRANSIENT)
        self.assertEqual(classify_error(status_code=503), ErrorKind.TRANSIENT)
        self.assertEqual(classify_error(status_code=403, message="scope refusal"), ErrorKind.PERMANENT_POLICY)
        self.assertEqual(classify_error(message="missing build toolchain"), ErrorKind.PERMANENT_ENV)

        for _ in range(3):
            ev = wd.record_error("t1", "b1", status_code=429, message="rate limited")
            self.assertEqual(ev.action, WatchdogAction.BACKOFF)
        ev4 = wd.record_error("t1", "b1", status_code=429, message="rate limited")
        self.assertEqual(ev4.action, WatchdogAction.KILL_BRANCH)

        ev_perm = wd.record_error("t1", "b2", status_code=403, message="scope refusal")
        self.assertEqual(ev_perm.action, WatchdogAction.KILL_BRANCH)

        ev_time = wd.record_action("t1", "b3", "rg", {"p": "x"}, "y", elapsed_seconds=430.0, allocated_seconds=420.0)
        self.assertEqual(ev_time.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("budget exhausted", ev_time.reason.lower())

    def test_checklist_json_ledger_render_legacy_import_and_pivot(self):
        with tempfile.TemporaryDirectory(prefix="bh-chk-") as tmp:
            case_dir = Path(tmp)
            legacy = case_dir / "ledger.md"
            legacy.write_text(
                "| hypothesis | approach | outcome | evidence |\n"
                "|---|---|---|---|\n"
                "| A1: IDOR in /api/v1/orders | static trace | **untested** — needs auth diff | routes.py |\n"
                "| A2: XSS in bio | DOM check | **falsified** — escaped | profile.tsx |\n\n"
                "## Best untested leads\n"
                "1. **A1** — verify ownership check in get_order\n",
                encoding="utf-8",
            )
            chk = HypothesisChecklist.from_case_dir(case_dir)
            self.assertEqual([h.id for h in chk.untested_hypotheses()], ["A1"])
            chk.add_hypothesis(Hypothesis(id="B1", statement="SSRF in webhook", approach="fetch", sink="requests.get", status="untested"))
            chk.save(case_dir)

            # checklist.json is source of truth & ledger.md is deterministically rendered
            self.assertTrue((case_dir / "checklist.json").is_file())
            rendered = (case_dir / "ledger.md").read_text(encoding="utf-8")
            self.assertIn("A1", rendered)
            self.assertIn("B1", rendered)
            self.assertIn("falsified", rendered.lower())

            # Context-pruned pivot closes A1 concisely and opens B1 fresh
            branch1 = StrategyBranch(branch_id="br-1", case_id="c1", hypothesis_id="A1", title="IDOR")
            branch2 = chk.pivot_branch(
                current_branch=branch1,
                outcome="falsified",
                summary_lines=["Checked get_order: enforces req.user == order.owner_id", "No IDOR path"],
                next_hypothesis_id="B1",
            )
            self.assertIsNotNone(branch2)
            self.assertEqual(branch2.hypothesis_id, "B1")
            self.assertEqual(chk.get_hypothesis("A1").status, "falsified")
            self.assertIn("enforces req.user", branch1.pruned_context)

    def test_checklist_preserves_notes_and_half_findings_with_chain_refs(self):
        with tempfile.TemporaryDirectory(prefix="bh-chk-notes-") as tmp:
            case_dir = Path(tmp)
            legacy = case_dir / "ledger.md"
            legacy.write_text(
                "| hypothesis | approach | outcome | evidence |\n"
                "|---|---|---|---|\n"
                "| N1: version header leaked | curl -I | **informational** — keep for later | headers.txt |\n"
                "| H1: open redirect on /login | redirect param | **partial** — needs OAuth chain | oauth.md |\n"
                "| H2: OAuth accepts loose redirect_uri | auth flow | **half_finding** — pair with H1 | oauth.md |\n",
                encoding="utf-8",
            )
            chk = HypothesisChecklist.from_case_dir(case_dir)
            self.assertEqual([h.id for h in chk.notes()], ["N1"])
            self.assertEqual([h.id for h in chk.half_findings()], ["H1", "H2"])
            self.assertEqual(chk.untested_hypotheses(), [])

            chk.settle_hypothesis("H1", status="half_finding", chain_refs=["H2"], summary="chain into token theft")
            chk.save(case_dir)

            reloaded = HypothesisChecklist.from_case_dir(case_dir)
            self.assertEqual(reloaded.get_hypothesis("H1").chain_refs, ["H2"])
            self.assertEqual(reloaded.get_hypothesis("N1").status, "note")
            rendered = (case_dir / "ledger.md").read_text(encoding="utf-8")
            self.assertIn("## Preserved notes & half-findings", rendered)
            self.assertIn("chains with: H2", rendered)
            self.assertIn("**N1** [note]", rendered)


if __name__ == "__main__":
    unittest.main()
