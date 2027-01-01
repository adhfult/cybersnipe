"""Offline tests for the deterministic StopEngine and goal-driven hunt loop."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.autonomy import (  # noqa: E402
    Assessment,
    GoalSpec,
    IterationResult,
    OPERATOR_HANDOFF_MARKER,
    StopDecision,
    StopEngine,
    run_goal_hunt,
    verify_finding_paths,
)


def _write_finding(workspace: Path, rel_dir: str = "cases/c1/findings/F1") -> Path:
    fdir = workspace / rel_dir
    fdir.mkdir(parents=True, exist_ok=True)
    target = fdir / "finding.json"
    target.write_text(json.dumps({"id": "F1", "title": "test finding"}), encoding="utf-8")
    return target


class StopEngineTests(unittest.TestCase):
    def test_continue_default_and_done_requires_durable_evidence(self):
        engine = StopEngine()
        cont = engine.evaluate(
            iteration=1,
            assessment=Assessment(status="continue", summary="still looking"),
            actions_taken=2,
            durable_findings=0,
        )
        self.assertEqual(cont.action, "continue")
        self.assertFalse(cont.is_terminal)

        # Claimed done with no durable findings is rejected.
        rejected = engine.evaluate(
            iteration=1,
            assessment=Assessment(status="done", new_evidence=True),
            actions_taken=2,
            durable_findings=0,
        )
        self.assertEqual(rejected.action, "continue")
        self.assertTrue(rejected.metadata["rejected_done"])
        self.assertIn("unevidenced done rejected", rejected.reason)

        # Durable findings but no new evidence is also rejected.
        rejected2 = engine.evaluate(
            iteration=1,
            assessment=Assessment(status="done", new_evidence=False),
            actions_taken=2,
            durable_findings=1,
        )
        self.assertEqual(rejected2.action, "continue")
        self.assertTrue(rejected2.metadata["rejected_done"])

        accepted = engine.evaluate(
            iteration=2,
            assessment=Assessment(status="done", new_evidence=True),
            actions_taken=2,
            durable_findings=1,
        )
        self.assertEqual(accepted.action, "done")
        self.assertTrue(accepted.settlement_required)
        self.assertFalse(accepted.force_settlement)

    def test_done_accepted_requires_both_durable_and_new_evidence(self):
        engine = StopEngine(require_evidence_for_done=True)
        # new_evidence override drives the rule, but durable_findings must be > 0.
        d = engine.evaluate(
            iteration=3,
            assessment=Assessment(status="done", new_evidence=True),
            actions_taken=1,
            durable_findings=2,
            new_evidence=True,
        )
        self.assertEqual(d.action, "done")

    def test_hard_floor_zero_actions_returns_act_even_for_done(self):
        engine = StopEngine()
        decision = engine.evaluate(
            iteration=1,
            assessment=Assessment(status="done", new_evidence=True),
            actions_taken=0,
            durable_findings=1,
        )
        self.assertEqual(decision.action, "act")
        self.assertIn("hard floor", decision.reason.lower())
        self.assertTrue(decision.metadata["hard_floor"])

    def test_no_action_cap_blocks(self):
        engine = StopEngine(max_no_action=2)
        d1 = engine.evaluate(
            iteration=1,
            assessment=Assessment(status="continue"),
            actions_taken=0,
            history=[],
        )
        self.assertEqual(d1.action, "act")
        d2 = engine.evaluate(
            iteration=2,
            assessment=Assessment(status="continue"),
            actions_taken=0,
            history=[d1],
        )
        self.assertEqual(d2.action, "blocked")
        self.assertTrue(d2.operator_handoff)
        self.assertIn("no-action cap", d2.reason)

    def test_stagnation_pivots(self):
        engine = StopEngine(max_stagnation=2)
        d1 = engine.evaluate(
            iteration=1,
            assessment=Assessment(status="continue", summary="a", next_focus="f1"),
            actions_taken=2,
            durable_findings=1,
            history=[],
            new_evidence=False,
        )
        self.assertEqual(d1.action, "continue")
        d2 = engine.evaluate(
            iteration=2,
            assessment=Assessment(status="continue", summary="b", next_focus="f2"),
            actions_taken=2,
            durable_findings=1,
            history=[d1],
            new_evidence=False,
        )
        self.assertEqual(d2.action, "pivot")
        self.assertIn("stagnation", d2.reason.lower())
        self.assertEqual(d2.metadata["pivot_reason"], "stagnation")

    def test_repeated_focus_pivots(self):
        engine = StopEngine(max_same_focus=2, max_stagnation=10)
        d1 = engine.evaluate(
            iteration=1,
            assessment=Assessment(status="continue", next_focus="login"),
            actions_taken=2,
            durable_findings=1,
            history=[],
            new_evidence=True,
        )
        self.assertEqual(d1.action, "continue")
        d2 = engine.evaluate(
            iteration=2,
            assessment=Assessment(status="continue", next_focus="login"),
            actions_taken=2,
            durable_findings=1,
            history=[d1],
            new_evidence=True,
        )
        self.assertEqual(d2.action, "pivot")
        self.assertIn("repeated focus", d2.reason.lower())

    def test_explicit_blocked_has_operator_handoff_marker(self):
        engine = StopEngine()
        d = engine.evaluate(
            iteration=1,
            assessment=Assessment(status="blocked", summary="scope revoked"),
            actions_taken=1,
            durable_findings=0,
        )
        self.assertEqual(d.action, "blocked")
        self.assertTrue(d.operator_handoff)
        self.assertEqual(d.metadata["operator_handoff_marker"], OPERATOR_HANDOFF_MARKER)
        self.assertIn("scope revoked", d.reason)

    def test_repeated_blocked_signal_blocks(self):
        engine = StopEngine(max_blocked=2)
        d1 = engine.evaluate(
            iteration=1,
            assessment=Assessment(status="continue"),
            actions_taken=1,
            blocked=True,
            history=[],
        )
        self.assertEqual(d1.action, "continue")
        d2 = engine.evaluate(
            iteration=2,
            assessment=Assessment(status="continue"),
            actions_taken=1,
            blocked=True,
            history=[d1],
        )
        self.assertEqual(d2.action, "blocked")
        self.assertTrue(d2.operator_handoff)
        self.assertIn("repeated blocked", d2.reason.lower())

    def test_unparseable_cap_blocks(self):
        engine = StopEngine(max_unparseable=2)
        d1 = engine.evaluate(
            iteration=1,
            assessment=None,
            actions_taken=2,
            history=[],
        )
        self.assertEqual(d1.action, "continue")
        d2 = engine.evaluate(
            iteration=2,
            assessment=None,
            actions_taken=2,
            history=[d1],
        )
        self.assertEqual(d2.action, "blocked")
        self.assertIn("unparseable", d2.reason.lower())

    def test_max_iterations_forced_settlement_then_done(self):
        engine = StopEngine(max_iterations=2)
        d = engine.evaluate(
            iteration=2,
            assessment=Assessment(status="continue"),
            actions_taken=1,
            durable_findings=0,
            history=[],
            settlement_written=False,
        )
        self.assertEqual(d.action, "act")
        self.assertTrue(d.force_settlement)
        self.assertTrue(d.settlement_required)
        self.assertIn("max_iterations", d.reason)

        d2 = engine.evaluate(
            iteration=2,
            assessment=Assessment(status="continue"),
            actions_taken=1,
            durable_findings=0,
            history=[d],
            settlement_written=True,
        )
        self.assertEqual(d2.action, "done")
        self.assertTrue(d2.force_settlement)
        self.assertIn("settlement", d2.reason.lower())

    def test_budget_exhausted_forces_settlement_before_done(self):
        engine = StopEngine(max_iterations=10)
        # Even a claimed evidenced done is superseded by budget forced settlement.
        d = engine.evaluate(
            iteration=3,
            assessment=Assessment(status="done", new_evidence=True),
            actions_taken=2,
            durable_findings=1,
            budget_exhausted=True,
            settlement_written=False,
        )
        self.assertEqual(d.action, "act")
        self.assertTrue(d.force_settlement)
        self.assertEqual(d.metadata["stop_cause"], "budget_exhausted")
        d2 = engine.evaluate(
            iteration=3,
            assessment=Assessment(status="done", new_evidence=True),
            actions_taken=2,
            durable_findings=1,
            budget_exhausted=True,
            settlement_written=True,
        )
        self.assertEqual(d2.action, "done")
        self.assertTrue(d2.force_settlement)

    def test_evaluate_is_deterministic_and_pure(self):
        engine = StopEngine(max_stagnation=3, max_same_focus=3)
        kwargs = dict(
            iteration=2,
            assessment=Assessment(status="continue", summary="x", next_focus="f"),
            actions_taken=1,
            durable_findings=1,
            history=[],
            new_evidence=False,
        )
        first = engine.evaluate(**kwargs)
        second = engine.evaluate(**kwargs)
        self.assertEqual(first.action, second.action)
        self.assertEqual(first.reason, second.reason)
        self.assertEqual(first.metadata, second.metadata)

    def test_dataclass_validation(self):
        with self.assertRaises(ValueError):
            Assessment(status="bogus")
        with self.assertRaises(ValueError):
            StopDecision(action="bogus", reason="x", iteration=1)


class GoalLoopTests(unittest.TestCase):
    def _run(self, coro):
        return asyncio.run(coro)

    def test_continue_to_done_with_real_finding_and_durable_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "workspace"
            ws.mkdir()
            _write_finding(ws, "cases/c1/findings/F1")
            seen = []

            async def runner(ctx):
                seen.append(ctx)
                if ctx.iteration == 1:
                    return IterationResult(
                        summary="recon",
                        actions_taken=2,
                        new_evidence=False,
                        findings=[],
                        cost_usd=0.1,
                        tokens=10,
                        focus="surface",
                    )
                return IterationResult(
                    summary="confirmed issue",
                    actions_taken=3,
                    new_evidence=True,
                    findings=["cases/c1/findings/F1"],
                    cost_usd=0.2,
                    tokens=20,
                    focus="exploit",
                )

            async def assess(ctx, result):
                if ctx.iteration == 1:
                    return Assessment(status="continue", summary="recon", next_focus="surface")
                return Assessment(
                    status="done",
                    summary="confirmed",
                    new_evidence=True,
                    findings=tuple(result.findings),
                    confidence=0.9,
                )

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(goal="find an auth bypass", max_iterations=5),
                    runner,
                    assessment_provider=assess,
                )
            )

            self.assertEqual(outcome.status, "done")
            self.assertEqual(outcome.action, "done")
            self.assertEqual(outcome.iterations, 2)
            self.assertEqual(outcome.findings, ("cases/c1/findings/F1/finding.json",))
            self.assertAlmostEqual(outcome.total_cost_usd, 0.3)
            self.assertEqual(outcome.total_tokens, 30)
            self.assertEqual([d.action for d in outcome.decisions], ["continue", "done"])
            self.assertFalse(seen[0].settlement)
            self.assertFalse(seen[1].settlement)

            self.assertIsNotNone(outcome.state_path)
            self.assertIsNotNone(outcome.settlement_path)
            state_path = Path(outcome.state_path)
            settlement_path = Path(outcome.settlement_path)
            self.assertTrue(state_path.is_file())
            self.assertTrue(settlement_path.is_file())
            self.assertTrue(settlement_path.with_suffix(".md").is_file())
            self.assertEqual(state_path.parent, ws / "state" / "autonomy" / "goals")
            self.assertEqual(settlement_path.parent, ws / "state" / "autonomy" / "settlements")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(state_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(settlement_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(settlement_path.parent.stat().st_mode), 0o700)

            state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(state["status"], "done")
            self.assertEqual(state["goal"], "find an auth bypass")
            self.assertEqual(len(state["decisions"]), 2)
            self.assertEqual(len(state["results"]), 2)
            self.assertEqual(state["findings"], ["cases/c1/findings/F1/finding.json"])

            settlement = json.loads(settlement_path.read_text(encoding="utf-8"))
            self.assertEqual(settlement["goal"], "find an auth bypass")
            self.assertEqual(settlement["status"], "done")
            self.assertEqual(settlement["iterations"], 2)
            self.assertEqual(settlement["findings"], ["cases/c1/findings/F1/finding.json"])
            self.assertAlmostEqual(settlement["cost_usd"], 0.3)
            self.assertEqual(settlement["tokens"], 30)
            self.assertIn("confirmed issue", settlement["summary"])
            md = settlement_path.with_suffix(".md").read_text(encoding="utf-8")
            self.assertIn("find an auth bypass", md)
            self.assertIn("## Findings", md)
            self.assertIn("cases/c1/findings/F1/finding.json", md)

    def test_unevidenced_done_rejected_then_evidenced_done(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            finding = ws / "cases" / "c2" / "findings" / "F2" / "finding.json"
            finding.parent.mkdir(parents=True)
            finding.write_text("{}", encoding="utf-8")

            async def runner(ctx):
                if ctx.iteration == 1:
                    # Claims a path that does not exist.
                    return IterationResult(
                        summary="claimed win",
                        actions_taken=2,
                        new_evidence=True,
                        findings=["cases/c2/findings/MISSING"],
                    )
                return IterationResult(
                    summary="real win",
                    actions_taken=2,
                    new_evidence=True,
                    findings=["cases/c2/findings/F2/finding.json"],
                )

            async def assess(ctx, result):
                return Assessment(status="done", summary=result.summary, new_evidence=True)

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(goal="reject fake evidence", max_iterations=4),
                    runner,
                    assessment_provider=assess,
                )
            )
            self.assertEqual(outcome.status, "done")
            self.assertEqual(outcome.iterations, 2)
            self.assertEqual(outcome.decisions[0].action, "continue")
            self.assertTrue(outcome.decisions[0].metadata["rejected_done"])
            self.assertEqual(outcome.decisions[1].action, "done")
            self.assertEqual(outcome.findings, ("cases/c2/findings/F2/finding.json",))
            state = json.loads(Path(outcome.state_path).read_text(encoding="utf-8"))
            self.assertIn("cases/c2/findings/MISSING", state["rejected_findings"])

    def test_no_action_result_triggers_act_hard_floor(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _write_finding(ws, "cases/c3/findings/F3")

            async def runner(ctx):
                if ctx.iteration == 1:
                    return IterationResult(
                        summary="idle",
                        actions_taken=0,
                        new_evidence=True,
                        findings=["cases/c3/findings/F3/finding.json"],
                    )
                return IterationResult(
                    summary="worked",
                    actions_taken=2,
                    new_evidence=True,
                    findings=["cases/c3/findings/F3/finding.json"],
                )

            async def assess(ctx, result):
                if ctx.iteration == 1:
                    return Assessment(status="done", new_evidence=True, summary="done")
                return Assessment(status="done", new_evidence=True, summary="done")

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(goal="no action floor", max_iterations=4),
                    runner,
                    assessment_provider=assess,
                )
            )
            self.assertEqual(outcome.status, "done")
            self.assertEqual(outcome.iterations, 2)
            self.assertEqual(outcome.decisions[0].action, "act")
            self.assertIn("hard floor", outcome.decisions[0].reason.lower())

    def test_pivot_on_stagnation_then_done(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _write_finding(ws, "cases/c4/findings/F4")

            async def runner(ctx):
                if ctx.iteration < 3:
                    return IterationResult(
                        summary="scan",
                        actions_taken=1,
                        new_evidence=False,
                        focus=f"focus-{ctx.iteration}",
                    )
                return IterationResult(
                    summary="found",
                    actions_taken=2,
                    new_evidence=True,
                    findings=["cases/c4/findings/F4"],
                    focus="confirm",
                )

            async def assess(ctx, result):
                if ctx.iteration < 3:
                    return Assessment(
                        status="continue",
                        summary=result.summary,
                        next_focus=result.focus,
                        new_evidence=False,
                    )
                return Assessment(status="done", summary="found", new_evidence=True)

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(goal="pivot after stagnation", max_iterations=5, max_stagnation=2),
                    runner,
                    assessment_provider=assess,
                )
            )
            self.assertEqual(outcome.status, "done")
            self.assertIn("pivot", [d.action for d in outcome.decisions])
            pivot = next(d for d in outcome.decisions if d.action == "pivot")
            self.assertEqual(pivot.metadata["pivot_reason"], "stagnation")

    def test_explicit_blocked_stops_with_operator_handoff(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)

            async def runner(ctx):
                return IterationResult(summary="cannot proceed", actions_taken=1)

            async def assess(ctx, result):
                return Assessment(status="blocked", summary="scope revoked by owner")

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(goal="blocked goal", max_iterations=4),
                    runner,
                    assessment_provider=assess,
                )
            )
            self.assertEqual(outcome.status, "blocked")
            self.assertEqual(outcome.iterations, 1)
            decision = outcome.decisions[-1]
            self.assertEqual(decision.action, "blocked")
            self.assertTrue(decision.operator_handoff)
            self.assertEqual(decision.metadata["operator_handoff_marker"], OPERATOR_HANDOFF_MARKER)
            self.assertIn("explicit blocked", decision.reason)
            self.assertTrue(Path(outcome.settlement_path).is_file())
            settlement = json.loads(Path(outcome.settlement_path).read_text(encoding="utf-8"))
            self.assertEqual(settlement["status"], "blocked")

    def test_repeated_blocked_result_stops(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)

            async def runner(ctx):
                return IterationResult(summary="blocked?", actions_taken=1, blocked=True)

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(goal="repeated blocked", max_iterations=5, max_blocked=2),
                    runner,
                )
            )
            self.assertEqual(outcome.status, "blocked")
            self.assertEqual(outcome.iterations, 2)
            self.assertIn("repeated blocked", outcome.decisions[-1].reason.lower())

    def test_max_iterations_performs_one_forced_settlement_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            contexts = []

            async def runner(ctx):
                contexts.append(ctx)
                if ctx.settlement:
                    return IterationResult(summary="settled after budget", actions_taken=0)
                return IterationResult(
                    summary=f"iter {ctx.iteration}",
                    actions_taken=1,
                    new_evidence=False,
                    focus=f"f{ctx.iteration}",
                )

            async def assess(ctx, result):
                return Assessment(
                    status="continue",
                    summary=result.summary,
                    next_focus=result.focus,
                    new_evidence=False,
                )

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(goal="max iterations goal", max_iterations=2, max_stagnation=99),
                    runner,
                    assessment_provider=assess,
                )
            )
            self.assertEqual(outcome.status, "done")
            self.assertEqual(outcome.iterations, 2)
            self.assertEqual([c.settlement for c in contexts], [False, False, True])
            forced = [d for d in outcome.decisions if d.force_settlement]
            self.assertGreaterEqual(len(forced), 2)
            self.assertEqual(forced[0].action, "act")
            self.assertEqual(forced[0].metadata["stop_cause"], "max_iterations")
            self.assertEqual(forced[-1].action, "done")
            self.assertTrue(Path(outcome.settlement_path).is_file())
            settlement = json.loads(Path(outcome.settlement_path).read_text(encoding="utf-8"))
            self.assertEqual(settlement["status"], "done")
            self.assertEqual(settlement["iterations"], 2)
            self.assertIn("settled after budget", settlement["summary"])

    def test_cost_cap_forces_settlement(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            contexts = []

            async def runner(ctx):
                contexts.append(ctx)
                if ctx.settlement:
                    return IterationResult(summary="cost settlement", actions_taken=0)
                return IterationResult(
                    summary="spendy",
                    actions_taken=1,
                    cost_usd=0.6,
                    tokens=100,
                    focus=f"f{ctx.iteration}",
                )

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(
                        goal="cost capped",
                        max_iterations=10,
                        max_cost_usd=1.0,
                        max_stagnation=99,
                    ),
                    runner,
                )
            )
            self.assertEqual(outcome.status, "done")
            self.assertEqual(outcome.iterations, 2)
            self.assertAlmostEqual(outcome.total_cost_usd, 1.2)
            self.assertEqual(outcome.total_tokens, 200)
            self.assertEqual([c.settlement for c in contexts], [False, False, True])
            forced = [d for d in outcome.decisions if d.force_settlement]
            self.assertTrue(any(d.metadata["stop_cause"] == "budget_exhausted" for d in forced))
            self.assertTrue(Path(outcome.settlement_path).is_file())

    def test_wall_clock_cap_forces_settlement(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            state = {"time": 0.0}

            async def runner(ctx):
                state["time"] += 100.0
                return IterationResult(summary="slow", actions_taken=1, focus="f")

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(goal="wall capped", max_iterations=10, max_seconds=50),
                    runner,
                    clock=lambda: state["time"],
                )
            )
            self.assertEqual(outcome.status, "done")
            self.assertEqual(outcome.iterations, 1)
            forced = [d for d in outcome.decisions if d.force_settlement]
            self.assertTrue(any(d.metadata["stop_cause"] == "budget_exhausted" for d in forced))

    def test_malicious_finding_paths_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws = base / "workspace"
            ws.mkdir()
            outside = base / "outside"
            outside.mkdir()
            outside_finding = outside / "finding.json"
            outside_finding.write_text("{}", encoding="utf-8")

            # Not a finding.json file.
            (ws / "notes.txt").write_text("x", encoding="utf-8")
            # A symlink inside workspace pointing outside.
            link = ws / "linked"
            try:
                os.symlink(outside, link, target_is_directory=True)
                symlink_available = True
            except (OSError, NotImplementedError):
                symlink_available = False

            candidates = [
                "../outside/finding.json",
                str(outside_finding),
                "notes.txt",
                "/etc/passwd",
            ]
            if symlink_available:
                candidates.append("linked/finding.json")
                candidates.append("linked")

            verified, rejected = verify_finding_paths(ws, candidates)
            self.assertEqual(verified, [])
            self.assertEqual(len(rejected), len(candidates))

            async def runner(ctx):
                return IterationResult(
                    summary="done with fake paths",
                    actions_taken=2,
                    new_evidence=True,
                    findings=candidates,
                )

            async def assess(ctx, result):
                return Assessment(status="done", new_evidence=True, summary="trying to finish")

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(
                        goal="malicious path goal",
                        max_iterations=2,
                        max_stagnation=99,
                    ),
                    runner,
                    assessment_provider=assess,
                )
            )
            self.assertEqual(outcome.findings, ())
            self.assertEqual(outcome.decisions[0].action, "continue")
            self.assertTrue(outcome.decisions[0].metadata["rejected_done"])
            state = json.loads(Path(outcome.state_path).read_text(encoding="utf-8"))
            for bad in candidates:
                self.assertIn(bad, state["rejected_findings"])
            settlement = json.loads(Path(outcome.settlement_path).read_text(encoding="utf-8"))
            self.assertEqual(settlement["findings"], [])

    def test_settlement_writer_and_steering_callbacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            captured = {}
            seen_steering = []

            async def runner(ctx):
                seen_steering.append(ctx.steering_messages)
                return IterationResult(summary="blocked", actions_taken=1)

            async def assess(ctx, result):
                return Assessment(status="blocked", summary="owner stop")

            def writer(workspace, spec, payload):
                captured["workspace"] = workspace
                captured["spec"] = spec
                captured["payload"] = payload
                out = workspace / "custom-settlement.json"
                out.write_text(json.dumps(payload), encoding="utf-8")
                return out

            def steering_cb(ctx):
                return [f"operator note for iteration {ctx.iteration}"]

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    GoalSpec(goal="custom settlement goal", max_iterations=3),
                    runner,
                    assessment_provider=assess,
                    settlement_writer=writer,
                    steering=steering_cb,
                )
            )
            self.assertEqual(outcome.status, "blocked")
            self.assertEqual(Path(outcome.settlement_path), ws / "custom-settlement.json")
            self.assertEqual(seen_steering[0], ("operator note for iteration 1",))
            self.assertEqual(captured["payload"]["goal"], "custom settlement goal")
            self.assertEqual(captured["payload"]["status"], "blocked")
            self.assertEqual(captured["payload"]["iterations"], 1)
            self.assertIn("findings", captured["payload"])
            self.assertIn("cost_usd", captured["payload"])
            self.assertIn("tokens", captured["payload"])
            self.assertIn("summary", captured["payload"])

    def test_goal_string_and_derived_assessment_finish_on_real_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _write_finding(ws, "cases/c6/findings/F6")

            async def runner(ctx):
                return IterationResult(
                    summary="found it",
                    actions_taken=2,
                    new_evidence=True,
                    findings=["cases/c6/findings/F6"],
                    metadata={"status": "done"},
                )

            outcome = self._run(
                run_goal_hunt(
                    ws,
                    "derived assessment goal",
                    runner,
                    steering=["stay in scope"],
                )
            )
            self.assertEqual(outcome.status, "done")
            self.assertEqual(outcome.iterations, 1)
            self.assertEqual(outcome.findings, ("cases/c6/findings/F6/finding.json",))
            self.assertTrue(Path(outcome.state_path).is_file())
            self.assertTrue(Path(outcome.settlement_path).is_file())


if __name__ == "__main__":
    unittest.main()
