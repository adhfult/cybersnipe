"""Offline unittest coverage for hunt scheduling and campaign goal runtime."""

from __future__ import annotations

import asyncio
import dataclasses
import importlib
import json
import os
import stat
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for _path in (str(ROOT), str(ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from bounty_hunter.autonomy.scheduling import (  # noqa: E402
    MIN_INTERVAL_SECONDS,
    HuntSchedule,
    HuntScheduler,
    ScheduleError,
)

try:  # The goal loop is provided by another autonomy module in the full tree.
    from bounty_hunter.autonomy import goal_loop as _goal_loop
except Exception:  # pragma: no cover - exercised only in partial checkouts
    _goal_loop = None

import bounty_hunter.autonomy  # noqa: E402,F401


def _install_goal_loop_stub_if_missing():
    """Return (module, is_stub). Install a tiny compatible stub when absent."""
    global _goal_loop
    if _goal_loop is not None:
        return _goal_loop, False
    module = types.ModuleType("bounty_hunter.autonomy.goal_loop")

    @dataclasses.dataclass
    class GoalSpec:
        goal: str
        max_iterations: int = 12
        max_seconds: float = 3600.0
        max_stagnation: int = 3
        max_no_action: int = 2
        max_unparseable: int = 2
        forced_settlement: bool = True

    @dataclasses.dataclass
    class IterationResult:
        iteration: int
        actions: list[Any] = dataclasses.field(default_factory=list)
        findings: list[Any] = dataclasses.field(default_factory=list)
        new_evidence: bool = False
        cost_usd: float = 0.0
        tokens: int = 0
        assessment: str = ""
        blocked: bool = False
        reason: str = ""

    @dataclasses.dataclass
    class GoalOutcome:
        status: str
        iterations: int
        results: list[Any] = dataclasses.field(default_factory=list)
        reason: str = ""
        settled: Any = None

    def run_goal_hunt(
        workspace,
        goal_spec,
        iteration_runner,
        assessment_provider=None,
        settlement_writer=None,
        **kwargs,
    ):
        results = []
        max_iterations = int(getattr(goal_spec, "max_iterations", 1) or 1)
        for iteration in range(1, max_iterations + 1):
            ctx = types.SimpleNamespace(iteration=iteration, goal=goal_spec)
            result = asyncio.run(iteration_runner(ctx))
            results.append(result)
            if getattr(result, "blocked", False):
                return GoalOutcome(
                    status="blocked",
                    iterations=iteration,
                    results=results,
                    reason=str(getattr(result, "reason", "") or ""),
                )
            assessment = getattr(result, "assessment", "")
            if isinstance(assessment, dict):
                decision = assessment.get("decision")
            else:
                decision = assessment
            if str(decision).lower() in ("done", "complete", "completed", "success"):
                return GoalOutcome(status="done", iterations=iteration, results=results)
        return GoalOutcome(status="max_iterations", iterations=len(results), results=results)

    module.GoalSpec = GoalSpec
    module.IterationResult = IterationResult
    module.GoalOutcome = GoalOutcome
    module.run_goal_hunt = run_goal_hunt
    sys.modules["bounty_hunter.autonomy.goal_loop"] = module
    # Make the lazy attribute import work when the package was already imported.
    setattr(bounty_hunter.autonomy, "goal_loop", module)
    _goal_loop = module
    return module, True


def _outcome_status(outcome: Any) -> str:
    if isinstance(outcome, dict):
        data = outcome
    elif hasattr(outcome, "to_dict"):
        data = outcome.to_dict()
    else:
        data = {}
        for key in ("status", "outcome", "state", "stop_reason", "reason", "stopped"):
            if hasattr(outcome, key):
                data[key] = getattr(outcome, key)
    for key in ("status", "outcome", "state", "stopped"):
        value = data.get(key)
        if isinstance(value, str) and value:
            return value.lower()
        if value is True:
            return "stopped"
        if value is False:
            return "done"
    return ""


def _outcome_results(outcome: Any) -> list[Any]:
    if isinstance(outcome, dict):
        for key in ("results", "iterations_log", "history", "iterations"):
            value = outcome.get(key)
            if isinstance(value, list):
                return value
        return []
    for key in ("results", "iterations_log", "history"):
        value = getattr(outcome, key, None)
        if isinstance(value, list):
            return value
    state_path = getattr(outcome, "state_path", None)
    if state_path:
        try:
            payload = json.loads(Path(state_path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("results"), list):
            return list(payload["results"])
    return []


def _item_get(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _outcome_findings(outcome: Any) -> list[Any]:
    if isinstance(outcome, dict):
        value = outcome.get("findings")
    else:
        value = getattr(outcome, "findings", None)
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def _outcome_iteration_count(outcome: Any) -> int:
    if isinstance(outcome, dict):
        value = outcome.get("iterations")
        if isinstance(value, list):
            return len(value)
        if isinstance(value, int):
            return value
    else:
        value = getattr(outcome, "iterations", None)
        if isinstance(value, list):
            return len(value)
        if isinstance(value, int):
            return value
        value = getattr(outcome, "iteration_count", None)
        if isinstance(value, int):
            return value
    return len(_outcome_results(outcome))


class SchedulerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir(mode=0o700)

    def test_defaults_are_paused_and_disabled_and_never_due(self) -> None:
        scheduler = HuntScheduler(self.ws)
        schedule = scheduler.add_schedule("Nightly scope sweep", 3600)
        self.assertIsInstance(schedule, HuntSchedule)
        self.assertTrue(schedule.paused)
        self.assertFalse(schedule.enabled)
        self.assertEqual(schedule.interval_seconds, 3600)
        far_future = datetime.now(timezone.utc) + timedelta(days=365)
        self.assertEqual(scheduler.due(now=far_future), [])
        self.assertEqual(scheduler.run_due(now=far_future, runner=lambda _s: None), [])

        # Even after an operator enables it, it remains paused until explicitly unpaused.
        scheduler.set_enabled(schedule.id, True)
        self.assertEqual(scheduler.due(now=far_future), [])
        scheduler.set_paused(schedule.id, False)
        due = scheduler.due(now=far_future + timedelta(seconds=3600))
        self.assertEqual([item.id for item in due], [schedule.id])

    def test_interval_validation(self) -> None:
        scheduler = HuntScheduler(self.ws)
        with self.assertRaises(ScheduleError):
            scheduler.add_schedule("x", MIN_INTERVAL_SECONDS - 1)
        with self.assertRaises(ScheduleError):
            scheduler.add_schedule("x", 0)
        with self.assertRaises(ScheduleError):
            scheduler.add_schedule("x", float("nan"))
        with self.assertRaises(ScheduleError):
            scheduler.add_schedule("x", True)
        with self.assertRaises(ScheduleError):
            scheduler.add_schedule("", 60)
        with self.assertRaises(ScheduleError):
            scheduler.add_schedule("x", 60, metadata={"x": object()})
        schedule = scheduler.add_schedule("valid", 60)
        self.assertEqual(schedule.interval_seconds, 60)

    def test_explicit_enable_unpause_mark_run_and_persistence(self) -> None:
        now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        scheduler = HuntScheduler(self.ws)
        schedule = scheduler.add_schedule(
            "Find IDOR",
            120,
            enabled=True,
            paused=False,
            metadata={"program": "acme", "priority": 1},
            now=now,
        )
        self.assertFalse(schedule.paused)
        self.assertTrue(schedule.enabled)
        self.assertEqual(schedule.metadata["program"], "acme")
        due = scheduler.due(now=now)
        self.assertEqual([item.id for item in due], [schedule.id])
        self.assertEqual(scheduler.due(now=now - timedelta(seconds=1)), [])

        advanced = scheduler.mark_run(schedule.id, now=now)
        expected_next = now + timedelta(seconds=120)
        self.assertEqual(
            datetime.fromisoformat(advanced.next_run_at),
            expected_next,
        )
        self.assertEqual(scheduler.due(now=now + timedelta(seconds=119)), [])
        self.assertEqual(
            [item.id for item in scheduler.due(now=expected_next)], [schedule.id]
        )

        # A fresh scheduler reads exactly the same persisted state.
        reloaded = HuntScheduler(self.ws)
        items = reloaded.list_schedules()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].id, schedule.id)
        self.assertEqual(items[0].goal, "Find IDOR")
        self.assertEqual(
            datetime.fromisoformat(items[0].next_run_at), expected_next
        )
        self.assertEqual(items[0].metadata, {"program": "acme", "priority": 1})

        paused = reloaded.set_paused(schedule.id, True, now=expected_next)
        self.assertTrue(paused.paused)
        self.assertEqual(reloaded.due(now=expected_next + timedelta(days=1)), [])
        self.assertTrue(reloaded.remove(schedule.id))
        self.assertFalse(reloaded.remove(schedule.id))
        self.assertEqual(HuntScheduler(self.ws).list_schedules(), [])

    def test_run_due_executes_and_advances_only_due_schedules(self) -> None:
        now = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        scheduler = HuntScheduler(self.ws)
        due_schedule = scheduler.add_schedule(
            "due", 60, enabled=True, paused=False, now=now
        )
        scheduler.add_schedule(
            "paused",
            60,
            enabled=True,
            paused=True,
            next_run_at=now,
            now=now,
        )
        scheduler.add_schedule(
            "disabled",
            60,
            enabled=False,
            paused=False,
            next_run_at=now,
            now=now,
        )
        seen: list[str] = []

        def runner(schedule: HuntSchedule) -> str:
            seen.append(schedule.id)
            return "ok"

        executed = scheduler.run_due(now=now, runner=runner)
        self.assertEqual(seen, [due_schedule.id])
        self.assertEqual([item.id for item in executed], [due_schedule.id])
        self.assertEqual(
            datetime.fromisoformat(scheduler.get_schedule(due_schedule.id).next_run_at),
            now + timedelta(seconds=60),
        )
        self.assertEqual(scheduler.run_due(now=now, runner=runner), [])

    def test_private_atomic_file_and_bounds(self) -> None:
        scheduler = HuntScheduler(self.ws)
        schedule = scheduler.add_schedule("atomic test", 300)
        path = self.ws / "state" / "autonomy" / "schedules.json"
        self.assertEqual(path, scheduler.path)
        self.assertTrue(path.is_file())
        self.assertEqual(stat.S_IMODE(os.lstat(path).st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(os.lstat(self.ws / "state").st_mode), 0o700
        )
        self.assertEqual(
            stat.S_IMODE(os.lstat(self.ws / "state" / "autonomy").st_mode), 0o700
        )
        leftovers = [
            p.name
            for p in path.parent.iterdir()
            if p.name.startswith(".schedules.json.tmp-")
        ]
        self.assertEqual(leftovers, [])
        payload = json.loads(path.read_text(encoding="utf-8"))
        self.assertIn("schedules", payload)
        self.assertEqual(payload["schedules"][0]["id"], schedule.id)

        # Oversized metadata is rejected without touching the store.
        with self.assertRaises(ScheduleError):
            scheduler.add_schedule("too big", 60, metadata={"blob": "x" * 20000})
        self.assertEqual(len(scheduler.list_schedules()), 1)

    def test_symlink_destination_and_directory_are_rejected(self) -> None:
        outside = Path(self.tmp.name) / "outside.json"
        outside.write_text('{"schedules": []}\n', encoding="utf-8")
        autonomy_dir = self.ws / "state" / "autonomy"
        autonomy_dir.mkdir(parents=True, mode=0o700)
        os.symlink(outside, autonomy_dir / "schedules.json")
        scheduler = HuntScheduler(self.ws)
        with self.assertRaises(ScheduleError):
            scheduler.list_schedules()
        with self.assertRaises(ScheduleError):
            scheduler.add_schedule("goal", 60)
        self.assertEqual(outside.read_text(encoding="utf-8"), '{"schedules": []}\n')

        # A symlinked autonomy directory is likewise refused.
        ws2 = Path(self.tmp.name) / "workspace2"
        (ws2 / "state").mkdir(parents=True, mode=0o700)
        real_dir = Path(self.tmp.name) / "real-autonomy"
        real_dir.mkdir(mode=0o700)
        os.symlink(real_dir, ws2 / "state" / "autonomy")
        scheduler2 = HuntScheduler(ws2)
        with self.assertRaises(ScheduleError):
            scheduler2.add_schedule("goal", 60)
        self.assertEqual(list(real_dir.iterdir()), [])


class HuntRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.goal_loop, cls.is_stub_goal_loop = _install_goal_loop_stub_if_missing()
        cls.hunt_runtime = importlib.import_module(
            "bounty_hunter.autonomy.hunt_runtime"
        )

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir(mode=0o700)

    def _durable_finding(self, case_id: str = "case-L1", finding_id: str = "F-001") -> Path:
        fdir = self.ws / "cases" / case_id / "findings" / finding_id
        fdir.mkdir(parents=True, exist_ok=True)
        (fdir / "finding.json").write_text(
            json.dumps(
                {
                    "id": finding_id,
                    "case_id": case_id,
                    "title": "Confirmed IDOR",
                    "severity": "high",
                }
            ),
            encoding="utf-8",
        )
        return fdir

    def test_converts_campaign_report_to_iteration_result(self) -> None:
        captured: list[Any] = []

        def cycle_runner(ctx):
            captured.append(ctx)
            return {
                "ok": True,
                "status": "completed",
                "cycle": 1,
                "leads_generated": 2,
                "leads_qualified": 1,
                "leads_enqueued": 1,
                "tasks_queued": 1,
                "enqueued": [
                    {
                        "lead_id": "L-001",
                        "case_id": "case-L1",
                        "task_id": "task-1",
                        "program_key": "acme",
                        "lane": "scope_recon",
                        "target_asset": "https://api.acme.test",
                    }
                ],
                "remaining": {"done": 0, "queued": 1},
                "drain_events": [{"kind": "task_started", "task_id": "task-1"}],
                "cost_usd": 0.42,
                "tokens": 1234,
            }

        iteration = self.hunt_runtime.CampaignGoalIteration(
            self.ws, "Find IDOR", cycle_runner=cycle_runner, inbox=False
        )
        ctx = types.SimpleNamespace(iteration=1, goal="Find IDOR")
        result = asyncio.run(iteration(ctx))
        self.assertEqual(captured[0].iteration, 1)
        result_cls = self.goal_loop.IterationResult
        self.assertIsInstance(result, result_cls)
        metadata = getattr(result, "metadata", {}) or {}
        actions = metadata.get("actions") or getattr(result, "actions", [])
        self.assertTrue(actions)
        self.assertGreaterEqual(int(getattr(result, "actions_taken", 0)), 1)
        join = json.dumps(actions, default=str)
        self.assertIn("L-001", join)
        self.assertIn("task_started", join)
        self.assertFalse(result.findings)
        self.assertTrue(result.new_evidence)
        self.assertAlmostEqual(float(getattr(result, "cost_usd", 0.0)), 0.42)
        self.assertEqual(int(getattr(result, "tokens", 0)), 1234)
        assessment = metadata.get("assessment_status") or getattr(
            result, "assessment", ""
        )
        self.assertIn(
            str(assessment).lower(),
            {"continue", "progress", "act"},
        )
        self.assertEqual(metadata.get("finding_records"), [])
        # No action may request a public submission.
        self.assertNotIn("submit", join.lower())

    def test_reaches_done_only_with_durable_finding_json(self) -> None:
        def cycle_runner(ctx):
            return {
                "ok": True,
                "status": "completed",
                "cycle": int(ctx.iteration),
                "leads_generated": 1,
                "leads_enqueued": 1,
                "tasks_queued": 1,
                "enqueued": [
                    {
                        "lead_id": f"L-{ctx.iteration}",
                        "case_id": "case-L1",
                        "task_id": f"task-{ctx.iteration}",
                    }
                ],
            }

        outcome = self.hunt_runtime.run_hunt(
            self.ws,
            "Find one confirmed IDOR",
            max_iterations=3,
            cycle_runner=cycle_runner,
            inbox=False,
        )
        results = _outcome_results(outcome)
        self.assertTrue(results)
        iteration_results = [
            item
            for item in results
            if _item_get(item, "kind", "iteration") == "iteration"
        ]
        self.assertEqual(len(iteration_results), 3)
        self.assertTrue(
            all(
                not _item_get(item, "findings_claimed")
                and not _item_get(item, "findings_verified")
                for item in iteration_results
            )
        )
        self.assertEqual(_outcome_findings(outcome), [])
        self.assertIn("max_iterations", str(getattr(outcome, "reason", "")).lower())
        decisions = list(getattr(outcome, "decisions", []) or [])
        self.assertFalse(
            any(
                bool(getattr(decision, "metadata", {}).get("evidenced_done"))
                for decision in decisions
            )
        )
        settlements_dir = self.ws / "state" / "autonomy" / "settlements"
        self.assertTrue(any(settlements_dir.glob("*.json")))
        self.assertFalse(
            any("done accepted with durable evidence" in decision.reason for decision in decisions)
        )

        self._durable_finding(case_id="case-L1", finding_id="F-001")
        outcome2 = self.hunt_runtime.run_hunt(
            self.ws,
            "Find one confirmed IDOR",
            max_iterations=3,
            cycle_runner=cycle_runner,
            inbox=False,
        )
        self.assertEqual(_outcome_status(outcome2), "done")
        self.assertIn("durable evidence", str(outcome2.reason).lower())
        findings2 = _outcome_findings(outcome2)
        self.assertTrue(
            any("finding.json" in str(item) for item in findings2)
        )
        results2 = _outcome_results(outcome2)
        first_meta = _item_get(results2[0], "metadata", {}) or {}
        records = first_meta.get("finding_records") or []
        self.assertTrue(
            any(
                isinstance(record, dict) and record.get("finding_id") == "F-001"
                for record in records
            )
        )
        self.assertTrue(_item_get(results2[0], "findings_claimed"))

    def test_max_iterations_is_respected(self) -> None:
        calls = []

        def cycle_runner(ctx):
            calls.append(ctx)
            return {
                "ok": True,
                "status": "completed",
                "cycle": int(ctx.iteration),
                "leads_generated": 0,
            }

        outcome = self.hunt_runtime.run_hunt(
            self.ws,
            "Find nothing",
            max_iterations=2,
            cycle_runner=cycle_runner,
            inbox=False,
        )
        self.assertLessEqual(_outcome_iteration_count(outcome), 2)
        self.assertLessEqual(len(calls), 2)

    def test_campaign_blocked_is_handled_and_parked(self) -> None:
        from bounty_hunter.autonomy.operator_inbox import OperatorInbox
        from bounty_hunter.campaign import CampaignBlocked

        inbox = OperatorInbox(self.ws)

        def cycle_runner(ctx):
            raise CampaignBlocked("dispatch is Disabled")

        outcome = self.hunt_runtime.run_hunt(
            self.ws,
            "Find IDOR",
            max_iterations=2,
            cycle_runner=cycle_runner,
            inbox=inbox,
        )
        self.assertEqual(_outcome_status(outcome), "blocked")
        self.assertIn("dispatch", str(outcome.reason).lower())
        results = _outcome_results(outcome)
        self.assertTrue(results)
        self.assertTrue(_item_get(results[-1], "blocked"))
        block_meta = _item_get(results[-1], "metadata", {}) or {}
        block_reason = (
            _item_get(results[-1], "reason")
            or block_meta.get("reason")
            or _item_get(results[-1], "summary")
            or ""
        )
        self.assertIn("dispatch", str(block_reason).lower())
        items = inbox.list_items(status="open")
        self.assertEqual(len(items), 1)
        self.assertIn("blocked", items[0].title.lower())
        # Parking never approves submission or performs the action.
        self.assertFalse((self.ws / "state" / "approvals").exists())
        self.assertFalse(list(self.ws.rglob("submission.json")))

    def test_steering_drained_once_into_context_and_no_submission_action(self) -> None:
        from bounty_hunter.autonomy.operator_inbox import OperatorInbox

        inbox = OperatorInbox(self.ws)
        inbox.add_steering("Check tenant B object ownership")
        seen_contexts: list[Any] = []

        def cycle_runner(ctx):
            seen_contexts.append(ctx)
            return {
                "ok": True,
                "status": "completed",
                "cycle": int(ctx.iteration),
                "leads_generated": 1,
                "enqueued": [
                    {
                        "lead_id": "L-9",
                        "case_id": "case-L9",
                        "task_id": "task-9",
                    }
                ],
            }

        # Stop after the first cycle by creating durable evidence after the cycle.
        def cycle_then_finding(ctx):
            report = cycle_runner(ctx)
            if ctx.iteration == 1:
                self._durable_finding(case_id="case-L9", finding_id="F-001")
            return report

        outcome = self.hunt_runtime.run_hunt(
            self.ws,
            "Find IDOR",
            max_iterations=2,
            cycle_runner=cycle_then_finding,
            inbox=inbox,
        )
        self.assertEqual(_outcome_status(outcome), "done")
        self.assertTrue(seen_contexts)
        first = seen_contexts[0]
        steering = (
            first.get("steering")
            if isinstance(first, dict)
            else getattr(first, "steering", None)
        )
        self.assertTrue(steering)
        self.assertIn(
            "Check tenant B object ownership",
            json.dumps(steering, default=str),
        )
        # Steering is delivered once; a second iteration sees no pending messages.
        self.assertEqual(inbox.list_steering(include_consumed=False), [])
        self.assertEqual(len(inbox.list_steering(include_consumed=True)), 1)
        # No submission action or submission file was generated.
        results = _outcome_results(outcome)
        payload = json.dumps(results, default=str)
        self.assertNotIn("submit_public", payload.lower())
        all_actions = []
        for item in results:
            meta = _item_get(item, "metadata", {}) or {}
            all_actions.extend(meta.get("actions") or [])
        self.assertTrue(all_actions)
        self.assertNotIn("submit", json.dumps(all_actions, default=str).lower())
        self.assertFalse(list(self.ws.rglob("submission.json")))

    def test_approval_steering_blocks_before_cycle_and_parks(self) -> None:
        from bounty_hunter.autonomy.operator_inbox import OperatorInbox

        inbox = OperatorInbox(self.ws)
        inbox.add_steering("Owner approval required before public submission")
        calls: list[Any] = []

        def cycle_runner(ctx):
            calls.append(ctx)
            return {"ok": True, "status": "completed", "cycle": int(ctx.iteration)}

        outcome = self.hunt_runtime.run_hunt(
            self.ws,
            "Find IDOR",
            max_iterations=2,
            cycle_runner=cycle_runner,
            inbox=inbox,
        )
        self.assertEqual(_outcome_status(outcome), "blocked")
        self.assertEqual(calls, [])
        items = inbox.list_items(status="open")
        self.assertEqual(len(items), 1)
        self.assertIn("approval", items[0].title.lower())
        self.assertTrue(
            any(
                decision.metadata.get("operator_handoff")
                for decision in getattr(outcome, "decisions", [])
            )
        )

    def test_report_claiming_finding_without_file_does_not_finish(self) -> None:
        def cycle_runner(ctx):
            return {
                "ok": True,
                "status": "completed",
                "cycle": int(ctx.iteration),
                "findings": [
                    {
                        "id": "F-001",
                        "case_id": "case-L1",
                        "title": "Unpersisted finding",
                    }
                ],
            }

        outcome = self.hunt_runtime.run_hunt(
            self.ws,
            "Find IDOR",
            max_iterations=2,
            cycle_runner=cycle_runner,
            inbox=False,
        )
        # Max iterations forces settlement, but completion must never be
        # accepted as evidenced-done from an unpersisted report claim.
        self.assertEqual(_outcome_iteration_count(outcome), 2)
        self.assertIn("max_iterations", str(outcome.reason).lower())
        self.assertNotIn(
            "done accepted with durable evidence", str(outcome.reason).lower()
        )
        self.assertEqual(_outcome_findings(outcome), [])
        results = _outcome_results(outcome)
        self.assertTrue(
            all(
                not _item_get(item, "findings_claimed")
                and not _item_get(item, "findings_verified")
                for item in results
            )
        )
        self.assertFalse(list(self.ws.rglob("submission.json")))

    def test_ledger_delta_overrides_report_cost_and_tokens(self) -> None:
        import sqlite3

        state_dir = self.ws / "state"
        state_dir.mkdir(parents=True, mode=0o700)
        db_path = state_dir / "pipeline.db"
        conn = sqlite3.connect(db_path)
        conn.execute(
            "CREATE TABLE cost_ledger ("
            "cost_usd REAL, input_tokens INTEGER, output_tokens INTEGER)"
        )
        conn.commit()
        conn.close()

        def cycle_runner(ctx):
            conn = sqlite3.connect(db_path)
            conn.execute(
                "INSERT INTO cost_ledger VALUES (?, ?, ?)",
                (0.75, 10, 20),
            )
            conn.commit()
            conn.close()
            return {
                "ok": True,
                "status": "completed",
                "cycle": int(ctx.iteration),
                "cost_usd": 0.01,
                "tokens": 5,
            }

        iteration = self.hunt_runtime.CampaignGoalIteration(
            self.ws, "Find IDOR", cycle_runner=cycle_runner, inbox=False
        )
        result = asyncio.run(
            iteration(types.SimpleNamespace(iteration=1, goal="Find IDOR"))
        )
        self.assertAlmostEqual(float(result.cost_usd), 0.75)
        self.assertEqual(int(result.tokens), 30)

    def test_default_cycle_runner_imports_campaign_and_respects_gate(self) -> None:
        iteration = self.hunt_runtime.CampaignGoalIteration(
            self.ws, "Find IDOR", inbox=False
        )
        result = asyncio.run(
            iteration(types.SimpleNamespace(iteration=1, goal="Find IDOR"))
        )
        self.assertTrue(result.blocked)
        self.assertIn("dispatch", str(result.summary).lower())
        self.assertEqual(result.metadata.get("assessment_status"), "blocked")
        # The gate was not bypassed by creating an enabled marker.
        self.assertFalse(
            (self.ws / "state" / "scout_dispatch.enabled").exists()
        )

    def test_default_cycle_runner_reports_campaign_blocked(self) -> None:
        from bounty_hunter.campaign import CampaignBlocked

        def cycle_runner(ctx):
            raise CampaignBlocked("dispatch is Blocked")

        evaluation = self.hunt_runtime.CampaignGoalIteration(
            self.ws, "Find IDOR", cycle_runner=cycle_runner, inbox=False
        )
        result = asyncio.run(
            evaluation(types.SimpleNamespace(iteration=1, goal="Find IDOR"))
        )
        self.assertTrue(result.blocked)
        self.assertEqual(result.metadata.get("assessment_status"), "blocked")
        self.assertIn("dispatch", str(result.summary).lower())

    def test_format_goal_outcome_is_operator_readable(self) -> None:
        outcome = self.goal_loop.GoalOutcome(
            status="done",
            reason="done accepted with durable evidence",
            iterations=1,
            findings=("cases/case-L1/findings/F-001/finding.json",),
            settlement_path=Path("/tmp/settlement.json"),
            state_path=Path("/tmp/state.json"),
            decisions=[],
            total_cost_usd=0.5,
            total_tokens=250,
            summary="one finding",
            goal="Find IDOR",
            goal_id="goal-1",
        )
        text = self.hunt_runtime.format_goal_outcome(outcome)
        self.assertIn("done", text.lower())
        self.assertIn("iterations", text.lower())
        self.assertIn("findings: 1", text.lower())
        self.assertIn("settlement_path", text.lower())


if __name__ == "__main__":
    unittest.main()
