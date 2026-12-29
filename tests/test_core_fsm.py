"""Tests for Wave 1A core models, SQLite WAL store, atomic FSM, orchestrator, and notifications."""

from __future__ import annotations

import asyncio
import os
import sqlite3
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from bounty_hunter.core.models import (
    ApprovalRecord,
    CaseRecord,
    CostEntry,
    ProgramDetail,
    ProgramSummary,
    Role,
    ScopeAsset,
    TaskRecord,
    TaskStatus,
)
from bounty_hunter.core.notifications import NotificationOutbox, validate_submission_event
from bounty_hunter.core.orchestrator import Orchestrator, parse_meminfo_available_mb
from bounty_hunter.core.state_machine import (
    InvalidTransitionError,
    LineageError,
    StateMachine,
    recover_dead_workers,
)
from bounty_hunter.core.store import Store, StoreBindingError
from bounty_hunter.llm.types import (
    ChatMessage,
    Completion,
    LLMRoute,
    ProviderConfig,
    ToolCall,
    ToolDef,
    UsageCost,
)


class CoreContractsAndStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bh-store-")
        self.addCleanup(self.tmp.cleanup)
        self.db_path = Path(self.tmp.name) / "pipeline.db"
        self.store = Store(self.db_path)
        self.addCleanup(self.store.close)

    def test_store_enforces_wal_foreign_keys_and_pragma_binding(self):
        mode = self.store.conn.execute("PRAGMA journal_mode").fetchone()[0]
        fk = self.store.conn.execute("PRAGMA foreign_keys").fetchone()[0]
        self.assertEqual(mode.lower(), "wal")
        self.assertEqual(fk, 1)
        self.assertEqual(self.store.verify_binding(), self.db_path.resolve())

        with self.assertRaises(StoreBindingError):
            Store(Path(":memory:"))

        other_conn = sqlite3.connect(str(Path(self.tmp.name) / "other.db"))
        try:
            with self.assertRaises(StoreBindingError):
                self.store.verify_binding(other_conn)
        finally:
            other_conn.close()

    def test_llm_types_are_frozen_and_roundtrip(self):
        tc = ToolCall(id="call_1", name="ripgrep", arguments={"pattern": "eval("})
        msg = ChatMessage(role="assistant", content="checking", tool_calls=(tc,))
        usage = UsageCost(input_tokens=100, output_tokens=50, cost_usd=0.0)
        comp = Completion(content="done", tool_calls=(tc,), model="local-qwen", provider="llama_server", family="llama_cpp", usage=usage)
        route = LLMRoute(role="researcher", provider="llama_server", model="default", family="llama_cpp")
        cfg = ProviderConfig(name="llama_server", provider_type="openai_compat", base_url="http://127.0.0.1:8080/v1", family="llama_cpp", local=True)
        tdef = ToolDef(name="ripgrep", description="search", parameters={"type": "object"})

        with self.assertRaises(AttributeError):
            comp.content = "mutated"  # type: ignore[misc]
        self.assertEqual(msg.tool_calls[0].name, "ripgrep")
        self.assertEqual(route.provider, cfg.name)
        self.assertEqual(tdef.name, "ripgrep")

    def test_program_upsert_records_scope_diffs_and_cost_ledger(self):
        now = datetime.now(timezone.utc)
        detail = ProgramDetail(
            summary=ProgramSummary(
                platform="hackerone",
                handle="acme",
                name="Acme",
                program_url="https://hackerone.com/acme",
                policy_url="https://hackerone.com/acme",
                submission_state="open",
                offers_bounties=True,
                resolved_report_count=25,
                max_payout=5000,
                payout_currency="USD",
                has_live_surface=True,
                has_source=True,
                updated_at=now,
            ),
            policy_text="We pay $500-$5000",
            policy_evidence="We pay $500-$5000",
            cash_paying=True,
            cash_bounty_verified=True,
            allow_active_testing=True,
            accepted_payout_currencies=("USD", "EUR"),
            assets=(
                ScopeAsset(
                    platform="hackerone",
                    program_handle="acme",
                    asset_type="http",
                    identifier="https://api.acme.test",
                    origin="https://api.acme.test",
                    paths=("/",),
                    bounty_eligible=True,
                ),
            ),
            verified_at=now,
            scope_hash="hash-1",
        )
        diff1 = self.store.upsert_program(detail)
        self.assertEqual(len(diff1.added), 1)
        detail2 = ProgramDetail(
            summary=detail.summary,
            policy_text=detail.policy_text,
            policy_evidence=detail.policy_evidence,
            cash_paying=True,
            cash_bounty_verified=True,
            allow_active_testing=True,
            accepted_payout_currencies=("USD",),
            assets=(
                detail.assets[0],
                ScopeAsset(
                    platform="hackerone",
                    program_handle="acme",
                    asset_type="source",
                    identifier="https://github.com/acme/app",
                    ref="v1.0.0",
                    bounty_eligible=True,
                ),
            ),
            verified_at=now,
            scope_hash="hash-2",
        )
        diff2 = self.store.upsert_program(detail2)
        self.assertEqual(len(diff2.added), 1)

        case = CaseRecord(
            case_id="case-1",
            program_key="hackerone:acme",
            workspace_path=str(Path(self.tmp.name) / "cases" / "case-1"),
            scope_hash="hash-2",
            status="active",
        )
        self.store.upsert_case(case)
        self.store.record_cost(
            CostEntry(
                entry_id="c1",
                case_id="case-1",
                task_id="t1",
                role=Role.RESEARCHER.value,
                provider="openrouter",
                model="m1",
                family="qwen",
                input_tokens=1000,
                output_tokens=200,
                cost_usd=0.25,
            )
        )
        self.assertAlmostEqual(self.store.get_case_spend("case-1"), 0.25)


class AtomicStateMachineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bh-fsm-")
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "pipeline.db")
        self.addCleanup(self.store.close)
        self.fsm = StateMachine(self.store)
        now = datetime.now(timezone.utc)
        self.store.upsert_program(
            ProgramDetail(
                summary=ProgramSummary(
                    platform="hackerone",
                    handle="acme",
                    name="Acme",
                    program_url="https://hackerone.com/acme",
                    policy_url="https://hackerone.com/acme",
                    submission_state="open",
                    offers_bounties=True,
                    resolved_report_count=10,
                ),
                policy_text="We pay USD $1000",
                policy_evidence="We pay USD $1000",
                cash_paying=True,
                cash_bounty_verified=True,
                allow_active_testing=False,
                verified_at=now,
                scope_hash="sh-1",
            )
        )
        self.store.upsert_case(
            CaseRecord(
                case_id="case-real-1",
                program_key="hackerone:acme",
                workspace_path=str(Path(self.tmp.name) / "case-real-1"),
                scope_hash="sh-1",
                status="active",
            )
        )

    def test_valid_lifecycle_and_illegal_jump_rejection(self):
        t = self.fsm.create_task(
            task_id="t-scout",
            case_id="case-real-1",
            role=Role.SCOUT,
            workspace_path=str(Path(self.tmp.name) / "case-real-1"),
        )
        self.assertEqual(t.status, TaskStatus.PENDING)
        with self.assertRaises(InvalidTransitionError):
            self.fsm.transition("t-scout", TaskStatus.RUNNING)

        for st in (
            TaskStatus.QUEUED,
            TaskStatus.PROVISIONING,
            TaskStatus.READY,
            TaskStatus.RUNNING,
            TaskStatus.VALIDATING,
            TaskStatus.DONE,
            TaskStatus.ARCHIVED,
        ):
            t = self.fsm.transition("t-scout", st)
            self.assertEqual(t.status, st)

        with self.assertRaises(InvalidTransitionError):
            self.fsm.transition("t-scout", TaskStatus.QUEUED)

    def test_synthetic_case_never_becomes_dispatchable(self):
        self.store.upsert_case(
            CaseRecord(
                case_id="synthetic-test-1",
                program_key="hackerone:acme",
                workspace_path=str(Path(self.tmp.name) / "synthetic-test-1"),
                scope_hash="sh-1",
                status="active",
                synthetic=True,
            )
        )
        self.fsm.create_task(
            task_id="t-syn",
            case_id="synthetic-test-1",
            role=Role.SCOUT,
            workspace_path=str(Path(self.tmp.name) / "synthetic-test-1"),
        )
        self.fsm.transition("t-syn", TaskStatus.QUEUED)
        for forbidden in (TaskStatus.PROVISIONING, TaskStatus.READY, TaskStatus.RUNNING):
            with self.assertRaises(InvalidTransitionError):
                self.fsm.transition("t-syn", forbidden)

    def test_lineage_enforcement_rejects_shortcuts_and_validates_chain(self):
        ws = str(Path(self.tmp.name) / "case-real-1")
        s = self.fsm.create_task(task_id="s1", case_id="case-real-1", role=Role.SCOUT, workspace_path=ws)
        r = self.fsm.create_task(task_id="r1", case_id="case-real-1", role=Role.RESEARCHER, workspace_path=ws, parent_id=s.task_id)
        v = self.fsm.create_task(task_id="v1", case_id="case-real-1", role=Role.REVIEWER, workspace_path=ws, parent_id=r.task_id)
        sub = self.fsm.create_task(task_id="sub1", case_id="case-real-1", role=Role.SUBMITTER, workspace_path=ws, parent_id=v.task_id)
        self.fsm.validate_lineage("case-real-1")
        self.assertEqual(sub.parent_id, v.task_id)

        # Shortcut scout -> reviewer must be refused
        self.store.upsert_case(
            CaseRecord(
                case_id="case-bad",
                program_key="hackerone:acme",
                workspace_path=ws,
                scope_hash="sh-1",
                status="active",
            )
        )
        s2 = self.fsm.create_task(task_id="s2", case_id="case-bad", role=Role.SCOUT, workspace_path=ws)
        with self.assertRaises(LineageError):
            self.fsm.create_task(task_id="v2", case_id="case-bad", role=Role.REVIEWER, workspace_path=ws, parent_id=s2.task_id)

    def test_crash_recovery_marks_dead_pids_failed_and_keeps_live(self):
        ws = str(Path(self.tmp.name) / "case-real-1")
        self.fsm.create_task(task_id="t-dead", case_id="case-real-1", role=Role.SCOUT, workspace_path=ws)
        for st in (TaskStatus.QUEUED, TaskStatus.PROVISIONING, TaskStatus.READY, TaskStatus.RUNNING):
            self.fsm.transition("t-dead", st, worker_pid=999991 if st == TaskStatus.RUNNING else None)

        self.fsm.create_task(task_id="t-live", case_id="case-real-1", role=Role.RESEARCHER, workspace_path=ws, parent_id="t-dead")
        for st in (TaskStatus.QUEUED, TaskStatus.PROVISIONING, TaskStatus.READY, TaskStatus.RUNNING):
            self.fsm.transition("t-live", st, worker_pid=999992 if st == TaskStatus.RUNNING else None)

        recovered = recover_dead_workers(self.store, is_pid_alive=lambda pid: pid == 999992)
        self.assertEqual(recovered, ["t-dead"])
        self.assertEqual(self.store.get_task("t-dead").status, TaskStatus.FAILED)
        self.assertEqual(self.store.get_task("t-live").status, TaskStatus.RUNNING)

    def test_pre_dispatch_barrier_and_approval_consumption(self):
        ws = str(Path(self.tmp.name) / "case-real-1")
        self.fsm.create_task(task_id="t-s", case_id="case-real-1", role=Role.SCOUT, workspace_path=ws)
        self.fsm.create_task(task_id="t-r", case_id="case-real-1", role=Role.RESEARCHER, workspace_path=ws, parent_id="t-s")
        # Parent not done -> pre_dispatch_barrier fails closed
        with self.assertRaises(InvalidTransitionError):
            self.fsm.pre_dispatch_barrier("t-r")

        apr = ApprovalRecord(
            approval_id="apr-1",
            case_id="case-real-1",
            finding_id="F1",
            approver="owner",
            action="submit-public-report",
            approved=True,
            consumed=False,
            scope_hash="sh-1",
            approved_at=datetime.now(timezone.utc),
        )
        self.store.save_approval(apr)
        self.assertTrue(self.store.consume_approval_atomic("apr-1", case_id="case-real-1", finding_id="F1", scope_hash="sh-1"))
        self.assertFalse(self.store.consume_approval_atomic("apr-1", case_id="case-real-1", finding_id="F1", scope_hash="sh-1"))

        # Stale (>24h) or future approvals must be refused and left unconsumed
        now = datetime.now(timezone.utc)
        for bad_id, stamp in (
            ("apr-stale", now - timedelta(hours=25)),
            ("apr-future", now + timedelta(minutes=5)),
        ):
            self.store.save_approval(
                ApprovalRecord(
                    approval_id=bad_id,
                    case_id="case-real-1",
                    finding_id="F1",
                    approver="owner",
                    action="submit-public-report",
                    approved=True,
                    consumed=False,
                    scope_hash="sh-1",
                    approved_at=stamp,
                )
            )
            self.assertFalse(
                self.store.consume_approval_atomic(bad_id, case_id="case-real-1", finding_id="F1", scope_hash="sh-1", now=now)
            )

    def test_orphan_downstream_task_and_naive_timestamp_and_hash_mismatch_denied(self):
        ws = str(Path(self.tmp.name) / "case-real-1")
        with self.assertRaises(LineageError):
            self.fsm.create_task(task_id="orphan-r", case_id="case-real-1", role=Role.RESEARCHER, workspace_path=ws)

        s = self.fsm.create_task(task_id="s-ok", case_id="case-real-1", role=Role.SCOUT, workspace_path=ws)
        with self.assertRaises(LineageError):
            self.fsm.create_task(
                task_id="r-wrong-assignee",
                case_id="case-real-1",
                role=Role.RESEARCHER,
                workspace_path=ws,
                parent_id=s.task_id,
                assignee="bounty-reviewer",
            )

        # Case scope_hash mismatch fails pre_dispatch_barrier
        self.store.upsert_case(
            CaseRecord(
                case_id="case-mismatch",
                program_key="hackerone:acme",
                workspace_path=ws,
                scope_hash="wrong-hash",
                status="active",
            )
        )
        self.fsm.create_task(task_id="s-mis", case_id="case-mismatch", role=Role.SCOUT, workspace_path=ws)
        with self.assertRaises(InvalidTransitionError):
            self.fsm.pre_dispatch_barrier("s-mis")

        # Naive verified_at fails closed
        self.store.conn.execute("UPDATE programs SET verified_at = '2026-01-01T00:00:00' WHERE program_key = 'hackerone:acme'")
        with self.assertRaises(InvalidTransitionError):
            self.fsm.pre_dispatch_barrier("s-ok")


class OrchestratorAndNotificationsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="bh-orch-")
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(Path(self.tmp.name) / "pipeline.db")
        self.addCleanup(self.store.close)
        self.fsm = StateMachine(self.store)
        now = datetime.now(timezone.utc)
        self.store.upsert_program(
            ProgramDetail(
                summary=ProgramSummary(
                    platform="hackerone",
                    handle="acme",
                    name="Acme",
                    program_url="https://hackerone.com/acme",
                    policy_url="https://hackerone.com/acme",
                    submission_state="open",
                    offers_bounties=True,
                    resolved_report_count=50,
                ),
                policy_text="We pay USD $1000",
                policy_evidence="We pay USD $1000",
                cash_paying=True,
                cash_bounty_verified=True,
                allow_active_testing=False,
                verified_at=now,
                scope_hash="sh-1",
            )
        )

    def _queue_one(self):
        self.store.upsert_case(CaseRecord(case_id="one", program_key="hackerone:acme",
                               workspace_path=self.tmp.name, scope_hash="sh-1", status="active"))
        self.fsm.create_task(task_id="one", case_id="one", role=Role.SCOUT, workspace_path=self.tmp.name)
        self.fsm.transition("one", TaskStatus.QUEUED)

    def test_runner_required_and_worker_errors_propagate(self):
        self._queue_one()
        for continuous in (False, True):
            orch = Orchestrator(self.store, self.fsm)
            with self.subTest(continuous=continuous), self.assertRaises(ExceptionGroup) as caught:
                job = orch.run_forever() if continuous else orch.run_until_empty()
                asyncio.run(asyncio.wait_for(job, timeout=2))
            self.assertIn("requires a task runner", str(caught.exception.exceptions[0]))
            self.assertEqual(self.store.get_task("one").status, TaskStatus.QUEUED)

    def test_transition_failure_reaches_drain_caller(self):
        from unittest.mock import patch

        self._queue_one()
        transition = self.fsm.transition
        def fail_on_ready(task_id, target, **kwargs):
            if target == TaskStatus.READY:
                raise RuntimeError("ready write failed")
            return transition(task_id, target, **kwargs)

        async def runner(task):
            self.fail("a failed readiness transition must stop execution")

        with patch.object(self.fsm, "transition", side_effect=fail_on_ready), self.assertRaises(ExceptionGroup) as caught:
            asyncio.run(Orchestrator(self.store, self.fsm, runner=runner).run_until_empty())
        self.assertEqual(str(caught.exception.exceptions[0]), "ready write failed")
        self.assertEqual(self.store.get_task("one").status, TaskStatus.PROVISIONING)

    def test_running_pid_is_cleared_on_completion(self):
        self._queue_one()
        seen = []
        async def finish(task):
            seen.append(self.store.get_task(task.task_id).worker_pid)
            return TaskStatus.DONE

        asyncio.run(Orchestrator(self.store, self.fsm, runner=finish).run_until_empty())
        self.assertEqual(seen, [os.getpid()])
        self.assertIsNone(self.store.get_task("one").worker_pid)

    def test_scope_barrier_respects_shorter_policy(self):
        self._queue_one()
        later = datetime.now(timezone.utc) + timedelta(hours=2)
        self.fsm.pre_dispatch_barrier("one", now=later)
        strict = StateMachine(self.store, scope_age=timedelta(hours=1))
        with self.assertRaisesRegex(InvalidTransitionError, "stale"):
            strict.pre_dispatch_barrier("one", now=later)

    def test_zero_idle_dispatch_under_100ms_on_no_finding(self):
        ws = str(Path(self.tmp.name) / "ws")
        dispatched: list[str] = []
        for idx, prio in enumerate((10, 50, 30)):
            cid = f"case-{idx}"
            self.store.upsert_case(CaseRecord(case_id=cid, program_key="hackerone:acme", workspace_path=ws, scope_hash="sh-1", status="active"))
            self.fsm.create_task(task_id=f"t-{idx}", case_id=cid, role=Role.SCOUT, workspace_path=ws, priority=prio)
            self.fsm.transition(f"t-{idx}", TaskStatus.QUEUED)

        async def runner(task: TaskRecord) -> TaskStatus:
            dispatched.append(task.task_id)
            return TaskStatus.DONE

        orch = Orchestrator(self.store, self.fsm, runner=runner, max_workers=1)
        start = time.perf_counter()
        asyncio.run(orch.run_until_empty())
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        self.assertEqual(dispatched, ["t-1", "t-2", "t-0"])
        self.assertLess(elapsed_ms, 100.0, f"dispatch loop took {elapsed_ms:.2f}ms (>= 100ms)")

    def test_runner_exception_transitions_task_to_failed_cleanly(self):
        ws = str(Path(self.tmp.name) / "ws")
        self.store.upsert_case(CaseRecord(case_id="case-crash", program_key="hackerone:acme", workspace_path=ws, scope_hash="sh-1", status="active"))
        self.fsm.create_task(task_id="t-crash", case_id="case-crash", role=Role.SCOUT, workspace_path=ws)
        self.fsm.transition("t-crash", TaskStatus.QUEUED)

        async def crashing_runner(_task: TaskRecord) -> TaskStatus:
            raise RuntimeError("boom in worker")

        orch = Orchestrator(self.store, self.fsm, runner=crashing_runner, max_workers=1)
        asyncio.run(orch.run_until_empty())
        t = self.store.get_task("t-crash")
        self.assertEqual(t.status, TaskStatus.FAILED)
        self.assertIn("RuntimeError: boom in worker", t.last_error or "")

    def test_unexpected_runner_status_transitions_to_failed(self):
        ws = str(Path(self.tmp.name) / "ws")
        self.store.upsert_case(CaseRecord(case_id="case-weird", program_key="hackerone:acme", workspace_path=ws, scope_hash="sh-1", status="active"))
        self.fsm.create_task(task_id="t-weird", case_id="case-weird", role=Role.SCOUT, workspace_path=ws)
        self.fsm.transition("t-weird", TaskStatus.QUEUED)

        async def weird_runner(_task: TaskRecord) -> TaskStatus:
            return TaskStatus.PENDING  # invalid return status from running

        orch = Orchestrator(self.store, self.fsm, runner=weird_runner, max_workers=1)
        asyncio.run(orch.run_until_empty())
        t = self.store.get_task("t-weird")
        self.assertEqual(t.status, TaskStatus.FAILED)
        self.assertIn("unexpected", (t.last_error or "").lower())

    def test_meminfo_concurrency_governor_scales_with_free_ram(self):
        sample = "MemTotal:       16000000 kB\nMemFree:         2000000 kB\nMemAvailable:    3072000 kB\n"
        self.assertEqual(parse_meminfo_available_mb(sample), 3000)
        orch = Orchestrator(self.store, self.fsm, runner=None, max_workers=8, min_free_ram_mb_per_worker=1024)
        self.assertEqual(orch.effective_concurrency(available_mb=2500), 2)
        self.assertEqual(orch.effective_concurrency(available_mb=512), 1)

    def test_notification_outbox_inflight_receipt_and_url_validation(self):
        outbox = NotificationOutbox(self.store)
        ev = outbox.enqueue("submitted", "fp-1", {"url": "https://hackerone.com/reports/42"})
        outbox.mark_inflight(ev.event_id, execution_id="exec-1")
        # Failed or queued receipt returns to pending
        outbox.reconcile({"exec-1": "failed"})
        pending = outbox.list_pending()
        self.assertEqual([p.event_id for p in pending], [ev.event_id])

        # Delivered receipt acks permanently
        outbox.mark_inflight(ev.event_id, execution_id="exec-2")
        outbox.reconcile({"exec-2": "delivered"})
        self.assertEqual(outbox.list_pending(), [])

        # Canonical URL validation refuses draft or lookalike URLs
        self.assertFalse(validate_submission_event({"status": "draft", "url": "https://hackerone.com/reports/7"}, r"^https://hackerone\.com/reports/0*([1-9][0-9]*)$"))
        self.assertFalse(validate_submission_event({"status": "submitted", "url": "https://hackerone.com.evil/reports/7"}, r"^https://hackerone\.com/reports/0*([1-9][0-9]*)$"))
        self.assertTrue(validate_submission_event({"status": "submitted", "url": "https://hackerone.com/reports/007"}, r"^https://hackerone\.com/reports/0*([1-9][0-9]*)$"))


if __name__ == "__main__":
    unittest.main()
