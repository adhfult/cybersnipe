"""Regression tests for visible, sanitized runtime role failure reasons."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bounty_hunter import runtime as runtime_module
from bounty_hunter.core.config import LoadedConfig
from bounty_hunter.core.models import (
    CaseRecord,
    ProgramDetail,
    ProgramSummary,
    Role,
    ScopeAsset,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.platforms.registry import ProgramRegistry

ASSET = "https://github.com/acme/auth"
PROGRAM_KEY = "hackerone:acme"
CASE_ID = "case-runtime-reasons"


class _StubRunner:
    def __init__(self, *, result=None, exc: BaseException | None = None) -> None:
        self.result = result
        self.exc = exc
        self.calls: list[tuple[tuple, dict]] = []

    async def run(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.exc is not None:
            raise self.exc
        return self.result


class _FakeProxy:
    def ensure_proxy(self, case_dir: Path, *, scope_path: Path, state_dir: Path):
        return True, "ok"

    def stop_proxy(self, case_dir: Path, *, state_dir: Path) -> None:
        return None


def _program() -> ProgramDetail:
    now = utc_now()
    return ProgramDetail(
        summary=ProgramSummary(
            platform="hackerone",
            handle="acme",
            name="Acme",
            program_url="https://hackerone.com/acme",
            policy_url="https://hackerone.com/acme",
            submission_state="open",
            offers_bounties=True,
            resolved_report_count=12,
            max_payout=50000,
            payout_currency="USD",
            has_source=True,
        ),
        policy_text="We award cash bounties up to $50,000.",
        policy_evidence="We award cash bounties up to $50,000",
        cash_paying=True,
        cash_bounty_verified=True,
        allow_active_testing=False,
        assets=(
            ScopeAsset(
                platform="hackerone",
                program_handle="acme",
                asset_type="source",
                identifier=ASSET,
                ref="v1.0.0",
                bounty_eligible=True,
            ),
        ),
        verified_at=now,
        scope_hash="scope-hash-acme",
    )


def _config(ws: Path, *, second_opinion_assigned: bool = False) -> LoadedConfig:
    routing: dict = {}
    if second_opinion_assigned:
        routing = {
            "roles": {
                "second_opinion": {
                    "provider": "deepseek",
                    "model": "deepseek-reasoner",
                    "family": "deepseek",
                }
            }
        }
    return LoadedConfig(
        workspace=ws,
        config_dir=ws / "config",
        pipeline={},
        routing=routing,
        platforms={},
    )


class _Harness:
    def __init__(
        self,
        tmp: str,
        *,
        pipeline: object,
        metadata: dict | None = None,
        second_opinion_assigned: bool = False,
        with_finding: bool = True,
    ) -> None:
        self.ws = Path(tmp) / "ws"
        self.ws.mkdir(parents=True)
        self.case_dir = self.ws / "cases" / CASE_ID
        self.case_dir.mkdir(parents=True)
        self.store = Store(self.ws / "state" / "pipeline.db")
        self.fsm = StateMachine(self.store, scope_age=timedelta(hours=12))
        now = utc_now()
        self.store.upsert_program(_program())
        self.store.upsert_case(
            CaseRecord(
                case_id=CASE_ID,
                program_key=PROGRAM_KEY,
                workspace_path=str(self.case_dir),
                scope_hash="scope-hash-acme",
                status="active",
                metadata=dict(
                    metadata
                    or {
                        "program_key": PROGRAM_KEY,
                        "lead_id": "lead-runtime-reasons",
                        "target_asset": ASSET,
                        "asset_type": "source",
                        "pinned_ref": "v1.0.0",
                    }
                ),
                created_at=now,
                updated_at=now,
            )
        )
        if with_finding:
            self._write_finding()
        with mock.patch.object(
            runtime_module,
            "PipelineRunner",
            return_value=pipeline,
        ):
            self.runner = runtime_module._build_task_runner(
                self.ws,
                self.store,
                self.fsm,
                _config(self.ws, second_opinion_assigned=second_opinion_assigned),
                router=LLMRouter({}, {}),
                registry=ProgramRegistry(),
                proxy_mod=_FakeProxy(),
            )

    def _write_finding(self) -> None:
        fdir = self.case_dir / "findings" / "F-001"
        (fdir / "evidence").mkdir(parents=True)
        (fdir / "evidence" / "poc.txt").write_text("confirmed\n", encoding="utf-8")
        finding = {
            "finding_id": "F-001",
            "case_id": CASE_ID,
            "title": "Auth bypass in handler",
            "asset": ASSET,
            "scope_entry": ASSET,
            "severity": "high",
            "summary": "Auth bypass in handler",
            "confirmed_impact": "impact",
            "reproduction_steps": ["run the PoC"],
            "evidence": ["evidence/poc.txt"],
            "duplicate_check": {
                "status": "completed",
                "queries": ["auth bypass"],
                "sources": "offline fixture",
                "results": "no matches",
            },
            "bounty_eligible": True,
            "fix_attached": False,
            "created_at": utc_now().isoformat(),
        }
        (fdir / "finding.json").write_text(json.dumps(finding), encoding="utf-8")

    def running_task(
        self,
        role: Role,
        task_id: str,
        *,
        parent_id: str | None = None,
    ) -> object:
        task = self.fsm.create_task(
            task_id=task_id,
            case_id=CASE_ID,
            role=role,
            workspace_path=str(self.case_dir),
            parent_id=parent_id,
            idempotency_key=f"{role.value}:{task_id}",
        )
        for status, kwargs in (
            (TaskStatus.QUEUED, {}),
            (TaskStatus.PROVISIONING, {}),
            (TaskStatus.READY, {}),
            (TaskStatus.RUNNING, {"worker_pid": 1}),
        ):
            task = self.fsm.transition(task.task_id, status, **kwargs)
        return task

    def running_reviewer_task(self, task_id: str = "task-reviewer") -> object:
        scout = self.fsm.create_task(
            task_id=f"task-{CASE_ID}-scout",
            case_id=CASE_ID,
            role=Role.SCOUT,
            workspace_path=str(self.case_dir),
            idempotency_key="scout:parent",
        )
        researcher = self.fsm.create_task(
            task_id=f"task-{CASE_ID}-researcher",
            case_id=CASE_ID,
            role=Role.RESEARCHER,
            workspace_path=str(self.case_dir),
            parent_id=scout.task_id,
            idempotency_key="researcher:parent",
        )
        return self.running_task(Role.REVIEWER, task_id, parent_id=researcher.task_id)

    def close(self) -> None:
        self.store.close()


class RuntimeFailureReasonTests(unittest.TestCase):
    def test_unexpected_exception_records_sanitized_last_error(self) -> None:
        secret = "sk-" + "abcdefgh12345678"
        exc = RuntimeError(
            f"provider exploded api_key=supersecret bearer {secret} "
            + "https://" + "user:pass@" + "example.test/path"
        )
        with tempfile.TemporaryDirectory() as tmp:
            h = _Harness(
                tmp,
                pipeline=SimpleNamespace(scout=_StubRunner(exc=exc)),
            )
            try:
                task = h.running_task(Role.SCOUT, "task-scout-exception")
                outcome = asyncio.run(h.runner(task))
                stored = h.store.get_task(task.task_id)
                self.assertEqual(outcome, TaskStatus.FAILED)
                self.assertIsNotNone(stored)
                self.assertEqual(stored.status, TaskStatus.FAILED)
                err = stored.last_error or ""
                self.assertIn("unexpected runtime error", err)
                self.assertIn("RuntimeError", err)
                self.assertIn("provider exploded", err)
                self.assertNotIn("supersecret", err)
                self.assertNotIn(secret, err)
                self.assertNotIn("user:pass", err)
                self.assertIn("<redacted>", err)
            finally:
                h.close()

    def test_lead_analyst_rejection_records_disqualified_reason(self) -> None:
        for reason, expected in (
            ("high-confidence duplicate: https://example.test/advisory/1", "high-confidence duplicate"),
            ("", "lead was rejected by the lead analyst"),
        ):
            with self.subTest(reason=reason):
                with tempfile.TemporaryDirectory() as tmp:
                    lead_stub = _StubRunner(
                        result=SimpleNamespace(
                            accepted=False,
                            disqualified_reason=reason,
                        )
                    )
                    h = _Harness(
                        tmp,
                        pipeline=SimpleNamespace(
                            lead_analyst=SimpleNamespace(analyze_lead=lead_stub.run)
                        ),
                    )
                    try:
                        task = h.running_task(Role.LEAD_ANALYST, "task-lead-rejected")
                        outcome = asyncio.run(h.runner(task))
                        stored = h.store.get_task(task.task_id)
                        self.assertEqual(outcome, TaskStatus.FAILED)
                        self.assertIsNotNone(stored)
                        self.assertEqual(stored.status, TaskStatus.FAILED)
                        err = stored.last_error or ""
                        self.assertIn("lead analyst rejected lead", err)
                        self.assertIn(expected, err)
                    finally:
                        h.close()

    def test_reviewer_non_pass_records_verdict_and_reason(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            h = _Harness(
                tmp,
                pipeline=SimpleNamespace(
                    reviewer=_StubRunner(
                        result=SimpleNamespace(
                            verdict="fail",
                            review_record={
                                "decision": "reject",
                                "notes": "PoC did not reproduce; token=reviewsecret",
                            },
                        )
                    )
                ),
            )
            try:
                task = h.running_reviewer_task()
                outcome = asyncio.run(h.runner(task))
                stored = h.store.get_task(task.task_id)
                self.assertEqual(outcome, TaskStatus.BLOCKED)
                self.assertIsNotNone(stored)
                self.assertEqual(stored.status, TaskStatus.BLOCKED)
                err = stored.last_error or ""
                self.assertIn("reviewer blocked", err)
                self.assertIn("verdict=fail", err)
                self.assertIn("decision=reject", err)
                self.assertIn("PoC did not reproduce", err)
                self.assertNotIn("reviewsecret", err)
                self.assertIn("<redacted>", err)
            finally:
                h.close()

    def test_second_opinion_failures_record_sanitized_reason(self) -> None:
        # Missing reviewer family in review.json.
        with tempfile.TemporaryDirectory() as tmp:
            second = _StubRunner(exc=AssertionError("second opinion must not run"))
            h = _Harness(
                tmp,
                pipeline=SimpleNamespace(second_opinion=second),
                second_opinion_assigned=True,
            )
            try:
                task = h.running_task(Role.SECOND_OPINION, "task-second-missing-family")
                outcome = asyncio.run(h.runner(task))
                stored = h.store.get_task(task.task_id)
                self.assertEqual(outcome, TaskStatus.BLOCKED)
                self.assertIsNotNone(stored)
                self.assertEqual(stored.status, TaskStatus.BLOCKED)
                self.assertIn("missing reviewer_family", stored.last_error or "")
                self.assertIn("second opinion blocked", stored.last_error or "")
                self.assertEqual(second.calls, [])
            finally:
                h.close()

        # Exception from the second-opinion runner.
        with tempfile.TemporaryDirectory() as tmp:
            second = _StubRunner(
                exc=RuntimeError("second opinion provider failed token=secondsecret")
            )
            h = _Harness(
                tmp,
                pipeline=SimpleNamespace(second_opinion=second),
                second_opinion_assigned=True,
            )
            try:
                (h.case_dir / "findings" / "F-001" / "review.json").write_text(
                    json.dumps({"reviewer_family": "google"}),
                    encoding="utf-8",
                )
                task = h.running_task(Role.SECOND_OPINION, "task-second-exception")
                outcome = asyncio.run(h.runner(task))
                stored = h.store.get_task(task.task_id)
                self.assertEqual(outcome, TaskStatus.BLOCKED)
                self.assertIsNotNone(stored)
                self.assertEqual(stored.status, TaskStatus.BLOCKED)
                err = stored.last_error or ""
                self.assertIn("second opinion blocked", err)
                self.assertIn("RuntimeError", err)
                self.assertIn("provider failed", err)
                self.assertNotIn("secondsecret", err)
                self.assertIn("<redacted>", err)
            finally:
                h.close()

        # Non-concurrence / dissent returned without an exception.
        with tempfile.TemporaryDirectory() as tmp:
            second = _StubRunner(
                result=SimpleNamespace(
                    concurring_families=[],
                    opinions=[
                        {
                            "family": "qwen",
                            "verdict": "DISSENT",
                            "reason": "missing impact proof",
                        }
                    ],
                )
            )
            h = _Harness(
                tmp,
                pipeline=SimpleNamespace(second_opinion=second),
                second_opinion_assigned=True,
            )
            try:
                (h.case_dir / "findings" / "F-001" / "review.json").write_text(
                    json.dumps({"reviewer_family": "google"}),
                    encoding="utf-8",
                )
                task = h.running_task(Role.SECOND_OPINION, "task-second-dissent")
                outcome = asyncio.run(h.runner(task))
                stored = h.store.get_task(task.task_id)
                self.assertEqual(outcome, TaskStatus.BLOCKED)
                self.assertIsNotNone(stored)
                self.assertEqual(stored.status, TaskStatus.BLOCKED)
                err = stored.last_error or ""
                self.assertIn("second opinion blocked", err)
                self.assertIn("non-concurrence", err)
                self.assertIn("qwen=DISSENT", err)
                self.assertIn("missing impact proof", err)
            finally:
                h.close()

    def test_fixer_skip_records_visible_reason_and_still_queues_report_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixer = _StubRunner(exc=AssertionError("fixer must not run without repo/pin"))
            h = _Harness(
                tmp,
                pipeline=SimpleNamespace(fixer=fixer),
                metadata={
                    "program_key": PROGRAM_KEY,
                    "lead_id": "lead-runtime-reasons",
                    "target_asset": ASSET,
                    "asset_type": "source",
                },
            )
            try:
                task = h.running_task(Role.FIXER, "task-fixer-skip")
                outcome = asyncio.run(h.runner(task))
                stored = h.store.get_task(task.task_id)
                self.assertEqual(outcome, TaskStatus.DONE)
                self.assertIsNotNone(stored)
                err = stored.last_error or ""
                self.assertIn("fixer skipped", err)
                self.assertIn("repo_dir unavailable", err)
                self.assertIn("pinned_ref unavailable", err)
                self.assertIn("continuing to report writer", err)
                self.assertEqual(fixer.calls, [])
                tasks = {t.role: t for t in h.store.list_tasks(case_id=CASE_ID)}
                self.assertIn(Role.REPORT_WRITER, tasks)
                self.assertEqual(tasks[Role.REPORT_WRITER].status, TaskStatus.QUEUED)
                self.assertEqual(tasks[Role.REPORT_WRITER].parent_id, task.task_id)
            finally:
                h.close()


if __name__ == "__main__":
    unittest.main()
