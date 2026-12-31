"""Regression tests for Scout qualification and no-selection dead-end handling."""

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
from bounty_hunter.discovery.lead_queue import DiscoveryLead, LeadQueue
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.platforms.registry import ProgramRegistry

ASSET = "https://github.com/acme/auth"


def _program(*, source_ref: str = "", asset_type: str = "source") -> ProgramDetail:
    now = utc_now()
    asset = ScopeAsset(
        platform="hackerone",
        program_handle="acme",
        asset_type=asset_type,
        identifier=ASSET,
        bounty_eligible=True,
        ref=source_ref,
    )
    return ProgramDetail(
        summary=ProgramSummary(
            platform="hackerone",
            handle="acme",
            name="Acme",
            program_url="https://hackerone.com/acme",
            policy_url="https://hackerone.com/acme",
            submission_state="open",
            offers_bounties=True,
            resolved_report_count=42,
            max_payout=50000,
            payout_currency="USD",
            has_source=True,
        ),
        policy_text="We award cash bounties up to $50,000.",
        policy_evidence="We award cash bounties up to $50,000",
        cash_paying=True,
        cash_bounty_verified=True,
        allow_active_testing=False,
        assets=(asset,),
        verified_at=now,
        scope_hash="scope-hash-acme",
    )


def _lead(*, lane: str = "ast_sweep", asset_type: str = "source", metadata=None, evidence=None) -> DiscoveryLead:
    return DiscoveryLead(
        lead_id=f"lead-{lane}-{asset_type}",
        program_key="hackerone:acme",
        lane=lane,
        title="Auth bypass in handler",
        trigger_summary="unchecked authorization in handler.py:42",
        target_asset=ASSET,
        asset_type=asset_type,
        ev_score=8.0,
        freshness_score=0.5,
        fixability_score=0.9,
        priority=60,
        metadata=dict(metadata or {}),
        evidence=dict(evidence or {}),
    )


class LeadQueuePinnedSourceGateTests(unittest.TestCase):
    def test_unpinned_source_and_contract_leads_are_rejected_with_actionable_reason(self) -> None:
        queue = LeadQueue()
        for asset_type in ("source", "contract"):
            with self.subTest(asset_type=asset_type):
                ok, reason = queue.qualify_lead(
                    _lead(asset_type=asset_type),
                    program=_program(asset_type=asset_type),
                )
                self.assertFalse(ok)
                self.assertIn("pinned", reason.lower())
                self.assertIn(asset_type if asset_type == "contract" else "source", reason.lower())

    def test_pinned_source_lead_still_qualifies_from_metadata_or_evidence(self) -> None:
        queue = LeadQueue()
        cases = [
            _lead(metadata={"pinned_refs": {ASSET: "v1.2.3"}}),
            _lead(metadata={"pinned_ref": "v1.2.3"}),
            _lead(evidence={"pinned_refs": {ASSET: "v1.2.3"}}),
        ]
        for lead in cases:
            with self.subTest(metadata=lead.metadata, evidence=lead.evidence):
                ok, reason = queue.qualify_lead(lead, program=_program())
                self.assertTrue(ok, reason)
                self.assertEqual(reason, "ok")

    def test_program_asset_ref_is_sufficient_and_non_source_lead_is_unaffected(self) -> None:
        queue = LeadQueue()
        ok, reason = queue.qualify_lead(
            _lead(lane="scope_recon"),
            program=_program(source_ref="v1.2.3"),
        )
        self.assertTrue(ok, reason)

        now = utc_now()
        http_asset = ScopeAsset(
            platform="hackerone",
            program_handle="app",
            asset_type="http",
            identifier="https://app.acme.test",
            origin="https://app.acme.test",
            bounty_eligible=True,
        )
        http_program = ProgramDetail(
            summary=ProgramSummary(
                platform="hackerone",
                handle="app",
                name="App",
                program_url="https://hackerone.com/app",
                policy_url="https://hackerone.com/app",
                submission_state="open",
                offers_bounties=True,
                resolved_report_count=42,
                has_live_surface=True,
            ),
            policy_text="We award cash bounties.",
            policy_evidence="We award cash bounties",
            cash_paying=True,
            cash_bounty_verified=True,
            assets=(http_asset,),
            verified_at=now,
            scope_hash="scope-hash-app",
        )
        http_lead = DiscoveryLead(
            lead_id="lead-js",
            program_key="hackerone:app",
            lane="js_mining",
            title="Passive JS intel",
            trigger_summary="historical endpoints discovered",
            target_asset="https://app.acme.test",
            asset_type="http",
            ev_score=6.0,
            fixability_score=1.0,
            metadata={},
        )
        ok, reason = queue.qualify_lead(http_lead, program=http_program)
        self.assertTrue(ok, reason)


class _ScoutStub:
    def __init__(self, *, selected=None, handoff: str = "valid", reason: str = "no pinned source asset"):
        self.selected = selected
        self.handoff = handoff
        self.reason = reason
        self.calls: list[tuple[str, Path, dict]] = []

    async def run(self, case_id: str, case_dir: Path, **kwargs):
        self.calls.append((case_id, case_dir, kwargs))
        handoff_path = None
        if self.handoff == "valid":
            handoff_path = case_dir / "handoff.json"
            handoff_path.write_text(
                json.dumps(
                    {
                        "idempotency_key": f"scout:{case_id}",
                        "selected": None,
                        "reason": self.reason,
                        "candidates_considered": [],
                    }
                ),
                encoding="utf-8",
            )
        elif self.handoff == "invalid":
            handoff_path = case_dir / "handoff.json"
            handoff_path.write_text("{not json", encoding="utf-8")
        elif self.handoff == "missing_file":
            handoff_path = case_dir / "handoff.json"
        return SimpleNamespace(
            selected=self.selected,
            handoff_path=handoff_path,
            handoff_valid=handoff_path is not None,
            reason="",
        )


class _FakeProxy:
    def ensure_proxy(self, case_dir: Path, *, scope_path: Path, state_dir: Path):
        return True, "ok"

    def stop_proxy(self, case_dir: Path, *, state_dir: Path) -> None:
        return None


def _run_scout_case(tmp: str, scout: _ScoutStub):
    ws = Path(tmp) / "ws"
    ws.mkdir(parents=True)
    config = LoadedConfig(
        workspace=ws,
        config_dir=ws / "config",
        pipeline={},
        routing={},
        platforms={},
    )
    store = Store(ws / "state" / "pipeline.db")
    try:
        fsm = StateMachine(store, scope_age=timedelta(hours=12))
        case_id = "case-scout-no-selection"
        case_dir = ws / "cases" / case_id
        case_dir.mkdir(parents=True)
        now = utc_now()
        store.upsert_program(_program())
        store.upsert_case(
            CaseRecord(
                case_id=case_id,
                program_key="hackerone:acme",
                workspace_path=str(case_dir),
                scope_hash="scope-hash-acme",
                status="active",
                metadata={
                    "lead_id": "lead-scout",
                    "lane": "ast_sweep",
                    "target_asset": ASSET,
                    "asset_type": "source",
                    "pinned_ref": "v1.2.3",
                    "pinned_refs": {ASSET: "v1.2.3"},
                },
                created_at=now,
                updated_at=now,
            )
        )
        task = fsm.create_task(
            task_id="task-lead-scout",
            case_id=case_id,
            role=Role.SCOUT,
            workspace_path=str(case_dir),
            idempotency_key="lead:lead-scout",
        )
        task = fsm.transition(task.task_id, TaskStatus.QUEUED)
        task = fsm.transition(task.task_id, TaskStatus.PROVISIONING)
        task = fsm.transition(task.task_id, TaskStatus.READY)
        task = fsm.transition(task.task_id, TaskStatus.RUNNING, worker_pid=1)
        with mock.patch.object(
            runtime_module,
            "PipelineRunner",
            return_value=SimpleNamespace(scout=scout),
        ):
            runner = runtime_module._build_task_runner(
                ws,
                store,
                fsm,
                config,
                router=LLMRouter({}, {}),
                registry=ProgramRegistry(),
                proxy_mod=_FakeProxy(),
            )
        outcome = asyncio.run(runner(task))
        return outcome, store.get_task(task.task_id), store.get_case(case_id)
    finally:
        store.close()


class RuntimeScoutNoDeadEndTests(unittest.TestCase):
    def test_scout_no_selection_blocks_with_reason_and_closes_idle_case(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            scout = _ScoutStub(reason="no qualifying cash-paying program with valid pinned source scope")
            outcome, task, case = _run_scout_case(tmp, scout)
            self.assertEqual(outcome, TaskStatus.BLOCKED)
            self.assertIsNotNone(task)
            self.assertEqual(task.status, TaskStatus.BLOCKED)
            self.assertIn("no qualifying cash-paying program", task.last_error or "")
            self.assertIsNotNone(case)
            self.assertNotEqual(case.status, "active")

    def test_scout_missing_or_invalid_handoff_still_fails(self) -> None:
        for handoff in ("missing_file", "invalid"):
            with self.subTest(handoff=handoff):
                with tempfile.TemporaryDirectory() as tmp:
                    scout = _ScoutStub(handoff=handoff)
                    outcome, task, case = _run_scout_case(tmp, scout)
                    self.assertEqual(outcome, TaskStatus.FAILED)
                    self.assertIsNotNone(task)
                    self.assertEqual(task.status, TaskStatus.FAILED)
                    self.assertTrue(task.last_error)
                    self.assertIsNotNone(case)
                    self.assertEqual(case.status, "active")


if __name__ == "__main__":
    unittest.main()
