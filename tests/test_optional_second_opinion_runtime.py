"""Regression tests for optional second_opinion routing at runtime.

Config validation already treats ``second_opinion`` as optional when its role
mapping has no provider/model/family/candidates/fallbacks. These tests pin the
runtime behavior: unassigned skips the stage; assigned still runs and fails
closed; public submission still requires explicit owner approval.
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import tempfile
import unittest
from dataclasses import asdict, replace
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Optional, Sequence
from unittest import mock

from bounty_hunter import cli, runtime as runtime_module
from bounty_hunter.core.config import (
    LoadedConfig,
    load_workspace_config,
    role_has_assignments,
    second_opinion_is_assigned,
    validate_loaded,
)
from bounty_hunter.core.models import (
    ApprovalRecord,
    CaseRecord,
    ProgramDetail,
    ProgramSummary,
    Role,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.policy import limits
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store
from bounty_hunter.llm.providers.base import LLMProvider
from bounty_hunter.llm.router import LLMRouter, RouteCandidate
from bounty_hunter.llm.types import ChatMessage, Completion, LLMRoute, ToolDef
from bounty_hunter.platforms.registry import ProgramRegistry
from bounty_hunter.roles import PipelineRunner
from bounty_hunter.roles.second_opinion import SecondOpinionRole
from bounty_hunter.roles.submitter import SubmitterRole
from bounty_hunter.security import contracts, disclosure

ASSET = "https://github.com/ml-org/inference"
PROGRAM_KEY = "huntr:ml-inference"
PROGRAM_URL = "https://huntr.com/repos/ml-org/inference"
CASE_ID = "case-optional-so"


class _StubRunner:
    def __init__(self, *, result: Any = None, exc: Optional[BaseException] = None) -> None:
        self.result = result
        self.exc = exc
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    async def run(self, *args: Any, **kwargs: Any) -> Any:
        self.calls.append((args, kwargs))
        if self.exc is not None:
            raise self.exc
        return self.result


class _PlanStub:
    async def plan(self, *args: Any, **kwargs: Any) -> Any:
        return None


class _ScriptedProvider(LLMProvider):
    def __init__(self, *, name: str, family: str, content: str) -> None:
        self._name = name
        self._family = family
        self._content = content

    @property
    def provider_name(self) -> str:
        return self._name

    @property
    def family(self) -> str:
        return self._family

    @property
    def is_local(self) -> bool:
        return True

    async def health_check(self) -> bool:
        return True

    async def complete(
        self,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolDef] = (),
        *,
        model: str,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        response_format: Optional[dict[str, Any]] = None,
        extra_headers: Optional[dict[str, str]] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> Completion:
        return Completion(
            content=self._content,
            model=model,
            provider=self._name,
            family=self._family,
        )


class _FakeProxy:
    def ensure_proxy(self, case_dir: Path, *, scope_path: Path, state_dir: Path):
        return True, "ok"

    def stop_proxy(self, case_dir: Path, *, state_dir: Path) -> None:
        return None


def _make_config(ws: Path, *, assigned: bool) -> LoadedConfig:
    if assigned:
        routing = {
            "providers": {
                "deepseek": {"family": "deepseek", "local": True},
                "qwen": {"family": "qwen", "local": True},
            },
            "roles": {
                "second_opinion": {
                    "provider": "deepseek",
                    "model": "deepseek-reasoner",
                    "candidates": [{"provider": "qwen", "model": "qwen3-coder"}],
                    "min_distinct_families": 2,
                },
            },
        }
    else:
        routing = {
            "providers": {"local": {"family": "llama_cpp", "local": True}},
            "roles": {
                "scout": {"provider": "local", "model": "default"},
                "reviewer": {"temperature": 0.1},
                "second_opinion": {
                    "min_distinct_families": 2,
                    "exclude_family_of_role": "reviewer",
                    "temperature": 0.1,
                },
            },
        }
    return LoadedConfig(
        workspace=ws,
        config_dir=ws / "config",
        pipeline={},
        routing=routing,
        platforms={},
    )


def _program_detail(now) -> ProgramDetail:
    return ProgramDetail(
        summary=ProgramSummary(
            platform="huntr",
            handle="ml-inference",
            name="ML Inference",
            program_url=PROGRAM_URL,
            policy_url=PROGRAM_URL,
            submission_state="open",
            offers_bounties=True,
        ),
        policy_evidence="Cash rewards up to $4500",
        cash_paying=True,
        cash_bounty_verified=True,
        allow_active_testing=False,
        verified_at=now,
    )


def _write_case(root: Path) -> dict[str, Any]:
    now = utc_now()
    case_dir = Path(root) / "cases" / CASE_ID
    fdir = case_dir / "findings" / "F-001"
    (fdir / "evidence").mkdir(parents=True)
    scope = {
        "platform": "huntr",
        "handle": "ml-inference",
        "program_key": PROGRAM_KEY,
        "status": "active",
        "allow_active_testing": False,
        "program_name": "ML Inference",
        "program_url": PROGRAM_URL,
        "policy_url": PROGRAM_URL,
        "cash_paying": True,
        "cash_bounty_verified": True,
        "policy_evidence": "Cash rewards up to $4500",
        "verified_at": now.isoformat(),
        "in_scope": [],
        "out_of_scope": [],
        "rate_limits": {},
        "notes": "source-only test",
        "source_assets": [{"url": ASSET, "ref": "v1.4.2", "bounty_eligible": True}],
    }
    (case_dir / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    (fdir / "evidence" / "poc.txt").write_text("TRAVERSAL_CONFIRMED\n", encoding="utf-8")
    finding = {
        "id": "F-001",
        "finding_id": "F-001",
        "case_id": CASE_ID,
        "title": "Path traversal in resolve_model_path",
        "asset": ASSET,
        "scope_entry": ASSET,
        "severity": "high",
        "summary": "Path traversal in resolve_model_path",
        "confirmed_impact": "arbitrary file read outside base_dir",
        "reproduction_steps": ["run the PoC"],
        "evidence": ["evidence/poc.txt"],
        "duplicate_check": {
            "status": "completed",
            "queries": ["resolve_model_path traversal"],
            "sources": "offline fixture",
            "results": "no matches",
        },
        "bounty_eligible": True,
        "fix_attached": False,
        "created_at": now.isoformat(),
    }
    (fdir / "finding.json").write_text(json.dumps(finding), encoding="utf-8")
    review = {
        "case_id": CASE_ID,
        "finding_id": "F-001",
        "reviewer": "bounty-reviewer",
        "reviewer_family": "google",
        "researcher_family": "llama_cpp",
        "verdict": "pass",
        "independent": True,
        "independent_reproduction": True,
        "scope_confirmed": True,
        "duplicate_check_confirmed": True,
        "evidence_confirmed": True,
        "notes": "verified PoC",
        "reviewed_at": now.isoformat(),
    }
    (fdir / "review.json").write_text(json.dumps(review), encoding="utf-8")
    (case_dir / "review.json").write_text(json.dumps(review), encoding="utf-8")
    for name in ("report.md", "reproduction.md"):
        (fdir / name).write_text("confirmed report\n", encoding="utf-8")
    finding_obj = SimpleNamespace(
        finding_id="F-001",
        case_id=CASE_ID,
        title=finding["title"],
        asset=ASSET,
        scope_entry=ASSET,
        severity="high",
        summary=finding["summary"],
        confirmed_impact=finding["confirmed_impact"],
        reproduction_steps=list(finding["reproduction_steps"]),
        evidence=list(finding["evidence"]),
        bounty_eligible=True,
    )
    return {
        "now": now,
        "case_id": CASE_ID,
        "case_dir": case_dir,
        "finding_dir": fdir,
        "finding": finding_obj,
        "scope": scope,
        "scope_hash": contracts.scope_hash(scope),
        "review": review,
        "program": _program_detail(now),
    }


def _run_pipeline(pack: dict[str, Any], config: LoadedConfig, *, second_opinion: _StubRunner):
    scout = _StubRunner(result=SimpleNamespace(selected=pack["program"]))
    researcher = _StubRunner(
        result=SimpleNamespace(
            case_id=pack["case_id"],
            finding_confirmed=True,
            evidence_refs=["findings/F-001/evidence/poc.txt"],
            researcher_family="llama_cpp",
            summary="confirmed",
        )
    )
    report_writer = _StubRunner(
        result=SimpleNamespace(submission_draft_path=pack["finding_dir"] / "submission_draft.json")
    )
    reviewer = _StubRunner(
        result=SimpleNamespace(
            verdict="pass",
            reviewer_family="google",
            review_record=pack["review"],
        )
    )
    submitter = _StubRunner(result=SimpleNamespace(status="draft_staged"))
    runner = PipelineRunner(
        registry=ProgramRegistry(),
        router=LLMRouter({}, {}),
        scout=scout,
        lead_analyst=_StubRunner(),
        planner=_PlanStub(),
        researcher=researcher,
        fixer=_StubRunner(),
        report_writer=report_writer,
        reviewer=reviewer,
        second_opinion=second_opinion,
        submitter=submitter,
        config=config,
    )
    result = asyncio.run(
        runner.run_case(
            pack["case_id"],
            pack["case_dir"],
            finding_id="F-001",
            finding=pack["finding"],
        )
    )
    return result, submitter


def _build_runtime(
    tmp: Path,
    pack: dict[str, Any],
    *,
    assigned: bool,
    reviewer: _StubRunner,
    second_opinion: _StubRunner,
):
    ws = Path(tmp) / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    config = _make_config(ws, assigned=assigned)
    store = Store(ws / "state" / "pipeline.db")
    fsm = StateMachine(store, scope_age=timedelta(hours=12))
    store.upsert_program(replace(pack["program"], scope_hash=pack["scope_hash"]))
    store.upsert_case(
        CaseRecord(
            case_id=pack["case_id"],
            program_key=PROGRAM_KEY,
            workspace_path=str(pack["case_dir"]),
            scope_hash=pack["scope_hash"],
            metadata={"researcher_family": "llama_cpp"},
        )
    )
    scout = fsm.create_task(
        task_id=f"task-{pack['case_id']}-scout",
        case_id=pack["case_id"],
        role=Role.SCOUT,
        workspace_path=str(pack["case_dir"]),
    )
    researcher = fsm.create_task(
        task_id=f"task-{pack['case_id']}-researcher",
        case_id=pack["case_id"],
        role=Role.RESEARCHER,
        workspace_path=str(pack["case_dir"]),
        parent_id=scout.task_id,
    )
    reviewer_task = fsm.create_task(
        task_id=f"task-{pack['case_id']}-reviewer",
        case_id=pack["case_id"],
        role=Role.REVIEWER,
        workspace_path=str(pack["case_dir"]),
        parent_id=researcher.task_id,
    )
    fake_pipeline = SimpleNamespace(reviewer=reviewer, second_opinion=second_opinion)
    with mock.patch.object(runtime_module, "PipelineRunner", return_value=fake_pipeline):
        run_task = runtime_module._build_task_runner(
            ws,
            store,
            fsm,
            config,
            router=LLMRouter({}, {}),
            registry=ProgramRegistry(),
            proxy_mod=_FakeProxy(),
        )
    return store, fsm, run_task, reviewer_task


class OptionalSecondOpinionTests(unittest.TestCase):
    def test_assignment_helper_matches_config_validation_semantics(self) -> None:
        self.assertTrue(role_has_assignments({"provider": "p"}))
        self.assertTrue(role_has_assignments({"model": "m"}))
        self.assertTrue(role_has_assignments({"family": "f"}))
        self.assertTrue(role_has_assignments({"candidates": [{"provider": "p"}]}))
        self.assertTrue(role_has_assignments({"fallbacks": ({"provider": "p"},)}))
        self.assertFalse(
            role_has_assignments(
                {
                    "min_distinct_families": 2,
                    "exclude_family_of_role": "reviewer",
                    "temperature": 0.1,
                }
            )
        )
        ws = Path(tempfile.gettempdir()) / "synthetic-workspace"
        self.assertFalse(second_opinion_is_assigned(_make_config(ws, assigned=False)))
        self.assertTrue(second_opinion_is_assigned(_make_config(ws, assigned=True)))

    def test_config_validation_optional_second_opinion_unchanged(self) -> None:
        ws = Path(tempfile.gettempdir()) / "synthetic-workspace"
        unassigned = validate_loaded(_make_config(ws, assigned=False))
        self.assertEqual([d for d in unassigned if d.level == "fail"], [])

        providers = {
            "deepseek": {"family": "deepseek", "local": True},
            "qwen": {"family": "qwen", "local": True},
        }
        invalid = LoadedConfig(
            ws,
            ws,
            routing={
                "providers": providers,
                "roles": {
                    "second_opinion": {
                        "provider": "deepseek",
                        "model": "deepseek-reasoner",
                        "candidates": [{"provider": "deepseek", "model": "deepseek-chat"}],
                        "min_distinct_families": 2,
                    }
                },
            },
        )
        failures = [d for d in validate_loaded(invalid) if d.level == "fail"]
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("distinct model families", failures[0].message)

        valid = LoadedConfig(
            ws,
            ws,
            routing={
                "providers": providers,
                "roles": {
                    "second_opinion": {
                        "provider": "deepseek",
                        "model": "deepseek-reasoner",
                        "candidates": [{"provider": "qwen", "model": "qwen3-coder"}],
                        "min_distinct_families": 2,
                    }
                },
            },
        )
        self.assertEqual([d for d in validate_loaded(valid) if d.level == "fail"], [])

    def test_pipeline_runner_skips_unassigned_second_opinion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = _write_case(Path(tmp))
            config = _make_config(Path(tmp) / "ws", assigned=False)
            second_opinion = _StubRunner(exc=AssertionError("second opinion must not run"))
            result, submitter = _run_pipeline(pack, config, second_opinion=second_opinion)
            self.assertEqual(result.status, "awaiting_owner_approval")
            self.assertIsNone(result.second_opinion)
            self.assertEqual(second_opinion.calls, [])
            self.assertEqual(submitter.calls, [])

    def test_pipeline_runner_assigned_second_opinion_runs_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = _write_case(Path(tmp))
            config = _make_config(Path(tmp) / "ws", assigned=True)
            ok = _StubRunner(result=SimpleNamespace(concurring_families=["deepseek", "qwen"]))
            result, _ = _run_pipeline(pack, config, second_opinion=ok)
            self.assertEqual(result.status, "awaiting_owner_approval")
            self.assertIsNotNone(result.second_opinion)
            self.assertEqual(len(ok.calls), 1)

        with tempfile.TemporaryDirectory() as tmp:
            pack = _write_case(Path(tmp))
            config = _make_config(Path(tmp) / "ws", assigned=True)
            failing = _StubRunner(exc=contracts.ContractDenied("second opinion dissented"))
            with self.assertRaisesRegex(contracts.ContractDenied, "dissented"):
                _run_pipeline(pack, config, second_opinion=failing)
            self.assertEqual(len(failing.calls), 1)

    def test_pipeline_runner_with_real_two_family_second_opinion_concurrence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = _write_case(Path(tmp))
            router = LLMRouter(
                {
                    "deepseek": _ScriptedProvider(
                        name="deepseek",
                        family="deepseek",
                        content="Confirmed.\nSECOND OPINION: CONCUR",
                    ),
                    "qwen": _ScriptedProvider(
                        name="qwen",
                        family="qwen",
                        content="Verified.\nSECOND OPINION: CONCUR",
                    ),
                },
                {
                    "second_opinion": LLMRoute(
                        role="second_opinion",
                        provider="deepseek",
                        model="deepseek-reasoner",
                        family="deepseek",
                        min_distinct_families=2,
                    )
                },
                role_candidates={
                    "second_opinion": [
                        RouteCandidate(provider="deepseek", model="deepseek-reasoner", family="deepseek"),
                        RouteCandidate(provider="qwen", model="qwen3-coder", family="qwen"),
                    ]
                },
            )
            result = asyncio.run(
                SecondOpinionRole(router).run(
                    pack["case_dir"],
                    pack["finding_dir"],
                    reviewer_family="google",
                    case_id=pack["case_id"],
                )
            )
            self.assertEqual(sorted(result.concurring_families), ["deepseek", "qwen"])
            self.assertTrue((pack["case_dir"] / "second-opinion.md").is_file())
            self.assertTrue((pack["case_dir"] / "second-opinion.json").is_file())

    def test_runtime_unassigned_reviewer_queues_submitter_without_second_opinion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = _write_case(Path(tmp))
            reviewer = _StubRunner(result=SimpleNamespace(verdict="pass"))
            second_opinion = _StubRunner(exc=AssertionError("second opinion must not run"))
            store, _fsm, run_task, reviewer_task = _build_runtime(
                Path(tmp),
                pack,
                assigned=False,
                reviewer=reviewer,
                second_opinion=second_opinion,
            )
            try:
                status = asyncio.run(run_task(reviewer_task))
                self.assertEqual(status, TaskStatus.DONE)
                tasks = {t.role: t for t in store.list_tasks(case_id=pack["case_id"])}
                self.assertNotIn(Role.SECOND_OPINION, tasks)
                self.assertIn(Role.SUBMITTER, tasks)
                self.assertEqual(tasks[Role.SUBMITTER].parent_id, reviewer_task.task_id)
                self.assertEqual(second_opinion.calls, [])
            finally:
                store.close()

    def test_runtime_legacy_unassigned_second_opinion_task_skips_to_submitter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = _write_case(Path(tmp))
            reviewer = _StubRunner(result=SimpleNamespace(verdict="pass"))
            second_opinion = _StubRunner(exc=AssertionError("second opinion must not run"))
            store, fsm, run_task, reviewer_task = _build_runtime(
                Path(tmp),
                pack,
                assigned=False,
                reviewer=reviewer,
                second_opinion=second_opinion,
            )
            try:
                legacy = fsm.create_task(
                    task_id=f"task-{pack['case_id']}-second_opinion",
                    case_id=pack["case_id"],
                    role=Role.SECOND_OPINION,
                    workspace_path=str(pack["case_dir"]),
                    parent_id=reviewer_task.task_id,
                    idempotency_key=f"second_opinion:{pack['case_id']}",
                )
                status = asyncio.run(run_task(legacy))
                self.assertEqual(status, TaskStatus.DONE)
                tasks = {t.role: t for t in store.list_tasks(case_id=pack["case_id"])}
                self.assertIn(Role.SUBMITTER, tasks)
                self.assertEqual(tasks[Role.SUBMITTER].parent_id, reviewer_task.task_id)
                self.assertEqual(second_opinion.calls, [])
                self.assertFalse((pack["case_dir"] / "second-opinion.md").exists())
                self.assertFalse((pack["case_dir"] / "second-opinion.json").exists())
            finally:
                store.close()

    def test_runtime_assigned_second_opinion_failure_or_missing_family_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = _write_case(Path(tmp))
            reviewer = _StubRunner(result=SimpleNamespace(verdict="pass"))
            second_opinion = _StubRunner(
                exc=contracts.ContractDenied("second opinion requires >= 2 distinct non-reviewer model families")
            )
            store, _fsm, run_task, reviewer_task = _build_runtime(
                Path(tmp),
                pack,
                assigned=True,
                reviewer=reviewer,
                second_opinion=second_opinion,
            )
            try:
                self.assertEqual(asyncio.run(run_task(reviewer_task)), TaskStatus.DONE)
                tasks = {t.role: t for t in store.list_tasks(case_id=pack["case_id"])}
                self.assertIn(Role.SECOND_OPINION, tasks)
                so_task = tasks[Role.SECOND_OPINION]
                self.assertEqual(
                    asyncio.run(run_task(so_task)),
                    TaskStatus.BLOCKED,
                )
                tasks = {t.role: t for t in store.list_tasks(case_id=pack["case_id"])}
                self.assertNotIn(Role.SUBMITTER, tasks)
                self.assertEqual(len(second_opinion.calls), 1)
            finally:
                store.close()

        with tempfile.TemporaryDirectory() as tmp:
            pack = _write_case(Path(tmp))
            review_path = pack["finding_dir"] / "review.json"
            review_data = json.loads(review_path.read_text(encoding="utf-8"))
            review_data.pop("reviewer_family", None)
            review_path.write_text(json.dumps(review_data), encoding="utf-8")
            reviewer = _StubRunner(result=SimpleNamespace(verdict="pass"))
            second_opinion = _StubRunner(exc=AssertionError("missing family must block before running"))
            store, fsm, run_task, reviewer_task = _build_runtime(
                Path(tmp),
                pack,
                assigned=True,
                reviewer=reviewer,
                second_opinion=second_opinion,
            )
            try:
                so_task = fsm.create_task(
                    task_id=f"task-{pack['case_id']}-second_opinion",
                    case_id=pack["case_id"],
                    role=Role.SECOND_OPINION,
                    workspace_path=str(pack["case_dir"]),
                    parent_id=reviewer_task.task_id,
                    idempotency_key=f"second_opinion:{pack['case_id']}",
                )
                self.assertEqual(asyncio.run(run_task(so_task)), TaskStatus.BLOCKED)
                self.assertEqual(second_opinion.calls, [])
            finally:
                store.close()

    def test_submit_gate_without_second_opinion_still_requires_owner_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack = _write_case(Path(tmp))
            now = pack["now"]
            approval = {
                "approver": "owner",
                "case_id": pack["case_id"],
                "finding_id": "F-001",
                "action": "submit-public-report",
                "approved": True,
                "approval_id": "appr-optional-1",
                "consumed": False,
                "scope_hash": pack["scope_hash"],
                "approved_at": now.isoformat(),
            }
            for bad in (None, {}, dict(approval, approver="agent"), dict(approval, approved=False)):
                with self.subTest(bad=bad):
                    with self.assertRaises(contracts.ContractDenied):
                        contracts.submit_gate(
                            pack["case_dir"],
                            pack["finding_dir"],
                            pack["review"],
                            bad,
                            pack["case_id"],
                            "bounty",
                            now=now,
                            second_opinion_required=False,
                            researcher_family="llama_cpp",
                        )
            finding_id, approval_id = contracts.submit_gate(
                pack["case_dir"],
                pack["finding_dir"],
                pack["review"],
                approval,
                pack["case_id"],
                "bounty",
                now=now,
                second_opinion_required=False,
                researcher_family="llama_cpp",
            )
            self.assertEqual((finding_id, approval_id), ("F-001", "appr-optional-1"))
            self.assertFalse((pack["finding_dir"] / "submission.json").exists())
            # Default remains fail-closed when second_opinion_required is omitted.
            with self.assertRaises(contracts.ContractDenied):
                contracts.submit_gate(
                    pack["case_dir"],
                    pack["finding_dir"],
                    pack["review"],
                    approval,
                    pack["case_id"],
                    "bounty",
                    now=now,
                    researcher_family="llama_cpp",
                )

    def test_submitter_optional_path_still_requires_and_consumes_owner_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            pack = _write_case(ws)
            now = pack["now"]
            store = Store(ws / "state" / "pipeline.db")
            try:
                # The program row needs the emitted scope hash for this case.
                store.upsert_program(replace(pack["program"], scope_hash=pack["scope_hash"]))
                store.upsert_case(
                    CaseRecord(
                        case_id=pack["case_id"],
                        program_key=PROGRAM_KEY,
                        workspace_path=str(pack["case_dir"]),
                        scope_hash=pack["scope_hash"],
                    )
                )
                submitter = SubmitterRole(ProgramRegistry(), store=store)
                with self.assertRaises(contracts.ContractDenied):
                    asyncio.run(
                        submitter.run(
                            pack["case_dir"],
                            pack["finding_dir"],
                            case_id=pack["case_id"],
                            platform_id="huntr",
                            handle="ml-inference",
                            review=pack["review"],
                            approval=None,
                            researcher_family="llama_cpp",
                            second_opinion_required=False,
                            now=now,
                        )
                    )

                policy = limits(load_workspace_config(ws))
                materials = disclosure.inventory(pack["case_dir"], pack["finding_dir"])
                manifest = dict(
                    version=1,
                    case=pack["case_id"],
                    finding="F-001",
                    files=materials,
                    recipient=("huntr", "ml-inference", PROGRAM_URL),
                    program=PROGRAM_KEY,
                    scope_hash=pack["scope_hash"],
                    hours=policy.hours(),
                )
                digest = sha256(
                    json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
                ).hexdigest()
                record = ApprovalRecord(
                    "appr-optional-runtime",
                    pack["case_id"],
                    "F-001",
                    "owner",
                    "submit-public-report",
                    True,
                    False,
                    pack["scope_hash"],
                    now,
                )
                store.save_approval(record, material_hash=digest)
                receipt = dict(asdict(record), approved_at=now.isoformat(), material_hash=digest)
                disclosure.export(pack["finding_dir"] / "approval.json", receipt)

                result = asyncio.run(
                    submitter.run(
                        pack["case_dir"],
                        pack["finding_dir"],
                        case_id=pack["case_id"],
                        platform_id="huntr",
                        handle="ml-inference",
                        review=pack["review"],
                        approval=receipt,
                        researcher_family="llama_cpp",
                        second_opinion_required=False,
                        now=now,
                    )
                )
                self.assertEqual(result.status, "draft_staged")
                self.assertTrue((pack["finding_dir"] / "submission.json").is_file())
                with self.assertRaisesRegex(contracts.ContractDenied, "decision is no longer valid"):
                    asyncio.run(
                        submitter.run(
                            pack["case_dir"],
                            pack["finding_dir"],
                            case_id=pack["case_id"],
                            platform_id="huntr",
                            handle="ml-inference",
                            review=pack["review"],
                            approval=receipt,
                            researcher_family="llama_cpp",
                            second_opinion_required=False,
                            now=now,
                        )
                    )
            finally:
                store.close()

    def test_cli_owner_approval_respects_optional_second_opinion_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            pack = _write_case(ws)
            (ws / "config").mkdir(parents=True, exist_ok=True)
            (ws / "config" / "routing.yaml").write_text(
                "providers: {}\n"
                "roles:\n"
                "  second_opinion:\n"
                "    min_distinct_families: 2\n"
                "    exclude_family_of_role: reviewer\n",
                encoding="utf-8",
            )
            store = Store(ws / "state" / "pipeline.db")
            try:
                store.upsert_program(replace(pack["program"], scope_hash=pack["scope_hash"]))
                store.upsert_case(
                    CaseRecord(
                        case_id=pack["case_id"],
                        program_key=PROGRAM_KEY,
                        workspace_path=str(pack["case_dir"]),
                        scope_hash=pack["scope_hash"],
                    )
                )
                # Direct security APIs stay fail-closed by default.
                with self.assertRaises(contracts.ContractDenied):
                    disclosure.approve(
                        store, pack["case_dir"], pack["finding_dir"], None, pack["now"]
                    )
            finally:
                store.close()

            def run_cli(argv: list[str]) -> tuple[int, dict[str, Any]]:
                output = io.StringIO()
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
                    code = cli.main(argv)
                return code, json.loads(output.getvalue())

            approve_args = [
                "approve", "--workspace", str(ws), "--case-id", CASE_ID,
                "--finding-id", "F-001", "--json",
            ]
            code, preview = run_cli(approve_args)
            self.assertEqual(code, 0, preview)
            self.assertTrue(preview["preview"])
            code, approved = run_cli(approve_args + ["--accept", preview["material_hash"]])
            self.assertEqual(code, 0, approved)
            self.assertTrue((pack["finding_dir"] / "approval.json").is_file())

            code, verified = run_cli(
                [
                    "verify", "--kind", "submit", "--case-dir", str(pack["case_dir"]),
                    "--finding-dir", str(pack["finding_dir"]),
                    "--researcher-family", "llama_cpp", "--json",
                ]
            )
            self.assertEqual(code, 0, verified)
            self.assertTrue(verified["ok"])

            # Direct verification remains fail-closed unless the caller explicitly
            # resolves the workspace's optional second-opinion configuration.
            verify_now = utc_now()
            store = Store(ws / "state" / "pipeline.db")
            try:
                with self.assertRaises(contracts.ContractDenied):
                    disclosure.verify(
                        store, pack["case_dir"], pack["finding_dir"], verify_now,
                        author="bounty", family="llama_cpp",
                    )
                disclosure.verify(
                    store, pack["case_dir"], pack["finding_dir"], verify_now,
                    author="bounty", family="llama_cpp", second_opinion_required=False,
                )
            finally:
                store.close()

            # An explicitly assigned second_opinion is never treated as optional:
            # CLI approval must still require its separate review artifact.
            (ws / "config" / "routing.yaml").write_text(
                "providers:\n"
                "  deepseek:\n"
                "    family: deepseek\n"
                "    local: true\n"
                "  qwen:\n"
                "    family: qwen\n"
                "    local: true\n"
                "roles:\n"
                "  second_opinion:\n"
                "    provider: deepseek\n"
                "    model: deepseek-reasoner\n"
                "    candidates:\n"
                "      - provider: qwen\n"
                "        model: qwen3-coder\n"
                "    min_distinct_families: 2\n",
                encoding="utf-8",
            )
            code, denied = run_cli(approve_args)
            self.assertEqual(code, 1)
            self.assertEqual(denied, {"error": "approval_denied"})
            code, denied = run_cli(
                [
                    "verify", "--kind", "submit", "--case-dir", str(pack["case_dir"]),
                    "--finding-dir", str(pack["finding_dir"]),
                    "--researcher-family", "llama_cpp", "--json",
                ]
            )
            self.assertEqual(code, 1)
            self.assertFalse(denied["ok"])


if __name__ == "__main__":
    unittest.main()
