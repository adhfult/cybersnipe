"""End-to-end TDD tests for Wave 3B pipeline roles, unified CLI, and portable systemd units."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import json
import os
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
from unittest import mock

from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import (
    BudgetTier,
    CaseRecord,
    ProgramDetail,
    ProgramSummary,
    Role,
    ScopeAsset,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.orchestrator import Orchestrator
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.discovery.advisory_miner import AdvisoryCandidate
from bounty_hunter.discovery.lead_queue import DiscoveryLead
from bounty_hunter.harnesses.native import NativeHarness
from bounty_hunter.llm.providers.base import LLMProvider
from bounty_hunter.llm.router import (
    FamilyExclusionError,
    InsufficientConsensusError,
    LLMRouter,
    RouteCandidate,
)
from bounty_hunter.llm.types import ChatMessage, Completion, LLMRoute, ToolCall, ToolDef, UsageCost
from bounty_hunter.platforms import (
    HuntrAdapter,
    IntigritiAdapter,
    ProgramRegistry,
)
from bounty_hunter.platforms.duplicates import DuplicateSearchReport, DuplicateSearchService
from bounty_hunter.sandboxes.base import CommandResult, ExecutionSandbox, PreflightResult, SandboxSpec
from bounty_hunter.security import contracts, fix_guard

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "platforms"


def _load_fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class _ScriptedLLMProvider(LLMProvider):

    def __init__(
        self,
        *,
        name: str,
        family: str,
        responses: Sequence[Completion] = (),
        local: bool = True,
    ) -> None:
        self._name = name
        self._family = family
        self._responses = list(responses)
        self._local = local
        self.calls: list[dict[str, Any]] = []

    @property
    def provider_name(self) -> str:
        return self._name

    @property
    def family(self) -> str:
        return self._family

    @property
    def is_local(self) -> bool:
        return self._local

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
        response_format: Optional[Mapping[str, Any]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Completion:
        self.calls.append(
            {
                "messages": list(messages),
                "tools": list(tools),
                "model": model,
                "response_format": response_format,
            }
        )
        if not self._responses:
            return Completion(content="done", model=model, provider=self._name, family=self._family)
        comp = self._responses.pop(0)
        return Completion(
            content=comp.content,
            tool_calls=comp.tool_calls,
            finish_reason=comp.finish_reason,
            model=comp.model or model,
            provider=comp.provider or self._name,
            family=comp.family or self._family,
            usage=comp.usage,
        )


class _LocalCaseSandbox(ExecutionSandbox):
    """Offline ExecutionSandbox obeying reviewer_ro / scout_ro read-only contracts."""

    def __init__(self, spec: SandboxSpec) -> None:
        self._spec = spec

    @property
    def spec(self) -> SandboxSpec:
        return self._spec

    @property
    def is_isolated(self) -> bool:
        return True

    def preflight(self) -> PreflightResult:
        return PreflightResult(ok=True, netns="mock-netns", details="ok")

    def execute(
        self,
        command: str,
        *,
        cwd: Optional[str] = None,
        timeout: Optional[int] = None,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        target_cwd = self.spec.workspace or self.spec.case_dir
        if self.spec.profile_name in ("reviewer_ro", "submitter_ro", "scout_ro"):
            if "rm " in command or "touch /workspace/case" in command:
                return CommandResult(returncode=1, output="Read-only file system")
        if cwd and Path(cwd).is_dir():
            run_cwd = cwd
        elif target_cwd and target_cwd.is_dir():
            run_cwd = str(target_cwd)
        else:
            run_cwd = None
        proc = subprocess.run(
            ["/bin/sh", "-lc", command],
            cwd=run_cwd,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout or 30,
        )
        return CommandResult(returncode=proc.returncode, output=(proc.stdout + proc.stderr))

    def cleanup(self) -> None:
        return None


def _build_offline_registry() -> ProgramRegistry:
    huntr_cat = _load_fixture("huntr_catalog.json")
    ig_progs = _load_fixture("intigriti_programs.json")

    def huntr_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
        if "huntr.com" in url:
            return 200, json.dumps(huntr_cat)
        return 404, "{}"

    def ig_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
        if "api.intigriti.com" in url:
            return 200, json.dumps(ig_progs)
        return 404, "{}"

    reg = ProgramRegistry()
    reg.register(HuntrAdapter(fetcher=huntr_fetch), enabled=True)
    reg.register(IntigritiAdapter(fetcher=ig_fetch), enabled=True)
    return reg


def _make_vuln_repo(repo_dir: Path) -> Path:
    """Create a minimal Python package with a real, fixable path-traversal / authz bug."""
    pkg = repo_dir / "infer_pkg"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "loader.py").write_text(
        "from pathlib import Path\n\n\n"
        "def resolve_model_path(base_dir: str, rel_path: str) -> Path:\n"
        "    return Path(base_dir) / rel_path\n",
        encoding="utf-8",
    )
    tests_dir = repo_dir / "tests"
    tests_dir.mkdir(exist_ok=True)
    (tests_dir / "test_loader.py").write_text(
        "import unittest\n"
        "from infer_pkg.loader import resolve_model_path\n\n"
        "class ExistingTests(unittest.TestCase):\n"
        "    def test_valid_relative(self):\n"
        "        p = resolve_model_path('/tmp/models', 'weights.safetensors')\n"
        "        self.assertTrue(str(p).endswith('weights.safetensors'))\n",
        encoding="utf-8",
    )
    return repo_dir


class RolesEndToEndTests(unittest.TestCase):
    """Full synthetic offline E2E pipeline tests across all 9 roles."""

    def test_scout_selects_day0_and_validates_handoff_and_no_selection_fail_closed(self) -> None:
        from bounty_hunter.roles.scout import ScoutRole

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            case_dir = ws / "cases" / "case-huntr-day0"
            case_dir.mkdir(parents=True)
            store = Store(ws / "pipeline.db")
            try:
                reg = _build_offline_registry()
                scout = ScoutRole(reg, store=store)
                res = asyncio.run(
                    scout.run(
                        "case-huntr-day0",
                        case_dir,
                        handles_by_platform={"huntr": ["ml-inference"], "intigriti": ["eu-bank"]},
                        day0_fresh_keys={"huntr:ml-inference"},
                        pinned_refs={"https://github.com/ml-org/inference": "v1.4.2"},
                    )
                )
                self.assertIsNotNone(res.selected)
                self.assertEqual(res.selected.program_key, "huntr:ml-inference")
                self.assertTrue(res.handoff_valid)
                verified = contracts.verify_scout_handoff(case_dir, "case-huntr-day0")
                self.assertEqual(verified["idempotency_key"], "scout:case-huntr-day0")
                scope = json.loads((case_dir / "scope.json").read_text(encoding="utf-8"))
                self.assertTrue(contracts.check_cash(scope))
                self.assertEqual(scope["source_assets"][0]["ref"], "v1.4.2")

                # Empty catalog -> valid zero-finding handoff with selected: null
                empty_reg = ProgramRegistry()
                empty_case = ws / "cases" / "case-empty"
                empty_case.mkdir(parents=True)
                empty_res = asyncio.run(ScoutRole(empty_reg).run("case-empty", empty_case))
                self.assertIsNone(empty_res.selected)
                empty_handoff = contracts.verify_scout_handoff(empty_case, "case-empty")
                self.assertIsNone(empty_handoff["selected"])
                self.assertTrue(empty_handoff["reason"])
            finally:
                store.close()

    def test_lead_analyst_semantic_triage_and_exclusion_filter(self) -> None:
        from bounty_hunter.roles.lead_analyst import LeadAnalystRole

        reg = _build_offline_registry()
        detail = reg.get_adapter("huntr").fetch_program_detail("ml-inference")
        detail = ProgramDetail(
            summary=detail.summary,
            policy_text=detail.policy_text,
            policy_evidence=detail.policy_evidence,
            cash_paying=detail.cash_paying,
            cash_bounty_verified=detail.cash_bounty_verified,
            allow_active_testing=False,
            accepted_payout_currencies=detail.accepted_payout_currencies,
            exclusions=("DoS / resource exhaustion",),
            assets=detail.assets,
            verified_at=detail.verified_at,
            scope_hash=detail.scope_hash,
        )

        prov = _ScriptedLLMProvider(
            name="local_llama",
            family="llama_cpp",
            responses=[
                Completion(
                    content=json.dumps(
                        {
                            "reachable": True,
                            "confidence": 0.91,
                            "severity": "high",
                            "entry_point": "POST /v1/models/load -> resolve_model_path",
                            "sink": "Path(base_dir) / rel_path without containment check",
                            "caller_chain": ["api.load_handler", "resolve_model_path"],
                            "rationale": "Untrusted rel_path flows directly into Path join without resolve().relative_to().",
                            "ev_multiplier": 1.4,
                        }
                    ),
                    model="qwen3-coder-local",
                    family="llama_cpp",
                ),
                Completion(
                    content=json.dumps(
                        {
                            "reachable": False,
                            "confidence": 0.15,
                            "severity": "low",
                            "disqualified_reason": "dead helper never invoked from external input",
                            "rationale": "Dead code path.",
                        }
                    ),
                    model="qwen3-coder-local",
                    family="llama_cpp",
                ),
            ],
        )
        router = LLMRouter(
            {"local_llama": prov},
            {"lead_analyst": LLMRoute(role="lead_analyst", provider="local_llama", model="qwen3-coder-local", family="llama_cpp")},
        )
        analyst = LeadAnalystRole(router)

        lead_good = DiscoveryLead(
            lead_id="lead-1",
            program_key=detail.program_key,
            lane="ast_sweep",
            title="Path traversal in resolve_model_path",
            trigger_summary="Unvalidated rel_path reaches filesystem open",
            target_asset="https://github.com/ml-org/inference",
            ev_score=8.0,
        )
        lead_excluded = DiscoveryLead(
            lead_id="lead-dos",
            program_key=detail.program_key,
            lane="ast_sweep",
            title="Regex DoS / resource exhaustion in banner parser",
            trigger_summary="DoS / resource exhaustion via huge regex input",
            target_asset="https://github.com/ml-org/inference",
            ev_score=6.0,
        )
        lead_dead = DiscoveryLead(
            lead_id="lead-dead",
            program_key=detail.program_key,
            lane="ast_sweep",
            title="Unused helper pattern match",
            trigger_summary="Unreachable internal helper",
            target_asset="https://github.com/ml-org/inference",
            ev_score=5.0,
        )

        missing = asyncio.run(LeadAnalystRole().analyze_lead(lead_good, program=detail))
        self.assertFalse(missing.accepted)
        self.assertFalse(missing.reachable)
        self.assertEqual(missing.confidence, 0.0)
        self.assertEqual(missing.disqualified_reason, "assessment unavailable")

        triaged = asyncio.run(
            analyst.triage_batch(
                [lead_good, lead_excluded, lead_dead],
                programs={detail.program_key: detail},
                contexts={"lead-1": "def resolve_model_path(base_dir, rel_path): return Path(base_dir) / rel_path"},
            )
        )
        self.assertEqual(len(triaged), 1)
        self.assertEqual(triaged[0].lead.lead_id, "lead-1")
        self.assertTrue(triaged[0].accepted)
        self.assertGreater(triaged[0].adjusted_ev, 5.0)

    def test_planner_sha_cache_and_checklist_generation(self) -> None:
        from bounty_hunter.roles.planner import PlannerRole

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            case_dir = ws / "cases" / "case-plan-1"
            case_dir.mkdir(parents=True)
            plans_dir = ws / "state" / "plans"

            prov = _ScriptedLLMProvider(
                name="deepseek",
                family="deepseek",
                responses=[
                    Completion(
                        content=json.dumps(
                            {
                                "environment_facts": ["Python 3.12 stdlib unittest", "Pinned ref v1.4.2"],
                                "hypotheses": [
                                    {
                                        "id": "H1",
                                        "statement": "Dead auth header parser bypass",
                                        "approach": "Inspect header parser",
                                        "target_asset": "https://github.com/ml-org/inference",
                                        "entry_point": "parse_headers",
                                        "sink": "header_map",
                                        "if_cond": "header parser splits on comma without trim",
                                        "then_impact": "spoofed tenant header",
                                        "where": "infer_pkg/headers.py",
                                        "test": "unittest on parse_headers",
                                        "false_if": "parse_headers does not exist or rejects duplicates",
                                    },
                                    {
                                        "id": "H2",
                                        "statement": "Path traversal in resolve_model_path",
                                        "approach": "Pass ../escape into resolve_model_path",
                                        "target_asset": "https://github.com/ml-org/inference",
                                        "entry_point": "resolve_model_path",
                                        "sink": "Path(base_dir) / rel_path",
                                        "if_cond": "rel_path contains ..",
                                        "then_impact": "arbitrary file read outside base_dir",
                                        "where": "infer_pkg/loader.py:resolve_model_path",
                                        "test": "python3 -c checking resolved path escapes base_dir",
                                        "false_if": "resolved path is confined to base_dir",
                                    },
                                ],
                            }
                        ),
                        model="deepseek-reasoner",
                        family="deepseek",
                    )
                ],
                local=False,
            )
            router = LLMRouter(
                {"deepseek": prov},
                {"planner": LLMRoute(role="planner", provider="deepseek", model="deepseek-reasoner", family="deepseek")},
            )
            planner = PlannerRole(router, cache_dir=plans_dir)
            advisory = AdvisoryCandidate(
                forge="github",
                repo="ml-org/inference",
                sha="deadbeef1234",
                full_sha="deadbeef1234567890",
                date="2026-12-10T00:00:00Z",
                message="fix: sanitize model cache key",
                url="https://github.com/ml-org/inference/commit/deadbeef1234",
                program_hint="ml-inference",
                unified_diff="--- a/infer_pkg/loader.py\n+++ b/infer_pkg/loader.py\n",
            )
            scope = {
                "platform": "huntr",
                "handle": "ml-inference",
                "program_key": "huntr:ml-inference",
                "status": "active",
                "allow_active_testing": False,
                "program_name": "ML Inference",
                "program_url": "https://huntr.com/repos/ml-org/inference",
                "policy_url": "https://huntr.com/repos/ml-org/inference",
                "cash_paying": True,
                "cash_bounty_verified": True,
                "policy_evidence": "Rewards range from $300 to $4,500 USD",
                "verified_at": utc_now().isoformat(),
                "in_scope": [],
                "out_of_scope": [],
                "rate_limits": {},
                "notes": "source-only",
                "source_assets": [{"url": "https://github.com/ml-org/inference", "ref": "v1.4.2", "bounty_eligible": True}],
            }
            (case_dir / "scope.json").write_text(json.dumps(scope), encoding="utf-8")

            first = asyncio.run(planner.plan(case_dir, case_id="case-plan-1", advisory=advisory))
            self.assertFalse(first.cached)
            self.assertTrue((plans_dir / f"{first.sha}.md").is_file())
            self.assertTrue((case_dir / "checklist.json").is_file())
            self.assertTrue((case_dir / "ledger.md").is_file())
            self.assertEqual(len(first.checklist.hypotheses), 2)
            self.assertIn("IF:", first.checklist.hypotheses[1].next_step)

            # Second call with same advisory SHA hits cache -> still only 1 LLM call!
            second = asyncio.run(planner.plan(case_dir, case_id="case-plan-1", advisory=advisory))
            self.assertTrue(second.cached)
            self.assertEqual(len(prov.calls), 1)

    def test_researcher_dynamic_tiers_watchdog_pivot_and_zero_idle_handoff(self) -> None:
        from bounty_hunter.roles.researcher import ResearcherRole

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            store = Store(ws / "state" / "pipeline.db")
            try:
                fsm = StateMachine(store)
                case_dir = ws / "cases" / "case-res-1"
                (case_dir / "evidence").mkdir(parents=True)
                _make_vuln_repo(case_dir / "repo")

                scope = {
                    "platform": "huntr",
                    "handle": "ml-inference",
                    "program_key": "huntr:ml-inference",
                    "status": "active",
                    "allow_active_testing": False,
                    "program_name": "ML Inference",
                    "program_url": "https://huntr.com/repos/ml-org/inference",
                    "policy_url": "https://huntr.com/repos/ml-org/inference",
                    "cash_paying": True,
                    "cash_bounty_verified": True,
                    "policy_evidence": "Rewards range from $300 to $4,500 USD",
                    "verified_at": utc_now().isoformat(),
                    "in_scope": [],
                    "out_of_scope": [],
                    "rate_limits": {},
                    "notes": "source-only",
                    "source_assets": [{"url": "https://github.com/ml-org/inference", "ref": "v1.4.2", "bounty_eligible": True}],
                }
                (case_dir / "scope.json").write_text(json.dumps(scope), encoding="utf-8")

                # Pre-populate checklist with H1 (will hit watchdog loop -> pivot) and H2 (will confirm Tier 0->1->2->3)
                from bounty_hunter.core.models import Hypothesis

                chk = HypothesisChecklist(case_id="case-res-1")
                chk.add_hypothesis(Hypothesis(id="H1", statement="Dead header check", approach="check headers", status="testing", branch_id="br-1-h1"))
                chk.add_hypothesis(Hypothesis(id="H2", statement="Path traversal in resolve_model_path", approach="test traversal", status="untested"))
                chk.save(case_dir)

                ev_file = case_dir / "evidence" / "poc_output.txt"
                ev_file.write_text("TRAVERSAL_CONFIRMED: /tmp/etc/passwd\n", encoding="utf-8")

                # Scripted provider:
                # 3 identical sandbox_exec calls on H1 -> Watchdog kills H1 & pivots to H2!
                # On H2: Tier 0 -> Tier 1 -> Tier 2 -> Tier 3, then finish.
                scripted = _ScriptedLLMProvider(
                    name="researcher_local",
                    family="llama_cpp",
                    responses=[
                        Completion(tool_calls=(ToolCall(id="1", name="sandbox_exec", arguments={"command": "echo no_header"}),)),
                        Completion(tool_calls=(ToolCall(id="2", name="sandbox_exec", arguments={"command": "echo no_header"}),)),
                        Completion(tool_calls=(ToolCall(id="3", name="sandbox_exec", arguments={"command": "echo no_header"}),)),
                        # Now pivoted to H2!
                        Completion(
                            tool_calls=(
                                ToolCall(
                                    id="4",
                                    name="checklist_update",
                                    arguments={
                                        "hypothesis_id": "H2",
                                        "status": "testing",
                                        "unlock_tier": "tier_1",
                                        "reachable_sink": True,
                                        "has_hypothesis": True,
                                    },
                                ),
                            )
                        ),
                        Completion(
                            tool_calls=(
                                ToolCall(
                                    id="5",
                                    name="checklist_update",
                                    arguments={
                                        "hypothesis_id": "H2",
                                        "status": "testing",
                                        "evidence_refs": ["evidence/poc_output.txt"],
                                        "unlock_tier": "tier_2",
                                        "poc_confirmed": True,
                                    },
                                ),
                            )
                        ),
                        Completion(
                            tool_calls=(
                                ToolCall(
                                    id="6",
                                    name="checklist_update",
                                    arguments={
                                        "hypothesis_id": "H2",
                                        "status": "confirmed",
                                        "evidence_refs": ["evidence/poc_output.txt"],
                                        "unlock_tier": "tier_3",
                                        "reliable_poc": True,
                                        "non_duplicate": True,
                                        "cash_eligible": True,
                                    },
                                ),
                            )
                        ),
                        Completion(content="Confirmed path traversal in H2 with Tier 3 evidence."),
                    ],
                )
                router = LLMRouter(
                    {"researcher_local": scripted},
                    {"researcher": LLMRoute(role="researcher", provider="researcher_local", model="qwen3-coder", family="llama_cpp")},
                )
                harness = NativeHarness(
                    router=router,
                    sandbox_factory=_LocalCaseSandbox,
                    watchdog=Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=6),
                    budget_scaler=BudgetScaler(),
                )
                researcher = ResearcherRole(harness=harness, router=router, store=store, fsm=fsm)
                res = asyncio.run(researcher.run("case-res-1", case_dir, workspace_dir=case_dir))
                self.assertTrue(res.finding_confirmed)
                self.assertEqual(res.final_tier, BudgetTier.TIER_3)
                self.assertGreaterEqual(res.branches_explored, 2)
                self.assertEqual(res.researcher_family, "llama_cpp")
                self.assertTrue(any(ev.action.value == "kill_branch" for ev in res.watchdog_events))

                # Verify zero-idle handoff on NO FINDING wakes orchestrator immediately
                case_nf = ws / "cases" / "case-nf"
                case_nf.mkdir(parents=True)
                (case_nf / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
                HypothesisChecklist(case_id="case-nf").save(case_nf)
                nf_provider = _ScriptedLLMProvider(
                    name="researcher_local",
                    family="llama_cpp",
                    responses=[
                        Completion(tool_calls=(ToolCall(id="x1", name="sandbox_exec", arguments={"command": "echo nope"}),)),
                        Completion(tool_calls=(ToolCall(id="x2", name="sandbox_exec", arguments={"command": "echo nope"}),)),
                        Completion(tool_calls=(ToolCall(id="x3", name="sandbox_exec", arguments={"command": "echo nope"}),)),
                    ],
                )
                nf_router = LLMRouter(
                    {"researcher_local": nf_provider},
                    {"researcher": LLMRoute(role="researcher", provider="researcher_local", model="qwen3-coder", family="llama_cpp")},
                )
                orch = Orchestrator(store, fsm)
                orch_notified = False
                orig_notify = orch.notify

                def _spy_notify() -> None:
                    nonlocal orch_notified
                    orch_notified = True
                    orig_notify()

                orch.notify = _spy_notify  # type: ignore[method-assign]
                nf_harness = NativeHarness(router=nf_router, sandbox_factory=_LocalCaseSandbox)
                nf_res = asyncio.run(ResearcherRole(harness=nf_harness, router=nf_router, orchestrator=orch).run("case-nf", case_nf))
                self.assertFalse(nf_res.finding_confirmed)
                self.assertEqual(nf_res.status, "no_finding")
                self.assertTrue(orch_notified)
            finally:
                store.close()

    def test_full_end_to_end_fixer_report_reviewer_second_opinion_approve_submitter(self) -> None:
        from bounty_hunter.roles import PipelineRunner
        from bounty_hunter.roles.fixer import FixerRole
        from bounty_hunter.roles.report_writer import ReportWriterRole
        from bounty_hunter.roles.reviewer import ReviewerRole
        from bounty_hunter.roles.second_opinion import SecondOpinionRole
        from bounty_hunter.roles.submitter import SubmitterRole

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            store = Store(ws / "state" / "pipeline.db")
            try:
                reg = _build_offline_registry()
                adapter = reg.get_adapter("huntr")
                assert adapter is not None
                detail = adapter.fetch_program_detail("ml-inference")
                # Ensure pinned ref on source asset
                pinned_assets = tuple(
                    ScopeAsset(
                        platform=a.platform,
                        program_handle=a.program_handle,
                        asset_type=a.asset_type,
                        identifier=a.identifier,
                        origin=a.origin,
                        paths=a.paths,
                        excluded_paths=a.excluded_paths,
                        ref="v1.4.2",
                        bounty_eligible=a.bounty_eligible,
                        max_severity=a.max_severity,
                        instruction=a.instruction,
                    )
                    for a in detail.assets
                )
                detail = ProgramDetail(
                    summary=detail.summary,
                    policy_text=detail.policy_text,
                    policy_evidence=detail.policy_evidence,
                    cash_paying=detail.cash_paying,
                    cash_bounty_verified=detail.cash_bounty_verified,
                    allow_active_testing=False,
                    accepted_payout_currencies=detail.accepted_payout_currencies,
                    rate_limits=detail.rate_limits,
                    required_headers=detail.required_headers,
                    exclusions=detail.exclusions,
                    assets=pinned_assets,
                    verified_at=detail.verified_at,
                    scope_hash=detail.scope_hash,
                )
                store.upsert_program(detail)

                case_id = "case-e2e-huntr"
                case_dir = ws / "cases" / case_id
                (case_dir / "evidence").mkdir(parents=True)
                (case_dir / "review").mkdir(parents=True)
                repo_dir = _make_vuln_repo(case_dir / "repo")

                finding_id = "F-001"
                finding_dir = case_dir / "findings" / finding_id
                (finding_dir / "evidence").mkdir(parents=True)
                (finding_dir / "evidence" / "repro.txt").write_text(
                    "resolve_model_path('/tmp/models', '../../etc/passwd') -> /tmp/models/../../etc/passwd\n",
                    encoding="utf-8",
                )

                scope_dict = {
                    "platform": "huntr",
                    "handle": "ml-inference",
                    "program_key": "huntr:ml-inference",
                    "status": "active",
                    "allow_active_testing": False,
                    "program_name": detail.summary.name,
                    "program_url": detail.summary.program_url,
                    "policy_url": detail.summary.policy_url,
                    "cash_paying": True,
                    "cash_bounty_verified": True,
                    "policy_evidence": detail.policy_evidence,
                    "verified_at": utc_now().isoformat(),
                    "in_scope": [],
                    "out_of_scope": [],
                    "rate_limits": {},
                    "notes": "source-only Huntr test",
                    "source_assets": [
                        {"url": "https://github.com/ml-org/inference", "ref": "v1.4.2", "bounty_eligible": True}
                    ],
                }
                (case_dir / "scope.json").write_text(json.dumps(scope_dict), encoding="utf-8")
                expected_hash = contracts.scope_hash(scope_dict)
                store.upsert_case(
                    CaseRecord(
                        case_id=case_id,
                        program_key=detail.program_key,
                        workspace_path=str(case_dir),
                        scope_hash=expected_hash,
                    )
                )

                # --- Fixer ---
                patch_text = (
                    "--- a/infer_pkg/loader.py\n"
                    "+++ b/infer_pkg/loader.py\n"
                    "@@ -1,5 +1,11 @@\n"
                    " from pathlib import Path\n"
                    " \n"
                    " \n"
                    " def resolve_model_path(base_dir: str, rel_path: str) -> Path:\n"
                    "-    return Path(base_dir) / rel_path\n"
                    "+    base = Path(base_dir).resolve()\n"
                    "+    candidate = (base / rel_path).resolve()\n"
                    "+    try:\n"
                    "+        candidate.relative_to(base)\n"
                    "+    except ValueError as exc:\n"
                    "+        raise ValueError(f'path escapes base_dir: {rel_path}') from exc\n"
                    "+    return candidate\n"
                )
                fix_test_code = (
                    "import unittest\n"
                    "from infer_pkg.loader import resolve_model_path\n\n"
                    "class RegressionTest(unittest.TestCase):\n"
                    "    def test_rejects_traversal(self):\n"
                    "        with self.assertRaises(ValueError):\n"
                    "            resolve_model_path('/tmp/models', '../../etc/passwd')\n"
                )
                fixer_prov = _ScriptedLLMProvider(
                    name="anthropic",
                    family="anthropic",
                    responses=[
                        Completion(
                            content=json.dumps(
                                {
                                    "files_changed": ["infer_pkg/loader.py"],
                                    "rationale": "Canonicalize base_dir and candidate with resolve() and enforce relative_to containment.",
                                    "fix_patch": patch_text,
                                    "test_command": "python3 -m unittest discover -s fix-test -p 'test_*.py'",
                                    "test_files": {"test_regression.py": fix_test_code},
                                }
                            ),
                            model="claude-sonnet-4-5",
                            family="anthropic",
                        )
                    ],
                    local=False,
                )
                # --- ReportWriter ---
                writer_prov = _ScriptedLLMProvider(
                    name="anthropic",
                    family="anthropic",
                    responses=[
                        Completion(
                            content=json.dumps(
                                {
                                    "root_cause": "infer_pkg/loader.py:resolve_model_path joins rel_path without path containment.",
                                    "impact": "Arbitrary file read outside base_dir when loading untrusted model manifests.",
                                }
                            ),
                            model="claude-sonnet-4-5",
                            family="anthropic",
                        )
                    ],
                    local=False,
                )
                # --- Reviewer (distinct family: google, NOT llama_cpp!) ---
                reviewer_prov = _ScriptedLLMProvider(
                    name="gemini",
                    family="google",
                    responses=[
                        Completion(
                            content=json.dumps(
                                {
                                    "verdict": "pass",
                                    "notes": "Independently verified traversal PoC and before/after regression fix test.",
                                }
                            ),
                            model="gemini-2.5-pro",
                            family="google",
                        )
                    ],
                    local=False,
                )
                # --- SecondOpinion (2 distinct non-google families: deepseek + qwen) ---
                so_deepseek = _ScriptedLLMProvider(
                    name="deepseek",
                    family="deepseek",
                    responses=[
                        Completion(
                            content="Verified containment logic and reproduction.\nSECOND OPINION: CONCUR",
                            model="deepseek-reasoner",
                            family="deepseek",
                        )
                    ],
                    local=False,
                )
                so_qwen = _ScriptedLLMProvider(
                    name="openrouter",
                    family="qwen",
                    responses=[
                        Completion(
                            content="Confirmed OSV non-duplicate status and patch.\nSECOND OPINION: CONCUR",
                            model="qwen/qwen3-coder",
                            family="qwen",
                        )
                    ],
                    local=False,
                )

                router = LLMRouter(
                    {
                        "anthropic": fixer_prov,
                        "anthropic_writer": writer_prov,
                        "gemini": reviewer_prov,
                        "deepseek": so_deepseek,
                        "openrouter": so_qwen,
                    },
                    {
                        "fixer": LLMRoute(role="fixer", provider="anthropic", model="claude-sonnet-4-5", family="anthropic"),
                        "report_writer": LLMRoute(role="report_writer", provider="anthropic_writer", model="claude-sonnet-4-5", family="anthropic"),
                        "reviewer": LLMRoute(role="reviewer", provider="gemini", model="gemini-2.5-pro", family="google"),
                        "second_opinion": LLMRoute(
                            role="second_opinion",
                            provider="deepseek",
                            model="deepseek-reasoner",
                            family="deepseek",
                            min_distinct_families=2,
                        ),
                    },
                    role_candidates={
                        "second_opinion": [
                            RouteCandidate(provider="deepseek", model="deepseek-reasoner", family="deepseek"),
                            RouteCandidate(provider="openrouter", model="qwen/qwen3-coder", family="qwen"),
                        ]
                    },
                )

                # Moving ref must fail closed in Fixer
                with self.assertRaises(ValueError):
                    asyncio.run(
                        FixerRole(router, sandbox_factory=_LocalCaseSandbox).run(
                            finding_dir,
                            repo_dir=repo_dir,
                            finding_id=finding_id,
                            pinned_ref="main",
                            vulnerability_summary="Path traversal",
                        )
                    )

                fix_res = asyncio.run(
                    FixerRole(router, sandbox_factory=_LocalCaseSandbox).run(
                        finding_dir,
                        repo_dir=repo_dir,
                        finding_id=finding_id,
                        pinned_ref="v1.4.2",
                        vulnerability_summary="Path traversal in resolve_model_path",
                        available_toolchains={"python"},
                    )
                )
                self.assertTrue(fix_res.applied)
                self.assertNotEqual(fix_res.fix_record["before"]["exit_code"], 0)
                self.assertEqual(fix_res.fix_record["after"]["exit_code"], 0)
                fix_guard.verify_fix(finding_dir)

                # DuplicateSearchService with offline fetcher (OSV + GHSA + GitHub Issues empty)
                def dup_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 15.0):
                    if "osv.dev" in url:
                        return 200, json.dumps({"vulns": []})
                    if "advisories" in url:
                        return 200, json.dumps([])
                    if "search/issues" in url:
                        return 200, json.dumps({"items": []})
                    return 404, "{}"

                dup_svc = DuplicateSearchService(fetcher=dup_fetch)
                from bounty_hunter.core.models import FindingRecord

                finding_rec = FindingRecord(
                    finding_id=finding_id,
                    case_id=case_id,
                    title="Path traversal in resolve_model_path allows arbitrary model path escape",
                    asset="https://github.com/ml-org/inference",
                    scope_entry="https://github.com/ml-org/inference",
                    severity="high",
                    summary="resolve_model_path joins untrusted relative path without containment.",
                    confirmed_impact="Arbitrary local file read outside base_dir.",
                    reproduction_steps=[
                        "Call resolve_model_path('/tmp/models', '../../etc/passwd')",
                        "Observe returned path resolves outside /tmp/models",
                    ],
                    evidence=["evidence/repro.txt"],
                    bounty_eligible=True,
                    fix_attached=True,
                )
                with mock.patch.object(dup_svc, "search", return_value=DuplicateSearchReport(
                    hits=(), sources_queried=("one",), errors={"two": "unavailable"},
                )):
                    partial = asyncio.run(ReportWriterRole(reg, duplicate_service=dup_svc).run(
                        case_dir, finding_dir, detail=detail, finding=finding_rec,
                    ))
                    packet = json.loads(partial.finding_json_path.read_text())
                    self.assertEqual(packet["duplicate_check"]["status"], "incomplete")
                    self.assertIsNone(partial.submission_draft_path)
                    self.assertFalse((finding_dir / "submission_draft.json").exists())

                rw_res = asyncio.run(
                    ReportWriterRole(reg, router=router, duplicate_service=dup_svc).run(
                        case_dir,
                        finding_dir,
                        detail=detail,
                        finding=finding_rec,
                        fix_record=fix_res.fix_record,
                        cwe="CWE-22",
                    )
                )
                self.assertTrue((finding_dir / "report.md").is_file())
                self.assertTrue((finding_dir / "reproduction.md").is_file())
                self.assertTrue((finding_dir / "finding.json").is_file())
                self.assertTrue((finding_dir / "submission_draft.json").is_file())
                self.assertEqual(rw_res.submission_draft["status"], "draft")

                # Reviewer must reject same family as researcher
                with self.assertRaises(FamilyExclusionError):
                    asyncio.run(
                        ReviewerRole(router, sandbox_factory=_LocalCaseSandbox).run(
                            case_dir,
                            finding_dir,
                            case_id=case_id,
                            finding_id=finding_id,
                            researcher_family="google",
                        )
                    )

                # Reviewer with distinct family (researcher was llama_cpp -> reviewer is google)
                rev_res = asyncio.run(
                    ReviewerRole(router, sandbox_factory=_LocalCaseSandbox).run(
                        case_dir,
                        finding_dir,
                        case_id=case_id,
                        finding_id=finding_id,
                        researcher_family="llama_cpp",
                        poc_command="python3 -c \"import sys; sys.path.insert(0, 'repo'); from infer_pkg.loader import resolve_model_path; assert '..' in str(resolve_model_path('/tmp/m', '../../etc/passwd'))\"",
                        repo_dir=repo_dir,
                    )
                )
                self.assertEqual(rev_res.verdict, "pass")
                self.assertEqual(rev_res.reviewer_family, "google")
                self.assertTrue((finding_dir / "review.json").is_file())

                # SecondOpinion requires >= 2 distinct non-reviewer families
                so_res = asyncio.run(
                    SecondOpinionRole(router).run(
                        case_dir,
                        finding_dir,
                        reviewer_family="google",
                    )
                )
                self.assertEqual(sorted(so_res.concurring_families), ["deepseek", "qwen"])
                self.assertTrue((case_dir / "second-opinion.md").is_file())

                # Submitter MUST fail closed without approval
                submitter = SubmitterRole(reg, store=store)
                with self.assertRaises(contracts.ContractDenied):
                    asyncio.run(
                        submitter.run(
                            case_dir,
                            finding_dir,
                            case_id=case_id,
                            platform_id="huntr",
                            review=rev_res.review_record,
                            approval=None,
                        )
                    )

                # A different registry snapshot cannot authorize the case.
                from bounty_hunter.cli import main as cli_main
                from bounty_hunter.security import disclosure
                args = ["approve", "--workspace", str(ws), "--case-id", case_id, "--finding-id", finding_id]
                self.assertEqual(cli_main(args), 1)
                self.assertFalse((finding_dir / "approval.json").exists())
                store.conn.execute("UPDATE programs SET scope_hash=? WHERE program_key=?",
                                   (expected_hash, detail.program_key))
                preview = disclosure.approve(store, case_dir, finding_dir, None, utc_now())
                self.assertEqual(cli_main(args), 0)
                self.assertFalse((finding_dir / "approval.json").exists())
                self.assertEqual(cli_main(args + ["--accept", preview["material_hash"]]), 0)
                approval_data = json.loads((finding_dir / "approval.json").read_text(encoding="utf-8"))
                self.assertEqual(approval_data["scope_hash"], expected_hash)
                self.assertFalse(approval_data["consumed"])

                # Explicit submit mode and target URLs are refused before consuming approval.
                for rejected in ({"mode": "submit"}, {"target_submit_url": "https://example.test/"}):
                    with self.subTest(rejected=rejected):
                        with self.assertRaisesRegex(contracts.ContractDenied, "local drafts"):
                            asyncio.run(
                                submitter.run(
                                    case_dir,
                                    finding_dir,
                                    case_id=case_id,
                                    platform_id="huntr", handle="ml-inference",
                                    review=rev_res.review_record,
                                    approval=approval_data,
                                    **rejected,
                                )
                            )
                        self.assertFalse((finding_dir / "submission.json").exists())
                approval_row = store.conn.execute(
                    "SELECT consumed FROM approvals WHERE approval_id = ?",
                    (approval_data["approval_id"],),
                ).fetchone()
                self.assertIsNotNone(approval_row)
                self.assertEqual(int(approval_row[0]), 0)

                # Submitter passes gate, consumes approval atomically, stages draft
                sub_res = asyncio.run(
                    submitter.run(
                        case_dir,
                        finding_dir,
                        case_id=case_id,
                        platform_id="huntr", handle="ml-inference",
                        review=rev_res.review_record,
                        approval=approval_data,
                    )
                )
                self.assertEqual(sub_res.status, "draft_staged")
                self.assertEqual(sub_res.finding_id, finding_id)
                self.assertEqual(sub_res.approval_id, approval_data["approval_id"])
                staged = json.loads((finding_dir / "submission.json").read_text(encoding="utf-8"))
                self.assertEqual(staged["status"], "draft")
                self.assertNotIn("attempted_at", staged)

                # Canonical URL validation via ProgramRegistry
                self.assertEqual(
                    submitter.validate_submitted_url(
                        "huntr",
                        "https://huntr.com/bounties/11111111-2222-3333-4444-555555555555",
                    ),
                    "https://huntr.com/bounties/11111111-2222-3333-4444-555555555555",
                )
                with self.assertRaises(contracts.ContractDenied):
                    submitter.validate_submitted_url("huntr", "https://evil.example/bounties/123")

                # Keep the recipient and material identical to isolate replay protection.
                with self.assertRaisesRegex(contracts.ContractDenied, "decision is no longer valid"):
                    asyncio.run(submitter.run(
                        case_dir, finding_dir, case_id=case_id, platform_id="huntr", handle="ml-inference",
                        review=rev_res.review_record, approval=approval_data,
                    ))

                # Verify SecondOpinion fails closed if < 2 non-reviewer families exist
                router_one_fam = LLMRouter(
                    {"deepseek": so_deepseek},
                    {
                        "second_opinion": LLMRoute(
                            role="second_opinion",
                            provider="deepseek",
                            model="deepseek-reasoner",
                            family="deepseek",
                            min_distinct_families=2,
                        )
                    },
                )
                with self.assertRaises(InsufficientConsensusError):
                    asyncio.run(SecondOpinionRole(router_one_fam).run(case_dir, finding_dir, reviewer_family="google"))

                # Verify SecondOpinion fails closed if any non-reviewer family dissents
                dissent_qwen = _ScriptedLLMProvider(
                    name="openrouter",
                    family="qwen",
                    responses=[
                        Completion(
                            content="Preconditions unrealistic.\nSECOND OPINION: DISSENT",
                            model="qwen/qwen3-coder",
                            family="qwen",
                        )
                    ],
                    local=False,
                )
                concur_deepseek = _ScriptedLLMProvider(
                    name="deepseek",
                    family="deepseek",
                    responses=[
                        Completion(
                            content="Looks solid.\nSECOND OPINION: CONCUR",
                            model="deepseek-reasoner",
                            family="deepseek",
                        )
                    ],
                    local=False,
                )
                router_dissent = LLMRouter(
                    {"deepseek": concur_deepseek, "openrouter": dissent_qwen},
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
                            RouteCandidate(provider="openrouter", model="qwen/qwen3-coder", family="qwen"),
                        ]
                    },
                )
                with self.assertRaises(contracts.ContractDenied):
                    asyncio.run(SecondOpinionRole(router_dissent).run(case_dir, finding_dir, reviewer_family="google"))

                # External destinations always fail before any browser work.
                browser = mock.AsyncMock()
                with self.assertRaisesRegex(contracts.ContractDenied, "local drafts"):
                    asyncio.run(SubmitterRole(reg, store=store, browser_worker=browser).run(
                        case_dir, finding_dir, case_id=case_id, platform_id="huntr",
                        review=rev_res.review_record, approval=approval_data,
                        target_submit_url="https://example.test/"))
                browser.run_job.assert_not_called()

                # The pipeline needs an explicit finding and an independently executed check.
                runner_case = ws / "cases" / "case-runner-e2e"
                runner_case.mkdir(parents=True)
                runner_repo = _make_vuln_repo(runner_case / "repo")
                runner_ev = runner_case / "findings" / "F-RUN" / "evidence"
                runner_ev.mkdir(parents=True)
                (runner_ev / "poc.txt").write_text("repro confirmed\n", encoding="utf-8")

                # Re-seed providers for PipelineRunner run_case
                lead_prov = _ScriptedLLMProvider(
                    name="local_llama",
                    family="llama_cpp",
                    responses=[
                        Completion(
                            content=json.dumps(
                                {
                                    "reachable": True,
                                    "confidence": 0.9,
                                    "severity": "high",
                                    "entry_point": "resolve_model_path",
                                    "sink": "Path join",
                                    "caller_chain": ["resolve_model_path"],
                                    "rationale": "Reachable path traversal.",
                                    "ev_multiplier": 1.2,
                                }
                            ),
                            model="qwen3-coder",
                            family="llama_cpp",
                        )
                    ],
                )
                plan_prov = _ScriptedLLMProvider(
                    name="deepseek_plan",
                    family="deepseek",
                    responses=[
                        Completion(
                            content=json.dumps(
                                {
                                    "environment_facts": ["Python 3.12"],
                                    "hypotheses": [
                                        {
                                            "id": "H1",
                                            "statement": "Path traversal in resolve_model_path",
                                            "approach": "Test .. traversal",
                                            "target_asset": "https://github.com/ml-org/inference",
                                            "entry_point": "resolve_model_path",
                                            "sink": "Path(base_dir) / rel_path",
                                            "if_cond": "rel_path has ..",
                                            "then_impact": "escapes base_dir",
                                            "where": "infer_pkg/loader.py",
                                            "test": "python3 unittest",
                                            "false_if": "contained",
                                        }
                                    ],
                                }
                            ),
                            model="deepseek-reasoner",
                            family="deepseek",
                        )
                    ],
                    local=False,
                )
                res_prov = _ScriptedLLMProvider(
                    name="local_res",
                    family="llama_cpp",
                    responses=[
                        Completion(
                            tool_calls=(
                                ToolCall(
                                    id="r1",
                                    name="checklist_update",
                                    arguments={
                                        "hypothesis_id": "H1",
                                        "status": "confirmed",
                                        "evidence_refs": ["findings/F-RUN/evidence/poc.txt"],
                                    },
                                ),
                            )
                        ),
                        Completion(content="Path traversal in resolve_model_path"),
                    ],
                )
                fix_prov2 = _ScriptedLLMProvider(
                    name="anthropic",
                    family="anthropic",
                    responses=[
                        Completion(
                            content=json.dumps(
                                {
                                    "files_changed": ["infer_pkg/loader.py"],
                                    "rationale": "Canonicalize base_dir and candidate with resolve() and enforce relative_to containment.",
                                    "fix_patch": patch_text,
                                    "test_command": "python3 -m unittest discover -s fix-test -p 'test_*.py'",
                                    "test_files": {"test_regression.py": fix_test_code},
                                }
                            ),
                            model="claude-sonnet-4-5",
                            family="anthropic",
                        )
                    ],
                    local=False,
                )
                rw_prov2 = _ScriptedLLMProvider(
                    name="anthropic_writer",
                    family="anthropic",
                    responses=[
                        Completion(
                            content=json.dumps(
                                {
                                    "root_cause": "Path join without containment.",
                                    "impact": "Arbitrary file read outside base_dir.",
                                }
                            ),
                            model="claude-sonnet-4-5",
                            family="anthropic",
                        )
                    ],
                    local=False,
                )
                rev_prov2 = _ScriptedLLMProvider(
                    name="gemini",
                    family="google",
                    responses=[
                        Completion(
                            content=json.dumps({"verdict": "pass", "notes": "Verified PoC and fix."}),
                            model="gemini-2.5-pro",
                            family="google",
                        )
                    ],
                    local=False,
                )
                so_d2 = _ScriptedLLMProvider(
                    name="deepseek",
                    family="deepseek",
                    responses=[Completion(content="Confirmed.\nSECOND OPINION: CONCUR", model="deepseek-reasoner", family="deepseek")],
                    local=False,
                )
                so_q2 = _ScriptedLLMProvider(
                    name="openrouter",
                    family="qwen",
                    responses=[Completion(content="Confirmed.\nSECOND OPINION: CONCUR", model="qwen/qwen3-coder", family="qwen")],
                    local=False,
                )
                pipe_router = LLMRouter(
                    {
                        "local_llama": lead_prov,
                        "deepseek_plan": plan_prov,
                        "local_res": res_prov,
                        "anthropic": fix_prov2,
                        "anthropic_writer": rw_prov2,
                        "gemini": rev_prov2,
                        "deepseek": so_d2,
                        "openrouter": so_q2,
                    },
                    {
                        "lead_analyst": LLMRoute(role="lead_analyst", provider="local_llama", model="qwen3-coder", family="llama_cpp"),
                        "planner": LLMRoute(role="planner", provider="deepseek_plan", model="deepseek-reasoner", family="deepseek"),
                        "researcher": LLMRoute(role="researcher", provider="local_res", model="qwen3-coder", family="llama_cpp"),
                        "fixer": LLMRoute(role="fixer", provider="anthropic", model="claude-sonnet-4-5", family="anthropic"),
                        "report_writer": LLMRoute(role="report_writer", provider="anthropic_writer", model="claude-sonnet-4-5", family="anthropic"),
                        "reviewer": LLMRoute(role="reviewer", provider="gemini", model="gemini-2.5-pro", family="google"),
                        "second_opinion": LLMRoute(role="second_opinion", provider="deepseek", model="deepseek-reasoner", family="deepseek", min_distinct_families=2),
                    },
                    role_candidates={
                        "second_opinion": [
                            RouteCandidate(provider="deepseek", model="deepseek-reasoner", family="deepseek"),
                            RouteCandidate(provider="openrouter", model="qwen/qwen3-coder", family="qwen"),
                        ]
                    },
                )
                from bounty_hunter.roles.lead_analyst import LeadAnalystRole
                from bounty_hunter.roles.planner import PlannerRole
                from bounty_hunter.roles.researcher import ResearcherRole
                from bounty_hunter.roles.scout import ScoutRole

                runner = PipelineRunner(
                    registry=reg,
                    router=pipe_router,
                    store=store,
                    scout=ScoutRole(reg, store=store),
                    lead_analyst=LeadAnalystRole(pipe_router),
                    planner=PlannerRole(pipe_router, cache_dir=ws / "state" / "plans"),
                    researcher=ResearcherRole(
                        harness=NativeHarness(router=pipe_router, sandbox_factory=_LocalCaseSandbox),
                        router=pipe_router,
                        store=store,
                    ),
                    fixer=FixerRole(pipe_router, sandbox_factory=_LocalCaseSandbox),
                    report_writer=ReportWriterRole(reg, router=pipe_router, duplicate_service=dup_svc),
                    reviewer=ReviewerRole(pipe_router, sandbox_factory=_LocalCaseSandbox),
                    second_opinion=SecondOpinionRole(pipe_router),
                )
                pipe_res = asyncio.run(
                    runner.run_case(
                        "case-runner-e2e",
                        runner_case,
                        handles_by_platform={"huntr": ["ml-inference"]},
                        pinned_refs={"https://github.com/ml-org/inference": "v1.4.2"},
                        leads=[
                            DiscoveryLead(
                                lead_id="lead-run-1",
                                program_key="huntr:ml-inference",
                                lane="ast_sweep",
                                title="Path traversal in resolve_model_path",
                                trigger_summary="Unvalidated rel_path reaches Path join",
                                target_asset="https://github.com/ml-org/inference",
                                ev_score=8.0,
                            )
                        ],
                        repo_dir=runner_repo,
                        finding_id="F-RUN",
                        finding=replace(finding_rec, case_id="case-runner-e2e", finding_id="F-RUN",
                                        evidence=["evidence/poc.txt"], fix_attached=False),
                        poc_command="cd repo && python3 -m unittest discover -s tests",
                    )
                )
                self.assertEqual(pipe_res.status, "awaiting_owner_approval")
                self.assertTrue(pipe_res.reviewer.review_record["independent_reproduction"])
                # Replay the already completed upstream stages without an explicit finding.
                with mock.patch.object(runner.scout, "run", return_value=pipe_res.scout), \
                        mock.patch.object(runner.planner, "plan", return_value=pipe_res.planner), \
                        mock.patch.object(runner.researcher, "run", return_value=pipe_res.researcher), \
                        mock.patch.object(runner.report_writer, "run") as writer:
                    incomplete = asyncio.run(runner.run_case(
                        "case-runner-e2e", runner_case, finding_id="F-RUN",
                    ))
                    self.assertEqual(incomplete.status, "incomplete_finding")
                    writer.assert_not_called()
                self.assertIsNotNone(pipe_res.second_opinion)

                # A newly generated workspace previews cleanly but has no registered owner decision.
                rc_app2 = cli_main(
                    ["approve", "--workspace", str(ws), "--case-id", "case-runner-e2e", "--finding-id", "F-RUN"]
                )
                self.assertEqual(rc_app2, 0)
                self.assertFalse((runner_case / "findings" / "F-RUN" / "approval.json").exists())
                rc_ver = cli_main(
                    [
                        "verify",
                        "--kind",
                        "submit",
                        "--case-dir",
                        str(runner_case),
                        "--case-id",
                        "case-runner-e2e",
                        "--finding-dir",
                        str(runner_case / "findings" / "F-RUN"),
                        "--researcher-family",
                        "llama_cpp",
                    ]
                )
                self.assertEqual(rc_ver, 1)
            finally:
                store.close()


class UnifiedCLITests(unittest.TestCase):
    """Tests for bounty-hunter CLI subcommands and portable ops/systemd units."""

    def test_cli_doctor_reports_sg_newgrp_warning_and_llama_health(self) -> None:
        from bounty_hunter.cli import main as cli_main

        class _HealthHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/health":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"status":"ok"}')
                else:
                    self.send_response(404)
                    self.end_headers()

            def log_message(self, format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), _HealthHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                (ws / "state" / "researcher-proxies").mkdir(parents=True)
                os.chmod(ws / "state" / "researcher-proxies", 0o700)

                def _fake_which(name: str) -> Optional[str]:
                    if name == "ast-grep":
                        return None
                    if name == "sg":
                        return "/usr/bin/sg"
                    if name == "bwrap":
                        return "/usr/bin/bwrap"
                    if name == "rg":
                        return "/usr/bin/rg"
                    return None

                buf_out: list[str] = []
                with mock.patch("shutil.which", side_effect=_fake_which):
                    with mock.patch("sys.stdout") as fake_stdout:
                        fake_stdout.write = lambda s: buf_out.append(s)
                        rc = cli_main(
                            [
                                "doctor",
                                "--workspace",
                                str(ws),
                                "--llama-url",
                                f"http://127.0.0.1:{port}/health",
                                "--json",
                            ]
                        )
                self.assertIn(rc, (0, 1))
                payload = json.loads("".join(buf_out))
                checks = {c["name"]: c for c in payload["checks"]}
                self.assertEqual(checks["python"]["status"], "ok")
                self.assertIn("newgrp", checks["ast-grep"]["detail"].lower())
                self.assertEqual(checks["llama_cpp"]["status"], "ok")
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_sync_diff_status_board_tick_run_and_verify(self) -> None:
        from bounty_hunter.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fixtures_dir = ws / "fixtures"
            fixtures_dir.mkdir(parents=True)
            # Copy huntr fixture for offline sync
            (fixtures_dir / "huntr_catalog.json").write_text(
                (FIXTURES / "huntr_catalog.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )

            # 1. sync offline
            rc = cli_main(["sync", "--workspace", str(ws), "--fixtures-dir", str(fixtures_dir)])
            self.assertEqual(rc, 0)

            # 2. diff
            diff_out: list[str] = []
            with mock.patch("sys.stdout") as out:
                out.write = lambda s: diff_out.append(s)
                rc = cli_main(["diff", "--workspace", str(ws), "--json"])
            self.assertEqual(rc, 0)
            diff_json = json.loads("".join(diff_out))
            self.assertIn("diffs", diff_json)

            # 3. seed a case & task in store and test status / board / tick --dry-run / run --dry-run --once
            store = Store(ws / "state" / "pipeline.db")
            try:
                fsm = StateMachine(store)
                prog = ProgramDetail(
                    summary=ProgramSummary(
                        platform="huntr",
                        handle="ml-inference",
                        name="ML Inference",
                        program_url="https://huntr.com/repos/ml-org/inference",
                        policy_url="https://huntr.com/repos/ml-org/inference",
                        submission_state="open",
                        offers_bounties=True,
                        resolved_report_count=10,
                        max_payout=4500,
                    ),
                    policy_text="Rewards up to $4500",
                    policy_evidence="Rewards up to $4500",
                    cash_paying=True,
                    cash_bounty_verified=True,
                    allow_active_testing=False,
                    assets=(
                        ScopeAsset(
                            platform="huntr",
                            program_handle="ml-inference",
                            asset_type="source",
                            identifier="https://github.com/ml-org/inference",
                            ref="v1.4.2",
                            bounty_eligible=True,
                        ),
                    ),
                    verified_at=utc_now(),
                    scope_hash="abc123",
                )
                store.upsert_program(prog)
                case_dir = ws / "cases" / "case-cli-1"
                case_dir.mkdir(parents=True)
                store.upsert_case(
                    CaseRecord(
                        case_id="case-cli-1",
                        program_key="huntr:ml-inference",
                        workspace_path=str(case_dir),
                        scope_hash="abc123",
                    )
                )
                t = fsm.create_task(
                    task_id="task-cli-1",
                    case_id="case-cli-1",
                    role=Role.SCOUT,
                    workspace_path=str(case_dir),
                )
                fsm.transition(t.task_id, TaskStatus.QUEUED)
            finally:
                store.close()

            status_out: list[str] = []
            with mock.patch("sys.stdout") as out:
                out.write = lambda s: status_out.append(s)
                rc = cli_main(["status", "--workspace", str(ws), "--json"])
            self.assertEqual(rc, 0)
            st_json = json.loads("".join(status_out))
            self.assertEqual(st_json["tasks_by_status"]["queued"], 1)

            board_out: list[str] = []
            with mock.patch("sys.stdout") as out:
                out.write = lambda s: board_out.append(s)
                rc = cli_main(["board", "--workspace", str(ws), "--status", "queued", "--role", "scout", "--json"])
            self.assertEqual(rc, 0)
            bd_json = json.loads("".join(board_out))
            self.assertEqual(len(bd_json["tasks"]), 1)

            # tick & run keep live dispatch OFF by default without state/scout_dispatch.enabled
            tick_out: list[str] = []
            with mock.patch("sys.stdout") as out:
                out.write = lambda s: tick_out.append(s)
                rc = cli_main(["tick", "--workspace", str(ws), "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            tk_json = json.loads("".join(tick_out))
            self.assertFalse(tk_json["dispatch_enabled"])
            self.assertTrue(tk_json["dry_run"])

            run_out: list[str] = []
            with mock.patch("sys.stdout") as out:
                out.write = lambda s: run_out.append(s)
                rc = cli_main(["run", "--workspace", str(ws), "--once", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            rn_json = json.loads("".join(run_out))
            self.assertFalse(rn_json["dispatch_enabled"])

            # verify subcommand fails closed on missing handoff
            rc_bad = cli_main(["verify", "--kind", "scout", "--case-dir", str(case_dir), "--case-id", "case-cli-1"])
            self.assertEqual(rc_bad, 1)

    def test_portable_systemd_units_exist_and_have_no_hardcoded_user_paths(self) -> None:
        systemd_dir = REPO_ROOT / "ops" / "systemd"
        expected = ("bounty-hunter.service", "bounty-hunter-sync.service", "bounty-hunter-sync.timer")
        for fname in expected:
            fpath = systemd_dir / fname
            self.assertTrue(fpath.is_file(), f"missing {fpath}")
            content = fpath.read_text(encoding="utf-8")
            self.assertNotIn("/home/adhfult", content)
            self.assertNotIn("/var/lib/hermes", content)
            if fname.endswith(".service"):
                self.assertIn("%h", content)
                self.assertIn("BOUNTY_WORKSPACE", content)


class Wave3BHardeningRegressionTests(unittest.TestCase):
    """Regressions for Wave 3B audit findings (#60)."""

    def test_fixer_runs_inside_offline_sandbox_and_fails_closed_on_preflight(self) -> None:
        from bounty_hunter.roles.fixer import FixerRole

        seen_specs: list[SandboxSpec] = []

        class _FailingPreflightSandbox(_LocalCaseSandbox):
            def __init__(self, spec: SandboxSpec) -> None:
                super().__init__(spec)
                seen_specs.append(spec)

            def preflight(self) -> PreflightResult:
                return PreflightResult(ok=False, details="bwrap missing")

        prov = _ScriptedLLMProvider(
            name="anthropic",
            family="anthropic",
            responses=[
                Completion(
                    content=json.dumps(
                        {
                            "files_changed": ["infer_pkg/loader.py"],
                            "rationale": "Canonicalize base_dir and candidate with resolve() and enforce relative_to containment.",
                            "fix_patch": "--- a/infer_pkg/loader.py\n+++ b/infer_pkg/loader.py\n@@ -1 +1 @@\n-a\n+b\n",
                            "test_command": "python3 -m unittest discover -s fix-test",
                            "test_files": {"test_regression.py": "import unittest\n"},
                        }
                    ),
                    model="claude-sonnet-4-5",
                    family="anthropic",
                )
            ],
            local=False,
        )
        router = LLMRouter(
            {"anthropic": prov},
            {"fixer": LLMRoute(role="fixer", provider="anthropic", model="claude-sonnet-4-5", family="anthropic")},
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = _make_vuln_repo(root / "repo")
            fdir = root / "finding"
            with self.assertRaises(fix_guard.FixError):
                asyncio.run(
                    FixerRole(router, sandbox_factory=_FailingPreflightSandbox).run(
                        fdir,
                        repo_dir=repo,
                        finding_id="F-1",
                        pinned_ref="v1.4.2",
                        vulnerability_summary="Path traversal",
                        available_toolchains={"python"},
                    )
                )
            self.assertEqual(len(seen_specs), 1)
            self.assertFalse(seen_specs[0].allow_proxy)
            self.assertEqual(seen_specs[0].workspace_mode, "rw")

    def test_reviewer_uses_sandbox_workspace_case_cwd_when_isolated(self) -> None:
        from bounty_hunter.roles.reviewer import ReviewerRole

        recorded_cwds: list[Optional[str]] = []

        class _SpySandbox(_LocalCaseSandbox):
            def execute(
                self,
                command: str,
                *,
                cwd: Optional[str] = None,
                timeout: Optional[int] = None,
                stdin_data: Optional[str] = None,
            ) -> CommandResult:
                recorded_cwds.append(cwd)
                return CommandResult(returncode=0, output="ok")

        prov = _ScriptedLLMProvider(
            name="gemini",
            family="google",
            responses=[
                Completion(
                    content=json.dumps({"verdict": "pass", "notes": "Verified inside /workspace/case."}),
                    model="gemini-2.5-pro",
                    family="google",
                )
            ] * 3,
            local=False,
        )
        router = LLMRouter(
            {"gemini": prov},
            {"reviewer": LLMRoute(role="reviewer", provider="gemini", model="gemini-2.5-pro", family="google")},
        )
        with tempfile.TemporaryDirectory() as tmp:
            cdir = Path(tmp) / "cases" / "c1"
            fdir = cdir / "findings" / "F-1"
            (fdir / "evidence").mkdir(parents=True)
            (fdir / "evidence" / "poc.txt").write_text("ok\n", encoding="utf-8")
            (fdir / "report.md").write_text("# report\n", encoding="utf-8")
            (fdir / "reproduction.md").write_text("# repro\n", encoding="utf-8")
            (fdir / "finding.json").write_text(
                json.dumps(
                    {
                        "id": "F-1",
                        "evidence": ["evidence/poc.txt"],
                        "duplicate_check": {
                            "status": "completed",
                            "queries": ["q"],
                            "sources": "osv",
                            "results": "none",
                        },
                    }
                ),
                encoding="utf-8",
            )
            (cdir / "scope.json").write_text(
                json.dumps(
                    {
                        "platform": "huntr",
                        "handle": "ml",
                        "program_key": "huntr:ml",
                        "status": "active",
                        "allow_active_testing": False,
                        "program_name": "ML",
                        "program_url": "https://huntr.com/repos/ml/x",
                        "policy_url": "https://huntr.com/repos/ml/x",
                        "cash_paying": True,
                        "cash_bounty_verified": True,
                        "policy_evidence": "Rewards $500",
                        "verified_at": utc_now().isoformat(),
                        "in_scope": [],
                        "out_of_scope": [],
                        "rate_limits": {},
                        "notes": "source",
                        "source_assets": [{"url": "https://github.com/ml/x", "ref": "v1.0", "bounty_eligible": True}],
                    }
                ),
                encoding="utf-8",
            )
            res = asyncio.run(
                ReviewerRole(router, sandbox_factory=_SpySandbox).run(
                    cdir,
                    fdir,
                    case_id="c1",
                    finding_id="F-1",
                    researcher_family="llama_cpp",
                    poc_command="python3 -c 'print(1)'",
                )
            )
            self.assertEqual(res.verdict, "pass")
            self.assertEqual(recorded_cwds, ["/workspace/case"])
            reviewer = ReviewerRole(router, sandbox_factory=_SpySandbox)
            fields = dict(case_id="c1", finding_id="F-1", researcher_family="llama_cpp")
            skipped = asyncio.run(reviewer.run(cdir, fdir, **fields))
            self.assertEqual(skipped.verdict, "fail")
            self.assertFalse(skipped.review_record["independent_reproduction"])
            self.assertEqual(recorded_cwds, ["/workspace/case"])
            packet = json.loads((fdir / "finding.json").read_text())
            packet["duplicate_check"]["errors"] = {"source": "incomplete"}
            (fdir / "finding.json").write_text(json.dumps(packet))
            incomplete = asyncio.run(reviewer.run(cdir, fdir, poc_command="test", **fields))
            self.assertEqual(incomplete.verdict, "fail")
            self.assertFalse(incomplete.review_record["duplicate_check_confirmed"])

    def test_build_scope_dict_fails_closed_when_verified_at_missing(self) -> None:
        from bounty_hunter.roles._common import build_scope_dict

        detail = ProgramDetail(
            summary=ProgramSummary(
                platform="huntr",
                handle="ml",
                name="ML",
                program_url="https://huntr.com/repos/ml/x",
                policy_url="https://huntr.com/repos/ml/x",
                submission_state="open",
                offers_bounties=True,
            ),
            policy_evidence="$500",
            cash_paying=True,
            cash_bounty_verified=True,
            verified_at=None,
        )
        with self.assertRaises(ValueError):
            build_scope_dict(detail)

    def test_cli_approve_rejects_traversal_and_sync_records_scope_diffs_for_unverified_details(self) -> None:
        from bounty_hunter.cli import main as cli_main

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            # 1. approve rejects path traversal
            rc1 = cli_main(["approve", "--workspace", str(ws), "--case-id", "../escape", "--finding-id", "F-1"])
            self.assertEqual(rc1, 1)
            rc2 = cli_main(["approve", "--workspace", str(ws), "--case-id", "case-1", "--finding-id", "../../evil"])
            self.assertEqual(rc2, 1)

            # 2. sync records scope_diffs even when adapter.fetch_program_detail returns empty assets
            fixtures_dir = ws / "fixtures"
            fixtures_dir.mkdir(parents=True)
            (fixtures_dir / "bugcrowd_engagements.json").write_text(
                (FIXTURES / "bugcrowd_engagements.json").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            rc_sync = cli_main(["sync", "--workspace", str(ws), "--fixtures-dir", str(fixtures_dir)])
            self.assertEqual(rc_sync, 0)
            diff_out: list[str] = []
            with mock.patch("sys.stdout") as out:
                out.write = lambda s: diff_out.append(s)
                rc_diff = cli_main(["diff", "--workspace", str(ws), "--json"])
            self.assertEqual(rc_diff, 0)
            payload = json.loads("".join(diff_out))
            self.assertGreaterEqual(payload["count"], 1)
