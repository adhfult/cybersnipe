"""ResearcherRole: dynamic-tier harness execution, Watchdog pivoting, and zero-idle handoff."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import BudgetTier, Hypothesis, Role, TaskStatus, WatchdogEvent
from bounty_hunter.core.orchestrator import Orchestrator
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.harnesses.base import (
    AgentHarness,
    EventCallback,
    WorkerOutcome,
    WorkerRequest,
    role_to_default_profile,
)
from bounty_hunter.harnesses.native import NativeHarness
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.roles._common import resolve_role_prompt
from bounty_hunter.security import contracts


@dataclass
class ResearcherResult:
    """Normalized research outcome returned by ``ResearcherRole``."""

    case_id: str
    status: str
    finding_confirmed: bool
    final_tier: BudgetTier
    turns_used: int
    branches_explored: int
    summary: str
    researcher_family: str = ""
    confirmed_hypotheses: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    watchdog_events: list[WatchdogEvent] = field(default_factory=list)
    cost_usd: float = 0.0
    total_tokens: int = 0
    error: Optional[str] = None


def _select_researcher_profile(scope: dict[str, Any], explicit: Optional[str]) -> str:
    if explicit:
        return explicit
    for asset in scope.get("source_assets") or ():
        url = str(asset.get("url") or "").lower()
        if any(tok in url for tok in ("solidity", "foundry", "eth", "defi", "contracts")):
            return "web3_foundry"
    if scope.get("allow_active_testing"):
        return "browser_lp"
    return role_to_default_profile(Role.RESEARCHER)


class ResearcherRole:
    """Executes hypothesis branches via any ``AgentHarness`` with dynamic budgets & zero-idle handoff."""

    def __init__(
        self,
        harness: Optional[AgentHarness] = None,
        *,
        router: Optional[LLMRouter] = None,
        watchdog: Optional[Watchdog] = None,
        budget_scaler: Optional[BudgetScaler] = None,
        store: Optional[Store] = None,
        fsm: Optional[StateMachine] = None,
        orchestrator: Optional[Orchestrator] = None,
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
    ) -> None:
        self.router = router
        self.watchdog = watchdog or Watchdog()
        self.budget_scaler = budget_scaler or BudgetScaler()
        autonomy_cfg = None
        pipeline_cfg = getattr(config, "pipeline", None) if config is not None else None
        if isinstance(pipeline_cfg, Mapping) and isinstance(pipeline_cfg.get("autonomy"), Mapping):
            autonomy_cfg = dict(pipeline_cfg["autonomy"])
        self.harness: AgentHarness = harness or NativeHarness(
            router=router,
            watchdog=self.watchdog,
            budget_scaler=self.budget_scaler,
            autonomy_config=autonomy_cfg,
        )
        self.store = store
        self.fsm = fsm
        self.orchestrator = orchestrator
        self.job_name = job_name
        self.workspace = Path(workspace).resolve() if workspace else None
        self.system_prompt = resolve_role_prompt(
            "researcher",
            router=router,
            job_name=job_name,
            workspace=workspace,
            config=config,
        ).text

    def _resolve_researcher_family(self) -> str:
        if self.router is None:
            return ""
        route = self.router.roles.get("researcher")
        if route is None:
            return ""
        if route.family:
            return route.family.strip().lower()
        prov = self.router.providers.get(route.provider)
        return prov.family.strip().lower() if prov is not None else ""

    async def run(
        self,
        case_id: str,
        case_dir: Path,
        *,
        task_id: str = "",
        profile_name: Optional[str] = None,
        workspace_dir: Optional[Path] = None,
        max_turns: Optional[int] = None,
        timeout_seconds: Optional[float] = None,
        on_event: Optional[EventCallback] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> ResearcherResult:
        """Validate scope, execute hypothesis branches, and trigger zero-idle handoff on NO FINDING."""
        cdir = Path(case_dir).resolve()
        scope_path = cdir / contracts.SCOPE_NAME
        if not scope_path.is_file():
            raise contracts.ContractDenied(f"missing {contracts.SCOPE_NAME} in {cdir}")
        scope = json.loads(scope_path.read_text(encoding="utf-8"))
        contracts.check_cash(scope)

        chk = HypothesisChecklist.from_case_dir(cdir)
        untested = chk.untested_hypotheses()
        if not untested and not chk.hypotheses:
            chk.add_hypothesis(
                Hypothesis(
                    id="H1",
                    statement="Primary hypothesis from scope",
                    status="testing",
                    branch_id="br-1-h1",
                )
            )
            chk.save(cdir)
            first_hyp = chk.hypotheses[0]
        elif untested:
            first_hyp = untested[0]
        else:
            first_hyp = chk.hypotheses[0]

        branch_id = first_hyp.branch_id or f"br-1-{first_hyp.id.lower()}"
        chosen_profile = _select_researcher_profile(scope, profile_name)
        prompt = (
            f"Investigate case `{case_id}` (`{scope.get('program_key') or scope.get('program_name')}`).\n"
            f"allow_active_testing={bool(scope.get('allow_active_testing', False))}\n"
            f"Current hypothesis {first_hyp.id}: {first_hyp.statement}\n"
            f"Plan details: {first_hyp.next_step or first_hyp.approach or 'Trace sink and produce PoC evidence.'}"
        )

        req_meta: dict[str, Any] = dict(metadata) if isinstance(metadata, Mapping) else {}
        if self.workspace:
            req_meta["autonomy_workspace"] = str(self.workspace)

        req = WorkerRequest(
            task_id=task_id or f"researcher-{case_id}",
            case_id=case_id,
            role=Role.RESEARCHER,
            prompt=prompt,
            case_dir=cdir,
            workspace_dir=workspace_dir or cdir,
            profile_name=chosen_profile,
            branch_id=branch_id,
            hypothesis_id=first_hyp.id,
            system_prompt=self.system_prompt,
            max_turns=max_turns,
            timeout_seconds=timeout_seconds,
            metadata=req_meta,
        )

        outcome: WorkerOutcome = await self.harness.execute(req, on_event=on_event)

        updated_chk = HypothesisChecklist.from_case_dir(cdir)
        confirmed = [h for h in updated_chk.hypotheses if h.status == "confirmed"]
        evidence_refs: list[str] = []
        for h in confirmed:
            for ref in h.evidence_refs:
                if ref not in evidence_refs:
                    evidence_refs.append(ref)

        finding_confirmed = bool(confirmed) and outcome.status == "completed"
        settled_status = "completed" if finding_confirmed else (
            "no_finding" if outcome.status in ("no_finding", "killed_by_watchdog", "budget_exceeded") else outcome.status
        )
        if not finding_confirmed and outcome.status == "completed":
            settled_status = "no_finding"

        if self.store is not None:
            if self.store.get_case(case_id) is not None:
                self.store.save_checklist(case_id, updated_chk.to_dict())
            if self.fsm is not None and task_id:
                task = self.store.get_task(task_id)
                if task is not None and task.status == TaskStatus.RUNNING:
                    self.fsm.transition(task_id, TaskStatus.VALIDATING)
                    target_status = TaskStatus.TRIAGE if finding_confirmed else TaskStatus.FAILED
                    self.fsm.transition(
                        task_id,
                        target_status,
                        last_error=None if finding_confirmed else f"NO FINDING: {outcome.summary[:200]}",
                    )

        # Instant zero-idle handoff: wake orchestrator immediately on NO FINDING
        if not finding_confirmed and self.orchestrator is not None:
            self.orchestrator.notify()

        res_family = self._resolve_researcher_family() or str(outcome.metadata.get("family") or "")
        return ResearcherResult(
            case_id=case_id,
            status=settled_status,
            finding_confirmed=finding_confirmed,
            final_tier=outcome.final_tier,
            turns_used=outcome.turns_used,
            branches_explored=outcome.branches_explored,
            summary=outcome.summary,
            researcher_family=res_family,
            confirmed_hypotheses=[h.id for h in confirmed],
            evidence_refs=evidence_refs,
            watchdog_events=list(outcome.watchdog_events),
            cost_usd=outcome.cost_usd,
            total_tokens=outcome.total_tokens,
            error=outcome.error,
        )
