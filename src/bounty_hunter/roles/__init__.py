"""End-to-end v3 pipeline roles and ``PipelineRunner`` orchestrator."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence

from bounty_hunter.core.config import role_has_assignments, second_opinion_is_assigned
from bounty_hunter.core.models import FindingRecord, ProgramDetail
from bounty_hunter.core.store import Store
from bounty_hunter.discovery.advisory_miner import AdvisoryCandidate
from bounty_hunter.discovery.lead_queue import DiscoveryLead
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.platforms.registry import ProgramRegistry
from bounty_hunter.roles.fixer import FixerResult, FixerRole
from bounty_hunter.roles.lead_analyst import LeadAnalysis, LeadAnalystRole
from bounty_hunter.roles.planner import PlannerResult, PlannerRole
from bounty_hunter.roles.report_writer import ReportWriterResult, ReportWriterRole
from bounty_hunter.roles.researcher import ResearcherResult, ResearcherRole
from bounty_hunter.roles.reviewer import ReviewerResult, ReviewerRole
from bounty_hunter.roles.scout import ScoutResult, ScoutRole
from bounty_hunter.roles.second_opinion import SecondOpinionResult, SecondOpinionRole
from bounty_hunter.roles.submitter import SubmitterResult, SubmitterRole
from bounty_hunter.sandboxes.workspace import validate_case_id
from bounty_hunter.security import contracts


@dataclass
class PipelineResult:
    """Aggregated result across all executed v3 pipeline stages."""

    case_id: str
    status: str  # no_selection | no_finding | incomplete_finding | review_failed | awaiting_owner_approval | draft_staged
    scout: Optional[ScoutResult] = None
    lead_analyses: list[LeadAnalysis] = field(default_factory=list)
    planner: Optional[PlannerResult] = None
    researcher: Optional[ResearcherResult] = None
    fixer: Optional[FixerResult] = None
    report_writer: Optional[ReportWriterResult] = None
    reviewer: Optional[ReviewerResult] = None
    second_opinion: Optional[SecondOpinionResult] = None
    submitter: Optional[SubmitterResult] = None


def _verified_source_ref(
    case_dir: Path, detail: ProgramDetail, finding: FindingRecord, research: ResearcherResult,
) -> str:
    """Require a supplied packet matching the confirmed evidence and the exact pinned asset."""
    fields = (finding.title, finding.summary, finding.confirmed_impact, finding.severity)
    if (not all(isinstance(v, str) and v.strip() for v in fields)
            or not finding.reproduction_steps
            or not all(isinstance(step, str) and step.strip() for step in finding.reproduction_steps)
            or not finding.evidence or finding.bounty_eligible is not True
            or finding.scope_entry != finding.asset):
        return ""
    prefix = f"findings/{finding.finding_id}/"
    confirmed = {ref.removeprefix(prefix) for ref in research.evidence_refs if isinstance(ref, str)}
    if not all(isinstance(ref, str) and ref in confirmed for ref in finding.evidence):
        return ""
    scope = contracts._load_json(case_dir / contracts.SCOPE_NAME)
    contracts.check_cash(scope)
    if scope.get("program_key") != detail.program_key:
        return ""
    # The scout writes a source-only scope. Never borrow a ref from a different asset.
    refs = {
        source["ref"] for source in scope["source_assets"]
        if source["url"] == finding.asset and source.get("bounty_eligible") is True
    }
    return refs.pop() if len(refs) == 1 else ""


def _router_role_is_assigned(router: Any, role_name: str) -> bool:
    """Fallback assignment check when no routing config snapshot is available."""
    roles_map = getattr(router, "roles", None)
    if isinstance(roles_map, Mapping):
        route = roles_map.get(role_name)
        if route is not None and role_has_assignments(
            {
                "provider": getattr(route, "provider", ""),
                "model": getattr(route, "model", ""),
                "family": getattr(route, "family", ""),
            }
        ):
            return True
    for attr, key in (("_role_candidates", "candidates"), ("_role_fallbacks", "fallbacks")):
        mapping = getattr(router, attr, None)
        if isinstance(mapping, Mapping) and role_has_assignments(
            {key: mapping.get(role_name, ())}
        ):
            return True
    return False


def _second_opinion_required(config: Any, router: Any) -> bool:
    if config is not None:
        routing = config.routing if hasattr(config, "routing") else config
        if isinstance(routing, Mapping) and isinstance(routing.get("roles"), Mapping):
            return second_opinion_is_assigned(routing)
    return _router_role_is_assigned(router, "second_opinion")


class PipelineRunner:
    """Orchestrates Scout -> LeadAnalyst -> Planner -> Researcher -> Fixer -> ReportWriter -> Reviewer -> SecondOpinion/Submitter."""

    def __init__(
        self,
        *,
        registry: ProgramRegistry,
        router: LLMRouter,
        store: Optional[Store] = None,
        scout: Optional[ScoutRole] = None,
        lead_analyst: Optional[LeadAnalystRole] = None,
        planner: Optional[PlannerRole] = None,
        researcher: Optional[ResearcherRole] = None,
        fixer: Optional[FixerRole] = None,
        report_writer: Optional[ReportWriterRole] = None,
        reviewer: Optional[ReviewerRole] = None,
        second_opinion: Optional[SecondOpinionRole] = None,
        submitter: Optional[SubmitterRole] = None,
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
    ) -> None:
        self.registry = registry
        self.router = router
        self.store = store
        self.job_name = job_name
        prompt_kw: dict[str, Any] = {"job_name": job_name, "workspace": workspace, "config": config}
        self.scout = scout or ScoutRole(registry, store=store, router=router, **prompt_kw)
        self.lead_analyst = lead_analyst or LeadAnalystRole(router, **prompt_kw)
        self.planner = planner or PlannerRole(router, **prompt_kw)
        self.researcher = researcher or ResearcherRole(router=router, store=store, **prompt_kw)
        self.fixer = fixer or FixerRole(router, **prompt_kw)
        self.report_writer = report_writer or ReportWriterRole(registry, router=router, **prompt_kw)
        self.reviewer = reviewer or ReviewerRole(router, **prompt_kw)
        self.second_opinion = second_opinion or SecondOpinionRole(router, **prompt_kw)
        self.submitter = submitter or SubmitterRole(registry, store=store, **prompt_kw)
        self.second_opinion_required = _second_opinion_required(config, router)

    async def run_case(
        self,
        case_id: str,
        case_dir: Path,
        *,
        handles_by_platform: Optional[Mapping[str, Sequence[str]]] = None,
        day0_fresh_keys: Optional[Iterable[str]] = None,
        pinned_refs: Optional[Mapping[str, str]] = None,
        leads: Sequence[DiscoveryLead] = (),
        advisory: Optional[AdvisoryCandidate] = None,
        repo_dir: Optional[Path] = None,
        finding_id: str = "F-001",
        finding: Optional[FindingRecord] = None,
        poc_command: Optional[str] = None,
        approval: Optional[Mapping[str, Any]] = None,
    ) -> PipelineResult:
        """Withhold drafting unless an explicit finding matches the confirmed case evidence."""
        cdir = Path(case_dir).resolve()
        scout_res = await self.scout.run(
            case_id,
            cdir,
            handles_by_platform=handles_by_platform,
            day0_fresh_keys=day0_fresh_keys,
            pinned_refs=pinned_refs,
        )
        if scout_res.selected is None:
            return PipelineResult(case_id=case_id, status="no_selection", scout=scout_res)

        detail: ProgramDetail = scout_res.selected
        analyses: list[LeadAnalysis] = []
        top_lead: Optional[DiscoveryLead] = None
        brief = ""
        if leads:
            analyses = await self.lead_analyst.triage_batch(
                leads,
                programs={detail.program_key: detail},
                case_id=case_id,
            )
            if analyses:
                top_lead = analyses[0].lead
                brief = analyses[0].brief

        plan_res = await self.planner.plan(
            cdir,
            case_id=case_id,
            lead=top_lead,
            advisory=advisory,
            lead_brief=brief,
        )

        res_result = await self.researcher.run(case_id, cdir, workspace_dir=cdir)
        result = PipelineResult(
            case_id=case_id, status="no_finding", scout=scout_res, lead_analyses=analyses,
            planner=plan_res, researcher=res_result,
        )
        if not res_result.finding_confirmed:
            return result

        result.status = "incomplete_finding"
        if (finding is None or finding.case_id != case_id or res_result.case_id != case_id
                or finding.finding_id != finding_id):
            return result
        pinned_ref = _verified_source_ref(cdir, detail, finding, res_result)
        if not pinned_ref:
            return result

        fdir = cdir / "findings" / validate_case_id(finding_id)
        for ref in finding.evidence:
            contracts._checked_evidence_file(fdir, ref)

        if repo_dir is not None:
            result.fixer = await self.fixer.run(
                fdir,
                repo_dir=repo_dir,
                finding_id=finding_id,
                pinned_ref=pinned_ref,
                vulnerability_summary=res_result.summary,
                case_id=case_id,
            )

        fix_res = result.fixer
        result.report_writer = await self.report_writer.run(
            cdir,
            fdir,
            detail=detail,
            finding=finding,
            fix_record=fix_res.fix_record if (fix_res and fix_res.applied) else None,
        )

        if result.report_writer.submission_draft_path is None:
            return result

        result.reviewer = await self.reviewer.run(
            cdir,
            fdir,
            case_id=case_id,
            finding_id=finding_id,
            researcher_family=res_result.researcher_family,
            poc_command=poc_command,
            repo_dir=repo_dir,
        )
        if result.reviewer.verdict != "pass":
            result.status = "review_failed"
            return result

        if self.second_opinion_required:
            result.second_opinion = await self.second_opinion.run(
                cdir,
                fdir,
                reviewer_family=result.reviewer.reviewer_family,
                case_id=case_id,
            )

        if approval is None:
            result.status = "awaiting_owner_approval"
            return result

        result.submitter = await self.submitter.run(
            cdir,
            fdir,
            case_id=case_id,
            platform_id=detail.summary.platform,
            handle=detail.summary.handle,
            review=result.reviewer.review_record,
            approval=approval,
            researcher_family=res_result.researcher_family,
            second_opinion_required=self.second_opinion_required,
        )
        result.status = result.submitter.status
        return result


__all__ = [
    "FixerResult",
    "FixerRole",
    "LeadAnalysis",
    "LeadAnalystRole",
    "PipelineResult",
    "PipelineRunner",
    "PlannerResult",
    "PlannerRole",
    "ReportWriterResult",
    "ReportWriterRole",
    "ResearcherResult",
    "ResearcherRole",
    "ReviewerResult",
    "ReviewerRole",
    "ScoutResult",
    "ScoutRole",
    "SecondOpinionResult",
    "SecondOpinionRole",
    "SubmitterResult",
    "SubmitterRole",
]
