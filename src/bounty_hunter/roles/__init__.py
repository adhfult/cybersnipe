"""End-to-end v3 pipeline roles and ``PipelineRunner`` orchestrator."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence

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


@dataclass
class PipelineResult:
    """Aggregated result across all executed v3 pipeline stages."""

    case_id: str
    status: str  # no_selection | no_finding | review_failed | awaiting_owner_approval | draft_staged
    scout: Optional[ScoutResult] = None
    lead_analyses: list[LeadAnalysis] = field(default_factory=list)
    planner: Optional[PlannerResult] = None
    researcher: Optional[ResearcherResult] = None
    fixer: Optional[FixerResult] = None
    report_writer: Optional[ReportWriterResult] = None
    reviewer: Optional[ReviewerResult] = None
    second_opinion: Optional[SecondOpinionResult] = None
    submitter: Optional[SubmitterResult] = None


class PipelineRunner:
    """Orchestrates Scout -> LeadAnalyst -> Planner -> Researcher -> Fixer -> ReportWriter -> Reviewer -> SecondOpinion."""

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
        poc_command: Optional[str] = None,
        approval: Optional[Mapping[str, Any]] = None,
    ) -> PipelineResult:
        """Execute the fail-closed pipeline up to owner-approval gate (and Submitter if pre-approved)."""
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
        if not res_result.finding_confirmed:
            return PipelineResult(
                case_id=case_id,
                status="no_finding",
                scout=scout_res,
                lead_analyses=analyses,
                planner=plan_res,
                researcher=res_result,
            )

        fdir = cdir / "findings" / finding_id
        (fdir / "evidence").mkdir(parents=True, exist_ok=True)

        pinned_ref = ""
        if pinned_refs:
            pinned_ref = next((v for v in pinned_refs.values() if v), "")
        if not pinned_ref:
            for a in detail.assets:
                if a.ref:
                    pinned_ref = a.ref
                    break

        fix_res: Optional[FixerResult] = None
        if repo_dir is not None and pinned_ref:
            fix_res = await self.fixer.run(
                fdir,
                repo_dir=repo_dir,
                finding_id=finding_id,
                pinned_ref=pinned_ref,
                vulnerability_summary=res_result.summary,
                case_id=case_id,
            )

        import shutil

        normalized_evidence: list[str] = []
        prefix = f"findings/{finding_id}/"
        for ref in res_result.evidence_refs:
            rel = ref[len(prefix) :] if ref.startswith(prefix) else ref
            if rel.startswith("evidence/"):
                dst = fdir / rel
                src = cdir / ref
                if not dst.exists() and src.is_file() and not src.is_symlink():
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dst)
                if rel not in normalized_evidence:
                    normalized_evidence.append(rel)

        primary_asset = (
            next((a.identifier for a in detail.assets if a.bounty_eligible), "")
            or detail.summary.program_url
        )
        finding_rec = FindingRecord(
            finding_id=finding_id,
            case_id=case_id,
            title=res_result.summary[:120] or f"Verified vulnerability in {detail.summary.name}",
            asset=primary_asset,
            scope_entry=primary_asset,
            severity="high",
            summary=res_result.summary or "Verified security vulnerability.",
            confirmed_impact=res_result.summary or "Confirmed impact with reproducible PoC.",
            reproduction_steps=["See reproduction.md and evidence artifacts."],
            evidence=normalized_evidence or ["evidence/poc.txt"],
            bounty_eligible=True,
            fix_attached=bool(fix_res and fix_res.applied),
        )
        rw_res = await self.report_writer.run(
            cdir,
            fdir,
            detail=detail,
            finding=finding_rec,
            fix_record=fix_res.fix_record if (fix_res and fix_res.applied) else None,
        )

        rev_res = await self.reviewer.run(
            cdir,
            fdir,
            case_id=case_id,
            finding_id=finding_id,
            researcher_family=res_result.researcher_family,
            poc_command=poc_command,
            repo_dir=repo_dir,
        )
        if rev_res.verdict != "pass":
            return PipelineResult(
                case_id=case_id,
                status="review_failed",
                scout=scout_res,
                lead_analyses=analyses,
                planner=plan_res,
                researcher=res_result,
                fixer=fix_res,
                report_writer=rw_res,
                reviewer=rev_res,
            )

        so_res = await self.second_opinion.run(
            cdir,
            fdir,
            reviewer_family=rev_res.reviewer_family,
            case_id=case_id,
        )

        if approval is None:
            return PipelineResult(
                case_id=case_id,
                status="awaiting_owner_approval",
                scout=scout_res,
                lead_analyses=analyses,
                planner=plan_res,
                researcher=res_result,
                fixer=fix_res,
                report_writer=rw_res,
                reviewer=rev_res,
                second_opinion=so_res,
            )

        sub_res = await self.submitter.run(
            cdir,
            fdir,
            case_id=case_id,
            platform_id=detail.summary.platform,
            handle=detail.summary.handle,
            review=rev_res.review_record,
            approval=approval,
            researcher_family=res_result.researcher_family,
        )
        return PipelineResult(
            case_id=case_id,
            status=sub_res.status,
            scout=scout_res,
            lead_analyses=analyses,
            planner=plan_res,
            researcher=res_result,
            fixer=fix_res,
            report_writer=rw_res,
            reviewer=rev_res,
            second_opinion=so_res,
            submitter=sub_res,
        )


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
