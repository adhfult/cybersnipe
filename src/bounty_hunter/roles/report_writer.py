"""ReportWriterRole (Tier 3): duplicate/exclusion verification and platform-native report packet."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.core.models import FindingRecord, ProgramDetail
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage
from bounty_hunter.platforms.duplicates import DuplicateSearchReport, DuplicateSearchService
from bounty_hunter.platforms.registry import ProgramRegistry
from bounty_hunter.roles._common import parse_json_object, resolve_role_prompt
from bounty_hunter.security import contracts


@dataclass
class ReportWriterResult:
    """Generated finding report artifacts and duplicate check outcome."""

    finding_id: str
    finding_json_path: Path
    report_md_path: Path
    reproduction_md_path: Path
    submission_draft_path: Optional[Path]
    submission_draft: dict[str, Any]
    duplicate_report: DuplicateSearchReport
    potential_duplicate: bool = False
    excluded_reason: str = ""
    artifacts: list[str] = field(default_factory=list)


def _check_exclusions(finding: FindingRecord, detail: ProgramDetail) -> Optional[str]:
    haystack = f"{finding.title} {finding.summary} {finding.confirmed_impact} {finding.asset}".lower()
    for exc in detail.exclusions:
        cleaned = str(exc or "").strip().lower()
        if not cleaned:
            continue
        if cleaned in haystack:
            return str(exc)
        tokens = [t for t in re.split(r"[\s/,_-]+", cleaned) if len(t) >= 4]
        if tokens and all(tok in haystack for tok in tokens):
            return str(exc)
    return None


class ReportWriterRole:
    """Assembles ``report.md``, ``reproduction.md``, ``finding.json``, and ``submission_draft.json``."""

    def __init__(
        self,
        registry: ProgramRegistry,
        *,
        router: Optional[LLMRouter] = None,
        duplicate_service: Optional[DuplicateSearchService] = None,
        role_name: str = "report_writer",
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
    ) -> None:
        self.registry = registry
        self.router = router
        self.duplicate_service = duplicate_service or DuplicateSearchService()
        self.role_name = role_name
        self.job_name = job_name
        self.system_prompt = resolve_role_prompt(
            role_name,
            router=router,
            job_name=job_name,
            workspace=workspace,
            config=config,
        ).text

    async def run(
        self,
        case_dir: Path,
        finding_dir: Path,
        *,
        detail: ProgramDetail,
        finding: FindingRecord,
        fix_record: Optional[Mapping[str, Any]] = None,
        cwe: str = "",
        cvss_vector: str = "",
        extra_fields: Optional[Mapping[str, Any]] = None,
        block_on_duplicate: bool = True,
        task_id: str = "",
    ) -> ReportWriterResult:
        """Run duplicate/exclusion checks and emit platform-native report + draft files."""
        cdir = Path(case_dir).resolve()
        fdir = Path(finding_dir).resolve()
        fdir.mkdir(parents=True, exist_ok=True)
        if fdir.name != finding.finding_id:
            raise contracts.ContractDenied(
                f"finding_dir name {fdir.name!r} must match finding_id {finding.finding_id!r}"
            )

        excluded = _check_exclusions(finding, detail)
        if excluded is not None:
            raise contracts.ContractDenied(f"finding falls under program exclusion: {excluded}")

        adapter = self.registry.get_adapter(detail.summary.platform, require_enabled=False)
        if adapter is None:
            raise contracts.ContractDenied(f"unknown platform {detail.summary.platform!r}")

        for ev_rel in finding.evidence:
            contracts._checked_evidence_file(fdir, ev_rel)

        terms = finding.title
        repo_slug = finding.asset if "/" in finding.asset else ""
        dup_report = await self.duplicate_service.search(
            adapter=adapter,
            handle=detail.summary.handle,
            terms=terms,
            repo=repo_slug,
            limit=10,
        )
        high_sim = [h for h in dup_report.hits if h.similarity >= 0.85]
        if block_on_duplicate and high_sim:
            raise contracts.ContractDenied(
                f"potential duplicate detected ({high_sim[0].source}: {high_sim[0].url})"
            )

        root_cause_note = finding.summary
        impact_note = finding.confirmed_impact
        if self.router is not None and self.role_name in self.router.roles:
            messages = [
                ChatMessage(
                    role="system",
                    content=(
                        f"{self.system_prompt}\n\n"
                        "Return ONLY a JSON object with keys: root_cause (str) and impact (str)."
                    ),
                ),
                ChatMessage(
                    role="user",
                    content=json.dumps(
                        {
                            "platform": adapter.platform_id,
                            "title": finding.title,
                            "asset": finding.asset,
                            "severity": finding.severity,
                            "summary": finding.summary,
                            "confirmed_impact": finding.confirmed_impact,
                            "evidence": list(finding.evidence),
                            "fix_attached": bool(fix_record),
                        },
                        indent=2,
                    ),
                ),
            ]
            completion = await self.router.complete(
                self.role_name,
                messages,
                case_id=finding.case_id,
                task_id=task_id,
                response_format={"type": "json_object"},
            )
            refined = parse_json_object(completion.content)
            if isinstance(refined.get("root_cause"), str) and refined["root_cause"].strip():
                root_cause_note = refined["root_cause"].strip()
            if isinstance(refined.get("impact"), str) and refined["impact"].strip():
                impact_note = refined["impact"].strip()

        sources_str = ", ".join(dup_report.sources_queried)
        complete = bool(sources_str.strip()) and not dup_report.errors
        if dup_report.hits:
            results_summary = "; ".join(
                f"{h.source}:{h.identifier or h.url} ({h.similarity:.2f})" for h in dup_report.hits[:5]
            )
        elif complete:
            results_summary = "no matching prior reports or advisories found"
        else:
            results_summary = "search incomplete, duplicate status unknown"
        dup_check_dict = {
            "status": "completed" if complete else "incomplete",
            "queries": [terms],
            "sources": sources_str,
            "results": results_summary,
            "errors": dict(dup_report.errors),
        }

        updated_finding = replace(
            finding,
            summary=root_cause_note,
            confirmed_impact=impact_note,
            reproduction_steps=list(finding.reproduction_steps),
            evidence=list(finding.evidence),
            duplicate_check=dup_check_dict,
            fix_attached=bool(fix_record) or finding.fix_attached,
        )

        finding_payload = {
            "id": updated_finding.finding_id,
            "case_id": updated_finding.case_id,
            "platform": adapter.platform_id,
            "program_key": detail.program_key,
            "title": updated_finding.title,
            "asset": updated_finding.asset,
            "scope_entry": updated_finding.scope_entry,
            "severity": updated_finding.severity,
            "cwe": cwe,
            "cvss_vector": cvss_vector,
            "summary": updated_finding.summary,
            "confirmed_impact": updated_finding.confirmed_impact,
            "reproduction_steps": updated_finding.reproduction_steps,
            "evidence": updated_finding.evidence,
            "duplicate_check": dup_check_dict,
            "bounty_eligible": updated_finding.bounty_eligible,
            "fix_attached": updated_finding.fix_attached,
        }
        finding_json_path = fdir / "finding.json"
        finding_json_path.write_text(json.dumps(finding_payload, indent=2) + "\n", encoding="utf-8")

        schema = adapter.submission_schema()
        report_lines = [
            f"# {updated_finding.title}",
            "",
            f"- **Program:** `{detail.program_key}` ({adapter.display_name})",
            f"- **Asset:** `{updated_finding.asset}`",
            f"- **Severity ({schema.severity_taxonomy}):** `{updated_finding.severity}`",
        ]
        if cwe:
            report_lines.append(f"- **CWE:** `{cwe}`")
        if cvss_vector:
            report_lines.append(f"- **CVSS:** `{cvss_vector}`")
        report_lines.extend(
            [
                "",
                "## Root Cause",
                root_cause_note,
                "",
                "## Security Impact",
                impact_note,
                "",
                "## Duplicate Pre-Check",
                f"- Status: {dup_check_dict['status']}",
                f"- Sources queried: {sources_str or 'none'}",
                *[f"- Search failed: {source}" for source in dup_report.errors],
                f"- Query: `{terms}`",
                f"- Results: {results_summary}",
                "",
                "## Evidence Artifacts",
                *[f"- `{ev}`" for ev in updated_finding.evidence],
            ]
        )
        if fix_record:
            report_lines.extend(
                [
                    "",
                    "## Verified Patch",
                    f"- Pinned ref: `{fix_record.get('pinned_ref')}`",
                    f"- Files changed: {', '.join(fix_record.get('files_changed') or ())}",
                    f"- Regression test: `{fix_record.get('test_command')}` (before={fix_record.get('before', {}).get('exit_code')}, after={fix_record.get('after', {}).get('exit_code')})",
                ]
            )
        report_md_path = fdir / "report.md"
        report_md_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8")

        repro_lines = [
            f"# Reproduction Steps — {updated_finding.finding_id}",
            "",
            *[f"{i}. {step}" for i, step in enumerate(updated_finding.reproduction_steps, start=1)],
            "",
            "## Supporting Evidence",
            *[f"- `{ev}`" for ev in updated_finding.evidence],
            "",
        ]
        reproduction_md_path = fdir / "reproduction.md"
        reproduction_md_path.write_text("\n".join(repro_lines), encoding="utf-8")

        submission_draft_path = None
        draft: dict[str, Any] = {}
        artifacts = [finding_json_path, report_md_path, reproduction_md_path]
        if complete:
            draft_extra: dict[str, Any] = dict(extra_fields or {})
            if cwe:
                draft_extra.setdefault("cwe", cwe)
            if cvss_vector:
                draft_extra.setdefault("cvss_vector", cvss_vector)
            draft = adapter.build_submission_draft(
                detail,
                updated_finding,
                extra=draft_extra,
            )
            submission_draft_path = fdir / "submission_draft.json"
            submission_draft_path.write_text(json.dumps(draft, indent=2) + "\n", encoding="utf-8")
            artifacts.append(submission_draft_path)

        return ReportWriterResult(
            finding_id=updated_finding.finding_id,
            finding_json_path=finding_json_path,
            report_md_path=report_md_path,
            reproduction_md_path=reproduction_md_path,
            submission_draft_path=submission_draft_path,
            submission_draft=draft,
            duplicate_report=dup_report,
            potential_duplicate=bool(high_sim),
            artifacts=[str(path.relative_to(cdir)) for path in artifacts],
        )
