"""LeadAnalystRole: semantic reachability, caller-context, exclusion, and duplicate triage."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.core.models import ProgramDetail
from bounty_hunter.discovery.lead_queue import DiscoveryLead, compute_composite_ev
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage
from bounty_hunter.platforms.base import PlatformAdapter
from bounty_hunter.platforms.duplicates import DuplicateSearchService
from bounty_hunter.roles._common import parse_json_object, resolve_role_prompt


@dataclass(frozen=True)
class LeadAnalysis:
    """Result of semantic reachability & EV triage on one ``DiscoveryLead``."""

    lead: DiscoveryLead
    accepted: bool
    reachable: bool
    confidence: float
    severity: str
    adjusted_ev: float
    entry_point: str = ""
    sink: str = ""
    caller_chain: tuple[str, ...] = ()
    brief: str = ""
    disqualified_reason: str = ""
    duplicate_urls: tuple[str, ...] = ()


def _matches_exclusion(lead: DiscoveryLead, exclusions: Sequence[str]) -> Optional[str]:
    haystack = f"{lead.title} {lead.trigger_summary} {lead.target_asset}".lower()
    for exc in exclusions:
        cleaned = str(exc or "").strip().lower()
        if not cleaned:
            continue
        if cleaned in haystack:
            return str(exc)
        tokens = [t for t in re.split(r"[\s/,_-]+", cleaned) if len(t) >= 4]
        if tokens and all(tok in haystack for tok in tokens):
            return str(exc)
    return None


class LeadAnalystRole:
    """Evaluates pre-LLM discovery hits via ``LLMRouter('lead_analyst')`` before researcher dispatch."""

    def __init__(
        self,
        router: Optional[LLMRouter] = None,
        *,
        role_name: str = "lead_analyst",
        duplicate_service: Optional[DuplicateSearchService] = None,
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
    ) -> None:
        self.router = router
        self.role_name = role_name
        self.duplicate_service = duplicate_service
        self.job_name = job_name
        self.system_prompt = resolve_role_prompt(
            role_name,
            router=router,
            job_name=job_name,
            workspace=workspace,
            config=config,
        ).text

    async def analyze_lead(
        self,
        lead: DiscoveryLead,
        *,
        program: ProgramDetail,
        adapter: Optional[PlatformAdapter] = None,
        code_context: str = "",
        caller_context: str = "",
        case_id: str = "",
        task_id: str = "",
    ) -> LeadAnalysis:
        """Verify semantic reachability, exclusions, and duplicates for *lead*."""
        if not (program.cash_paying and program.cash_bounty_verified):
            return LeadAnalysis(
                lead=lead,
                accepted=False,
                reachable=False,
                confidence=0.0,
                severity="none",
                adjusted_ev=0.0,
                disqualified_reason="program is not verified cash-paying",
            )

        excl_hit = _matches_exclusion(lead, program.exclusions)
        if excl_hit is not None:
            return LeadAnalysis(
                lead=lead,
                accepted=False,
                reachable=False,
                confidence=0.0,
                severity="none",
                adjusted_ev=0.0,
                disqualified_reason=f"matches program exclusion: {excl_hit}",
            )

        dup_urls: list[str] = []
        if self.duplicate_service is not None:
            dup_report = await self.duplicate_service.search(
                adapter=adapter,
                handle=program.summary.handle,
                terms=lead.title,
                repo=lead.target_asset if "/" in lead.target_asset else "",
                limit=5,
            )
            high_dups = [h for h in dup_report.hits if h.similarity >= 0.85]
            if high_dups:
                return LeadAnalysis(
                    lead=lead,
                    accepted=False,
                    reachable=False,
                    confidence=0.0,
                    severity="none",
                    adjusted_ev=0.0,
                    disqualified_reason=f"high-confidence duplicate: {high_dups[0].url}",
                    duplicate_urls=tuple(h.url for h in high_dups),
                )
            dup_urls = [h.url for h in dup_report.hits]

        if self.router is None:
            return LeadAnalysis(
                lead=lead,
                accepted=False,
                reachable=False,
                confidence=0.0,
                severity="none",
                adjusted_ev=0.0,
                disqualified_reason="assessment unavailable",
                duplicate_urls=tuple(dup_urls),
            )

        base_ev = compute_composite_ev(lead, program)
        lane = str(lead.lane or "").strip().lower()
        is_recon = lane == "scope_recon"
        program_assets: list[dict[str, Any]] = []
        for asset in program.assets[:100]:
            entry: dict[str, Any] = {
                "type": str(asset.asset_type or ""),
                "identifier": str(asset.identifier or ""),
                "bounty_eligible": bool(asset.bounty_eligible),
            }
            if str(asset.ref or "").strip():
                entry["ref"] = str(asset.ref).strip()
            program_assets.append(entry)
        lane_instruction = (
            "Lane rule for `scope_recon`: this is a pre-hypothesis source reconnaissance "
            "assignment on a verified cash-paying program's pinned, bounty-eligible source "
            "repository, not a speculative pattern-match alert. When program_assets confirms "
            "the target repository is in verified scope and code_context/repo evidence "
            "identifies a concrete codebase and attack surface, accept it (reachable=true, "
            "severity low or medium) with concrete focus areas in rationale, entry_point, "
            "and sink. The sandboxed Researcher must still prove real impact before any "
            "finding is reported. Reject `scope_recon` if the asset is not in verified "
            "scope, the program is not cash-verified, or no repository context is available."
            if is_recon
            else "Lane rule: reject speculative alerts that lack a reachable sink or violate "
            "program scope/exclusions. Use program_assets to verify the target asset is "
            "actually listed in scope before claiming it is out of scope."
        )
        user_payload = {
            "program_key": program.program_key,
            "program": {
                "name": program.summary.name,
                "platform": program.summary.platform,
                "handle": program.summary.handle,
                "submission_state": program.summary.submission_state,
                "cash_paying": bool(program.cash_paying),
                "cash_bounty_verified": bool(program.cash_bounty_verified),
                "allow_active_testing": bool(program.allow_active_testing),
            },
            "program_assets": program_assets,
            "analysis_mode": "source_recon" if is_recon else "reachability_triage",
            "exclusions": list(program.exclusions),
            "lead": {
                "lead_id": lead.lead_id,
                "lane": lead.lane,
                "title": lead.title,
                "trigger_summary": lead.trigger_summary,
                "target_asset": lead.target_asset,
                "evidence": lead.evidence,
            },
            "code_context": code_context[:12000],
            "caller_context": caller_context[:6000],
        }
        messages = [
            ChatMessage(
                role="system",
                content=(
                    f"{self.system_prompt}\n\n{lane_instruction}\n\n"
                    "Return ONLY a JSON object with keys: reachable (bool), confidence (0..1 float), "
                    "severity (low|medium|high|critical), entry_point (str), sink (str), "
                    "caller_chain (list of str), rationale (str), disqualified_reason (str, empty if valid), "
                    "ev_multiplier (float, 0.5..2.0)."
                ),
            ),
            ChatMessage(role="user", content=json.dumps(user_payload, indent=2)),
        ]
        completion = await self.router.complete(
            self.role_name,
            messages,
            case_id=case_id,
            task_id=task_id,
            response_format={"type": "json_object"},
        )
        parsed = parse_json_object(completion.content)
        reachable = bool(parsed.get("reachable", False))
        disq = str(parsed.get("disqualified_reason") or "").strip()
        confidence = max(0.0, min(1.0, float(parsed.get("confidence") or 0.0)))
        severity = str(parsed.get("severity") or "medium").lower()
        ev_mult = max(0.25, min(2.5, float(parsed.get("ev_multiplier") or 1.0)))
        rationale = str(parsed.get("rationale") or "").strip()

        if not reachable or disq:
            return LeadAnalysis(
                lead=lead,
                accepted=False,
                reachable=reachable,
                confidence=confidence,
                severity=severity,
                adjusted_ev=0.0,
                entry_point=str(parsed.get("entry_point") or ""),
                sink=str(parsed.get("sink") or ""),
                caller_chain=tuple(str(c) for c in (parsed.get("caller_chain") or ()) if str(c).strip()),
                brief=rationale,
                disqualified_reason=disq or "not semantically reachable from untrusted input",
                duplicate_urls=tuple(dup_urls),
            )

        adjusted_ev = round(base_ev * ev_mult * max(0.5, confidence), 3)
        chain = tuple(str(c) for c in (parsed.get("caller_chain") or ()) if str(c).strip())
        entry_point = str(parsed.get("entry_point") or lead.target_asset)
        sink = str(parsed.get("sink") or lead.trigger_summary)
        brief = (
            f"Lead {lead.lead_id} ({lead.lane}, sev={severity}, conf={confidence:.2f}): {lead.title}\n"
            f"Entry: {entry_point} -> Sink: {sink}\n"
            f"Callers: {' -> '.join(chain) if chain else 'direct'}\n"
            f"Rationale: {rationale}"
        )
        return LeadAnalysis(
            lead=lead,
            accepted=True,
            reachable=True,
            confidence=confidence,
            severity=severity,
            adjusted_ev=adjusted_ev,
            entry_point=entry_point,
            sink=sink,
            caller_chain=chain,
            brief=brief,
            duplicate_urls=tuple(dup_urls),
        )

    async def triage_batch(
        self,
        leads: Sequence[DiscoveryLead],
        *,
        programs: Mapping[str, ProgramDetail],
        contexts: Optional[Mapping[str, str]] = None,
        caller_contexts: Optional[Mapping[str, str]] = None,
        case_id: str = "",
    ) -> list[LeadAnalysis]:
        """Analyze *leads* and return accepted leads sorted by adjusted EV descending."""
        accepted: list[LeadAnalysis] = []
        for lead in leads:
            program = programs.get(lead.program_key)
            if program is None:
                continue
            res = await self.analyze_lead(
                lead,
                program=program,
                code_context=(contexts or {}).get(lead.lead_id, ""),
                caller_context=(caller_contexts or {}).get(lead.lead_id, ""),
                case_id=case_id,
            )
            if res.accepted:
                accepted.append(res)
        accepted.sort(key=lambda item: item.adjusted_ev, reverse=True)
        return accepted
