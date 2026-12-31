"""Unified Pre-LLM Lead Qualification, Duplicate/Cooldown Screening, and EV Priority Queue."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from bounty_hunter.core.models import (
    CaseRecord,
    ProgramDetail,
    Role,
    TaskRecord,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.payability import screen_payability
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store

_CVE_GHSA_RE = re.compile(r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b", re.I)


@dataclass(frozen=True)
class DiscoveryLead:
    """Pre-LLM qualified lead ready for priority queuing into the orchestrator."""

    lead_id: str
    program_key: str
    lane: str  # day0_scope_diff | fix_bypass | ast_sweep | js_mining | exposure
    title: str
    trigger_summary: str
    target_asset: str
    asset_type: str = "source"
    ev_score: float = 0.0
    freshness_score: float = 0.0
    fixability_score: float = 1.0
    priority: int = 50
    evidence: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=utc_now)


def _program_to_payability_record(program: ProgramDetail) -> dict[str, Any]:
    s = program.summary
    assets = [
        {
            "asset_type": a.asset_type.upper(),
            "asset_identifier": a.identifier,
            "eligible_for_bounty": a.bounty_eligible,
            "instruction": a.instruction,
        }
        for a in program.assets
    ]
    return {
        "platform": s.platform,
        "handle": s.handle,
        "submission_state": s.submission_state,
        "offers_bounties": s.offers_bounties and program.cash_paying,
        "cash_paying": program.cash_paying,
        "payout_currency": s.payout_currency,
        "policy": program.policy_text,
        "resolved_report_count": s.resolved_report_count,
        "max_payout": s.max_payout,
        "assets": assets,
    }


def compute_composite_ev(lead: DiscoveryLead, program: ProgramDetail) -> float:
    """Score lead expected value from base signal, Day-0 freshness, payout ceiling, and fixability."""
    payout_factor = min(3.0, max(0.5, float(program.summary.max_payout or 1000) / 10_000.0))
    lane_bonus = {
        "day0_scope_diff": 3.5,
        "fix_bypass": 2.5,
        "exposure": 2.0,
        "ast_sweep": 1.5,
        "js_mining": 1.0,
    }.get(lead.lane, 0.5)
    fix_mult = 1.0 if lead.asset_type != "source" else max(0.25, float(lead.fixability_score))
    return round(
        (float(lead.ev_score) + lane_bonus + 3.0 * float(lead.freshness_score)) * payout_factor * fix_mult,
        3,
    )


class LeadQueue:
    """Fail-closed Pre-LLM qualification gate and EV+freshness priority queue."""

    def __init__(
        self,
        *,
        cooldown_seconds: int = 3600,
        min_source_fixability: float = 0.25,
    ) -> None:
        self.cooldown_seconds = max(0, int(cooldown_seconds))
        self.min_source_fixability = float(min_source_fixability)
        self._last_dispatched: dict[str, datetime] = {}
        self._seen_fingerprints: set[str] = set()

    @staticmethod
    def _utc_dt(dt: datetime) -> datetime:
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)

    def is_on_cooldown(self, program_key: str, *, now: Optional[datetime] = None) -> bool:
        if self.cooldown_seconds <= 0:
            return False
        last = self._last_dispatched.get(program_key)
        if last is None:
            return False
        cur = self._utc_dt(now or utc_now())
        return (cur - self._utc_dt(last)) < timedelta(seconds=self.cooldown_seconds)

    def _is_duplicate(self, lead: DiscoveryLead, disclosed_ids: set[str]) -> bool:
        fp = hashlib.sha256(
            f"{lead.program_key}:{lead.lane}:{lead.target_asset}:{lead.trigger_summary}".encode("utf-8")
        ).hexdigest()
        if fp in self._seen_fingerprints:
            return True
        if disclosed_ids:
            haystack = f"{lead.title} {lead.trigger_summary}".lower()
            for match in _CVE_GHSA_RE.findall(haystack):
                if match.lower() in disclosed_ids:
                    return True
            if any(d in haystack for d in disclosed_ids if len(d) >= 8):
                return True
        return False

    @staticmethod
    def _effective_pins(lead: DiscoveryLead) -> tuple[dict[str, str], str]:
        """Mirror enqueue_to_store/runtime propagation of pinned refs from lead metadata/evidence."""
        metadata = lead.metadata if isinstance(lead.metadata, Mapping) else {}
        evidence = lead.evidence if isinstance(lead.evidence, Mapping) else {}
        raw_pins = metadata.get("pinned_refs") if "pinned_refs" in metadata else evidence.get("pinned_refs")
        pins: dict[str, str] = {}
        if isinstance(raw_pins, Mapping):
            for raw_key, raw_value in raw_pins.items():
                key = str(raw_key or "").strip().lower()
                value = str(raw_value or "").strip()
                if key and value:
                    pins[key] = value
        raw_ref = metadata.get("pinned_ref") if "pinned_ref" in metadata else evidence.get("pinned_ref")
        pinned_ref = str(raw_ref or "").strip() if isinstance(raw_ref, str) else ""
        return pins, pinned_ref

    @classmethod
    def _source_scope_rejection(
        cls,
        lead: DiscoveryLead,
        program: ProgramDetail,
    ) -> Optional[str]:
        """Reject source/contract leads that Scout's fail-closed pinned-source gate can never select."""
        asset_kind = str(lead.asset_type or "").strip().lower()
        if asset_kind not in ("source", "contract"):
            return None
        from bounty_hunter.roles._common import source_url_for_identifier

        pins, pinned_ref = cls._effective_pins(lead)
        target = str(lead.target_asset or "").strip()
        if pinned_ref and target:
            pins.setdefault(target.lower(), pinned_ref)

        target_lower = target.lower()
        matched_source = False
        matched_eligible = False
        for asset in program.assets:
            if str(asset.asset_type or "").strip().lower() not in ("source", "contract"):
                continue
            identifier = str(asset.identifier or "").strip()
            origin = str(asset.origin or "").strip()
            try:
                normalized = source_url_for_identifier(identifier)
            except Exception:
                normalized = ""
            candidates = {identifier.lower(), origin.lower()}
            if normalized:
                candidates.add(normalized.lower())
            if target_lower and target_lower in candidates:
                matched_source = True
                matched_eligible = bool(asset.bounty_eligible)
                break
        if not matched_source:
            return (
                f"target_asset {lead.target_asset!r} is not a source/contract asset in "
                f"verified scope for {program.program_key}"
            )
        if not matched_eligible:
            return (
                f"target source asset {lead.target_asset!r} is not bounty-eligible for "
                f"{program.program_key}"
            )

        included_sources = 0
        for asset in program.assets:
            if str(asset.asset_type or "").strip().lower() not in ("source", "contract"):
                continue
            identifier = str(asset.identifier or "").strip()
            try:
                url = source_url_for_identifier(identifier)
            except Exception:
                url = ""
            if not url.startswith("https://"):
                continue
            included_sources += 1
            asset_kind = str(asset.asset_type or "source").strip().lower()
            if not bool(asset.bounty_eligible):
                return (
                    f"{asset_kind} asset {url!r} is not explicitly bounty-eligible; "
                    f"Scout cannot emit a source-only scope for {program.program_key}"
                )
            ref = (
                str(asset.ref or "").strip()
                or pins.get(identifier.lower(), "")
                or pins.get(url.lower(), "")
            )
            if not ref:
                return (
                    f"{asset_kind} asset {url!r} has no pinned ref; supply metadata.pinned_refs "
                    f"(or evidence.pinned_refs) for {program.program_key} before queueing"
                )
        if included_sources == 0:
            return (
                f"no https source/contract assets in verified scope for {program.program_key}; "
                "Scout cannot emit a pinned source-only scope"
            )
        return None

    def qualify_lead(
        self,
        lead: DiscoveryLead,
        *,
        program: Optional[ProgramDetail],
        disclosed_ids: Optional[Iterable[str]] = None,
        now: Optional[datetime] = None,
        allow_day0_cooldown_bypass: bool = True,
    ) -> tuple[bool, str]:
        """Mechanically verify cash payability, concrete trigger, non-duplication, and cooldown."""
        if program is None:
            return False, f"missing program {lead.program_key!r}"
        if not (program.cash_paying and program.cash_bounty_verified):
            return False, f"{lead.program_key}: cash bounty not verified"
        if not program.policy_evidence or not program.policy_evidence.strip():
            return False, f"{lead.program_key}: missing policy_evidence"
        if program.verified_at is None or program.verified_at.tzinfo is None:
            return False, f"{lead.program_key}: missing or naive verified_at timestamp"
        cur = self._utc_dt(now or utc_now())
        age = cur - program.verified_at
        if age < timedelta(0) or age > timedelta(hours=24):
            return False, f"{lead.program_key}: scope verification is stale ({age})"

        verdict = screen_payability(
            _program_to_payability_record(program),
            accepted_currencies=program.accepted_payout_currencies,
            hint=lead.target_asset,
        )
        if not verdict.eligible:
            return False, verdict.reason

        if not lead.trigger_summary.strip() or not lead.target_asset.strip():
            return False, "blank run refused: missing concrete trigger_summary or target_asset"

        if lead.asset_type == "source" and lead.fixability_score < self.min_source_fixability:
            return False, f"fixability {lead.fixability_score:.2f} below floor {self.min_source_fixability:.2f}"

        source_rejection = self._source_scope_rejection(lead, program)
        if source_rejection is not None:
            return False, source_rejection

        norm_disclosed = {str(d).strip().lower() for d in (disclosed_ids or ()) if str(d).strip()}
        if self._is_duplicate(lead, norm_disclosed):
            return False, "duplicate of disclosed advisory or already queued lead"

        if self.is_on_cooldown(lead.program_key, now=now):
            if not (allow_day0_cooldown_bypass and lead.lane == "day0_scope_diff"):
                return False, f"{lead.program_key}: on program cooldown"

        return True, "ok"

    def qualify_and_rank(
        self,
        leads: Iterable[DiscoveryLead],
        *,
        programs: Mapping[str, ProgramDetail],
        disclosed_ids: Optional[Iterable[str]] = None,
        now: Optional[datetime] = None,
    ) -> list[DiscoveryLead]:
        scored: list[tuple[int, float, DiscoveryLead]] = []
        norm_disclosed = {str(d).strip().lower() for d in (disclosed_ids or ()) if str(d).strip()}
        for lead in leads:
            prog = programs.get(lead.program_key)
            ok, _reason = self.qualify_lead(
                lead, program=prog, disclosed_ids=norm_disclosed, now=now
            )
            if not ok or prog is None:
                continue
            ev = compute_composite_ev(lead, prog)
            prio = int(lead.priority) + (25 if lead.lane == "day0_scope_diff" else 0)
            updated = DiscoveryLead(
                lead_id=lead.lead_id,
                program_key=lead.program_key,
                lane=lead.lane,
                title=lead.title,
                trigger_summary=lead.trigger_summary,
                target_asset=lead.target_asset,
                asset_type=lead.asset_type,
                ev_score=ev,
                freshness_score=lead.freshness_score,
                fixability_score=lead.fixability_score,
                priority=prio,
                evidence=dict(lead.evidence),
                metadata=dict(lead.metadata),
                created_at=lead.created_at,
            )
            scored.append((prio, ev, updated))
        scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
        return [item[2] for item in scored]

    def enqueue_to_store(
        self,
        lead: DiscoveryLead,
        *,
        store: Store,
        fsm: StateMachine,
        workspace_root: Path,
        now: Optional[datetime] = None,
    ) -> TaskRecord:
        """Persist a qualified lead as a durable CaseRecord + QUEUED TaskRecord for Orchestrator."""
        prog_row = store.get_program_row(lead.program_key)
        if prog_row is None:
            raise ValueError(f"program {lead.program_key!r} must be upserted into Store before enqueueing")

        ts = now or utc_now()
        case_id = f"case-{lead.lead_id}"
        case_dir = (Path(workspace_root).expanduser().resolve() / case_id)
        case_dir.mkdir(parents=True, exist_ok=True)
        case_metadata = dict(lead.metadata or {})
        evidence = dict(lead.evidence or {})
        if "pinned_refs" not in case_metadata and "pinned_refs" in evidence:
            case_metadata["pinned_refs"] = evidence["pinned_refs"]
        if "pinned_ref" not in case_metadata and "pinned_ref" in evidence:
            case_metadata["pinned_ref"] = evidence["pinned_ref"]
        case_metadata.update(
            {
                "lead_id": lead.lead_id,
                "lane": lead.lane,
                "title": lead.title,
                "trigger_summary": lead.trigger_summary,
                "target_asset": lead.target_asset,
                "asset_type": lead.asset_type,
                "program_key": lead.program_key,
                "ev_score": lead.ev_score,
                "freshness_score": lead.freshness_score,
                "fixability_score": lead.fixability_score,
                "priority": lead.priority,
                "evidence": lead.evidence,
            }
        )
        store.upsert_case(
            CaseRecord(
                case_id=case_id,
                program_key=lead.program_key,
                workspace_path=str(case_dir),
                scope_hash=str(prog_row["scope_hash"]),
                status="active",
                metadata=case_metadata,
            )
        )
        task = fsm.create_task(
            task_id=f"task-{lead.lead_id}",
            case_id=case_id,
            role=Role.SCOUT,
            workspace_path=str(case_dir),
            priority=int(lead.priority),
            ev_score=float(lead.ev_score),
            idempotency_key=f"lead:{lead.lead_id}",
        )
        if task.status == TaskStatus.PENDING:
            task = fsm.transition(task.task_id, TaskStatus.QUEUED, now=ts)

        fp = hashlib.sha256(
            f"{lead.program_key}:{lead.lane}:{lead.target_asset}:{lead.trigger_summary}".encode("utf-8")
        ).hexdigest()
        self._seen_fingerprints.add(fp)
        self._last_dispatched[lead.program_key] = ts
        return task
