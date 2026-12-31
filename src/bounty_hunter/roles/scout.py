"""ScoutRole: multi-platform catalog sync, Day-0 scope diffing, payability screening, and handoff v2."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence

from bounty_hunter.core.models import (
    CaseRecord,
    PayabilityVerdict,
    ProgramDetail,
    ProgramSummary,
    ScopeAsset,
    ScopeDiff,
    utc_now,
)
from bounty_hunter.core.store import Store
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.platforms.base import PageObserver
from bounty_hunter.platforms.mirrors import compute_scope_diffs
from bounty_hunter.platforms.registry import ProgramRegistry
from bounty_hunter.roles._common import build_scope_dict, resolve_role_prompt
from bounty_hunter.sandboxes.workspace import WorkspaceManager
from bounty_hunter.security import contracts


@dataclass
class ScoutResult:
    """Structured outcome of a ``ScoutRole`` run."""

    case_id: str
    selected: Optional[ProgramDetail] = None
    verdict: Optional[PayabilityVerdict] = None
    handoff_path: Optional[Path] = None
    scope_path: Optional[Path] = None
    handoff_valid: bool = False
    reason: str = ""
    candidates_considered: list[dict[str, Any]] = field(default_factory=list)
    day0_diffs: list[ScopeDiff] = field(default_factory=list)


class ScoutRole:
    """Fail-closed multi-platform Scout using ``ProgramRegistry`` + optional ``PageObserver``."""

    def __init__(
        self,
        registry: ProgramRegistry,
        *,
        store: Optional[Store] = None,
        router: Optional[LLMRouter] = None,
        page_observer: Optional[PageObserver] = None,
        workspace_manager: Optional[WorkspaceManager] = None,
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
    ) -> None:
        self.registry = registry
        self.store = store
        self.router = router
        self.page_observer = page_observer
        self.workspace_manager = workspace_manager
        self.job_name = job_name
        self.system_prompt = resolve_role_prompt(
            "scout",
            router=router,
            job_name=job_name,
            workspace=workspace,
            config=config,
        ).text

    async def sync_and_diff(
        self,
        *,
        snapshot_path: Optional[Path] = None,
        limit: Optional[int] = None,
    ) -> tuple[list[ProgramSummary], list[ScopeDiff]]:
        """Sync catalogs across enabled adapters and compute Day-0 scope diffs."""
        all_summaries: list[ProgramSummary] = []
        current_assets: list[ScopeAsset] = []

        for pid, adapter in self.registry.enabled_adapters().items():
            if self.page_observer is not None and adapter.page_observer is None:
                adapter.page_observer = self.page_observer
            summaries = adapter.sync_catalog(limit=limit)
            all_summaries.extend(summaries)
            for summary in summaries:
                current_assets.append(
                    ScopeAsset(
                        platform=pid,
                        program_handle=summary.handle,
                        asset_type="http" if summary.has_live_surface else ("source" if summary.has_source else "other"),
                        identifier=summary.program_url,
                        bounty_eligible=summary.offers_bounties,
                    )
                )

        previous_assets: list[ScopeAsset] = []
        if snapshot_path is not None and snapshot_path.is_file():
            try:
                raw = json.loads(snapshot_path.read_text(encoding="utf-8"))
                for item in raw.get("assets") or []:
                    previous_assets.append(
                        ScopeAsset(
                            platform=str(item["platform"]),
                            program_handle=str(item["program_handle"]),
                            asset_type=str(item["asset_type"]),
                            identifier=str(item["identifier"]),
                            origin=str(item.get("origin") or ""),
                            ref=str(item.get("ref") or ""),
                            bounty_eligible=bool(item.get("bounty_eligible", False)),
                        )
                    )
            except (OSError, ValueError, KeyError):
                previous_assets = []

        diffs = compute_scope_diffs(previous_assets, current_assets)
        if snapshot_path is not None:
            snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            snapshot_payload = {
                "recorded_at": utc_now().isoformat(),
                "programs": [
                    {
                        "platform": s.platform,
                        "handle": s.handle,
                        "name": s.name,
                        "program_url": s.program_url,
                        "offers_bounties": s.offers_bounties,
                        "max_payout": s.max_payout,
                        "payout_currency": s.payout_currency,
                    }
                    for s in all_summaries
                ],
                "assets": [
                    {
                        "platform": a.platform,
                        "program_handle": a.program_handle,
                        "asset_type": a.asset_type,
                        "identifier": a.identifier,
                        "origin": a.origin,
                        "ref": a.ref,
                        "bounty_eligible": a.bounty_eligible,
                    }
                    for a in current_assets
                ],
            }
            snapshot_path.write_text(json.dumps(snapshot_payload, indent=2), encoding="utf-8")

        return all_summaries, diffs

    def _write_no_selection(
        self,
        case_id: str,
        case_dir: Path,
        *,
        reason: str,
        candidates: list[dict[str, Any]],
    ) -> ScoutResult:
        handoff = {
            "idempotency_key": f"scout:{case_id}",
            "selected": None,
            "reason": reason,
            "candidates_considered": candidates,
            "recorded_at": utc_now().isoformat(),
        }
        handoff_path = case_dir / contracts.HANDOFF_NAME
        handoff_path.write_text(json.dumps(handoff, indent=2) + "\n", encoding="utf-8")
        contracts.verify_scout_handoff(case_dir, case_id)
        return ScoutResult(
            case_id=case_id,
            handoff_path=handoff_path,
            handoff_valid=True,
            reason=reason,
            candidates_considered=candidates,
        )

    async def run(
        self,
        case_id: str,
        case_dir: Path,
        *,
        handles_by_platform: Optional[Mapping[str, Sequence[str]]] = None,
        day0_fresh_keys: Optional[Iterable[str]] = None,
        pinned_refs: Optional[Mapping[str, str]] = None,
        program_key: Optional[str] = None,
        target_asset: Optional[str] = None,
        hint: str = "",
        app_logic: Optional[bool] = None,
        max_candidates: int = 10,
        recent_program_counts: Optional[Mapping[str, int]] = None,
        recent_platform_counts: Optional[Mapping[str, int]] = None,
    ) -> ScoutResult:
        """Screen enabled platforms, prioritize Day-0 & EV, and emit fail-closed handoff v2 + scope.json."""
        case_dir = Path(case_dir)
        case_dir.mkdir(parents=True, exist_ok=True)
        enabled = self.registry.enabled_adapters()
        if not enabled:
            return self._write_no_selection(
                case_id,
                case_dir,
                reason="no enabled platform adapters configured",
                candidates=[],
            )

        constrained_key = str(program_key or "").strip()
        constrained_platform = ""
        constrained_handle = ""
        if constrained_key:
            if ":" in constrained_key:
                constrained_platform, constrained_handle = constrained_key.split(":", 1)
            else:
                return self._write_no_selection(
                    case_id,
                    case_dir,
                    reason=f"invalid constrained program_key: {constrained_key!r}",
                    candidates=[],
                )
            if constrained_platform not in enabled:
                return self._write_no_selection(
                    case_id,
                    case_dir,
                    reason=f"constrained platform {constrained_platform!r} is not enabled",
                    candidates=[],
                )
        wanted_target = str(target_asset or "").strip().lower()

        fresh_keys = set(day0_fresh_keys or ())
        details: list[ProgramDetail] = []
        candidates_log: list[dict[str, Any]] = []

        for pid, adapter in enabled.items():
            if constrained_platform and pid != constrained_platform:
                continue
            if self.page_observer is not None and adapter.page_observer is None:
                adapter.page_observer = self.page_observer

            if constrained_handle and (not handles_by_platform or pid not in handles_by_platform):
                handles = [constrained_handle]
            elif handles_by_platform and pid in handles_by_platform:
                handles = list(handles_by_platform[pid])
            else:
                summaries = adapter.sync_catalog(limit=max_candidates)
                handles = [s.handle for s in summaries if s.offers_bounties]

            if constrained_handle:
                handles = [h for h in handles if h == constrained_handle]
            for handle in handles[:max_candidates]:
                detail = adapter.fetch_program_detail(handle, allow_mirror_fallback=False)
                if wanted_target:
                    from bounty_hunter.roles._common import source_url_for_identifier

                    asset_match = False
                    for asset in detail.assets:
                        candidates = {
                            str(asset.identifier or "").strip().lower(),
                            str(asset.origin or "").strip().lower(),
                        }
                        try:
                            normalized = source_url_for_identifier(asset.identifier)
                        except Exception:
                            normalized = ""
                        if normalized:
                            candidates.add(normalized.lower())
                        if wanted_target in candidates:
                            asset_match = True
                            break
                    if not asset_match:
                        candidates_log.append(
                            {
                                "platform": pid,
                                "handle": handle,
                                "program_key": detail.program_key,
                                "eligible": False,
                                "reason": f"target asset {target_asset!r} not in verified program scope",
                                "day0_fresh": detail.program_key in fresh_keys,
                            }
                        )
                        continue
                verdict = self.registry.index_program(detail)
                candidates_log.append(
                    {
                        "platform": pid,
                        "handle": handle,
                        "program_key": detail.program_key,
                        "eligible": bool(verdict.eligible),
                        "reason": verdict.reason,
                        "day0_fresh": detail.program_key in fresh_keys,
                    }
                )
                if verdict.eligible:
                    if hint or app_logic is not None:
                        scoped_verdict = adapter.screen_cash_payability(detail, hint=hint, app_logic=app_logic)
                        if not scoped_verdict.eligible:
                            candidates_log[-1]["eligible"] = False
                            candidates_log[-1]["reason"] = scoped_verdict.reason
                            continue
                    details.append(detail)

        ranked = self.registry.rank_programs(
            details,
            day0_fresh_keys=fresh_keys,
            recent_program_counts=recent_program_counts,
            recent_platform_counts=recent_platform_counts,
            include_ineligible=False,
        )

        for candidate in ranked:
            detail = candidate.detail
            scope_dict = build_scope_dict(
                detail,
                allow_active_testing=False,
                pinned_refs=pinned_refs,
            )
            try:
                contracts.check_cash(scope_dict)
            except contracts.ContractDenied as exc:
                candidates_log.append(
                    {
                        "platform": detail.summary.platform,
                        "handle": detail.summary.handle,
                        "program_key": detail.program_key,
                        "eligible": False,
                        "reason": f"source-only cash/pin gate denied: {exc}",
                    }
                )
                continue

            scope_path = case_dir / contracts.SCOPE_NAME
            scope_path.write_text(json.dumps(scope_dict, indent=2) + "\n", encoding="utf-8")

            handoff = {
                "idempotency_key": f"scout:{case_id}",
                "platform": detail.summary.platform,
                "program_key": detail.program_key,
                "selected": {
                    "platform": detail.summary.platform,
                    "handle": detail.summary.handle,
                    "program_key": detail.program_key,
                    "program": detail.summary.name,
                    "url": detail.summary.program_url,
                    "cash_paying": True,
                    "bounty_eligible": True,
                    "day0_fresh": candidate.is_day0_fresh,
                    "max_payout": detail.summary.max_payout,
                    "payout_currency": detail.summary.payout_currency,
                },
                "candidates_considered": candidates_log,
                "coverage": {
                    "platforms_checked": sorted(enabled.keys()),
                    "exclusions": list(detail.exclusions),
                    "policy_evidence": detail.policy_evidence,
                },
                "recorded_at": utc_now().isoformat(),
            }
            handoff_path = case_dir / contracts.HANDOFF_NAME
            handoff_path.write_text(json.dumps(handoff, indent=2) + "\n", encoding="utf-8")
            contracts.verify_scout_handoff(case_dir, case_id)

            emitted_scope_hash = contracts.scope_hash(scope_dict)

            if self.store is not None:
                # Keep the program row's scope hash aligned with the emitted,
                # pinned source-only scope so the pre-dispatch barrier accepts
                # downstream roles bound to this exact scope.
                self.store.upsert_program(replace(detail, scope_hash=emitted_scope_hash))
                existing_case = self.store.get_case(case_id)
                metadata: dict[str, Any] = dict(existing_case.metadata) if existing_case else {}
                metadata["program_key"] = detail.program_key
                if target_asset:
                    metadata["target_asset"] = str(target_asset)
                if pinned_refs:
                    metadata["pinned_refs"] = {str(k): str(v) for k, v in pinned_refs.items() if str(v).strip()}
                target_ref = ""
                for src in scope_dict.get("source_assets") or ():
                    if not isinstance(src, Mapping):
                        continue
                    url = str(src.get("url") or "")
                    if wanted_target and url.strip().lower() != wanted_target:
                        continue
                    ref = str(src.get("ref") or "").strip()
                    if ref:
                        target_ref = ref
                        break
                if target_ref:
                    metadata["pinned_ref"] = target_ref
                self.store.upsert_case(
                    CaseRecord(
                        case_id=case_id,
                        program_key=detail.program_key,
                        workspace_path=str(case_dir.resolve()),
                        scope_hash=emitted_scope_hash,
                        status=existing_case.status if existing_case else "active",
                        synthetic=(
                            existing_case.synthetic
                            if existing_case is not None
                            else case_id.startswith("synthetic-")
                        ),
                        created_at=existing_case.created_at if existing_case else utc_now(),
                        updated_at=utc_now(),
                        metadata=metadata,
                    )
                )

            return ScoutResult(
                case_id=case_id,
                selected=detail,
                verdict=candidate.verdict,
                handoff_path=handoff_path,
                scope_path=scope_path,
                handoff_valid=True,
                reason=f"selected {detail.program_key}",
                candidates_considered=candidates_log,
            )

        return self._write_no_selection(
            case_id,
            case_dir,
            reason="no qualifying cash-paying program with valid pinned source scope found",
            candidates=candidates_log,
        )
