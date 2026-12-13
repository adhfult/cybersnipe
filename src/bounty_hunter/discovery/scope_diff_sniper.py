"""Day-0 Fresh-Scope Sniper: promotes newly added paying programs and scope assets to Priority #1."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Iterable, Optional

from bounty_hunter.core.models import ProgramDetail, ScopeAsset, ScopeDiff, utc_now
from bounty_hunter.discovery.lead_queue import DiscoveryLead


def _freshness_score(recorded_at: datetime, now: datetime) -> float:
    ref = recorded_at if recorded_at.tzinfo is not None else recorded_at.replace(tzinfo=timezone.utc)
    age_hours = max(0.0, (now - ref).total_seconds() / 3600.0)
    if age_hours <= 6.0:
        return 1.0
    if age_hours <= 24.0:
        return 0.92
    if age_hours <= 72.0:
        return 0.7
    return max(0.1, 1.0 - min(0.9, age_hours / 360.0))


def _asset_ev_base(asset: ScopeAsset) -> float:
    kind = asset.asset_type.lower()
    if kind in ("source", "contract"):
        return 8.5
    if kind in ("wildcard", "http"):
        return 7.5
    return 6.0


class ScopeDiffSniper:
    """Turns ScopeDiff additions on verified cash-paying programs into Priority #1 Day-0 leads."""

    def __init__(self, *, max_age_hours: float = 72.0) -> None:
        self.max_age_hours = float(max_age_hours)

    def snipe(
        self,
        program_diffs: Iterable[tuple[ProgramDetail, ScopeDiff]],
        *,
        now: Optional[datetime] = None,
    ) -> list[DiscoveryLead]:
        cur = now or utc_now()
        leads: list[DiscoveryLead] = []
        for program, diff in program_diffs:
            if not (program.cash_paying and program.cash_bounty_verified):
                continue
            if str(program.summary.submission_state).lower() != "open":
                continue
            recorded = diff.recorded_at
            ref = recorded if recorded.tzinfo is not None else recorded.replace(tzinfo=timezone.utc)
            age_hours = max(0.0, (cur - ref).total_seconds() / 3600.0)
            if age_hours > self.max_age_hours:
                continue

            freshness = _freshness_score(ref, cur)
            for asset in (*diff.added, *diff.changed):
                if not asset.bounty_eligible:
                    continue
                digest = hashlib.sha1(
                    f"{program.program_key}:{asset.asset_key}:{ref.isoformat()}".encode("utf-8")
                ).hexdigest()[:12]
                leads.append(
                    DiscoveryLead(
                        lead_id=f"day0-{digest}",
                        program_key=program.program_key,
                        lane="day0_scope_diff",
                        title=f"Day-0 Fresh Scope: {program.program_key} added {asset.identifier}",
                        trigger_summary=f"newly added bounty-eligible {asset.asset_type} asset {asset.identifier}",
                        target_asset=asset.origin or asset.identifier,
                        asset_type="source" if asset.asset_type.lower() == "source" else asset.asset_type.lower(),
                        ev_score=_asset_ev_base(asset),
                        freshness_score=freshness,
                        fixability_score=1.0,
                        priority=100,
                        evidence={
                            "scope_hash": program.scope_hash,
                            "asset_key": asset.asset_key,
                            "recorded_at": ref.isoformat(),
                            "age_hours": round(age_hours, 2),
                        },
                        metadata={"day0_fresh": True, "max_severity": asset.max_severity},
                        created_at=cur,
                    )
                )
        leads.sort(key=lambda x: (x.priority, x.freshness_score, x.ev_score), reverse=True)
        return leads
