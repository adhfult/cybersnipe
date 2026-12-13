"""Dynamic evidence-scaled time and turn budgets (Tier 0 -> Tier 1 -> Tier 2 -> Tier 3)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

from bounty_hunter.core.models import BudgetTier


class BudgetError(ValueError):
    """Raised when an agent attempts to unlock a higher tier without mechanical proof."""


@dataclass(frozen=True)
class BudgetState:
    tier: BudgetTier
    allocated_seconds: int
    max_turns: int
    reason: str = ""


class BudgetScaler:
    """Mechanically verifies earned budget extensions across tiers."""

    def __init__(
        self,
        *,
        tier0_seconds: int = 420,
        tier0_turns: int = 12,
        tier1_extension_seconds: int = 900,
        tier1_extra_turns: int = 18,
        tier2_extension_seconds: int = 2100,
        tier2_extra_turns: int = 20,
        tier3_extension_seconds: int = 1800,
        tier3_extra_turns: int = 20,
    ) -> None:
        self.tier0_seconds = tier0_seconds
        self.tier0_turns = tier0_turns
        self.tier1_extension_seconds = tier1_extension_seconds
        self.tier1_extra_turns = tier1_extra_turns
        self.tier2_extension_seconds = tier2_extension_seconds
        self.tier2_extra_turns = tier2_extra_turns
        self.tier3_extension_seconds = tier3_extension_seconds
        self.tier3_extra_turns = tier3_extra_turns

    def initial_budget(self) -> BudgetState:
        return BudgetState(
            tier=BudgetTier.TIER_0,
            allocated_seconds=self.tier0_seconds,
            max_turns=self.tier0_turns,
            reason="initial quick screen",
        )

    def unlock_tier(
        self,
        current: BudgetState,
        target: BudgetTier,
        *,
        reachable_sink: bool = False,
        has_hypothesis: bool = False,
        poc_confirmed: bool = False,
        evidence_refs: Optional[Iterable[str]] = None,
        reliable_poc: bool = False,
        non_duplicate: bool = False,
        cash_eligible: bool = False,
    ) -> BudgetState:
        order = (BudgetTier.TIER_0, BudgetTier.TIER_1, BudgetTier.TIER_2, BudgetTier.TIER_3)
        if order.index(target) <= order.index(current.tier):
            raise BudgetError(f"cannot downgrade or repeat tier {current.tier.value} -> {target.value}")
        if order.index(target) != order.index(current.tier) + 1:
            raise BudgetError(f"must progress sequentially from {current.tier.value}, not to {target.value}")

        if target == BudgetTier.TIER_1:
            if not (reachable_sink and has_hypothesis):
                raise BudgetError("Tier 1 requires mechanical proof of a reachable sink and concrete hypothesis")
            return BudgetState(
                tier=BudgetTier.TIER_1,
                allocated_seconds=current.allocated_seconds + self.tier1_extension_seconds,
                max_turns=current.max_turns + self.tier1_extra_turns,
                reason="reachable sink + hypothesis verified",
            )

        if target == BudgetTier.TIER_2:
            refs = [r for r in (evidence_refs or ()) if str(r).strip()]
            if not poc_confirmed or not refs:
                raise BudgetError("Tier 2 requires executable PoC confirmation and non-empty evidence_refs")
            return BudgetState(
                tier=BudgetTier.TIER_2,
                allocated_seconds=current.allocated_seconds + self.tier2_extension_seconds,
                max_turns=current.max_turns + self.tier2_extra_turns,
                reason="executable PoC signal confirmed",
            )

        if target == BudgetTier.TIER_3:
            if not (reliable_poc and non_duplicate and cash_eligible):
                raise BudgetError(
                    "Tier 3 requires reliable PoC, completed non-duplicate check, and verified cash eligibility"
                )
            return BudgetState(
                tier=BudgetTier.TIER_3,
                allocated_seconds=current.allocated_seconds + self.tier3_extension_seconds,
                max_turns=current.max_turns + self.tier3_extra_turns,
                reason="reliable PoC + non-duplicate + cash-eligible",
            )

        raise BudgetError(f"unsupported target tier {target!r}")
