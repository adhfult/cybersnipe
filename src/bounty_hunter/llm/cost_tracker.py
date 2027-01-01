"""Stage, case, and daily USD and token budget enforcement backed by Store."""

from __future__ import annotations

import math
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Mapping, Optional

from bounty_hunter.core.models import CostEntry, utc_cost_time, utc_now
from bounty_hunter.core.store import Store
from bounty_hunter.llm.pricing import estimate_tokens_cost, lookup_rate, storage_pricing
from bounty_hunter.llm.providers.base import BudgetExceededError
from bounty_hunter.llm.types import Completion


@dataclass(frozen=True)
class BudgetCaps:
    """Hard USD and token caps across stage, case, and daily scopes."""

    per_stage_usd: Optional[float] = None
    per_case_usd: Optional[float] = None
    daily_usd: Optional[float] = None
    per_stage_tokens: Optional[int] = None
    per_case_tokens: Optional[int] = None
    daily_tokens: Optional[int] = None
    stage_caps_usd: Mapping[str, float] = field(default_factory=dict)
    stage_caps_tokens: Mapping[str, int] = field(default_factory=dict)


def _check_cap(label: str, current: int | float, estimated: int | float, cap: int | float | None) -> None:
    if cap is None:
        return
    projected = current + estimated
    if cap <= 0:
        exceeded = current > 0 or estimated > 0
    else:
        exceeded = current >= cap or projected > cap
    if exceeded:
        raise BudgetExceededError(
            f"{label}: current={current}, projected={projected}, cap={cap}"
        )


class CostTracker:
    """Tracks token/latency/USD spend and enforces hard budget cutoffs."""

    def __init__(
        self,
        *,
        store: Optional[Store] = None,
        caps: Optional[BudgetCaps] = None,
        pricing_per_million: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.store = store
        self.caps = caps or BudgetCaps()
        self.pricing_per_million = storage_pricing(pricing_per_million or {})

        self._case_usd: dict[str, float] = defaultdict(float)
        self._case_tokens: dict[str, int] = defaultdict(int)
        self._stage_usd: dict[tuple[str, str], float] = defaultdict(float)
        self._stage_tokens: dict[tuple[str, str], int] = defaultdict(int)
        self._daily_usd: dict[str, float] = defaultdict(float)
        self._daily_tokens: dict[str, int] = defaultdict(int)

    @staticmethod
    def _day_key(now: Optional[datetime] = None) -> str:
        return utc_cost_time(now or utc_now()).date().isoformat()

    def estimate_cost_usd(
        self,
        *,
        model: str,
        input_tokens: int,
        output_tokens: int,
        provider: str = "",
        reported_cost_usd: float = 0.0,
        local: bool = False,
        cached_tokens: int = 0,
    ) -> float:
        if local:
            return 0.0
        if reported_cost_usd > 0.0:
            return float(reported_cost_usd)
        card = lookup_rate(self.pricing_per_million, provider, model)
        if card is None:
            return 0.0
        estimated = estimate_tokens_cost(card, input_tokens, output_tokens, cached_tokens)
        if estimated is None or not math.isfinite(estimated):
            return 0.0
        return float(estimated)

    def get_case_spend(self, case_id: str) -> float:
        if self.store is not None and case_id:
            return self.store.get_case_spend(case_id)
        return self._case_usd.get(case_id, 0.0)

    def get_daily_spend(self, now: Optional[datetime] = None) -> float:
        if self.store is not None:
            return self.store.get_daily_spend(now)
        return self._daily_usd.get(self._day_key(now), 0.0)

    def get_stage_spend(self, case_id: str, stage: str) -> float:
        if self.store is not None and case_id:
            row = self.store.conn.execute(
                "SELECT COALESCE(SUM(cost_usd), 0.0) FROM cost_ledger WHERE case_id = ? AND role = ?",
                (case_id, stage),
            ).fetchone()
            return float(row[0] or 0.0)
        return self._stage_usd.get((case_id, stage), 0.0)

    def get_case_tokens(self, case_id: str) -> int:
        if self.store is not None and case_id:
            row = self.store.conn.execute(
                "SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM cost_ledger WHERE case_id = ?",
                (case_id,),
            ).fetchone()
            return int(row[0] or 0)
        return self._case_tokens.get(case_id, 0)

    def get_daily_tokens(self, now: Optional[datetime] = None) -> int:
        if self.store is not None:
            return self.store.get_daily_tokens(now)
        return self._daily_tokens.get(self._day_key(now), 0)

    def get_stage_tokens(self, case_id: str, stage: str) -> int:
        if self.store is not None and case_id:
            row = self.store.conn.execute(
                "SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM cost_ledger WHERE case_id = ? AND role = ?",
                (case_id, stage),
            ).fetchone()
            return int(row[0] or 0)
        return self._stage_tokens.get((case_id, stage), 0)

    def check_budget(
        self,
        *,
        case_id: str = "",
        stage: str = "",
        estimated_cost_usd: float = 0.0,
        estimated_tokens: int = 0,
        now: Optional[datetime] = None,
    ) -> None:
        """Fail closed with ``BudgetExceededError`` if stage, case, or daily cap is reached."""
        caps = self.caps
        if stage:
            _check_cap(
                f"Stage USD budget exceeded for stage={stage!r}",
                self.get_stage_spend(case_id, stage), estimated_cost_usd,
                caps.stage_caps_usd.get(stage, caps.per_stage_usd),
            )
            _check_cap(
                f"Stage token budget exceeded for stage={stage!r}",
                self.get_stage_tokens(case_id, stage), estimated_tokens,
                caps.stage_caps_tokens.get(stage, caps.per_stage_tokens),
            )
        if case_id:
            _check_cap(
                f"Case USD budget exceeded for case_id={case_id!r}",
                self.get_case_spend(case_id), estimated_cost_usd, caps.per_case_usd,
            )
            _check_cap(
                f"Case token budget exceeded for case_id={case_id!r}",
                self.get_case_tokens(case_id), estimated_tokens, caps.per_case_tokens,
            )
        _check_cap("Daily USD budget exceeded", self.get_daily_spend(now), estimated_cost_usd, caps.daily_usd)
        _check_cap("Daily token budget exceeded", self.get_daily_tokens(now), estimated_tokens, caps.daily_tokens)

    def record(
        self,
        *,
        case_id: str,
        task_id: str,
        role: str,
        completion: Completion,
        stage: Optional[str] = None,
        local: bool = False,
        created_at: Optional[datetime] = None,
    ) -> CostEntry:
        """Record tokens, latency, and USD cost (always $0.00 when local=True)."""
        effective_stage = stage or role
        ts = created_at or utc_now()
        cost_usd = self.estimate_cost_usd(
            model=completion.model,
            provider=completion.provider,
            input_tokens=completion.usage.input_tokens,
            output_tokens=completion.usage.output_tokens,
            cached_tokens=completion.usage.cached_tokens,
            reported_cost_usd=completion.usage.cost_usd,
            local=local,
        )

        entry = CostEntry(
            entry_id=f"cost-{uuid.uuid4().hex[:12]}",
            case_id=case_id,
            task_id=task_id,
            role=effective_stage,
            provider=completion.provider,
            model=completion.model,
            family=completion.family,
            input_tokens=max(0, int(completion.usage.input_tokens)),
            output_tokens=max(0, int(completion.usage.output_tokens)),
            cached_tokens=int(completion.usage.cached_tokens),
            cost_usd=cost_usd,
            latency_ms=float(completion.usage.latency_ms),
            created_at=ts,
        )

        if self.store is not None:
            self.store.record_cost(entry)
            return entry

        total_tokens = entry.input_tokens + entry.output_tokens
        day_key = self._day_key(ts)
        self._daily_usd[day_key] += cost_usd
        self._daily_tokens[day_key] += total_tokens
        if case_id:
            self._case_usd[case_id] += cost_usd
            self._case_tokens[case_id] += total_tokens
            self._stage_usd[(case_id, effective_stage)] += cost_usd
            self._stage_tokens[(case_id, effective_stage)] += total_tokens

        return entry
