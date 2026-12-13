"""Stage, case, and daily USD and token budget enforcement backed by Store."""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Mapping, Optional

from bounty_hunter.core.models import CostEntry, utc_now
from bounty_hunter.core.store import Store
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


def _would_exceed(current: float, estimated: float, cap: Optional[float]) -> bool:
    if cap is None:
        return False
    if cap <= 0.0:
        return current > 0.0 or estimated > 0.0
    return current >= cap or (current + estimated) > cap


def _would_exceed_int(current: int, estimated: int, cap: Optional[int]) -> bool:
    if cap is None:
        return False
    if cap <= 0:
        return current > 0 or estimated > 0
    return current >= cap or (current + estimated) > cap


class CostTracker:
    """Tracks token/latency/USD spend and enforces hard budget cutoffs."""

    def __init__(
        self,
        *,
        store: Optional[Store] = None,
        caps: Optional[BudgetCaps] = None,
        pricing_per_million: Optional[Mapping[str, tuple[float, float]]] = None,
    ) -> None:
        self.store = store
        self.caps = caps or BudgetCaps()
        self.pricing_per_million = dict(pricing_per_million or {})

        self._case_usd: dict[str, float] = defaultdict(float)
        self._case_tokens: dict[str, int] = defaultdict(int)
        self._stage_usd: dict[tuple[str, str], float] = defaultdict(float)
        self._stage_tokens: dict[tuple[str, str], int] = defaultdict(int)
        self._daily_usd: dict[str, float] = defaultdict(float)
        self._daily_tokens: dict[str, int] = defaultdict(int)

    @staticmethod
    def _day_key(now: Optional[datetime] = None) -> str:
        return (now or utc_now()).isoformat()[:10]

    def estimate_cost_usd(
        self,
        *,
        model: str,
        input_tokens: int,
        output_tokens: int,
        reported_cost_usd: float = 0.0,
        local: bool = False,
    ) -> float:
        if local:
            return 0.0
        if reported_cost_usd > 0.0:
            return float(reported_cost_usd)
        rates = self.pricing_per_million.get(model)
        if not rates:
            return 0.0
        in_rate, out_rate = rates
        return (max(0, input_tokens) * in_rate + max(0, output_tokens) * out_rate) / 1_000_000.0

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
        prefix = self._day_key(now)
        if self.store is not None:
            row = self.store.conn.execute(
                "SELECT COALESCE(SUM(input_tokens + output_tokens), 0) FROM cost_ledger WHERE created_at LIKE ?",
                (f"{prefix}%",),
            ).fetchone()
            return int(row[0] or 0)
        return self._daily_tokens.get(prefix, 0)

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
            stage_usd_cap = caps.stage_caps_usd.get(stage, caps.per_stage_usd)
            stage_usd = self.get_stage_spend(case_id, stage)
            if _would_exceed(stage_usd, estimated_cost_usd, stage_usd_cap):
                raise BudgetExceededError(
                    f"Stage USD budget exceeded for stage={stage!r}: {stage_usd:.4f} >= {stage_usd_cap:.4f}"
                )
            stage_tok_cap = caps.stage_caps_tokens.get(stage, caps.per_stage_tokens)
            stage_tok = self.get_stage_tokens(case_id, stage)
            if _would_exceed_int(stage_tok, estimated_tokens, stage_tok_cap):
                raise BudgetExceededError(
                    f"Stage token budget exceeded for stage={stage!r}: {stage_tok} >= {stage_tok_cap}"
                )

        if case_id:
            case_usd = self.get_case_spend(case_id)
            if _would_exceed(case_usd, estimated_cost_usd, caps.per_case_usd):
                raise BudgetExceededError(
                    f"Case USD budget exceeded for case_id={case_id!r}: {case_usd:.4f} >= {caps.per_case_usd:.4f}"
                )
            case_tok = self.get_case_tokens(case_id)
            if _would_exceed_int(case_tok, estimated_tokens, caps.per_case_tokens):
                raise BudgetExceededError(
                    f"Case token budget exceeded for case_id={case_id!r}: {case_tok} >= {caps.per_case_tokens}"
                )

        daily_usd = self.get_daily_spend(now)
        if _would_exceed(daily_usd, estimated_cost_usd, caps.daily_usd):
            raise BudgetExceededError(
                f"Daily USD budget exceeded: {daily_usd:.4f} >= {caps.daily_usd:.4f}"
            )
        daily_tok = self.get_daily_tokens(now)
        if _would_exceed_int(daily_tok, estimated_tokens, caps.daily_tokens):
            raise BudgetExceededError(
                f"Daily token budget exceeded: {daily_tok} >= {caps.daily_tokens}"
            )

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
            input_tokens=completion.usage.input_tokens,
            output_tokens=completion.usage.output_tokens,
            reported_cost_usd=completion.usage.cost_usd,
            local=local,
        )
        total_tokens = max(0, int(completion.usage.input_tokens)) + max(0, int(completion.usage.output_tokens))

        entry = CostEntry(
            entry_id=f"cost-{uuid.uuid4().hex[:12]}",
            case_id=case_id,
            task_id=task_id,
            role=effective_stage,
            provider=completion.provider,
            model=completion.model,
            family=completion.family,
            input_tokens=int(completion.usage.input_tokens),
            output_tokens=int(completion.usage.output_tokens),
            cached_tokens=int(completion.usage.cached_tokens),
            cost_usd=cost_usd,
            latency_ms=float(completion.usage.latency_ms),
            created_at=ts,
        )

        day_key = self._day_key(ts)
        self._daily_usd[day_key] += cost_usd
        self._daily_tokens[day_key] += total_tokens
        if case_id:
            self._case_usd[case_id] += cost_usd
            self._case_tokens[case_id] += total_tokens
            self._stage_usd[(case_id, effective_stage)] += cost_usd
            self._stage_tokens[(case_id, effective_stage)] += total_tokens

        if self.store is not None and case_id:
            self.store.record_cost(entry)
        return entry
