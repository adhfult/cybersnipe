"""Cross-platform program registry, dynamic proxy allowlists, dedup routing, and EV/freshness ranker."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional

from bounty_hunter.core.models import PayabilityVerdict, ProgramDetail
from bounty_hunter.core.payability import SATURATION_REPORTS, payout_rank
from bounty_hunter.platforms.base import (
    PlatformAdapter,
    normalize_http_origin,
    normalize_repo_slug,
)

MAX_RESEARCH_PER_PROGRAM = 3


@dataclass(frozen=True)
class RankedCandidate:
    """Scored verified cash-paying program ready for lead prioritization."""

    detail: ProgramDetail
    verdict: PayabilityVerdict
    score: tuple[Any, ...]
    is_day0_fresh: bool = False


class ProgramRegistry:
    """Central registry managing enabled adapters, cross-platform asset dedup, and ranking."""

    def __init__(self) -> None:
        self._adapters: dict[str, PlatformAdapter] = {}
        self._enabled: dict[str, bool] = {}
        self.programs: dict[str, ProgramDetail] = {}
        self.verdicts: dict[str, PayabilityVerdict] = {}
        self.repo_index: dict[str, set[str]] = {}
        self.origin_index: dict[str, set[str]] = {}

    def register(self, adapter: PlatformAdapter, *, enabled: bool = True) -> None:
        """Register *adapter* and mark whether it is enabled for directory/research."""
        pid = adapter.platform_id
        self._adapters[pid] = adapter
        self._enabled[pid] = bool(enabled)

    def set_enabled(self, platform_id: str, enabled: bool) -> None:
        if platform_id not in self._adapters:
            raise KeyError(f"unknown platform adapter: {platform_id!r}")
        self._enabled[platform_id] = bool(enabled)

    def get_adapter(self, platform_id: str, *, require_enabled: bool = True) -> Optional[PlatformAdapter]:
        adapter = self._adapters.get(platform_id)
        if adapter is None:
            return None
        if require_enabled and not self._enabled.get(platform_id, False):
            return None
        return adapter

    def enabled_adapters(self) -> dict[str, PlatformAdapter]:
        return {pid: adp for pid, adp in self._adapters.items() if self._enabled.get(pid, False)}

    def enabled_directory_hosts(self) -> tuple[str, ...]:
        """Return deduplicated directory hosts strictly from ENABLED platform adapters."""
        hosts: list[str] = []
        for pid, adapter in self.enabled_adapters().items():
            _ = pid
            for host in adapter.directory_hosts():
                clean = str(host or "").strip().lower()
                if clean and clean not in hosts:
                    hosts.append(clean)
        return tuple(hosts)

    @classmethod
    def from_config(
        cls,
        config: Mapping[str, Any],
        adapters: Iterable[PlatformAdapter],
    ) -> ProgramRegistry:
        """Build a ``ProgramRegistry`` from a ``platforms.yaml`` config mapping."""
        reg = cls()
        plat_cfg = config.get("platforms") if isinstance(config, Mapping) else {}
        if not isinstance(plat_cfg, Mapping):
            plat_cfg = {}
        for adapter in adapters:
            entry = plat_cfg.get(adapter.platform_id)
            enabled = bool(entry.get("enabled", True)) if isinstance(entry, Mapping) else False
            reg.register(adapter, enabled=enabled)
        return reg

    def screen(self, detail: ProgramDetail) -> PayabilityVerdict:
        """Evaluate cash payability using the owning adapter (fail-closed if disabled/unknown)."""
        adapter = self.get_adapter(detail.summary.platform, require_enabled=False)
        if adapter is None:
            return PayabilityVerdict(
                eligible=False,
                reason=f"unknown platform {detail.summary.platform!r}",
                platform=detail.summary.platform,
                handle=detail.summary.handle,
            )
        return adapter.screen_cash_payability(detail)

    def index_program(
        self,
        detail: ProgramDetail,
        *,
        verdict: Optional[PayabilityVerdict] = None,
    ) -> PayabilityVerdict:
        """Store *detail* and update cross-platform ``repo_index`` and ``origin_index``."""
        evaluated = verdict or self.screen(detail)
        key = detail.program_key
        self.programs[key] = detail
        self.verdicts[key] = evaluated

        for asset in detail.assets:
            if asset.bounty_eligible is not True:
                continue
            if asset.asset_type in ("source", "contract"):
                slug = normalize_repo_slug(asset.identifier)
                if slug:
                    self.repo_index.setdefault(slug, set()).add(key)
            origin = normalize_http_origin(asset.origin or asset.identifier)
            if origin and asset.asset_type == "http":
                self.origin_index.setdefault(origin, set()).add(key)

        return evaluated

    def score_candidate(
        self,
        detail: ProgramDetail,
        verdict: PayabilityVerdict,
        *,
        is_day0_fresh: bool = False,
        recent_program_counts: Optional[Mapping[str, int]] = None,
        recent_platform_counts: Optional[Mapping[str, int]] = None,
    ) -> tuple[Any, ...]:
        """Compute unified EV + Day-0 freshness + platform-fairness ranking key."""
        prog_runs = int((recent_program_counts or {}).get(detail.program_key, 0))
        plat_runs = int((recent_platform_counts or {}).get(detail.summary.platform, 0))
        under_prog_cap = prog_runs < MAX_RESEARCH_PER_PROGRAM

        base_row = {
            "resolved_report_count": detail.summary.resolved_report_count,
            "has_live_surface": detail.summary.has_live_surface,
            "code_only_downgrade": verdict.code_only_downgrade,
            "max_payout": max(detail.summary.max_payout, verdict.max_payout),
            "has_source": detail.summary.has_source,
        }
        ev_tuple = payout_rank(base_row)
        not_saturated = detail.summary.resolved_report_count <= SATURATION_REPORTS

        return (
            bool(verdict.eligible),
            bool(is_day0_fresh),
            under_prog_cap,
            -plat_runs,
            not_saturated,
            ev_tuple,
            detail.program_key,
        )

    def rank_programs(
        self,
        details: Iterable[ProgramDetail],
        *,
        day0_fresh_keys: Optional[Iterable[str]] = None,
        recent_program_counts: Optional[Mapping[str, int]] = None,
        recent_platform_counts: Optional[Mapping[str, int]] = None,
        include_ineligible: bool = False,
    ) -> list[RankedCandidate]:
        """Rank programs across all platforms by verified EV, Day-0 freshness, and fairness."""
        fresh_set = set(day0_fresh_keys or ())
        ranked: list[RankedCandidate] = []
        for detail in details:
            verdict = self.verdicts.get(detail.program_key) or self.screen(detail)
            if not verdict.eligible and not include_ineligible:
                continue
            is_fresh = detail.program_key in fresh_set
            score = self.score_candidate(
                detail,
                verdict,
                is_day0_fresh=is_fresh,
                recent_program_counts=recent_program_counts,
                recent_platform_counts=recent_platform_counts,
            )
            ranked.append(
                RankedCandidate(
                    detail=detail,
                    verdict=verdict,
                    score=score,
                    is_day0_fresh=is_fresh,
                )
            )
        ranked.sort(key=lambda item: item.score, reverse=True)
        return ranked

    def _resolve_from_keys(
        self,
        keys: Iterable[str],
        *,
        day0_fresh_keys: Optional[Iterable[str]] = None,
        recent_program_counts: Optional[Mapping[str, int]] = None,
        recent_platform_counts: Optional[Mapping[str, int]] = None,
    ) -> Optional[ProgramDetail]:
        candidates = [self.programs[k] for k in keys if k in self.programs]
        if not candidates:
            return None
        ranked = self.rank_programs(
            candidates,
            day0_fresh_keys=day0_fresh_keys,
            recent_program_counts=recent_program_counts,
            recent_platform_counts=recent_platform_counts,
            include_ineligible=False,
        )
        return ranked[0].detail if ranked else None

    def resolve_best_program_for_repo(
        self,
        repo: str,
        *,
        day0_fresh_keys: Optional[Iterable[str]] = None,
        recent_program_counts: Optional[Mapping[str, int]] = None,
        recent_platform_counts: Optional[Mapping[str, int]] = None,
    ) -> Optional[ProgramDetail]:
        """Route a shared repository to the highest-EV verified cash-paying program (never a VDP)."""
        slug = normalize_repo_slug(repo)
        if not slug:
            return None
        return self._resolve_from_keys(
            self.repo_index.get(slug, ()),
            day0_fresh_keys=day0_fresh_keys,
            recent_program_counts=recent_program_counts,
            recent_platform_counts=recent_platform_counts,
        )

    def resolve_best_program_for_origin(
        self,
        origin: str,
        *,
        day0_fresh_keys: Optional[Iterable[str]] = None,
        recent_program_counts: Optional[Mapping[str, int]] = None,
        recent_platform_counts: Optional[Mapping[str, int]] = None,
    ) -> Optional[ProgramDetail]:
        """Route a shared HTTP origin to the highest-EV verified cash-paying program (never a VDP)."""
        norm = normalize_http_origin(origin)
        if not norm:
            return None
        return self._resolve_from_keys(
            self.origin_index.get(norm, ()),
            day0_fresh_keys=day0_fresh_keys,
            recent_program_counts=recent_program_counts,
            recent_platform_counts=recent_platform_counts,
        )

    def canonical_report_url(
        self,
        platform_id: str,
        url: str,
        *,
        handle: Optional[str] = None,
    ) -> Optional[str]:
        """Delegate report URL validation strictly to the registered enabled adapter."""
        adapter = self.get_adapter(platform_id, require_enabled=True)
        if adapter is None:
            return None
        if handle is not None and platform_id == "direct_vendor":
            return adapter.canonical_report_url(url, handle=handle)  # type: ignore[call-arg]
        return adapter.canonical_report_url(url)
