"""Immunefi platform adapter (public JSON feed + GitHub repos + Layer-3 observer + local-fork-only)."""

from __future__ import annotations

import re
from typing import Any, Optional

from bounty_hunter.core.models import ProgramDetail, ProgramSummary, ScopeAsset, utc_now
from bounty_hunter.core.payability import DEFAULT_ACCEPTED_CURRENCIES, max_payout
from bounty_hunter.platforms.base import (
    DuplicateHit,
    PlatformAdapter,
    PlatformError,
    PlatformSubmissionSchema,
    build_scope_asset,
    coerce_resolved_count,
    compute_scope_hash,
    evaluate_live_cash_status,
    match_canonical_url,
    unverified_detail,
    validate_handle,
)
from bounty_hunter.platforms.mirrors import IMMUNEFI_FEED_URL, parse_immunefi_feed

_IMMUNEFI_REPORT_URL_RE = re.compile(r"^https://bugs\.immunefi\.com/dashboard/submission/([A-Za-z0-9-]+)\Z")
_IMMUNEFI_PUBLIC_JSON = "https://immunefi.com/public-bounty-feed/projects.json"


class ImmunefiAdapter(PlatformAdapter):
    """Fail-closed Immunefi adapter enforcing local-fork-only testing and USD/USDC/USDT currency rules."""

    @property
    def platform_id(self) -> str:
        return "immunefi"

    @property
    def display_name(self) -> str:
        return "Immunefi"

    def directory_hosts(self) -> tuple[str, ...]:
        return ("immunefi.com", "bugs.immunefi.com", "github.com")

    def _load_feed(self) -> tuple[list[dict[str, Any]], bool]:
        """Return ``(items, from_mirror_only)``."""
        try:
            payload = self._fetch_json(_IMMUNEFI_PUBLIC_JSON)
            items = payload.get("projects") if isinstance(payload, dict) else payload
            if isinstance(items, list):
                return [i for i in items if isinstance(i, dict)], False
        except PlatformError:
            pass
        try:
            payload = self._fetch_json(IMMUNEFI_FEED_URL)
            items = payload.get("projects") if isinstance(payload, dict) else payload
            if isinstance(items, list):
                return [i for i in items if isinstance(i, dict)], True
        except PlatformError:
            pass
        return [], True

    def sync_catalog(self, *, limit: Optional[int] = None) -> list[ProgramSummary]:
        items, _ = self._load_feed()
        parsed = parse_immunefi_feed(items, accepted_currencies=self.accepted_payout_currencies)
        summaries = [m.summary for m in parsed]
        if limit is not None and limit >= 0:
            return summaries[:limit]
        return summaries

    def fetch_program_detail(self, handle: str, *, allow_mirror_fallback: bool = False) -> ProgramDetail:
        clean_handle = validate_handle(handle).lower()

        items, from_mirror_only = self._load_feed()
        raw: Optional[dict[str, Any]] = None
        for item in items:
            if str(item.get("id") or item.get("slug") or "").strip().lower() == clean_handle:
                raw = item
                break

        if raw is None or (from_mirror_only and not allow_mirror_fallback):
            if self.page_observer is not None:
                return self._observe_layer3_detail(
                    handle=clean_handle,
                    url=f"https://immunefi.com/bug-bounty/{clean_handle}/",
                    extra_rate_limits={"local_fork_only": True, "allow_live_chain_tx": False},
                )
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                program_url=f"https://immunefi.com/bug-bounty/{clean_handle}/",
                policy_url=f"https://immunefi.com/bug-bounty/{clean_handle}/information/",
                reason="Immunefi public JSON unavailable and no verified Layer-3 observation",
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        if from_mirror_only:
            mirror_parsed = parse_immunefi_feed([raw], accepted_currencies=self.accepted_payout_currencies)
            mirror_assets = mirror_parsed[0].assets if mirror_parsed else ()
            if self.page_observer is not None:
                return self._observe_layer3_detail(
                    handle=clean_handle,
                    url=f"https://immunefi.com/bug-bounty/{clean_handle}/",
                    fallback_assets=mirror_assets,
                    extra_rate_limits={"local_fork_only": True, "allow_live_chain_tx": False},
                )
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                program_url=f"https://immunefi.com/bug-bounty/{clean_handle}/",
                policy_url=f"https://immunefi.com/bug-bounty/{clean_handle}/information/",
                reason="Immunefi mirror data alone cannot authorize cash-paying research",
                assets=mirror_assets,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        raw_currencies = [str(c).strip().upper() for c in (raw.get("payoutCurrencies") or []) if str(c).strip()]
        if not raw_currencies and raw.get("payoutCurrency"):
            raw_currencies = [str(raw["payoutCurrency"]).strip().upper()]
        if not raw_currencies:
            raw_currencies = ["USD"]
        accepted_match = [c for c in raw_currencies if c in self.accepted_payout_currencies]
        chosen_currency = accepted_match[0] if accepted_match else raw_currencies[0]

        policy_text = str(raw.get("description") or raw.get("policy") or "")
        max_amt = int(float(raw.get("maxBounty") or raw.get("max_bounty") or 0)) or max_payout({"policy": policy_text})
        resolved = coerce_resolved_count(raw, "resolvedCount", "resolved_report_count", default=1)
        state = str(raw.get("status") or "open").lower()
        offers = max_amt > 0
        cash_ok, cash_verified, evidence = evaluate_live_cash_status(
            platform=self.platform_id,
            handle=clean_handle,
            submission_state=state,
            offers_bounties=offers,
            payout_currency=chosen_currency,
            resolved_report_count=resolved,
            max_payout_amount=max_amt,
            policy_text=policy_text,
            accepted_currencies=self.accepted_payout_currencies,
        )
        assets = tuple(
            build_scope_asset(
                platform=self.platform_id,
                program_handle=clean_handle,
                raw_type=str(a.get("type") or "other"),
                identifier=str(a.get("url") or a.get("identifier") or ""),
                bounty_eligible=bool(a.get("bounty_eligible", True)) and cash_ok,
                instruction=str(a.get("description") or ""),
            )
            for a in (raw.get("assets") or [])
            if isinstance(a, dict) and (a.get("url") or a.get("identifier"))
        )
        # Web3 safety: Immunefi smart-contract verification is strictly local-fork-only.
        rate_limits = {"local_fork_only": True, "allow_live_chain_tx": False}
        now = utc_now()
        scope_hash = compute_scope_hash(
            platform=self.platform_id,
            handle=clean_handle,
            submission_state=state,
            cash_paying=cash_ok,
            cash_bounty_verified=cash_verified,
            allow_active_testing=False,
            accepted_payout_currencies=self.accepted_payout_currencies or DEFAULT_ACCEPTED_CURRENCIES,
            assets=assets,
            rate_limits=rate_limits,
        )
        summary = ProgramSummary(
            platform=self.platform_id,
            handle=clean_handle,
            name=str(raw.get("project") or raw.get("name") or clean_handle),
            program_url=f"https://immunefi.com/bug-bounty/{clean_handle}/",
            policy_url=f"https://immunefi.com/bug-bounty/{clean_handle}/information/",
            submission_state=state,
            offers_bounties=offers,
            resolved_report_count=resolved,
            max_payout=max_amt,
            payout_currency=chosen_currency,
            has_live_surface=any(a.asset_type == "http" and a.bounty_eligible for a in assets),
            has_source=any(a.asset_type in ("source", "contract") and a.bounty_eligible for a in assets),
            updated_at=now,
        )
        return ProgramDetail(
            summary=summary,
            policy_text=policy_text,
            policy_evidence=evidence,
            cash_paying=cash_ok,
            cash_bounty_verified=cash_verified,
            allow_active_testing=False,
            accepted_payout_currencies=self.accepted_payout_currencies,
            rate_limits=rate_limits,
            assets=assets,
            verified_at=now if cash_verified else None,
            scope_hash=scope_hash,
        )

    def search_duplicates(self, handle: str, terms: str, *, limit: int = 10) -> list[DuplicateHit]:
        return []

    def canonical_report_url(self, url: str) -> Optional[str]:
        return match_canonical_url(_IMMUNEFI_REPORT_URL_RE, url)

    def submission_schema(self) -> PlatformSubmissionSchema:
        return PlatformSubmissionSchema(
            platform_id=self.platform_id,
            severity_taxonomy="immunefi_tier",
            severity_levels=("low", "medium", "high", "critical"),
            required_fields=("title", "asset", "severity", "impact_tier", "summary", "impact", "reproduction_steps"),
            optional_fields=("foundry_fork_poc", "patch_attached", "evidence"),
            supports_patch_attachment=True,
            supports_cwe=False,
            supports_cvss=False,
        )
