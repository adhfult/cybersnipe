"""Huntr platform adapter (AI/ML OSS OSV + MFV catalog, GitHub repo mapping, Layer-3 observer)."""

from __future__ import annotations

import re
from typing import Any, Optional

from bounty_hunter.core.models import ProgramDetail, ProgramSummary, ScopeAsset, utc_now
from bounty_hunter.core.payability import max_payout
from bounty_hunter.platforms.base import (
    DuplicateHit,
    PlatformAdapter,
    PlatformError,
    PlatformSubmissionSchema,
    build_scope_asset,
    coerce_resolved_count,
    compute_scope_hash,
    evaluate_live_cash_status,
    infer_live_surface,
    match_canonical_url,
    unverified_detail,
    validate_handle,
)

_HUNTR_REPORT_URL_RE = re.compile(r"^https://huntr\.com/bounties/([0-9a-f-]{36})\Z")
_HUNTR_CATALOG_URL = "https://huntr.com/api/bounties/open"


class HuntrAdapter(PlatformAdapter):
    """Fail-closed Huntr adapter for AI/ML open-source (OSV) & model-file (MFV) bounties."""

    @property
    def platform_id(self) -> str:
        return "huntr"

    @property
    def display_name(self) -> str:
        return "Huntr"

    def directory_hosts(self) -> tuple[str, ...]:
        return ("huntr.com", "api.huntr.com", "github.com")

    def _load_catalog_items(self) -> list[dict[str, Any]]:
        payload = self._fetch_json(_HUNTR_CATALOG_URL)
        if isinstance(payload, dict):
            items = payload.get("programs") or payload.get("bounties") or payload.get("items") or []
        elif isinstance(payload, list):
            items = payload
        else:
            items = []
        return [item for item in items if isinstance(item, dict)]

    def _build_assets(self, handle: str, item: dict[str, Any], *, eligible: bool) -> tuple[ScopeAsset, ...]:
        classes = [str(c).upper() for c in (item.get("vulnerability_classes") or ["OSV"])]
        class_tag = ",".join(classes)
        assets: list[ScopeAsset] = []
        repo = str(item.get("repo") or "").strip()
        if repo:
            assets.append(
                build_scope_asset(
                    platform=self.platform_id,
                    program_handle=handle,
                    raw_type="source",
                    identifier=repo,
                    bounty_eligible=eligible,
                    instruction=f"Huntr classes: {class_tag}",
                )
            )
        for raw_asset in item.get("assets") or []:
            if not isinstance(raw_asset, dict):
                continue
            ident = str(raw_asset.get("identifier") or raw_asset.get("url") or "").strip()
            if not ident or ident == repo:
                continue
            assets.append(
                build_scope_asset(
                    platform=self.platform_id,
                    program_handle=handle,
                    raw_type=str(raw_asset.get("asset_type") or "source"),
                    identifier=ident,
                    bounty_eligible=eligible,
                    instruction=str(raw_asset.get("instruction") or f"Huntr classes: {class_tag}"),
                )
            )
        return tuple(assets)

    def sync_catalog(self, *, limit: Optional[int] = None) -> list[ProgramSummary]:
        summaries: list[ProgramSummary] = []
        try:
            items = self._load_catalog_items()
        except PlatformError:
            items = []

        for item in items:
            handle = str(item.get("slug") or item.get("handle") or "").strip()
            if not handle:
                continue
            offers = bool(item.get("offers_bounties", True))
            assets = self._build_assets(handle, item, eligible=offers)
            summaries.append(
                ProgramSummary(
                    platform=self.platform_id,
                    handle=handle,
                    name=str(item.get("name") or handle),
                    program_url=str(item.get("url") or f"https://huntr.com/bounties/open"),
                    policy_url=str(item.get("url") or f"https://huntr.com/bounties/open"),
                    submission_state=str(item.get("status") or "open").lower(),
                    offers_bounties=offers,
                    resolved_report_count=int(item.get("resolved_report_count") or 0),
                    max_payout=int(item.get("max_bounty") or item.get("max_payout") or 0),
                    payout_currency=str(item.get("currency") or "USD").upper(),
                    has_live_surface=any(a.asset_type == "http" and a.bounty_eligible for a in assets),
                    has_source=any(a.asset_type == "source" and a.bounty_eligible for a in assets),
                    updated_at=utc_now(),
                )
            )
        if limit is not None and limit >= 0:
            return summaries[:limit]
        return summaries

    def fetch_program_detail(self, handle: str, *, allow_mirror_fallback: bool = False) -> ProgramDetail:
        clean_handle = validate_handle(handle)

        raw: Optional[dict[str, Any]] = None
        try:
            for item in self._load_catalog_items():
                if str(item.get("slug") or item.get("handle") or "").lower() == clean_handle.lower():
                    raw = item
                    break
        except PlatformError:
            raw = None

        if raw is None:
            if self.page_observer is not None:
                return self._observe_layer3_detail(
                    handle=clean_handle,
                    url=f"https://huntr.com/repos/{clean_handle}",
                )
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                program_url=f"https://huntr.com/repos/{clean_handle}",
                policy_url=f"https://huntr.com/repos/{clean_handle}",
                reason="Huntr catalog unavailable and no verified Layer-3 observation",
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        policy_text = str(raw.get("policy") or "")
        offers = bool(raw.get("offers_bounties", True))
        state = str(raw.get("status") or "open").lower()
        currency = str(raw.get("currency") or "USD").strip().upper()
        max_amt = int(raw.get("max_bounty") or raw.get("max_payout") or 0) or max_payout({"policy": policy_text})
        resolved = coerce_resolved_count(raw, "resolved_report_count", "resolvedCount", default=1)
        cash_ok, cash_verified, evidence = evaluate_live_cash_status(
            platform=self.platform_id,
            handle=clean_handle,
            submission_state=state,
            offers_bounties=offers,
            payout_currency=currency,
            resolved_report_count=resolved,
            max_payout_amount=max_amt,
            policy_text=policy_text,
            accepted_currencies=self.accepted_payout_currencies,
        )
        assets = self._build_assets(clean_handle, raw, eligible=cash_ok)
        now = utc_now()
        scope_hash = compute_scope_hash(
            platform=self.platform_id,
            handle=clean_handle,
            submission_state=state,
            cash_paying=cash_ok,
            cash_bounty_verified=cash_verified,
            allow_active_testing=False,
            accepted_payout_currencies=self.accepted_payout_currencies,
            assets=assets,
        )
        summary = ProgramSummary(
            platform=self.platform_id,
            handle=clean_handle,
            name=str(raw.get("name") or clean_handle),
            program_url=str(raw.get("url") or f"https://huntr.com/repos/{clean_handle}"),
            policy_url=str(raw.get("url") or f"https://huntr.com/repos/{clean_handle}"),
            submission_state=state,
            offers_bounties=offers,
            resolved_report_count=resolved,
            max_payout=max_amt,
            payout_currency=currency,
            has_live_surface=infer_live_surface(policy_text, assets),
            has_source=any(a.asset_type == "source" and a.bounty_eligible for a in assets),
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
            assets=assets,
            verified_at=now if cash_verified else None,
            scope_hash=scope_hash,
        )

    def search_duplicates(self, handle: str, terms: str, *, limit: int = 10) -> list[DuplicateHit]:
        tokens = [t.lower() for t in str(terms or "").split() if t.strip()]
        if not tokens:
            return []
        try:
            items = self._load_catalog_items()
        except PlatformError:
            return []
        hits: list[DuplicateHit] = []
        for item in items:
            if handle and str(item.get("slug") or item.get("handle") or "").lower() != handle.lower():
                continue
            for rep in item.get("disclosed") or []:
                if not isinstance(rep, dict):
                    continue
                title = str(rep.get("title") or "")
                if not all(tok in title.lower() for tok in tokens):
                    continue
                url = str(rep.get("url") or "")
                if not url:
                    continue
                bounty = rep.get("bounty")
                hits.append(
                    DuplicateHit(
                        source=self.platform_id,
                        title=title,
                        url=url,
                        identifier=str(rep.get("id") or ""),
                        severity=str(rep.get("severity") or "").lower(),
                        status="disclosed",
                        cwe=str(rep.get("cwe") or ""),
                        bounty_amount=float(bounty) if isinstance(bounty, (int, float)) else None,
                    )
                )
                if len(hits) >= limit:
                    return hits
        return hits

    def canonical_report_url(self, url: str) -> Optional[str]:
        return match_canonical_url(_HUNTR_REPORT_URL_RE, url)

    def submission_schema(self) -> PlatformSubmissionSchema:
        return PlatformSubmissionSchema(
            platform_id=self.platform_id,
            severity_taxonomy="osv_mfv",
            severity_levels=("low", "medium", "high", "critical"),
            required_fields=("title", "asset", "severity", "vuln_class", "cwe", "summary", "impact", "reproduction_steps"),
            optional_fields=("cvss_vector", "cve_requested", "patch_attached", "evidence"),
            supports_patch_attachment=True,
            supports_cwe=True,
            supports_cvss=True,
        )
