"""YesWeHack platform adapter (REST api.yeswehack.com, mirror, Layer-3 observer)."""

from __future__ import annotations

import re
from typing import Any, Optional

from bounty_hunter.core.models import ProgramDetail, ProgramSummary, ScopeAsset, utc_now
from bounty_hunter.core.payability import max_payout
from bounty_hunter.platforms.base import (
    DuplicateHit,
    PlatformAdapter,
    PlatformError,
    PlatformIdentity,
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
from bounty_hunter.platforms.mirrors import BOUNTY_TARGETS_MIRROR_URLS, parse_bounty_targets_mirror

_YWH_REPORT_URL_RE = re.compile(r"^https://app\.yeswehack\.com/bugs/([A-Za-z0-9-]+)\Z")
_YWH_PROGRAMS_URL = "https://api.yeswehack.com/programs"


class YesWeHackAdapter(PlatformAdapter):
    """Fail-closed YesWeHack adapter with disabled-program and bounty screening, plus CVSS v3.1 + CWE."""

    def __init__(self, **kwargs: Any) -> None:
        if "identity" not in kwargs or kwargs["identity"] is None:
            kwargs["identity"] = PlatformIdentity(platform_id="yeswehack", pat_env="YESWEHACK_PAT")
        elif not kwargs["identity"].pat_env:
            ident = kwargs["identity"]
            kwargs["identity"] = PlatformIdentity(
                platform_id=ident.platform_id,
                username=ident.username,
                pat_env="YESWEHACK_PAT",
                extra_headers=ident.extra_headers,
            )
        super().__init__(**kwargs)

    @property
    def platform_id(self) -> str:
        return "yeswehack"

    @property
    def display_name(self) -> str:
        return "YesWeHack"

    def directory_hosts(self) -> tuple[str, ...]:
        return ("yeswehack.com", "api.yeswehack.com", "app.yeswehack.com")

    def _api_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        token = self.identity.resolved_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _parse_scopes(
        self, handle: str, item: dict[str, Any], *, eligible: bool
    ) -> tuple[tuple[ScopeAsset, ...], tuple[str, ...]]:
        assets: list[ScopeAsset] = []
        for s in item.get("scopes") or []:
            if not isinstance(s, dict):
                continue
            ident = str(s.get("scope") or s.get("asset_value") or "").strip()
            if not ident:
                continue
            assets.append(
                build_scope_asset(
                    platform=self.platform_id,
                    program_handle=handle,
                    raw_type=str(s.get("scope_type") or "other"),
                    identifier=ident,
                    bounty_eligible=eligible,
                )
            )
        exclusions = tuple(str(x) for x in (item.get("out_of_scope") or []) if str(x).strip())
        return tuple(assets), exclusions

    def sync_catalog(self, *, limit: Optional[int] = None) -> list[ProgramSummary]:
        summaries: list[ProgramSummary] = []
        try:
            payload = self._fetch_json(_YWH_PROGRAMS_URL, headers=self._api_headers())
            items = payload.get("items") if isinstance(payload, dict) else payload
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                handle = str(item.get("slug") or item.get("id") or "").strip()
                if not handle:
                    continue
                disabled = bool(item.get("disabled", False))
                offers = bool(item.get("bounty", False)) and not disabled
                assets, _ = self._parse_scopes(handle, item, eligible=offers)
                summaries.append(
                    ProgramSummary(
                        platform=self.platform_id,
                        handle=handle,
                        name=str(item.get("title") or item.get("name") or handle),
                        program_url=f"https://yeswehack.com/programs/{handle}",
                        policy_url=f"https://yeswehack.com/programs/{handle}",
                        submission_state="disabled" if disabled else "open",
                        offers_bounties=offers,
                        resolved_report_count=int(item.get("reports_count") or 0),
                        max_payout=int(item.get("max_bounty") or 0),
                        payout_currency=str(item.get("currency") or "EUR").upper(),
                        has_live_surface=any(a.asset_type == "http" and a.bounty_eligible for a in assets),
                        has_source=any(a.asset_type == "source" and a.bounty_eligible for a in assets),
                        updated_at=utc_now(),
                    )
                )
        except PlatformError:
            try:
                mp = self._fetch_json(BOUNTY_TARGETS_MIRROR_URLS["yeswehack"])
                summaries = [m.summary for m in parse_bounty_targets_mirror("yeswehack", mp)]
            except Exception:  # noqa: BLE001
                summaries = []

        if limit is not None and limit >= 0:
            return summaries[:limit]
        return summaries

    def fetch_program_detail(self, handle: str, *, allow_mirror_fallback: bool = False) -> ProgramDetail:
        clean_handle = validate_handle(handle)

        raw: Optional[dict[str, Any]] = None
        try:
            loaded = self._fetch_json(f"{_YWH_PROGRAMS_URL}/{clean_handle}", headers=self._api_headers())
            if isinstance(loaded, dict):
                raw = loaded
        except PlatformError:
            raw = None

        if raw is None:
            mirror_assets: tuple[ScopeAsset, ...] = ()
            if allow_mirror_fallback:
                try:
                    mp = self._fetch_json(BOUNTY_TARGETS_MIRROR_URLS["yeswehack"])
                    for m in parse_bounty_targets_mirror("yeswehack", mp):
                        if m.summary.handle.lower() == clean_handle.lower():
                            mirror_assets = m.assets
                            break
                except Exception:  # noqa: BLE001
                    mirror_assets = ()
            if self.page_observer is not None:
                return self._observe_layer3_detail(
                    handle=clean_handle,
                    url=f"https://yeswehack.com/programs/{clean_handle}",
                    fallback_assets=mirror_assets,
                    extra_required_headers=self.required_headers(),
                )
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                program_url=f"https://yeswehack.com/programs/{clean_handle}",
                policy_url=f"https://yeswehack.com/programs/{clean_handle}",
                reason="YesWeHack REST API unavailable and no verified Layer-3 observation",
                assets=mirror_assets,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        disabled = bool(raw.get("disabled", False))
        offers = bool(raw.get("bounty", False)) and not disabled
        policy_text = str(raw.get("rules") or raw.get("description") or "")
        assets, exclusions = self._parse_scopes(clean_handle, raw, eligible=offers)
        currency = str(raw.get("currency") or "EUR").strip().upper()
        max_amt = int(raw.get("max_bounty") or 0) or max_payout({"policy": policy_text})
        resolved = coerce_resolved_count(raw, "reports_count", "resolved_report_count", default=1)
        state = "disabled" if disabled else "open"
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
            disabled=disabled,
        )
        req_headers = self.required_headers()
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
            exclusions=exclusions,
            required_headers=req_headers,
        )
        summary = ProgramSummary(
            platform=self.platform_id,
            handle=clean_handle,
            name=str(raw.get("title") or raw.get("name") or clean_handle),
            program_url=f"https://yeswehack.com/programs/{clean_handle}",
            policy_url=f"https://yeswehack.com/programs/{clean_handle}",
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
            required_headers=req_headers,
            exclusions=exclusions,
            assets=assets,
            verified_at=now if cash_verified else None,
            scope_hash=scope_hash,
        )

    def required_headers(
        self,
        detail: Optional[ProgramDetail] = None,
        identity: Optional[PlatformIdentity] = None,
    ) -> dict[str, str]:
        headers = super().required_headers(detail=detail, identity=identity)
        ident = identity or self.identity
        if ident and ident.username:
            headers.setdefault("X-YesWeHack", ident.username)
        return headers

    def search_duplicates(self, handle: str, terms: str, *, limit: int = 10) -> list[DuplicateHit]:
        return []

    def canonical_report_url(self, url: str) -> Optional[str]:
        return match_canonical_url(_YWH_REPORT_URL_RE, url)

    def submission_schema(self) -> PlatformSubmissionSchema:
        return PlatformSubmissionSchema(
            platform_id=self.platform_id,
            severity_taxonomy="cvss_v31_cwe",
            severity_levels=("low", "medium", "high", "critical"),
            required_fields=("title", "asset", "severity", "cwe", "cvss_vector", "summary", "impact", "reproduction_steps"),
            optional_fields=("patch_attached", "evidence"),
            supports_patch_attachment=True,
            supports_cwe=True,
            supports_cvss=True,
        )
