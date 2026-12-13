"""Intigriti platform adapter (Researcher PAT API, mirror, Layer-3 observer, testingRequirements)."""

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

_IG_REPORT_URL_RE = re.compile(
    r"^https://app\.intigriti\.com/(?:researcher/)?submissions/(?:[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/)?([A-Za-z0-9-]+)\Z"
)
_IG_API_PROGRAMS = "https://api.intigriti.com/external/researcher/v1/programs"


class IntigritiAdapter(PlatformAdapter):
    """Fail-closed Intigriti adapter parsing testingRequirements headers & RPS limits."""

    def __init__(self, **kwargs: Any) -> None:
        if "identity" not in kwargs or kwargs["identity"] is None:
            kwargs["identity"] = PlatformIdentity(platform_id="intigriti", pat_env="INTIGRITI_PAT")
        elif not kwargs["identity"].pat_env:
            ident = kwargs["identity"]
            kwargs["identity"] = PlatformIdentity(
                platform_id=ident.platform_id,
                username=ident.username,
                pat_env="INTIGRITI_PAT",
                extra_headers=ident.extra_headers,
            )
        super().__init__(**kwargs)

    @property
    def platform_id(self) -> str:
        return "intigriti"

    @property
    def display_name(self) -> str:
        return "Intigriti"

    def directory_hosts(self) -> tuple[str, ...]:
        return ("app.intigriti.com", "api.intigriti.com", "www.intigriti.com")

    def _api_headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        token = self.identity.resolved_token()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _parse_testing_requirements(self, raw: dict[str, Any]) -> tuple[dict[str, str], dict[str, Any]]:
        roe = raw.get("rulesOfEngagement") or {}
        reqs = roe.get("testingRequirements") if isinstance(roe, dict) else {}
        headers: dict[str, str] = {}
        rate_limits: dict[str, Any] = {}
        username = self.identity.username or ""

        if isinstance(reqs, dict):
            if reqs.get("userAgent"):
                headers["User-Agent"] = str(reqs["userAgent"])
            custom = reqs.get("customHeaders") or {}
            if isinstance(custom, dict):
                for k, v in custom.items():
                    val = str(v).replace("{username}", username or "researcher")
                    headers[str(k)] = val
            if reqs.get("maxRequestsPerSecond") is not None:
                rate_limits["requests_per_second"] = int(reqs["maxRequestsPerSecond"])
        elif isinstance(reqs, str) and reqs.strip():
            m_rps = re.search(r"(\d+)\s*(?:requests?\s*per\s*second|rps)", reqs, re.I)
            if m_rps:
                rate_limits["requests_per_second"] = int(m_rps.group(1))
            if "x-intigriti-username" in reqs.lower() and username:
                headers["X-Intigriti-Username"] = username

        if username:
            headers.setdefault("X-Intigriti-Username", username)
        return headers, rate_limits

    def _parse_domains(self, handle: str, raw: dict[str, Any]) -> tuple[tuple[ScopeAsset, ...], tuple[str, ...]]:
        assets: list[ScopeAsset] = []
        for dom in raw.get("domains") or []:
            if not isinstance(dom, dict):
                continue
            ident = str(dom.get("endpoint") or dom.get("target") or "").strip()
            if not ident:
                continue
            assets.append(
                build_scope_asset(
                    platform=self.platform_id,
                    program_handle=handle,
                    raw_type=str(dom.get("type") or "other"),
                    identifier=ident,
                    bounty_eligible=bool(dom.get("bounty", True)),
                    max_severity=str(dom.get("tier") or dom.get("impact") or ""),
                    instruction=str(dom.get("description") or ""),
                )
            )
        exclusions = tuple(
            str(o.get("endpoint") or o.get("target") or "")
            for o in (raw.get("outOfScope") or [])
            if isinstance(o, dict) and (o.get("endpoint") or o.get("target"))
        )
        return tuple(assets), exclusions

    def sync_catalog(self, *, limit: Optional[int] = None) -> list[ProgramSummary]:
        summaries: list[ProgramSummary] = []
        try:
            payload = self._fetch_json(_IG_API_PROGRAMS, headers=self._api_headers())
            records = payload.get("records") if isinstance(payload, dict) else payload
            for item in records or []:
                if not isinstance(item, dict):
                    continue
                handle = str(item.get("handle") or item.get("companyHandle") or "").strip()
                if not handle:
                    continue
                max_b = item.get("maxBounty") or {}
                max_val = int(float(max_b.get("value") or 0)) if isinstance(max_b, dict) else int(max_b or 0)
                currency = str((max_b.get("currency") if isinstance(max_b, dict) else None) or "EUR").upper()
                assets, _ = self._parse_domains(handle, item)
                summaries.append(
                    ProgramSummary(
                        platform=self.platform_id,
                        handle=handle,
                        name=str(item.get("name") or handle),
                        program_url=f"https://app.intigriti.com/programs/{handle}",
                        policy_url=f"https://app.intigriti.com/programs/{handle}",
                        submission_state=str(item.get("status") or "open").lower(),
                        offers_bounties=max_val > 0,
                        resolved_report_count=int(item.get("submissionCount") or 0),
                        max_payout=max_val,
                        payout_currency=currency,
                        has_live_surface=any(a.asset_type == "http" and a.bounty_eligible for a in assets),
                        has_source=any(a.asset_type == "source" and a.bounty_eligible for a in assets),
                        updated_at=utc_now(),
                    )
                )
        except PlatformError:
            try:
                mp = self._fetch_json(BOUNTY_TARGETS_MIRROR_URLS["intigriti"])
                summaries = [m.summary for m in parse_bounty_targets_mirror("intigriti", mp)]
            except Exception:  # noqa: BLE001
                summaries = []

        if limit is not None and limit >= 0:
            return summaries[:limit]
        return summaries

    def fetch_program_detail(self, handle: str, *, allow_mirror_fallback: bool = False) -> ProgramDetail:
        clean_handle = validate_handle(handle)

        raw: Optional[dict[str, Any]] = None
        try:
            payload = self._fetch_json(_IG_API_PROGRAMS, headers=self._api_headers())
            records = payload.get("records") if isinstance(payload, dict) else payload
            for item in records or []:
                if isinstance(item, dict) and str(item.get("handle") or "").lower() == clean_handle.lower():
                    raw = item
                    break
        except PlatformError:
            raw = None

        if raw is None:
            try:
                loaded = self._fetch_json(f"{_IG_API_PROGRAMS}/{clean_handle}", headers=self._api_headers())
                if isinstance(loaded, dict):
                    raw = loaded
            except PlatformError:
                raw = None

        if raw is None:
            mirror_assets: tuple[ScopeAsset, ...] = ()
            if allow_mirror_fallback:
                try:
                    mp = self._fetch_json(BOUNTY_TARGETS_MIRROR_URLS["intigriti"])
                    for m in parse_bounty_targets_mirror("intigriti", mp):
                        if m.summary.handle.lower() == clean_handle.lower():
                            mirror_assets = m.assets
                            break
                except Exception:  # noqa: BLE001
                    mirror_assets = ()
            if self.page_observer is not None:
                return self._observe_layer3_detail(
                    handle=clean_handle,
                    url=f"https://app.intigriti.com/programs/{clean_handle}",
                    fallback_assets=mirror_assets,
                    extra_required_headers=self.required_headers(),
                )
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                program_url=f"https://app.intigriti.com/programs/{clean_handle}",
                policy_url=f"https://app.intigriti.com/programs/{clean_handle}",
                reason="Intigriti Researcher PAT API unavailable and no verified Layer-3 observation",
                assets=mirror_assets,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        roe = raw.get("rulesOfEngagement") or {}
        policy_text = str((roe.get("description") if isinstance(roe, dict) else "") or raw.get("description") or "")
        req_headers, rate_limits = self._parse_testing_requirements(raw)
        if self.identity and self.identity.extra_headers:
            merged_headers = dict(self.identity.extra_headers)
            merged_headers.update(req_headers)
            req_headers = merged_headers
        assets, exclusions = self._parse_domains(clean_handle, raw)
        max_b = raw.get("maxBounty") or {}
        max_amt = int(float(max_b.get("value") or 0)) if isinstance(max_b, dict) else int(max_b or 0)
        if not max_amt:
            max_amt = max_payout({"policy": policy_text})
        currency = str((max_b.get("currency") if isinstance(max_b, dict) else None) or "EUR").strip().upper()
        state = str(raw.get("status") or "open").lower()
        resolved = coerce_resolved_count(raw, "submissionCount", "resolved_report_count", default=1)
        offers = max_amt > 0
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
            rate_limits=rate_limits,
        )
        summary = ProgramSummary(
            platform=self.platform_id,
            handle=clean_handle,
            name=str(raw.get("name") or clean_handle),
            program_url=f"https://app.intigriti.com/programs/{clean_handle}",
            policy_url=f"https://app.intigriti.com/programs/{clean_handle}",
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
            rate_limits=rate_limits,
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
            headers.setdefault("X-Intigriti-Username", ident.username)
        return headers

    def search_duplicates(self, handle: str, terms: str, *, limit: int = 10) -> list[DuplicateHit]:
        return []

    def canonical_report_url(self, url: str) -> Optional[str]:
        return match_canonical_url(_IG_REPORT_URL_RE, url)

    def submission_schema(self) -> PlatformSubmissionSchema:
        return PlatformSubmissionSchema(
            platform_id=self.platform_id,
            severity_taxonomy="cvss_impact",
            severity_levels=("low", "medium", "high", "critical", "exceptional"),
            required_fields=("title", "asset", "severity", "impact_type", "summary", "impact", "reproduction_steps"),
            optional_fields=("cvss_vector", "cwe", "patch_attached", "evidence"),
            supports_patch_attachment=True,
            supports_cwe=True,
            supports_cvss=True,
        )
