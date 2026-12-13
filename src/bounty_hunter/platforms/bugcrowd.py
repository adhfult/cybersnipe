"""Bugcrowd platform adapter (engagements.json, Hacker API v1, mirror, Layer-3 observer)."""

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

_BC_REPORT_URL_RE = re.compile(r"^https://(?:tracker\.)?bugcrowd\.com/submissions/([A-Za-z0-9-]+)\Z")
_KUDOS_MODELS = frozenset({"kudos", "points", "vdp", "recognition", "swag", "thanks"})


class BugcrowdAdapter(PlatformAdapter):
    """Fail-closed Bugcrowd adapter filtering Kudos/VDP programs and mapping VRT P1-P5."""

    @property
    def platform_id(self) -> str:
        return "bugcrowd"

    @property
    def display_name(self) -> str:
        return "Bugcrowd"

    def directory_hosts(self) -> tuple[str, ...]:
        return ("bugcrowd.com", "tracker.bugcrowd.com", "api.bugcrowd.com")

    def _auth_headers(self) -> dict[str, str]:
        token = self.identity.resolved_token()
        if token:
            return {"Authorization": f"Token {token}", "Accept": "application/vnd.bugcrowd+json"}
        return {"Accept": "application/json"}

    def _is_paid_engagement(self, item: dict[str, Any]) -> bool:
        model = str(item.get("bountyModel") or item.get("reward_type") or "").strip().lower()
        if model in _KUDOS_MODELS:
            return False
        reward_summary = str(item.get("rewardSummary") or "").lower()
        if any(k in reward_summary for k in ("kudos", "points only", "recognition")):
            return False
        max_pay = int(item.get("maxPayout") or item.get("max_payout") or 0)
        return max_pay > 0 or model in ("monetary", "bounty", "cash")

    def _parse_target_groups(
        self, handle: str, groups: list[dict[str, Any]], *, paid: bool
    ) -> tuple[tuple[ScopeAsset, ...], tuple[str, ...]]:
        assets: list[ScopeAsset] = []
        exclusions: list[str] = []
        for group in groups:
            if not isinstance(group, dict):
                continue
            in_scope = group.get("in_scope", True) is True
            for target in group.get("targets") or []:
                if not isinstance(target, dict):
                    continue
                ident = str(target.get("uri") or target.get("name") or target.get("target") or "").strip()
                if not ident:
                    continue
                if not in_scope:
                    exclusions.append(ident)
                    continue
                assets.append(
                    build_scope_asset(
                        platform=self.platform_id,
                        program_handle=handle,
                        raw_type=str(target.get("category") or target.get("type") or "other"),
                        identifier=ident,
                        bounty_eligible=paid,
                        instruction=str(group.get("name") or ""),
                    )
                )
        return tuple(assets), tuple(exclusions)

    def sync_catalog(self, *, limit: Optional[int] = None) -> list[ProgramSummary]:
        summaries: list[ProgramSummary] = []
        try:
            payload = self._fetch_json("https://bugcrowd.com/engagements.json", headers=self._auth_headers())
            items = payload.get("engagements") if isinstance(payload, dict) else payload
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                handle = str(item.get("code") or item.get("handle") or "").strip()
                if not handle:
                    continue
                paid = self._is_paid_engagement(item)
                assets, _ = self._parse_target_groups(handle, item.get("target_groups") or [], paid=paid)
                summaries.append(
                    ProgramSummary(
                        platform=self.platform_id,
                        handle=handle,
                        name=str(item.get("name") or handle),
                        program_url=f"https://bugcrowd.com/engagements/{handle}",
                        policy_url=f"https://bugcrowd.com/engagements/{handle}",
                        submission_state=str(item.get("status") or "open").lower(),
                        offers_bounties=paid,
                        resolved_report_count=int(item.get("resolvedCount") or item.get("resolved_report_count") or 0),
                        max_payout=int(item.get("maxPayout") or item.get("max_payout") or 0),
                        payout_currency=str(item.get("currency") or "USD").upper(),
                        has_live_surface=any(a.asset_type == "http" and a.bounty_eligible for a in assets),
                        has_source=any(a.asset_type == "source" and a.bounty_eligible for a in assets),
                        updated_at=utc_now(),
                    )
                )
        except PlatformError:
            try:
                mirror_payload = self._fetch_json(BOUNTY_TARGETS_MIRROR_URLS["bugcrowd"])
                summaries = [m.summary for m in parse_bounty_targets_mirror("bugcrowd", mirror_payload)]
            except Exception:  # noqa: BLE001
                summaries = []

        if limit is not None and limit >= 0:
            return summaries[:limit]
        return summaries

    def fetch_program_detail(self, handle: str, *, allow_mirror_fallback: bool = False) -> ProgramDetail:
        clean_handle = validate_handle(handle)

        raw: Optional[dict[str, Any]] = None
        for url in (
            f"https://bugcrowd.com/engagements/{clean_handle}.json",
            f"https://api.bugcrowd.com/programs/{clean_handle}",
        ):
            try:
                loaded = self._fetch_json(url, headers=self._auth_headers())
                if isinstance(loaded, dict):
                    raw = loaded
                    break
            except PlatformError:
                continue

        if raw is None:
            mirror_assets: tuple[ScopeAsset, ...] = ()
            if allow_mirror_fallback:
                try:
                    mp = self._fetch_json(BOUNTY_TARGETS_MIRROR_URLS["bugcrowd"])
                    for m in parse_bounty_targets_mirror("bugcrowd", mp):
                        if m.summary.handle.lower() == clean_handle.lower():
                            mirror_assets = m.assets
                            break
                except Exception:  # noqa: BLE001
                    mirror_assets = ()
            if self.page_observer is not None:
                return self._observe_layer3_detail(
                    handle=clean_handle,
                    url=f"https://bugcrowd.com/engagements/{clean_handle}",
                    fallback_assets=mirror_assets,
                    extra_required_headers=self.required_headers(),
                )
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                program_url=f"https://bugcrowd.com/engagements/{clean_handle}",
                policy_url=f"https://bugcrowd.com/engagements/{clean_handle}",
                reason="Bugcrowd live API unavailable and no verified Layer-3 observation",
                assets=mirror_assets,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        paid = self._is_paid_engagement(raw)
        policy_text = str(raw.get("policy") or raw.get("description") or "")
        assets, exclusions = self._parse_target_groups(clean_handle, raw.get("target_groups") or [], paid=paid)
        currency = str(raw.get("currency") or "USD").strip().upper()
        max_amt = int(raw.get("maxPayout") or raw.get("max_payout") or 0) or max_payout({"policy": policy_text})
        resolved = coerce_resolved_count(raw, "resolvedCount", "resolved_report_count", default=1)
        state = str(raw.get("status") or "open").lower()
        cash_ok, cash_verified, evidence = evaluate_live_cash_status(
            platform=self.platform_id,
            handle=clean_handle,
            submission_state=state,
            offers_bounties=paid,
            payout_currency=currency,
            resolved_report_count=resolved,
            max_payout_amount=max_amt,
            policy_text=policy_text,
            accepted_currencies=self.accepted_payout_currencies,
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
            name=str(raw.get("name") or clean_handle),
            program_url=f"https://bugcrowd.com/engagements/{clean_handle}",
            policy_url=f"https://bugcrowd.com/engagements/{clean_handle}",
            submission_state=state,
            offers_bounties=paid,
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
            headers.setdefault("X-Bug-Bounty", f"Bugcrowd-{ident.username}")
        return headers

    def search_duplicates(self, handle: str, terms: str, *, limit: int = 10) -> list[DuplicateHit]:
        if not str(terms or "").strip():
            return []
        clean_handle = validate_handle(handle)
        try:
            payload = self._fetch_json(
                f"https://bugcrowd.com/crowdstream.json?engagement={clean_handle}",
                headers=self._auth_headers(),
            )
        except PlatformError:
            return []
        tokens = [t.lower() for t in str(terms).split() if t.strip()]
        hits: list[DuplicateHit] = []
        for item in (payload.get("results") if isinstance(payload, dict) else payload) or []:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "")
            if tokens and not all(tok in title.lower() for tok in tokens):
                continue
            url = str(item.get("disclosure_report_url") or item.get("url") or "")
            if not url:
                continue
            hits.append(
                DuplicateHit(
                    source=self.platform_id,
                    title=title,
                    url=url,
                    identifier=str(item.get("id") or ""),
                    severity=f"P{item['priority']}" if item.get("priority") else str(item.get("severity") or ""),
                    status="disclosed",
                )
            )
            if len(hits) >= limit:
                break
        return hits

    def canonical_report_url(self, url: str) -> Optional[str]:
        return match_canonical_url(_BC_REPORT_URL_RE, url)

    def submission_schema(self) -> PlatformSubmissionSchema:
        return PlatformSubmissionSchema(
            platform_id=self.platform_id,
            severity_taxonomy="vrt_p1_p5",
            severity_levels=("P1", "P2", "P3", "P4", "P5"),
            required_fields=("title", "asset", "severity", "vrt_category", "summary", "impact", "reproduction_steps"),
            optional_fields=("cvss_vector", "patch_attached", "evidence"),
            supports_patch_attachment=True,
            supports_cwe=False,
            supports_cvss=True,
        )
