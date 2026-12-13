"""HackerOne platform adapter (GraphQL, ?format=json, sitemap, mirror, Layer-3 observer)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Mapping, Optional

from bounty_hunter.core.models import ProgramDetail, ProgramSummary, ScopeAsset, utc_now
from bounty_hunter.core.payability import DEFAULT_ACCEPTED_CURRENCIES, max_payout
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

_H1_REPORT_URL_RE = re.compile(r"^https://hackerone\.com/reports/0*([1-9][0-9]*)\Z")
_H1_HANDLE_PATH_RE = re.compile(r"^https://(?:www\.)?hackerone\.com/([A-Za-z0-9][A-Za-z0-9_.-]{1,60})\Z")
_H1_NOT_PROGRAMS = frozenset(
    {
        "directory", "hacktivity", "opportunities", "programs", "reports", "users", "settings",
        "login", "signup", "blog", "support", "about", "legal", "terms", "privacy", "graphql",
        "assets", "images", "favicon.ico", "robots.txt", "sitemap.xml", "security", "leaderboard",
    }
)

_GRAPHQL_URL = "https://hackerone.com/graphql"
_CATALOG_QUERY = (
    "{ teams(first: 100) { pageInfo { hasNextPage endCursor } nodes { "
    "handle name url offers_bounties submission_state resolved_report_count "
    "structured_scopes(first: 100) { edges { node { asset_type asset_identifier "
    "eligible_for_bounty max_severity archived_at instruction } } } } } }"
)
_TEAM_QUERY_WITH_INST = (
    "{ team(handle: %s) { handle name state submission_state offers_bounties "
    "resolved_report_count policy structured_scopes(archived: false, first: 200) { "
    "edges { node { asset_type asset_identifier eligible_for_bounty max_severity "
    "archived_at instruction } } } } }"
)
_TEAM_QUERY_NO_INST = (
    "{ team(handle: %s) { handle name state submission_state offers_bounties "
    "resolved_report_count structured_scopes(archived: false, first: 200) { "
    "edges { node { asset_type asset_identifier eligible_for_bounty max_severity } } } } }"
)


class HackerOneAdapter(PlatformAdapter):
    """Fail-closed HackerOne adapter using anonymous GraphQL, ?format=json, sitemap, and Layer-3 fallback."""

    @property
    def platform_id(self) -> str:
        return "hackerone"

    @property
    def display_name(self) -> str:
        return "HackerOne"

    def directory_hosts(self) -> tuple[str, ...]:
        return ("hackerone.com", "api.hackerone.com")

    def _gql_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Origin": "https://hackerone.com",
            "Referer": "https://hackerone.com/hacktivity",
        }

    def _gql(self, query: str) -> dict[str, Any]:
        payload = self._fetch_json(
            _GRAPHQL_URL,
            method="POST",
            headers=self._gql_headers(),
            json_body={"query": query},
        )
        if not isinstance(payload, dict):
            raise PlatformError("HackerOne GraphQL returned non-object payload")
        if payload.get("errors"):
            msgs = "; ".join(str(e.get("message")) for e in payload["errors"][:3])
            raise PlatformError(f"HackerOne GraphQL error: {msgs}")
        return payload.get("data") or {}

    def _parse_scopes(self, handle: str, edges: list[dict[str, Any]]) -> tuple[ScopeAsset, ...]:
        assets: list[ScopeAsset] = []
        for edge in edges:
            node = edge.get("node") if isinstance(edge, dict) else None
            if not isinstance(node, dict):
                continue
            if node.get("archived_at"):
                continue
            ident = str(node.get("asset_identifier") or "").strip()
            if not ident:
                continue
            assets.append(
                build_scope_asset(
                    platform=self.platform_id,
                    program_handle=handle,
                    raw_type=str(node.get("asset_type") or "other"),
                    identifier=ident,
                    bounty_eligible=node.get("eligible_for_bounty") is True,
                    max_severity=str(node.get("max_severity") or ""),
                    instruction=str(node.get("instruction") or ""),
                )
            )
        return tuple(assets)

    def sync_catalog(self, *, limit: Optional[int] = None) -> list[ProgramSummary]:
        summaries: list[ProgramSummary] = []
        try:
            data = self._gql(_CATALOG_QUERY)
            nodes = (data.get("teams") or {}).get("nodes") or []
            for node in nodes:
                if not isinstance(node, dict) or not node.get("handle"):
                    continue
                handle = str(node["handle"])
                edges = ((node.get("structured_scopes") or {}).get("edges")) or []
                assets = self._parse_scopes(handle, edges)
                summaries.append(
                    ProgramSummary(
                        platform=self.platform_id,
                        handle=handle,
                        name=str(node.get("name") or handle),
                        program_url=str(node.get("url") or f"https://hackerone.com/{handle}"),
                        policy_url=f"https://hackerone.com/{handle}",
                        submission_state=str(node.get("submission_state") or "open").lower(),
                        offers_bounties=node.get("offers_bounties") is True,
                        resolved_report_count=int(node.get("resolved_report_count") or 0),
                        has_live_surface=any(a.asset_type == "http" and a.bounty_eligible for a in assets),
                        has_source=any(a.asset_type == "source" and a.bounty_eligible for a in assets),
                        updated_at=utc_now(),
                    )
                )
        except PlatformError:
            summaries = self._sync_catalog_sitemap_or_mirror()

        if limit is not None and limit >= 0:
            return summaries[:limit]
        return summaries

    def _sync_catalog_sitemap_or_mirror(self) -> list[ProgramSummary]:
        try:
            status, xml_text = self.fetcher("https://hackerone.com/sitemap.xml?first=a")
            if status < 400 and "<loc>" in xml_text:
                handles: list[str] = []
                try:
                    root = ET.fromstring(xml_text)
                    locs = [el.text.strip() for el in root.iter() if el.tag.endswith("loc") and el.text]
                except ET.ParseError:
                    locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml_text)
                for loc in locs:
                    m = _H1_HANDLE_PATH_RE.match(loc)
                    if m and m.group(1).lower() not in _H1_NOT_PROGRAMS:
                        handles.append(m.group(1))
                if handles:
                    return [
                        ProgramSummary(
                            platform=self.platform_id,
                            handle=h,
                            name=h,
                            program_url=f"https://hackerone.com/{h}",
                            policy_url=f"https://hackerone.com/{h}",
                        )
                        for h in dict.fromkeys(handles)
                    ]
        except Exception:  # noqa: BLE001
            pass

        try:
            payload = self._fetch_json(BOUNTY_TARGETS_MIRROR_URLS["hackerone"])
            return [m.summary for m in parse_bounty_targets_mirror("hackerone", payload)]
        except Exception:  # noqa: BLE001
            return []

    def fetch_program_detail(self, handle: str, *, allow_mirror_fallback: bool = False) -> ProgramDetail:
        clean_handle = validate_handle(handle)
        encoded_handle = json.dumps(clean_handle)
        team: Optional[dict[str, Any]] = None
        try:
            try:
                data = self._gql(_TEAM_QUERY_WITH_INST % encoded_handle)
            except PlatformError:
                data = self._gql(_TEAM_QUERY_NO_INST % encoded_handle)
            team = data.get("team")
        except PlatformError:
            team = None

        fmt_json: dict[str, Any] = {}
        try:
            loaded = self._fetch_json(f"https://hackerone.com/{clean_handle}?format=json")
            if isinstance(loaded, dict):
                fmt_json = loaded
        except PlatformError:
            fmt_json = {}

        if not team and not fmt_json:
            mirror_assets: tuple[ScopeAsset, ...] = ()
            if allow_mirror_fallback:
                try:
                    payload = self._fetch_json(BOUNTY_TARGETS_MIRROR_URLS["hackerone"])
                    for m in parse_bounty_targets_mirror("hackerone", payload):
                        if m.summary.handle.lower() == clean_handle.lower():
                            mirror_assets = m.assets
                            break
                except Exception:  # noqa: BLE001
                    mirror_assets = ()
            if self.page_observer is not None:
                return self._observe_layer3_detail(
                    handle=clean_handle,
                    url=f"https://hackerone.com/{clean_handle}",
                    fallback_assets=mirror_assets,
                    extra_required_headers=self.required_headers(),
                )
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                program_url=f"https://hackerone.com/{clean_handle}",
                policy_url=f"https://hackerone.com/{clean_handle}",
                reason="HackerOne live API unavailable and no verified Layer-3 observation",
                assets=mirror_assets,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        merged = dict(fmt_json)
        if isinstance(team, dict):
            merged.update({k: v for k, v in team.items() if v is not None})

        edges = ((merged.get("structured_scopes") or {}).get("edges")) or []
        assets = self._parse_scopes(clean_handle, edges)
        policy_text = str(merged.get("policy") or "")
        offers = merged.get("offers_bounties") is True
        state = str(merged.get("submission_state") or "open").lower()
        rejecting = bool(merged.get("rejecting_submissions"))
        resolved = coerce_resolved_count(merged, "resolved_report_count", default=0)
        currency = str(merged.get("payout_currency") or "USD").upper()
        max_amt = int(merged.get("max_payout") or 0) or max_payout({"policy": policy_text})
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
            rejecting_submissions=rejecting,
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
            required_headers=req_headers,
        )
        summary = ProgramSummary(
            platform=self.platform_id,
            handle=clean_handle,
            name=str(merged.get("name") or clean_handle),
            program_url=f"https://hackerone.com/{clean_handle}",
            policy_url=f"https://hackerone.com/{clean_handle}",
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
            accepted_payout_currencies=self.accepted_payout_currencies or DEFAULT_ACCEPTED_CURRENCIES,
            required_headers=req_headers,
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
            headers.setdefault("X-Bug-Bounty", f"HackerOne-{ident.username}")
        return headers

    def search_duplicates(self, handle: str, terms: str, *, limit: int = 10) -> list[DuplicateHit]:
        raw = str(terms or "").strip()
        if not raw:
            return []
        tokens = [
            t.strip()
            for t in (re.split(r"\s+AND\s+", raw) if " AND " in f" {raw} " else raw.split())
            if t.strip()
        ]
        clean_handle = validate_handle(handle) if handle else ""
        parts = ([f"team_handle:{clean_handle}"] if clean_handle else []) + tokens
        query_string = json.dumps(" AND ".join(parts))
        bounded = max(1, min(int(limit), 50))
        gql_query = (
            "{ search(index: CompleteHacktivityReportIndex, query_string: %s, first: %d) { "
            "total_count nodes { ... on HacktivityDocument { report { title url } "
            "team { handle } severity_rating total_awarded_amount cwe } } } }"
        ) % (query_string, bounded)
        try:
            data = self._gql(gql_query)
        except PlatformError:
            return []
        hits: list[DuplicateHit] = []
        for node in ((data.get("search") or {}).get("nodes")) or []:
            if not isinstance(node, dict):
                continue
            rep = node.get("report") or {}
            url = str(rep.get("url") or "")
            title = str(rep.get("title") or "")
            if not url or not title:
                continue
            bounty = node.get("total_awarded_amount")
            hits.append(
                DuplicateHit(
                    source=self.platform_id,
                    title=title,
                    url=url,
                    identifier=url.rstrip("/").split("/")[-1],
                    severity=str(node.get("severity_rating") or "").lower(),
                    status="disclosed",
                    cwe=str(node.get("cwe") or ""),
                    bounty_amount=float(bounty) if isinstance(bounty, (int, float)) else None,
                )
            )
        return hits

    def canonical_report_url(self, url: str) -> Optional[str]:
        return match_canonical_url(_H1_REPORT_URL_RE, url, template="https://hackerone.com/reports/{0}")

    def submission_schema(self) -> PlatformSubmissionSchema:
        return PlatformSubmissionSchema(
            platform_id=self.platform_id,
            severity_taxonomy="cvss_v3",
            severity_levels=("none", "low", "medium", "high", "critical"),
            required_fields=("title", "asset", "severity", "summary", "impact", "reproduction_steps"),
            optional_fields=("weakness_cwe", "cvss_vector", "patch_attached", "evidence"),
            supports_patch_attachment=True,
            supports_cwe=True,
            supports_cvss=True,
        )
