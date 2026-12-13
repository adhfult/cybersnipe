"""Passive Historical & JS Bundle Endpoint / GraphQL / Secret Miner."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from bounty_hunter.intel._http import Fetcher, default_fetch
from bounty_hunter.intel.crtsh import CrtShClient
from bounty_hunter.intel.wayback import WaybackClient
from bounty_hunter.tools.sdk.js_endpoints import JSEndpointSDK


@dataclass(frozen=True)
class JSMiningReport:
    """Aggregated passive subdomains, historical endpoints, JS routes, GraphQL ops, and secrets."""

    domain: str
    subdomains: tuple[str, ...] = ()
    historical_api_urls: tuple[str, ...] = ()
    js_bundle_urls: tuple[str, ...] = ()
    extracted_routes: tuple[str, ...] = ()
    graphql_operations: tuple[str, ...] = ()
    hidden_params: tuple[str, ...] = ()
    source_maps: tuple[str, ...] = ()
    redacted_secrets: tuple[str, ...] = ()


class PassiveJSMiner:
    """Combines crt.sh, Wayback/CommonCrawl, and JSEndpointSDK."""

    def __init__(
        self,
        *,
        crtsh: Optional[CrtShClient] = None,
        wayback: Optional[WaybackClient] = None,
        js_sdk: Optional[JSEndpointSDK] = None,
        js_fetcher: Optional[Fetcher] = None,
    ) -> None:
        self.crtsh = crtsh or CrtShClient()
        self.wayback = wayback or WaybackClient()
        self.js_sdk = js_sdk or JSEndpointSDK()
        self.js_fetcher = js_fetcher or default_fetch

    def mine_domain(
        self,
        domain: str,
        *,
        limit_hosts: int = 100,
        limit_urls: int = 300,
        fetch_js_bundles: bool = False,
        max_js_bundles: int = 15,
    ) -> JSMiningReport:
        clean_domain = domain.strip().lower().lstrip("*.")
        subs = self.crtsh.subdomains(clean_domain, limit=limit_hosts)
        sub_names = tuple(s if isinstance(s, str) else s.hostname for s in subs)

        endpoints = self.wayback.collect_endpoints(clean_domain, limit=limit_urls)
        hist_apis: list[str] = []
        js_urls: list[str] = []
        for ep in endpoints:
            if ep.is_js and ep.url not in js_urls:
                js_urls.append(ep.url)
            elif ep.is_api and ep.url not in hist_apis:
                hist_apis.append(ep.url)

        routes: list[str] = []
        gql_ops: list[str] = []
        params: list[str] = []
        maps: list[str] = []
        secrets: list[str] = []

        if fetch_js_bundles:
            for bundle_url in js_urls[:max_js_bundles]:
                try:
                    status, _hdrs, text = self.js_fetcher(
                        bundle_url, method="GET", headers={}, body=None, timeout=15
                    )
                except (OSError, TimeoutError, ValueError):
                    continue
                if status != 200 or not text:
                    continue
                rep = self.js_sdk.analyze_text(text, source_url=bundle_url)
                for r in rep.api_routes:
                    if r not in routes:
                        routes.append(r)
                for op in rep.graphql_operations:
                    if op not in gql_ops:
                        gql_ops.append(op)
                for p in rep.hidden_params:
                    if p not in params:
                        params.append(p)
                for sm in rep.source_maps:
                    if sm not in maps:
                        maps.append(sm)
                for sec in rep.potential_secrets:
                    if sec not in secrets:
                        secrets.append(sec)

        return JSMiningReport(
            domain=clean_domain,
            subdomains=sub_names,
            historical_api_urls=tuple(hist_apis),
            js_bundle_urls=tuple(js_urls),
            extracted_routes=tuple(routes),
            graphql_operations=tuple(gql_ops),
            hidden_params=tuple(params),
            source_maps=tuple(maps),
            redacted_secrets=tuple(secrets),
        )
