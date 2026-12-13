"""Optional BYOK passive intel enrichers — strictly auto-enabled only when env keys exist."""

from __future__ import annotations

import os
import urllib.parse
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from bounty_hunter.intel._http import Fetcher, default_fetch, fetch_json


@dataclass(frozen=True)
class EnricherSpec:
    """Configuration for one optional BYOK passive security enricher."""

    name: str
    env_vars: tuple[str, ...]
    auth_mode: str  # header | query | basic
    auth_name: str
    url_template: str
    capabilities: tuple[str, ...]


ENRICHER_SPECS: dict[str, EnricherSpec] = {
    "chaos": EnricherSpec(
        name="chaos",
        env_vars=("CHAOS_API_KEY",),
        auth_mode="header",
        auth_name="Authorization",
        url_template="https://dns.projectdiscovery.io/dns/{target}/subdomains",
        capabilities=("subdomains",),
    ),
    "shodan": EnricherSpec(
        name="shodan",
        env_vars=("SHODAN_API_KEY",),
        auth_mode="query",
        auth_name="key",
        url_template="https://api.shodan.io/shodan/host/search?query=hostname:{target}",
        capabilities=("ports", "banners", "host"),
    ),
    "censys": EnricherSpec(
        name="censys",
        env_vars=("CENSYS_API_TOKEN", "CENSYS_API_ID"),
        auth_mode="header",
        auth_name="Authorization",
        url_template="https://search.censys.io/api/v2/hosts/search?q={target}",
        capabilities=("hosts", "certs"),
    ),
    "securitytrails": EnricherSpec(
        name="securitytrails",
        env_vars=("SECURITYTRAILS_API_KEY",),
        auth_mode="header",
        auth_name="APIKEY",
        url_template="https://api.securitytrails.com/v1/domain/{target}/subdomains",
        capabilities=("subdomains", "dns_history"),
    ),
    "urlscan": EnricherSpec(
        name="urlscan",
        env_vars=("URLSCAN_API_KEY",),
        auth_mode="header",
        auth_name="API-Key",
        url_template="https://urlscan.io/api/v1/search/?q=domain:{target}",
        capabilities=("urls", "dom", "js"),
    ),
    "virustotal": EnricherSpec(
        name="virustotal",
        env_vars=("VT_API_KEY", "VIRUSTOTAL_API_KEY"),
        auth_mode="header",
        auth_name="x-apikey",
        url_template="https://www.virustotal.com/api/v3/domains/{target}/subdomains",
        capabilities=("subdomains", "urls"),
    ),
    "otx": EnricherSpec(
        name="otx",
        env_vars=("OTX_API_KEY",),
        auth_mode="header",
        auth_name="X-OTX-API-KEY",
        url_template="https://otx.alienvault.com/api/v1/indicators/domain/{target}/url_list",
        capabilities=("urls", "passive_dns"),
    ),
    "etherscan": EnricherSpec(
        name="etherscan",
        env_vars=("ETHERSCAN_API_KEY",),
        auth_mode="query",
        auth_name="apikey",
        url_template="https://api.etherscan.io/api?module=contract&action=getsourcecode&address={target}",
        capabilities=("contract_source", "abi"),
    ),
}


class OptionalEnricherRegistry:
    """Registry that only enables BYOK enrichers whose API key env var is populated."""

    def __init__(
        self,
        *,
        env: Optional[Mapping[str, str]] = None,
        fetcher: Optional[Fetcher] = None,
    ) -> None:
        self.env = env if env is not None else os.environ
        self.fetcher = fetcher or default_fetch

    def _resolve_key(self, spec: EnricherSpec) -> str:
        for var in spec.env_vars:
            val = str(self.env.get(var) or "").strip()
            if val:
                return val
        return ""

    def is_enabled(self, name: str) -> bool:
        spec = ENRICHER_SPECS.get(name.strip().lower())
        if spec is None:
            return False
        return bool(self._resolve_key(spec))

    def enabled_enrichers(self) -> list[str]:
        return [name for name in sorted(ENRICHER_SPECS) if self.is_enabled(name)]

    def query(self, name: str, target: str, *, timeout: int = 20) -> dict[str, Any]:
        key_name = name.strip().lower()
        spec = ENRICHER_SPECS.get(key_name)
        if spec is None:
            return {"enabled": False, "enricher": key_name, "reason": "unknown_enricher"}
        api_key = self._resolve_key(spec)
        if not api_key:
            return {"enabled": False, "enricher": key_name, "reason": "missing_api_key"}

        quoted_target = urllib.parse.quote(target.strip(), safe="")
        url = spec.url_template.format(target=quoted_target)
        headers: dict[str, str] = {"Accept": "application/json"}
        if spec.auth_mode == "header":
            headers[spec.auth_name] = f"Bearer {api_key}" if spec.auth_name == "Authorization" and key_name == "censys" else api_key
        elif spec.auth_mode == "query":
            sep = "&" if "?" in url else "?"
            url = f"{url}{sep}{urllib.parse.urlencode({spec.auth_name: api_key})}"

        status, data = fetch_json(self.fetcher, url, headers=headers, timeout=timeout)
        return {
            "enabled": True,
            "enricher": key_name,
            "target": target.strip(),
            "status": status,
            "data": data if isinstance(data, (dict, list)) else None,
        }
