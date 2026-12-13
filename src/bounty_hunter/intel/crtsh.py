"""Certificate Transparency (crt.sh) subdomain enumeration & normalization."""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Optional

from bounty_hunter.intel._http import Fetcher, default_fetch, fetch_json

_VALID_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


@dataclass(frozen=True)
class CTSubdomain:
    """Normalized Certificate Transparency subdomain entry."""

    hostname: str
    root_domain: str
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    wildcard: bool = False


def parse_crtsh_records(raw: Any, domain: str, *, limit: int = 500) -> list[str]:
    """Parse crt.sh JSON rows into sorted, deduplicated in-domain hostnames."""
    clean_domain = domain.strip().lower().lstrip("*.")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return []
    if not isinstance(raw, list):
        return []
    names: set[str] = set()
    for row in raw:
        if not isinstance(row, dict):
            continue
        raw_val = str(row.get("name_value") or row.get("common_name") or "")
        for line in raw_val.splitlines():
            cand = line.strip().lower()
            if not cand or "@" in cand or " " in cand:
                continue
            cand = cand.lstrip("*.")
            if not cand or not _VALID_HOST_RE.match(cand):
                continue
            if cand == clean_domain or cand.endswith(f".{clean_domain}"):
                names.add(cand)
    return sorted(names)[:limit]


def parse_crtsh_metadata(raw: Any, domain: str, *, limit: int = 500) -> list[CTSubdomain]:
    """Parse crt.sh rows preserving issuer & certificate window metadata."""
    clean_domain = domain.strip().lower().lstrip("*.")
    if not isinstance(raw, list):
        return []
    seen: dict[str, CTSubdomain] = {}
    for row in raw:
        if not isinstance(row, dict):
            continue
        raw_val = str(row.get("name_value") or row.get("common_name") or "")
        for line in raw_val.splitlines():
            orig = line.strip().lower()
            is_wc = orig.startswith("*.")
            cand = orig.lstrip("*.")
            if not cand or "@" in cand or " " in cand or not _VALID_HOST_RE.match(cand):
                continue
            if cand != clean_domain and not cand.endswith(f".{clean_domain}"):
                continue
            if cand not in seen:
                seen[cand] = CTSubdomain(
                    hostname=cand,
                    root_domain=clean_domain,
                    issuer=str(row.get("issuer_name") or ""),
                    not_before=str(row.get("not_before") or ""),
                    not_after=str(row.get("not_after") or ""),
                    wildcard=is_wc,
                )
    return [seen[k] for k in sorted(seen)[:limit]]


class CrtShClient:
    """Host-side passive Certificate Transparency client."""

    def __init__(self, *, fetcher: Optional[Fetcher] = None) -> None:
        self.fetcher = fetcher or default_fetch

    def subdomains(
        self,
        domain: str,
        *,
        limit: int = 200,
        include_metadata: bool = False,
        timeout: int = 35,
    ) -> list[str] | list[CTSubdomain]:
        clean = domain.strip().lower().lstrip("*.")
        if not clean:
            return []
        query = urllib.parse.urlencode({"q": f"%.{clean}", "output": "json"})
        status, data = fetch_json(self.fetcher, f"https://crt.sh/?{query}", timeout=timeout)
        if status != 200 or not isinstance(data, list):
            return []
        if include_metadata:
            return parse_crtsh_metadata(data, clean, limit=limit)
        return parse_crtsh_records(data, clean, limit=limit)
