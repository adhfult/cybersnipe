"""Wayback Machine CDX & CommonCrawl historical endpoint and JS bundle extractor."""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Optional

from bounty_hunter.intel._http import Fetcher, default_fetch

WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"
COMMONCRAWL_INDEX_BASE = "https://index.commoncrawl.org"

_JS_URL_RE = re.compile(r"\.(?:m?js|jsx|ts|tsx)(?:[?#].*)?$", re.I)
_API_URL_RE = re.compile(r"/(?:api|v\d+|graphql|gql|rest|internal|admin|oauth|auth|webhook)(?:/|[?#]|$)", re.I)
_STATIC_NOISE_RE = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|woff2?|ttf|eot|css|map|mp4|webm|pdf)(?:[?#].*)?$", re.I)


@dataclass(frozen=True)
class HistoricalEndpoint:
    """Historical URL surfaced from Wayback CDX or CommonCrawl."""

    url: str
    source: str
    timestamp: str = ""
    status_code: str = ""
    mime_type: str = ""
    is_js: bool = False
    is_api: bool = False


def _host_matches_domain(url: str, domain: str) -> bool:
    if not domain:
        return True
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    clean = domain.strip().lower().lstrip("*.")
    return host == clean or host.endswith(f".{clean}")


def _classify_url(url: str, mime: str) -> tuple[bool, bool]:
    is_js = bool(_JS_URL_RE.search(url)) or "javascript" in mime.lower()
    is_api = bool(_API_URL_RE.search(url)) or "json" in mime.lower() or "graphql" in url.lower()
    return is_js, is_api


def parse_wayback_cdx(
    raw: Any,
    *,
    domain: str = "",
    drop_static_media: bool = True,
) -> list[HistoricalEndpoint]:
    """Parse Wayback CDX JSON rows (header + rows) into :class:`HistoricalEndpoint` items."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return []
    if not isinstance(raw, list) or not raw:
        return []
    header = raw[0] if isinstance(raw[0], list) and "original" in raw[0] else None
    rows = raw[1:] if header else raw
    idx_url = header.index("original") if header else 0
    idx_ts = header.index("timestamp") if header and "timestamp" in header else 1
    idx_sc = header.index("statuscode") if header and "statuscode" in header else 2
    idx_mime = header.index("mimetype") if header and "mimetype" in header else 3

    out: list[HistoricalEndpoint] = []
    for row in rows:
        if not isinstance(row, list) or len(row) <= idx_url:
            continue
        url = str(row[idx_url] or "").strip()
        if not url or not _host_matches_domain(url, domain):
            continue
        mime = str(row[idx_mime]) if len(row) > idx_mime else ""
        is_js, is_api = _classify_url(url, mime)
        if drop_static_media and not is_js and _STATIC_NOISE_RE.search(url):
            continue
        out.append(
            HistoricalEndpoint(
                url=url,
                source="wayback",
                timestamp=str(row[idx_ts]) if len(row) > idx_ts else "",
                status_code=str(row[idx_sc]) if len(row) > idx_sc else "",
                mime_type=mime,
                is_js=is_js,
                is_api=is_api,
            )
        )
    return out


def parse_commoncrawl_ndjson(
    raw: str,
    *,
    domain: str = "",
    drop_static_media: bool = True,
) -> list[HistoricalEndpoint]:
    """Parse CommonCrawl CDX NDJSON lines into :class:`HistoricalEndpoint` items."""
    out: list[HistoricalEndpoint] = []
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        url = str(obj.get("url") or "").strip()
        if not url or not _host_matches_domain(url, domain):
            continue
        mime = str(obj.get("mime") or obj.get("mime-detected") or "")
        is_js, is_api = _classify_url(url, mime)
        if drop_static_media and not is_js and _STATIC_NOISE_RE.search(url):
            continue
        out.append(
            HistoricalEndpoint(
                url=url,
                source="commoncrawl",
                timestamp=str(obj.get("timestamp") or ""),
                status_code=str(obj.get("status") or ""),
                mime_type=mime,
                is_js=is_js,
                is_api=is_api,
            )
        )
    return out


class WaybackClient:
    """Host-side Wayback Machine CDX and CommonCrawl historical URL miner."""

    def __init__(self, *, fetcher: Optional[Fetcher] = None) -> None:
        self.fetcher = fetcher or default_fetch

    def fetch_wayback(
        self, domain: str, *, limit: int = 500, timeout: int = 30
    ) -> list[HistoricalEndpoint]:
        clean = domain.strip().lower().lstrip("*.")
        if not clean:
            return []
        params = urllib.parse.urlencode(
            {
                "url": f"*.{clean}/*",
                "output": "json",
                "collapse": "urlkey",
                "fl": "original,timestamp,statuscode,mimetype",
                "limit": str(limit),
            }
        )
        try:
            status, _hdrs, text = self.fetcher(
                f"{WAYBACK_CDX_URL}?{params}", method="GET", headers={}, body=None, timeout=timeout
            )
        except (OSError, TimeoutError, ValueError):
            return []
        if status != 200 or not text:
            return []
        return parse_wayback_cdx(text, domain=clean)[:limit]

    def fetch_commoncrawl(
        self,
        domain: str,
        *,
        index: str = "CC-MAIN-2024-51",
        limit: int = 500,
        timeout: int = 30,
    ) -> list[HistoricalEndpoint]:
        clean = domain.strip().lower().lstrip("*.")
        if not clean:
            return []
        params = urllib.parse.urlencode(
            {"url": f"*.{clean}/*", "output": "json", "limit": str(limit)}
        )
        try:
            status, _hdrs, text = self.fetcher(
                f"{COMMONCRAWL_INDEX_BASE}/{index}-index?{params}",
                method="GET",
                headers={},
                body=None,
                timeout=timeout,
            )
        except (OSError, TimeoutError, ValueError):
            return []
        if status != 200 or not text:
            return []
        return parse_commoncrawl_ndjson(text, domain=clean)[:limit]

    def collect_endpoints(
        self,
        domain: str,
        *,
        limit: int = 500,
        include_commoncrawl: bool = True,
    ) -> list[HistoricalEndpoint]:
        items = self.fetch_wayback(domain, limit=limit)
        if include_commoncrawl:
            items.extend(self.fetch_commoncrawl(domain, limit=limit))
        deduped: dict[str, HistoricalEndpoint] = {}
        for ep in items:
            if ep.url not in deduped:
                deduped[ep.url] = ep
        return list(deduped.values())[:limit]
