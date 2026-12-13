"""Sourcify verified smart-contract source fetcher & DeFiLlama TVL ranker for Immunefi."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Iterable, Optional

from bounty_hunter.intel._http import Fetcher, default_fetch, fetch_json

SOURCIFY_API_BASE = "https://sourcify.dev/server"
DEFILLAMA_PROTOCOLS_URL = "https://api.llama.fi/protocols"


@dataclass(frozen=True)
class VerifiedContract:
    """Verified contract sources and ABI retrieved from Sourcify."""

    chain_id: int
    address: str
    name: str = ""
    match_type: str = "full"
    sources: dict[str, str] = None  # type: ignore[assignment]
    abi: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if self.sources is None:
            object.__setattr__(self, "sources", {})


@dataclass(frozen=True)
class ProtocolTVL:
    """DeFiLlama protocol metadata ranked by Total Value Locked (USD)."""

    slug: str
    name: str
    symbol: str = ""
    tvl_usd: float = 0.0
    chains: tuple[str, ...] = ()
    category: str = ""
    url: str = ""
    github_orgs: tuple[str, ...] = ()


def parse_sourcify_files(raw: Any, *, chain_id: int, address: str) -> VerifiedContract:
    """Normalize Sourcify ``/files/any/{chain}/{address}`` response into :class:`VerifiedContract`."""
    files = raw.get("files") if isinstance(raw, dict) else raw
    match_type = str(raw.get("status") or "full") if isinstance(raw, dict) else "full"
    sources: dict[str, str] = {}
    abi: list[dict[str, Any]] = []
    name = ""
    for entry in files if isinstance(files, list) else ():
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or entry.get("name") or "")
        content = str(entry.get("content") or "")
        if not path:
            continue
        if path.endswith("metadata.json") and content:
            try:
                meta = json.loads(content)
                abi_list = ((meta.get("output") or {}).get("abi")) or ()
                if isinstance(abi_list, list):
                    abi = [a for a in abi_list if isinstance(a, dict)]
                target = ((meta.get("settings") or {}).get("compilationTarget")) or {}
                if isinstance(target, dict) and target:
                    name = str(next(iter(target.values())))
            except ValueError:
                pass
        elif path.endswith(".sol") or path.endswith(".vy"):
            sources[path] = content
            if not name:
                name = str(entry.get("name") or path.rsplit("/", 1)[-1]).rsplit(".", 1)[0]
    return VerifiedContract(
        chain_id=int(chain_id),
        address=address,
        name=name,
        match_type=match_type,
        sources=sources,
        abi=tuple(abi),
    )


def parse_defillama_protocols(raw: Any) -> list[ProtocolTVL]:
    """Parse DeFiLlama ``/protocols`` array into :class:`ProtocolTVL` records."""
    if not isinstance(raw, list):
        return []
    out: list[ProtocolTVL] = []
    for row in raw:
        if not isinstance(row, dict):
            continue
        slug = str(row.get("slug") or "").strip().lower()
        name = str(row.get("name") or slug).strip()
        if not slug and not name:
            continue
        try:
            tvl = float(row.get("tvl") or 0.0)
        except (TypeError, ValueError):
            tvl = 0.0
        chains = tuple(str(c) for c in (row.get("chains") or ()) if c)
        gh = tuple(str(g) for g in (row.get("github") or ()) if g)
        out.append(
            ProtocolTVL(
                slug=slug or name.lower().replace(" ", "-"),
                name=name,
                symbol=str(row.get("symbol") or ""),
                tvl_usd=tvl,
                chains=chains,
                category=str(row.get("category") or ""),
                url=str(row.get("url") or ""),
                github_orgs=gh,
            )
        )
    return out


class SourcifyDefiLlamaClient:
    """Host-side Web3 source verification and TVL prioritization client."""

    def __init__(self, *, fetcher: Optional[Fetcher] = None) -> None:
        self.fetcher = fetcher or default_fetch

    def fetch_contract_source(
        self, chain_id: int, address: str, *, timeout: int = 25
    ) -> Optional[VerifiedContract]:
        clean_addr = str(address or "").strip()
        if not clean_addr:
            return None
        url = f"{SOURCIFY_API_BASE}/files/any/{int(chain_id)}/{clean_addr}"
        status, data = fetch_json(self.fetcher, url, timeout=timeout)
        if status != 200 or not data:
            return None
        contract = parse_sourcify_files(data, chain_id=chain_id, address=clean_addr)
        return contract if contract.sources else None

    def fetch_protocols_by_tvl(
        self, *, min_tvl_usd: float = 0.0, limit: int = 100, timeout: int = 25
    ) -> list[ProtocolTVL]:
        status, data = fetch_json(self.fetcher, DEFILLAMA_PROTOCOLS_URL, timeout=timeout)
        if status != 200 or not isinstance(data, list):
            return []
        protocols = [p for p in parse_defillama_protocols(data) if p.tvl_usd >= min_tvl_usd]
        protocols.sort(key=lambda p: p.tvl_usd, reverse=True)
        return protocols[:limit]

    def rank_immunefi_targets(
        self,
        targets: Iterable[str],
        *,
        min_tvl_usd: float = 0.0,
        timeout: int = 25,
    ) -> list[ProtocolTVL]:
        wanted = {t.strip().lower() for t in targets if t and t.strip()}
        if not wanted:
            return []
        all_protocols = self.fetch_protocols_by_tvl(min_tvl_usd=min_tvl_usd, limit=10_000, timeout=timeout)
        matched = [
            p
            for p in all_protocols
            if p.slug in wanted or p.name.lower() in wanted
        ]
        matched.sort(key=lambda p: p.tvl_usd, reverse=True)
        return matched
