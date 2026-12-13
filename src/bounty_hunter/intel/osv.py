"""OSV.dev vulnerability & batch query client for duplicate screening and package intel."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional

from bounty_hunter.intel._http import Fetcher, default_fetch, fetch_json

OSV_API_BASE = "https://api.osv.dev/v1"


@dataclass(frozen=True)
class OSVVulnerability:
    """Normalized OSV vulnerability record."""

    id: str
    summary: str = ""
    details: str = ""
    aliases: tuple[str, ...] = ()
    severity: tuple[dict[str, str], ...] = ()
    affected_ranges: tuple[dict[str, Any], ...] = ()
    references: tuple[str, ...] = ()
    published: str = ""
    modified: str = ""


def parse_osv_vuln(raw: dict[str, Any]) -> OSVVulnerability:
    """Convert raw OSV JSON object into a typed :class:`OSVVulnerability`."""
    aliases = tuple(str(a) for a in (raw.get("aliases") or ()) if a)
    refs = tuple(
        str(r.get("url"))
        for r in (raw.get("references") or ())
        if isinstance(r, dict) and r.get("url")
    )
    sev = tuple(
        {"type": str(s.get("type") or ""), "score": str(s.get("score") or "")}
        for s in (raw.get("severity") or ())
        if isinstance(s, dict)
    )
    affected = tuple(a for a in (raw.get("affected") or ()) if isinstance(a, dict))
    return OSVVulnerability(
        id=str(raw.get("id") or ""),
        summary=str(raw.get("summary") or ""),
        details=str(raw.get("details") or ""),
        aliases=aliases,
        severity=sev,
        affected_ranges=affected,
        references=refs,
        published=str(raw.get("published") or ""),
        modified=str(raw.get("modified") or ""),
    )


class OSVClient:
    """Host-side OSV.dev API client."""

    def __init__(self, *, base_url: str = OSV_API_BASE, fetcher: Optional[Fetcher] = None) -> None:
        self.base_url = base_url.rstrip("/")
        self.fetcher = fetcher or default_fetch

    def query(
        self,
        *,
        package: str = "",
        ecosystem: str = "",
        version: str = "",
        commit: str = "",
        timeout: int = 20,
    ) -> list[OSVVulnerability]:
        payload: dict[str, Any] = {}
        if commit:
            payload["commit"] = commit
        elif package:
            pkg: dict[str, str] = {"name": package}
            if ecosystem:
                pkg["ecosystem"] = ecosystem
            payload["package"] = pkg
            if version:
                payload["version"] = version
        if not payload:
            return []
        status, data = fetch_json(
            self.fetcher,
            f"{self.base_url}/query",
            method="POST",
            json_body=payload,
            timeout=timeout,
        )
        if status != 200 or not isinstance(data, dict):
            return []
        return [parse_osv_vuln(v) for v in (data.get("vulns") or ()) if isinstance(v, dict)]

    def query_batch(
        self, queries: list[dict[str, Any]], *, timeout: int = 25
    ) -> list[list[OSVVulnerability]]:
        if not queries:
            return []
        status, data = fetch_json(
            self.fetcher,
            f"{self.base_url}/querybatch",
            method="POST",
            json_body={"queries": queries},
            timeout=timeout,
        )
        if status != 200 or not isinstance(data, dict):
            return [[] for _ in queries]
        out: list[list[OSVVulnerability]] = []
        for entry in data.get("results") or ():
            if isinstance(entry, dict):
                out.append([parse_osv_vuln(v) for v in (entry.get("vulns") or ()) if isinstance(v, dict)])
            else:
                out.append([])
        return out

    def get_vulnerability(self, vuln_id: str, *, timeout: int = 20) -> Optional[OSVVulnerability]:
        clean = str(vuln_id or "").strip()
        if not clean:
            return None
        status, data = fetch_json(self.fetcher, f"{self.base_url}/vulns/{clean}", timeout=timeout)
        if status != 200 or not isinstance(data, dict) or not data.get("id"):
            return None
        return parse_osv_vuln(data)

    def find_matching_advisories(
        self,
        terms: Iterable[str],
        *,
        package: str = "",
        ecosystem: str = "",
        commit: str = "",
    ) -> list[OSVVulnerability]:
        vulns = self.query(package=package, ecosystem=ecosystem, commit=commit)
        clean_terms = [t.strip().lower() for t in terms if t and t.strip()]
        if not clean_terms:
            return vulns
        matched: list[OSVVulnerability] = []
        for vuln in vulns:
            haystack = f"{vuln.id} {' '.join(vuln.aliases)} {vuln.summary} {vuln.details}".lower()
            if any(term in haystack for term in clean_terms):
                matched.append(vuln)
        return matched
