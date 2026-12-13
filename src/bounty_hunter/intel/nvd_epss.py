"""NVD CVE v2, FIRST EPSS, and CISA KEV passive intelligence client."""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass
from typing import Any, Iterable, Optional

from bounty_hunter.intel._http import Fetcher, default_fetch, fetch_json

NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


@dataclass(frozen=True)
class CVEIntel:
    """Combined NVD + EPSS + CISA KEV enrichment for a CVE."""

    cve_id: str
    description: str = ""
    cvss_score: float = 0.0
    cvss_vector: str = ""
    cwes: tuple[str, ...] = ()
    epss_score: float = 0.0
    epss_percentile: float = 0.0
    in_cisa_kev: bool = False
    kev_due_date: str = ""
    references: tuple[str, ...] = ()


def parse_nvd_response(raw: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract normalized CVE dictionaries from an NVD API v2 payload."""
    out: list[dict[str, Any]] = []
    for item in raw.get("vulnerabilities") or ():
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "")
        desc = ""
        for d in cve.get("descriptions") or ():
            if isinstance(d, dict) and d.get("lang") == "en":
                desc = str(d.get("value") or "")
                break
        metrics = cve.get("metrics") or {}
        cvss_score = 0.0
        cvss_vector = ""
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
            arr = metrics.get(metric_key) or []
            if arr and isinstance(arr[0], dict):
                cvss_data = arr[0].get("cvssData") or {}
                cvss_score = float(cvss_data.get("baseScore") or 0.0)
                cvss_vector = str(cvss_data.get("vectorString") or "")
                break
        cwes: list[str] = []
        for w in cve.get("weaknesses") or ():
            if not isinstance(w, dict):
                continue
            for d in w.get("description") or ():
                if isinstance(d, dict) and d.get("value"):
                    val = str(d["value"])
                    if val not in cwes and not val.startswith("NVD-CWE-noinfo"):
                        cwes.append(val)
        refs = [
            str(r["url"])
            for r in (cve.get("references") or ())
            if isinstance(r, dict) and r.get("url")
        ]
        out.append(
            {
                "cve_id": cve_id,
                "description": desc,
                "cvss_score": cvss_score,
                "cvss_vector": cvss_vector,
                "cwes": tuple(cwes),
                "references": tuple(refs),
            }
        )
    return out


def parse_epss_response(raw: dict[str, Any]) -> dict[str, tuple[float, float]]:
    """Return ``{cve_id: (epss_score, percentile)}`` from FIRST EPSS JSON."""
    scores: dict[str, tuple[float, float]] = {}
    for row in raw.get("data") or ():
        if not isinstance(row, dict) or not row.get("cve"):
            continue
        try:
            epss = float(row.get("epss") or 0.0)
            pct = float(row.get("percentile") or 0.0)
        except (TypeError, ValueError):
            continue
        scores[str(row["cve"]).upper()] = (epss, pct)
    return scores


def parse_kev_catalog(raw: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Return ``{cve_id: entry}`` from the CISA KEV JSON feed."""
    out: dict[str, dict[str, Any]] = {}
    for row in raw.get("vulnerabilities") or ():
        if not isinstance(row, dict) or not row.get("cveID"):
            continue
        out[str(row["cveID"]).upper()] = row
    return out


class NVDEPSSClient:
    """Host-side NVD + FIRST EPSS + CISA KEV lookup client."""

    def __init__(self, *, fetcher: Optional[Fetcher] = None, nvd_api_key: str = "") -> None:
        self.fetcher = fetcher or default_fetch
        self.nvd_api_key = nvd_api_key
        self._kev_cache: Optional[dict[str, dict[str, Any]]] = None

    def fetch_epss(self, cve_ids: Iterable[str], *, timeout: int = 20) -> dict[str, tuple[float, float]]:
        clean = [c.strip().upper() for c in cve_ids if c and c.strip()]
        if not clean:
            return {}
        query = urllib.parse.urlencode({"cve": ",".join(clean[:100])})
        status, data = fetch_json(self.fetcher, f"{EPSS_API}?{query}", timeout=timeout)
        if status != 200 or not isinstance(data, dict):
            return {}
        return parse_epss_response(data)

    def fetch_cisa_kev(self, *, force_refresh: bool = False, timeout: int = 25) -> dict[str, dict[str, Any]]:
        if self._kev_cache is not None and not force_refresh:
            return self._kev_cache
        status, data = fetch_json(self.fetcher, CISA_KEV_URL, timeout=timeout)
        if status != 200 or not isinstance(data, dict):
            return self._kev_cache or {}
        self._kev_cache = parse_kev_catalog(data)
        return self._kev_cache

    def lookup_cve(self, cve_id: str, *, timeout: int = 20) -> Optional[CVEIntel]:
        cid = str(cve_id or "").strip().upper()
        if not cid:
            return None
        headers = {"apiKey": self.nvd_api_key} if self.nvd_api_key else None
        query = urllib.parse.urlencode({"cveId": cid})
        status, nvd_data = fetch_json(
            self.fetcher, f"{NVD_CVE_API}?{query}", headers=headers, timeout=timeout
        )
        parsed = parse_nvd_response(nvd_data) if status == 200 and isinstance(nvd_data, dict) else []
        base = parsed[0] if parsed else {
            "cve_id": cid,
            "description": "",
            "cvss_score": 0.0,
            "cvss_vector": "",
            "cwes": (),
            "references": (),
        }
        epss_map = self.fetch_epss([cid], timeout=timeout)
        epss_score, epss_pct = epss_map.get(cid, (0.0, 0.0))
        kev_map = self.fetch_cisa_kev(timeout=timeout)
        kev_entry = kev_map.get(cid)
        if not parsed and cid not in epss_map and kev_entry is None:
            return None
        return CVEIntel(
            cve_id=cid,
            description=str(base["description"]),
            cvss_score=float(base["cvss_score"]),
            cvss_vector=str(base["cvss_vector"]),
            cwes=tuple(base["cwes"]),
            epss_score=epss_score,
            epss_percentile=epss_pct,
            in_cisa_kev=kev_entry is not None,
            kev_due_date=str((kev_entry or {}).get("dueDate") or ""),
            references=tuple(base["references"]),
        )
