"""Async multi-source duplicate pre-check fanning out across platform feeds, GHSA/GitHub, and OSV.dev."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional
from urllib.parse import quote_plus

from bounty_hunter.platforms.base import (
    DuplicateHit,
    PlatformAdapter,
    default_http_fetch,
    normalize_repo_slug,
)

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
GITHUB_ADVISORIES_URL = "https://api.github.com/advisories"
GITHUB_SEARCH_ISSUES_URL = "https://api.github.com/search/issues"


@dataclass(frozen=True)
class DuplicateSearchReport:
    """Aggregated, deduplicated duplicate hits and non-fatal per-source errors."""

    hits: tuple[DuplicateHit, ...]
    sources_queried: tuple[str, ...]
    errors: Mapping[str, str] = field(default_factory=dict)

    @property
    def has_potential_duplicates(self) -> bool:
        return bool(self.hits)


def _merge_hits(existing: DuplicateHit, candidate: DuplicateHit) -> DuplicateHit:
    return DuplicateHit(
        source=existing.source if existing.source == candidate.source else f"{existing.source},{candidate.source}",
        title=existing.title or candidate.title,
        url=existing.url or candidate.url,
        identifier=existing.identifier or candidate.identifier,
        severity=existing.severity or candidate.severity,
        status=existing.status or candidate.status,
        summary=existing.summary if len(existing.summary) >= len(candidate.summary) else candidate.summary,
        cwe=existing.cwe or candidate.cwe,
        bounty_amount=existing.bounty_amount if existing.bounty_amount is not None else candidate.bounty_amount,
        published_at=existing.published_at or candidate.published_at,
        similarity=max(existing.similarity, candidate.similarity),
    )


def deduplicate_hits(hits: list[DuplicateHit]) -> tuple[DuplicateHit, ...]:
    """Deduplicate hits by canonical URL / identifier / normalized title."""
    by_url: dict[str, DuplicateHit] = {}
    by_id: dict[str, str] = {}
    ordered_keys: list[str] = []

    for hit in hits:
        url_key = hit.url.strip().rstrip("/").lower()
        id_key = hit.identifier.strip().lower()
        title_key = " ".join(hit.title.lower().split())
        primary = url_key or id_key or title_key
        if not primary:
            continue

        matched_key: Optional[str] = None
        if primary in by_url:
            matched_key = primary
        elif id_key and id_key in by_id:
            matched_key = by_id[id_key]

        if matched_key is not None:
            by_url[matched_key] = _merge_hits(by_url[matched_key], hit)
            if id_key:
                by_id.setdefault(id_key, matched_key)
        else:
            by_url[primary] = hit
            ordered_keys.append(primary)
            if id_key:
                by_id[id_key] = primary

    deduped = [by_url[k] for k in ordered_keys]
    deduped.sort(key=lambda h: (-h.similarity, h.url, h.title))
    return tuple(deduped)


class DuplicateSearchService:
    """Concurrent async duplicate & exclusion checker across platform, GHSA, GitHub Issues, and OSV.dev."""

    def __init__(
        self,
        *,
        fetcher: Optional[Callable[..., Any]] = None,
        github_token_env: str = "GITHUB_TOKEN",
        timeout: float = 15.0,
    ) -> None:
        self.fetcher = fetcher or default_http_fetch
        self.github_token_env = github_token_env
        self.timeout = float(timeout)

    async def _call_fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[Mapping[str, str]] = None,
        json_body: Optional[Any] = None,
    ) -> tuple[int, str]:
        if inspect.iscoroutinefunction(self.fetcher):
            return await self.fetcher(
                url,
                method=method,
                headers=headers,
                json_body=json_body,
                timeout=self.timeout,
            )
        result = await asyncio.to_thread(
            self.fetcher,
            url,
            method=method,
            headers=headers,
            json_body=json_body,
            timeout=self.timeout,
        )
        if inspect.isawaitable(result):
            return await result
        return result

    def _github_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        token = os.environ.get(self.github_token_env, "").strip() if self.github_token_env else ""
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def _search_platform(
        self, adapter: PlatformAdapter, handle: str, terms: str, limit: int
    ) -> list[DuplicateHit]:
        return await asyncio.to_thread(adapter.search_duplicates, handle, terms, limit=limit)

    async def _search_osv(
        self,
        *,
        package_name: str,
        ecosystem: str,
        commit: str,
        terms: str,
        limit: int,
    ) -> list[DuplicateHit]:
        payload: dict[str, Any] = {}
        if commit:
            payload["commit"] = commit
        elif package_name:
            pkg: dict[str, str] = {"name": package_name}
            if ecosystem:
                pkg["ecosystem"] = ecosystem
            payload["package"] = pkg
        else:
            return []

        status, text = await self._call_fetch(
            OSV_QUERY_URL,
            method="POST",
            headers={"Content-Type": "application/json"},
            json_body=payload,
        )
        if status >= 400:
            raise RuntimeError(f"OSV HTTP {status}")
        data = json.loads(text)
        vulns = data.get("vulns") if isinstance(data, dict) else []
        tokens = [t.lower() for t in terms.split() if t.strip()]
        hits: list[DuplicateHit] = []
        for vuln in vulns or []:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("id") or "")
            summary = str(vuln.get("summary") or "")
            details = str(vuln.get("details") or "")
            haystack = f"{vid} {summary} {details}".lower()
            matched = bool(tokens and any(tok in haystack for tok in tokens))
            refs = vuln.get("references") or []
            ref_url = ""
            for ref in refs:
                if isinstance(ref, dict) and ref.get("url"):
                    ref_url = str(ref["url"])
                    if ref.get("type") == "ADVISORY":
                        break
            if not ref_url and vid:
                ref_url = f"https://osv.dev/vulnerability/{vid}"
            sev = ""
            for s in vuln.get("severity") or []:
                if isinstance(s, dict) and s.get("score"):
                    sev = str(s["score"])
                    break
            hits.append(
                DuplicateHit(
                    source="osv",
                    title=summary or vid,
                    url=ref_url,
                    identifier=vid,
                    severity=sev,
                    status="advisory",
                    summary=details[:240],
                    published_at=vuln.get("published"),
                    similarity=(0.85 if all(tok in haystack for tok in tokens) else 0.6) if matched else 0.3,
                )
            )
            if len(hits) >= limit:
                break
        return hits

    async def _search_ghsa(self, *, repo: str, terms: str, limit: int) -> list[DuplicateHit]:
        slug = normalize_repo_slug(repo)
        if slug:
            url = f"https://api.github.com/repos/{slug}/security-advisories?per_page={limit}"
        else:
            url = f"{GITHUB_ADVISORIES_URL}?per_page={limit}"
        status, text = await self._call_fetch(url, headers=self._github_headers())
        if status >= 400:
            raise RuntimeError(f"GHSA HTTP {status}")
        items = json.loads(text)
        if not isinstance(items, list):
            return []
        tokens = [t.lower() for t in terms.split() if t.strip()]
        hits: list[DuplicateHit] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            ghsa_id = str(item.get("ghsa_id") or "")
            summary = str(item.get("summary") or "")
            haystack = f"{ghsa_id} {summary}".lower()
            if tokens and not any(tok in haystack for tok in tokens):
                continue
            html_url = str(item.get("html_url") or "")
            if not html_url and ghsa_id:
                html_url = f"https://github.com/advisories/{ghsa_id}"
            hits.append(
                DuplicateHit(
                    source="ghsa",
                    title=summary or ghsa_id,
                    url=html_url,
                    identifier=ghsa_id,
                    severity=str(item.get("severity") or "").lower(),
                    status="advisory",
                    published_at=item.get("published_at"),
                    similarity=0.85 if tokens and all(tok in haystack for tok in tokens) else 0.55,
                )
            )
            if len(hits) >= limit:
                break
        return hits

    async def _search_github_issues(self, *, repo: str, terms: str, limit: int) -> list[DuplicateHit]:
        slug = normalize_repo_slug(repo)
        q_parts = [f"repo:{slug}"] if slug else []
        if terms.strip():
            q_parts.append(terms.strip())
        if not q_parts:
            return []
        query = quote_plus(" ".join(q_parts))
        url = f"{GITHUB_SEARCH_ISSUES_URL}?q={query}&per_page={limit}"
        status, text = await self._call_fetch(url, headers=self._github_headers())
        if status >= 400:
            raise RuntimeError(f"GitHub issues HTTP {status}")
        data = json.loads(text)
        items = data.get("items") if isinstance(data, dict) else []
        hits: list[DuplicateHit] = []
        for item in items or []:
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "")
            html_url = str(item.get("html_url") or "")
            if not title or not html_url:
                continue
            hits.append(
                DuplicateHit(
                    source="github_issues",
                    title=title,
                    url=html_url,
                    identifier=f"#{item.get('number')}" if item.get("number") is not None else "",
                    status=str(item.get("state") or ""),
                    published_at=item.get("created_at"),
                    similarity=0.6,
                )
            )
            if len(hits) >= limit:
                break
        return hits

    async def search(
        self,
        *,
        adapter: Optional[PlatformAdapter] = None,
        handle: str = "",
        terms: str = "",
        repo: str = "",
        package_name: str = "",
        ecosystem: str = "",
        commit: str = "",
        limit: int = 10,
    ) -> DuplicateSearchReport:
        """Fan out concurrently across platform, GHSA, GitHub issues/PRs, and OSV.dev."""
        tasks: list[tuple[str, Any]] = []
        if adapter is not None and terms.strip():
            tasks.append((adapter.platform_id, self._search_platform(adapter, handle, terms, limit)))
        if package_name or commit:
            tasks.append(
                (
                    "osv",
                    self._search_osv(
                        package_name=package_name,
                        ecosystem=ecosystem,
                        commit=commit,
                        terms=terms,
                        limit=limit,
                    ),
                )
            )
        if repo or terms.strip():
            tasks.append(("ghsa", self._search_ghsa(repo=repo, terms=terms, limit=limit)))
            tasks.append(("github_issues", self._search_github_issues(repo=repo, terms=terms, limit=limit)))

        if not tasks:
            return DuplicateSearchReport(hits=(), sources_queried=())

        results = await asyncio.gather(*(coro for _, coro in tasks), return_exceptions=True)
        all_hits: list[DuplicateHit] = []
        errors: dict[str, str] = {}
        queried: list[str] = []
        for (source_name, _), outcome in zip(tasks, results):
            queried.append(source_name)
            if isinstance(outcome, BaseException):
                errors[source_name] = f"{type(outcome).__name__}: {outcome}"
            else:
                all_hits.extend(outcome)

        return DuplicateSearchReport(
            hits=deduplicate_hits(all_hits),
            sources_queried=tuple(queried),
            errors=errors,
        )
