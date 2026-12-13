"""Authenticated GitHub and GitLab API client (tokens strictly host-side)."""

from __future__ import annotations

import json
import os
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.intel._http import Fetcher, default_fetch, fetch_json

GITHUB_API_BASE = "https://api.github.com"
GITLAB_API_BASE = "https://gitlab.com/api/v4"


@dataclass(frozen=True)
class RepoCommit:
    """Normalized commit metadata from GitHub or GitLab."""

    forge: str
    repo: str
    sha: str
    full_sha: str
    date: str
    message: str
    url: str
    author: str = ""
    files_changed: tuple[str, ...] = ()


@dataclass(frozen=True)
class SecurityAdvisory:
    """Normalized GitHub/GitLab security advisory."""

    forge: str
    advisory_id: str
    ghsa_id: str = ""
    cve_id: str = ""
    summary: str = ""
    severity: str = ""
    repo: str = ""
    url: str = ""
    published_at: str = ""


def resolve_forge_token(
    forge: str = "github",
    *,
    env: Optional[Mapping[str, str]] = None,
    token_file: Optional[Path] = None,
) -> str:
    """Read host-side GitHub/GitLab token from env or explicit file without exposing it."""
    source = env if env is not None else os.environ
    kind = forge.strip().lower()
    env_names = (
        ("GITHUB_TOKEN", "GH_TOKEN")
        if kind == "github"
        else ("GITLAB_TOKEN", "GL_TOKEN", "GITLAB_PRIVATE_TOKEN")
    )
    for key in env_names:
        val = str(source.get(key) or "").strip()
        if val:
            return val
    if token_file is not None:
        try:
            text = Path(token_file).read_text(encoding="utf-8").strip()
            if text:
                return text
        except OSError:
            pass
    default_file_env = "BOUNTY_GITHUB_TOKEN_FILE" if kind == "github" else "BOUNTY_GITLAB_TOKEN_FILE"
    file_ref = str(source.get(default_file_env) or "").strip()
    if file_ref:
        try:
            text = Path(file_ref).expanduser().read_text(encoding="utf-8").strip()
            if text:
                return text
        except OSError:
            pass
    return ""


class GitHubGitLabClient:
    """Authenticated multi-forge commit, PR, diff, advisory, and repo size client."""

    def __init__(
        self,
        *,
        fetcher: Optional[Fetcher] = None,
        env: Optional[Mapping[str, str]] = None,
        github_base: str = GITHUB_API_BASE,
        gitlab_base: str = GITLAB_API_BASE,
    ) -> None:
        self.fetcher = fetcher or default_fetch
        self.env = env if env is not None else os.environ
        self.github_base = github_base.rstrip("/")
        self.gitlab_base = gitlab_base.rstrip("/")

    def _auth_headers(self, forge: str, extra: Optional[Mapping[str, str]] = None) -> dict[str, str]:
        headers = dict(extra or {})
        token = resolve_forge_token(forge, env=self.env)
        if forge == "github":
            headers.setdefault("Accept", "application/vnd.github+json")
            if token:
                headers["Authorization"] = f"Bearer {token}"
        else:
            headers.setdefault("Accept", "application/json")
            if token:
                headers["PRIVATE-TOKEN"] = token
        return headers

    def fetch_commits(
        self,
        repo: str,
        *,
        forge: str = "github",
        since_iso: str = "",
        per_page: int = 60,
        timeout: int = 20,
    ) -> list[RepoCommit]:
        kind = forge.strip().lower()
        if kind == "github":
            params: dict[str, str] = {"per_page": str(per_page)}
            if since_iso:
                params["since"] = since_iso
            url = f"{self.github_base}/repos/{repo}/commits?{urllib.parse.urlencode(params)}"
            status, data = fetch_json(
                self.fetcher, url, headers=self._auth_headers("github"), timeout=timeout
            )
            if status != 200 or not isinstance(data, list):
                return []
            out: list[RepoCommit] = []
            for entry in data:
                if not isinstance(entry, dict):
                    continue
                commit = entry.get("commit") or {}
                msg = str(commit.get("message") or "").strip()
                full_sha = str(entry.get("sha") or "")
                out.append(
                    RepoCommit(
                        forge="github",
                        repo=repo,
                        sha=full_sha[:12],
                        full_sha=full_sha,
                        date=str((commit.get("committer") or {}).get("date") or ""),
                        message=msg.splitlines()[0][:200] if msg else "",
                        url=str(entry.get("html_url") or ""),
                        author=str((commit.get("author") or {}).get("name") or ""),
                    )
                )
            return out

        encoded_repo = urllib.parse.quote(repo, safe="")
        params = {"per_page": str(per_page)}
        if since_iso:
            params["since"] = since_iso
        url = f"{self.gitlab_base}/projects/{encoded_repo}/repository/commits?{urllib.parse.urlencode(params)}"
        status, data = fetch_json(
            self.fetcher, url, headers=self._auth_headers("gitlab"), timeout=timeout
        )
        if status != 200 or not isinstance(data, list):
            return []
        out = []
        for entry in data:
            if not isinstance(entry, dict):
                continue
            full_sha = str(entry.get("id") or "")
            msg = str(entry.get("title") or entry.get("message") or "").strip()
            out.append(
                RepoCommit(
                    forge="gitlab",
                    repo=repo,
                    sha=str(entry.get("short_id") or full_sha[:12]),
                    full_sha=full_sha,
                    date=str(entry.get("committed_date") or ""),
                    message=msg.splitlines()[0][:200] if msg else "",
                    url=str(entry.get("web_url") or ""),
                    author=str(entry.get("author_name") or ""),
                )
            )
        return out

    def fetch_commit_diff(
        self,
        repo: str,
        sha: str,
        *,
        forge: str = "github",
        max_chars: int = 40_000,
        timeout: int = 20,
    ) -> str:
        """Fetch unified git diff for a commit across GitHub or GitLab."""
        kind = forge.strip().lower()
        if not sha:
            return ""
        if kind == "github":
            url = f"{self.github_base}/repos/{repo}/commits/{sha}"
            headers = self._auth_headers("github", {"Accept": "application/vnd.github.diff"})
            try:
                status, _hdrs, text = self.fetcher(
                    url, method="GET", headers=headers, body=None, timeout=timeout
                )
            except (OSError, TimeoutError, ValueError):
                return ""
            if status != 200 or not text:
                return ""
            if text.lstrip().startswith("{"):
                # Some mocks/endpoints return JSON with `files[].patch`
                try:
                    obj = json.loads(text)
                    patches = [
                        f"--- a/{f.get('filename')}\n+++ b/{f.get('filename')}\n{f.get('patch', '')}"
                        for f in (obj.get("files") or ())
                        if isinstance(f, dict) and f.get("patch")
                    ]
                    return "\n".join(patches)[:max_chars]
                except ValueError:
                    return ""
            return text[:max_chars]

        encoded_repo = urllib.parse.quote(repo, safe="")
        url = f"{self.gitlab_base}/projects/{encoded_repo}/repository/commits/{sha}/diff"
        status, data = fetch_json(
            self.fetcher, url, headers=self._auth_headers("gitlab"), timeout=timeout
        )
        if status != 200 or not isinstance(data, list):
            return ""
        chunks: list[str] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            old_p = item.get("old_path") or item.get("new_path") or "file"
            new_p = item.get("new_path") or old_p
            diff_body = str(item.get("diff") or "")
            chunks.append(f"diff --git a/{old_p} b/{new_p}\n--- a/{old_p}\n+++ b/{new_p}\n{diff_body}")
        return "\n".join(chunks)[:max_chars]

    def fetch_pull_requests(
        self,
        repo: str,
        *,
        forge: str = "github",
        state: str = "closed",
        per_page: int = 30,
        timeout: int = 20,
    ) -> list[dict[str, Any]]:
        kind = forge.strip().lower()
        if kind == "github":
            params = urllib.parse.urlencode({"state": state, "per_page": str(per_page), "sort": "updated", "direction": "desc"})
            url = f"{self.github_base}/repos/{repo}/pulls?{params}"
            status, data = fetch_json(self.fetcher, url, headers=self._auth_headers("github"), timeout=timeout)
            return data if status == 200 and isinstance(data, list) else []
        encoded_repo = urllib.parse.quote(repo, safe="")
        gl_state = "merged" if state == "closed" else state
        params = urllib.parse.urlencode({"state": gl_state, "per_page": str(per_page)})
        url = f"{self.gitlab_base}/projects/{encoded_repo}/merge_requests?{params}"
        status, data = fetch_json(self.fetcher, url, headers=self._auth_headers("gitlab"), timeout=timeout)
        return data if status == 200 and isinstance(data, list) else []

    def fetch_advisories(
        self, repo: str, *, forge: str = "github", timeout: int = 20
    ) -> list[SecurityAdvisory]:
        if forge.strip().lower() != "github":
            return []
        url = f"{self.github_base}/repos/{repo}/security-advisories"
        status, data = fetch_json(self.fetcher, url, headers=self._auth_headers("github"), timeout=timeout)
        if status != 200 or not isinstance(data, list):
            return []
        out: list[SecurityAdvisory] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            ghsa = str(item.get("ghsa_id") or "")
            out.append(
                SecurityAdvisory(
                    forge="github",
                    advisory_id=ghsa or str(item.get("cve_id") or ""),
                    ghsa_id=ghsa,
                    cve_id=str(item.get("cve_id") or ""),
                    summary=str(item.get("summary") or ""),
                    severity=str(item.get("severity") or ""),
                    repo=repo,
                    url=str(item.get("html_url") or ""),
                    published_at=str(item.get("published_at") or ""),
                )
            )
        return out

    def repo_size_kb(self, repo: str, *, forge: str = "github", timeout: int = 20) -> int:
        kind = forge.strip().lower()
        if kind == "github":
            url = f"{self.github_base}/repos/{repo}"
            status, data = fetch_json(self.fetcher, url, headers=self._auth_headers("github"), timeout=timeout)
            if status == 200 and isinstance(data, dict) and "size" in data:
                try:
                    return int(data["size"])
                except (TypeError, ValueError):
                    return -1
            return -1
        encoded = urllib.parse.quote(repo, safe="")
        url = f"{self.gitlab_base}/projects/{encoded}?statistics=true"
        status, data = fetch_json(self.fetcher, url, headers=self._auth_headers("gitlab"), timeout=timeout)
        if status == 200 and isinstance(data, dict):
            stats = data.get("statistics") or {}
            repo_bytes = stats.get("repository_size")
            if isinstance(repo_bytes, (int, float)):
                return int(repo_bytes // 1024)
        return -1
