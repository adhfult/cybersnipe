"""Diff-Enriched Multi-Platform Fix-Bypass Miner across GitHub & GitLab."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from bounty_hunter.intel.github_gitlab import GitHubGitLabClient, RepoCommit
from bounty_hunter.tools.sdk.ripgrep import RipgrepSDK

SECURITY_WORDS = (
    "security",
    "cve",
    "ghsa",
    "vulnerab",
    "authz",
    "authoris",
    "authoriz",
    "access control",
    "permission",
    "privilege",
    "sanitiz",
    "sanitis",
    "escape",
    "bypass",
    "leak",
    "expos",
    "restrict",
    "validate",
    "deny",
    "forbid",
    "acl",
    "dls",
    "ssrf",
    "xss",
    "csrf",
    "traversal",
    "injection",
    "overflow",
    "redact",
    "harden",
    "mitigat",
    "cache key",
)

DEPENDENCY_NOISE = re.compile(
    r"^(?:chore|fix|build)\(deps\)|\bbump\b|\bpin\b.*\bfor cve|dependabot|renovate|"
    r"update (?:the )?dependenc|upgrade (?:the )?dependenc",
    re.I,
)

_DIFF_FILE_RE = re.compile(r"^\+\+\+\s+b/(.+)$", re.M)
_SYMBOL_DEF_RE = re.compile(
    r"(?:def|function|async\s+function|export\s+(?:async\s+)?function|func|fn|class)\s+([A-Za-z_][A-Za-z0-9_]{2,})"
)


def is_security_commit(message: str) -> bool:
    text = " ".join((message or "").lower().split())
    if not text or DEPENDENCY_NOISE.search(text):
        return False
    return any(word in text for word in SECURITY_WORDS)


def extract_diff_files_and_symbols(unified_diff: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Extract modified file paths and function/class symbol names from a unified diff."""
    files: list[str] = []
    for m in _DIFF_FILE_RE.finditer(unified_diff or ""):
        fpath = m.group(1).strip()
        if fpath and fpath != "/dev/null" and fpath not in files:
            files.append(fpath)

    symbols: list[str] = []
    for line in (unified_diff or "").splitlines():
        if line.startswith(("@@", "+", "-", " ")):
            for m in _SYMBOL_DEF_RE.finditer(line):
                sym = m.group(1)
                if sym not in symbols:
                    symbols.append(sym)
    return tuple(files), tuple(symbols)


@dataclass(frozen=True)
class AdvisoryCandidate:
    """Diff-enriched fix-bypass lead ready for planning."""

    forge: str
    repo: str
    sha: str
    full_sha: str
    date: str
    message: str
    url: str
    program_hint: str
    unified_diff: str = ""
    changed_files: tuple[str, ...] = ()
    changed_symbols: tuple[str, ...] = ()
    sibling_callers: tuple[dict[str, Any], ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_planner_block(self) -> str:
        """Render concrete code diff & sibling callers for the planner prompt."""
        files_text = ", ".join(self.changed_files) or "(none parsed)"
        syms_text = ", ".join(self.changed_symbols) or "(none parsed)"
        caller_lines = [
            f"- {c['file']}:{c['line']}: {c['snippet']}"
            for c in self.sibling_callers[:12]
        ] or ["- (no local checkout sibling callers scanned)"]
        diff_excerpt = (self.unified_diff or "")[:4000]
        return (
            "## DIFF-ENRICHED FIX-BYPASS CANDIDATE\n\n"
            f"- Forge/Repo: `{self.forge}:{self.repo}`\n"
            f"- Commit: `{self.sha}` ({self.date[:10]}) — {self.url}\n"
            f"- Message: {self.message}\n"
            f"- Changed files: {files_text}\n"
            f"- Changed symbols: {syms_text}\n\n"
            "### Unified Diff Excerpt\n"
            f"```diff\n{diff_excerpt}\n```\n\n"
            "### Sibling Callers (via RipgrepSDK)\n"
            + "\n".join(caller_lines)
            + "\n"
        )


class DiffEnrichedAdvisoryMiner:
    """Mines security fix commits across GitHub & GitLab, enriching each with diff + sibling callers."""

    def __init__(
        self,
        *,
        client: Optional[GitHubGitLabClient] = None,
        ripgrep: Optional[RipgrepSDK] = None,
    ) -> None:
        self.client = client or GitHubGitLabClient()
        self.ripgrep = ripgrep or RipgrepSDK()

    def _enrich_commit(
        self,
        commit: RepoCommit,
        *,
        program_hint: str = "",
        local_repo_path: Optional[Path] = None,
    ) -> AdvisoryCandidate:
        diff = self.client.fetch_commit_diff(
            commit.repo, commit.full_sha or commit.sha, forge=commit.forge
        )
        changed_files, changed_symbols = extract_diff_files_and_symbols(diff)
        callers: list[dict[str, Any]] = []
        if local_repo_path is not None and Path(local_repo_path).exists():
            changed_set = set(changed_files)
            for sym in changed_symbols[:5]:
                for hit in self.ripgrep.find_sibling_callers(Path(local_repo_path), sym, max_matches=15):
                    # Prefer sibling callers in other files or distinct lines
                    if hit.file in changed_set and f"def {sym}" in hit.snippet:
                        continue
                    callers.append(
                        {
                            "symbol": sym,
                            "file": hit.file,
                            "line": hit.line,
                            "snippet": hit.snippet,
                        }
                    )
        return AdvisoryCandidate(
            forge=commit.forge,
            repo=commit.repo,
            sha=commit.sha,
            full_sha=commit.full_sha,
            date=commit.date,
            message=commit.message,
            url=commit.url,
            program_hint=program_hint or commit.repo.split("/")[0].lower(),
            unified_diff=diff,
            changed_files=changed_files,
            changed_symbols=changed_symbols,
            sibling_callers=tuple(callers),
        )

    def mine_repo(
        self,
        repo: str,
        *,
        forge: str = "github",
        days: int = 14,
        program_hint: str = "",
        local_repo_path: Optional[Path] = None,
        now: Optional[datetime] = None,
        limit: int = 10,
    ) -> list[AdvisoryCandidate]:
        cur = now or datetime.now(timezone.utc)
        since_iso = (cur - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        commits = self.client.fetch_commits(repo, forge=forge, since_iso=since_iso)
        out: list[AdvisoryCandidate] = []
        for commit in commits:
            if not is_security_commit(commit.message):
                continue
            out.append(
                self._enrich_commit(
                    commit,
                    program_hint=program_hint,
                    local_repo_path=local_repo_path,
                )
            )
            if len(out) >= limit:
                break
        return out

    def mine_multi_platform(
        self,
        targets: Iterable[dict[str, Any]],
        *,
        days: int = 14,
        parked_programs: Optional[set[str]] = None,
        limit_total: int = 20,
        now: Optional[datetime] = None,
    ) -> list[AdvisoryCandidate]:
        """Mine repos across all enabled platforms, skipping parked programs."""
        parked = {p.lower() for p in (parked_programs or set())}
        all_candidates: list[AdvisoryCandidate] = []
        for entry in targets:
            repo = str(entry.get("repo") or "").strip()
            if not repo or "/" not in repo:
                continue
            hint = str(entry.get("program_hint") or repo.split("/")[0]).lower()
            if hint in parked:
                continue
            forge = str(entry.get("forge") or "github").lower()
            local_path = Path(entry["local_path"]) if entry.get("local_path") else None
            all_candidates.extend(
                self.mine_repo(
                    repo,
                    forge=forge,
                    days=days,
                    program_hint=hint,
                    local_repo_path=local_path,
                    now=now,
                )
            )
        all_candidates.sort(key=lambda c: c.date, reverse=True)
        return all_candidates[:limit_total]
