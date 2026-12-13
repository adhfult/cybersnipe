"""Unified Structural Sweeper: AstGrep + Semgrep + SecretScan + Slither + RepoCache + Fixability."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Optional

from bounty_hunter.tools.sdk.ast_grep import AstGrepSDK
from bounty_hunter.tools.sdk.base import ToolFinding
from bounty_hunter.tools.sdk.gitleaks import SecretScanSDK
from bounty_hunter.tools.sdk.semgrep import SemgrepSDK
from bounty_hunter.tools.sdk.slither import SlitherSDK

DEPRIORITIZED_OWNERS = frozenset({"kubernetes", "kubernetes-sigs", "kubernetes-client"})
OVERSIZED_REPOS = frozenset(
    {
        "smartcontractkit/chainlink",
        "smartcontractkit/external-adapters-js",
        "vercel/next.js",
        "nodejs/node",
        "backstage/backstage",
        "discourse/discourse",
        "omacom/omarchy",
        "plaid/plaid-link-ios",
        "matomo-org/developer-documentation",
        "vercel-labs/skills",
        "vercel-labs/agent-skills",
        "ExodusOSS/bytes",
        "ExodusOSS/crypto",
        "okx/go-wallet-sdk",
    }
)
INTERESTING_NAME = re.compile(
    r"auth|acl|perm|access|tenant|oauth|session|token|policy|iam|role|gateway|proxy|api|server|"
    r"connector|sync|share|file|storage|export|import|admin|vault|bridge",
    re.I,
)
BORING_NAME = re.compile(
    r"(?:^|/)(?:klog|gengo|apimachinery|api|kube-openapi|component-base|"
    r"utils?|common|docs?|examples?|samples?|sdk-?(?:go|java|python|js))$|"
    r"(?:-api|-apis|-openapi|-proto|-types|\.pb)$",
    re.I,
)
NEGATIVE_PATH = re.compile(
    r"(?:^|/)(?:hack|scripts|tools|build|ci|\.github|docs?|examples?|tests?|spec|fixtures)/|"
    r"verify_|boilerplate|_test\.|\.test\.|conftest\.py",
    re.I,
)

_GENERATED_DIR = re.compile(
    r"(^|/)(compiled|dist|build|out|vendor|vendored|node_modules|third_party|thirdparty|"
    r"externals|generated|gen|__generated__|\.next|coverage)(/|$)",
    re.I,
)
_GENERATED_FILE = re.compile(
    r"(\.min\.js|\.bundle\.js|\.chunk\.js|\.map|\.pb\.go|_pb2\.py|\.generated\.\w+|"
    r"\.g\.dart|\.designer\.cs)$",
    re.I,
)
_BUILDABLE_EXTS = {
    ".py": "python",
    ".js": "node",
    ".mjs": "node",
    ".cjs": "node",
    ".ts": "node",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".java": "java",
    ".rs": "rust",
    ".sol": "solidity",
}
_AVAILABLE_TOOLCHAINS = frozenset({"python", "node", "go", "ruby", "rust", "solidity"})


def assess_repo_fixability(root: Path) -> dict[str, Any]:
    """Score a local repo tree on whether findings there can be fixed & regression-tested."""
    fixable: list[str] = []
    generated: list[str] = []
    languages: set[str] = set()
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        for fname in files:
            rel = str((Path(base) / fname).relative_to(root))
            if _GENERATED_DIR.search(rel) or _GENERATED_FILE.search(rel):
                generated.append(rel)
                continue
            ext = Path(fname).suffix.lower()
            lang = _BUILDABLE_EXTS.get(ext)
            if lang:
                fixable.append(rel)
                languages.add(lang)

    buildable = sorted(languages & _AVAILABLE_TOOLCHAINS)
    total = len(fixable) + len(generated)
    source_ratio = (len(fixable) / total) if total else 0.0
    score = source_ratio if fixable else 0.0
    if fixable and not buildable:
        score *= 0.25
    return {
        "score": round(score, 3),
        "fixable_files": len(fixable),
        "generated_files": len(generated),
        "languages": sorted(languages),
        "buildable": buildable,
    }


@dataclass(frozen=True)
class PromotedHit:
    """Deduplicated structural/secret/Web3 hit cleared of NEGATIVE_PATH noise."""

    repo: str
    tool: str
    rule_id: str
    severity: str
    score: int
    file: str
    line: int
    message: str
    snippet: str
    cwe: str = ""


@dataclass(frozen=True)
class RepoSweepReport:
    """Combined multi-scanner output and fixability score for one repo."""

    repo: str
    fixability: dict[str, Any]
    promoted_hits: tuple[PromotedHit, ...]
    raw_hit_count: int


class RepoCacheManager:
    """Persistent shallow-clone cache with incremental ``git fetch`` updates."""

    def __init__(
        self,
        cache_dir: Path,
        *,
        min_free_mb: float = 700.0,
        runner: Callable[..., Any] = subprocess.run,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.min_free_mb = float(min_free_mb)
        self.runner = runner

    def repo_dir(self, repo: str) -> Path:
        raw = str(repo or "").strip()
        if not raw or raw in (".", "..") or raw.startswith("-") or ".." in Path(raw).parts:
            raise ValueError(f"unsafe repo identifier {repo!r}")
        slug = re.sub(r"[^A-Za-z0-9_.-]+", "__", raw).strip(".")
        if not slug or slug in (".", ".."):
            raise ValueError(f"unsafe repo slug for {repo!r}")
        base = self.cache_dir.resolve()
        dest = (base / slug).resolve()
        if dest == base or not dest.is_relative_to(base):
            raise ValueError(f"resolved repo cache path escapes cache_dir: {dest}")
        return dest

    def free_mb(self) -> float:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        usage = shutil.disk_usage(str(self.cache_dir))
        return usage.free / (1024 * 1024)

    @staticmethod
    def _validate_clone_url(url: str) -> str:
        clean = str(url or "").strip()
        if not clean or clean.startswith("-") or any(c.isspace() for c in clean):
            raise ValueError(f"unsafe git clone URL {url!r}")
        if not (clean.startswith("https://") or clean.startswith("http://")):
            raise ValueError(f"git clone URL must use http(s)://, got {url!r}")
        return clean

    def ensure_repo(
        self,
        repo: str,
        *,
        clone_url: Optional[str] = None,
        timeout: int = 180,
    ) -> Optional[Path]:
        dest = self.repo_dir(repo)
        url = self._validate_clone_url(clone_url or f"https://github.com/{repo}.git")
        if self.free_mb() < self.min_free_mb:
            return None
        if (dest / ".git").exists():
            try:
                fetch_res = self.runner(
                    ["git", "-c", "protocol.ext.allow=never", "-C", str(dest), "fetch", "--depth", "1", "origin"],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                if getattr(fetch_res, "returncode", 1) == 0:
                    self.runner(
                        ["git", "-c", "protocol.ext.allow=never", "-C", str(dest), "reset", "--hard", "FETCH_HEAD"],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                return dest
            except (OSError, subprocess.SubprocessError):
                return dest

        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            done = self.runner(
                [
                    "git",
                    "-c",
                    "protocol.ext.allow=never",
                    "clone",
                    "--depth",
                    "1",
                    "--single-branch",
                    "--quiet",
                    "--",
                    url,
                    str(dest),
                ],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        return dest if getattr(done, "returncode", 1) == 0 else None


class UnifiedASTSweeper:
    """Combines AstGrep, Semgrep, SecretScan, and Slither with small-repo prioritization."""

    def __init__(
        self,
        *,
        ast_grep: Optional[AstGrepSDK] = None,
        semgrep: Optional[SemgrepSDK] = None,
        secret_scan: Optional[SecretScanSDK] = None,
        slither: Optional[SlitherSDK] = None,
        score_floor: int = 6,
    ) -> None:
        self.ast_grep = ast_grep or AstGrepSDK()
        self.semgrep = semgrep or SemgrepSDK()
        self.secret_scan = secret_scan or SecretScanSDK()
        self.slither = slither or SlitherSDK()
        self.score_floor = int(score_floor)

    def pick_priority_repos(
        self,
        repos: Iterable[str],
        *,
        limit: int = 5,
        max_mb: float = 120.0,
        sizer: Callable[[str], float],
        max_per_owner: int = 1,
        include_deprioritized: bool = False,
    ) -> list[tuple[str, float]]:
        """Select small-to-medium high-yield repos, deprioritizing K8s/oversized giants."""
        sized: list[tuple[str, float]] = []
        for repo in repos:
            owner = repo.split("/")[0].lower() if "/" in repo else ""
            name = repo.split("/")[-1]
            if not include_deprioritized:
                if repo in OVERSIZED_REPOS or owner in DEPRIORITIZED_OWNERS:
                    continue
                if BORING_NAME.search(name):
                    continue
            mb = float(sizer(repo))
            if mb < 0 or mb > max_mb:
                continue
            sized.append((repo, mb))

        groups: dict[str, list[tuple[str, float]]] = {}
        for repo, mb in sized:
            groups.setdefault(repo.split("/")[0].lower(), []).append((repo, mb))
        for batch in groups.values():
            batch.sort(key=lambda pair: (0 if INTERESTING_NAME.search(pair[0]) else 1, pair[1]))
        owners = sorted(groups, key=lambda ow: (len(groups[ow]), min(mb for _, mb in groups[ow]), ow))

        picked: list[tuple[str, float]] = []
        for ow in owners:
            for pair in groups[ow][:max_per_owner]:
                if len(picked) >= limit:
                    return picked
                picked.append(pair)
        return picked

    @staticmethod
    def _finding_score(finding: ToolFinding) -> int:
        if "score" in finding.metadata:
            try:
                return int(finding.metadata["score"])
            except (TypeError, ValueError):
                pass
        return {"critical": 10, "high": 8, "medium": 6, "low": 4, "info": 2}.get(
            finding.severity.lower(), 5
        )

    def sweep_local_repo(self, root: Path, *, repo: str) -> RepoSweepReport:
        root_path = Path(root)
        fixability = assess_repo_fixability(root_path)

        raw_findings: list[ToolFinding] = []
        ast_res = self.ast_grep.scan(root_path, use_fallback=True)
        if ast_res.ok:
            raw_findings.extend(ast_res.findings)

        if self.semgrep.is_available():
            sg_res = self.semgrep.scan(root_path)
            if sg_res.ok:
                raw_findings.extend(sg_res.findings)

        sec_res = self.secret_scan.scan(root_path, use_fallback=True)
        if sec_res.ok:
            raw_findings.extend(sec_res.findings)

        if "solidity" in fixability.get("languages", ()):
            sl_res = self.slither.analyze(root_path, enable_fallback=True)
            if sl_res.ok:
                raw_findings.extend(sl_res.findings)

        seen: set[tuple[str, str, int, str]] = set()
        promoted: list[PromotedHit] = []
        for f in raw_findings:
            if not f.file or NEGATIVE_PATH.search(f.file):
                continue
            score = self._finding_score(f)
            if score < self.score_floor:
                continue
            dedup_key = (repo, f.file, f.line, f.rule_id)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)
            promoted.append(
                PromotedHit(
                    repo=repo,
                    tool=f.tool,
                    rule_id=f.rule_id,
                    severity=f.severity,
                    score=score,
                    file=f.file,
                    line=f.line,
                    message=f.message,
                    snippet=f.snippet,
                    cwe=f.cwe,
                )
            )

        promoted.sort(key=lambda h: h.score, reverse=True)
        return RepoSweepReport(
            repo=repo,
            fixability=fixability,
            promoted_hits=tuple(promoted),
            raw_hit_count=len(raw_findings),
        )
