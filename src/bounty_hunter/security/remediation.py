"""Authorization-gated source remediation: clone, patch, test, commit, and PR.

This module turns a verified ``fix_guard`` packet into a reproducible source
change without ever mutating a live target. A remediation grant must explicitly
authorize the repository, pinned commit, allowed paths, exact test command,
branch, and expiry. Pushing and opening a pull request additionally require
explicit owner approval and per-run apply flags.

Safety model (fail closed):
- Only the finding's verified ``fix.patch`` and ``fix-test/`` files are applied.
- Every patched or added path must be inside the grant's ``allowed_paths`` and
  must not traverse symlinks.
- Tests run offline in the existing ``ExecutionSandbox`` with proxy disabled;
  the regression test must fail before the patch and pass after it.
- Git hooks and submodules are disabled; commit identity is fixed.
- Remote pushes refuse to overwrite an existing branch and never force-push.
- No live target is contacted, and no third-party system is modified.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from bounty_hunter.sandboxes.base import (
    ExecutionSandbox,
    PreflightResult,
    ResourceLimits,
    SandboxSpec,
)
from bounty_hunter.security import fix_guard
from bounty_hunter.tools.sdk.base import redact_secrets

MAX_GRANT_BYTES = 256 * 1024
MAX_TEST_OUTPUT_CHARS = 4000
MAX_PR_BODY_CHARS = 16000
MAX_PR_TITLE_CHARS = 200
MAX_TEST_COMMAND_CHARS = 2000
MAX_BRANCH_CHARS = 200
MAX_STAGE_TIMEOUT_SECONDS = 3600
MIN_STAGE_TIMEOUT_SECONDS = 5
MAX_PATCH_PATHS = 500
MAX_TEST_FILES = 500
MAX_TEST_FILE_BYTES = 2 * 1024 * 1024
MAX_TOTAL_TEST_BYTES = 10 * 1024 * 1024

_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_FINDING_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_PARAM_RE = re.compile(r"[\s~^:?*[\\]|]")
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_GH_PART_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_PATCH_UNSAFE_PREFIXES = (
    "Binary files ",
    "GIT binary patch",
    "rename from ",
    "rename to ",
    "copy from ",
    "copy to ",
    "old mode ",
    "new mode ",
    "new file mode ",
    "deleted file mode ",
    "similarity index ",
    "dissimilarity index ",
)

_SOURCE_PROFILES = frozenset(
    {
        "source_python",
        "source_go",
        "source_node",
        "source_ruby",
        "source_rust",
        "source_php",
        "web3_foundry",
    }
)
_GRANT_KEYS = frozenset(
    {
        "schema",
        "finding_id",
        "owner_approved",
        "repo_url",
        "pinned_commit",
        "base_branch",
        "head_branch",
        "allowed_paths",
        "allowed_test_commands",
        "test_target_dir",
        "sandbox_profile",
        "expires_at",
        "allow_push",
        "allow_open_pr",
        "pr_title",
        "pr_body",
        "timeout_seconds",
    }
)


class RemediationError(ValueError):
    """The remediation grant, patch, test, or delivery step is invalid."""

    def __init__(self, message: str, *, stage: str = "validate") -> None:
        super().__init__(message)
        self.stage = stage


@dataclass(frozen=True)
class RemediationGrant:
    """Explicit authorization envelope for one source-repository remediation."""

    finding_id: str
    repo_url: str
    pinned_commit: str
    base_branch: str
    head_branch: str
    allowed_paths: tuple[str, ...]
    allowed_test_commands: tuple[str, ...]
    expires_at: datetime
    owner_approved: bool = False
    test_target_dir: str = "fix-test"
    sandbox_profile: str = "source_python"
    allow_push: bool = False
    allow_open_pr: bool = False
    pr_title: str = ""
    pr_body: str = ""
    timeout_seconds: int = 120
    schema: int = 1

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        now: Optional[datetime] = None,
    ) -> "RemediationGrant":
        if not isinstance(raw, Mapping):
            raise RemediationError("grant must be a JSON object")
        unknown = set(raw) - _GRANT_KEYS
        if unknown:
            raise RemediationError(f"grant has unknown keys: {sorted(unknown)}")
        schema = raw.get("schema", 1)
        if type(schema) is not int or schema != 1:
            raise RemediationError("unsupported remediation grant schema")

        finding_id = _require_str(raw.get("finding_id"), "finding_id", 128)
        if not _FINDING_ID_RE.fullmatch(finding_id):
            raise RemediationError("finding_id contains unsafe characters")
        if raw.get("owner_approved") is not True:
            raise RemediationError("grant requires explicit owner_approved=true")
        repo_url = _validate_repo_url(_require_str(raw.get("repo_url"), "repo_url", 2048))
        pinned = _require_str(raw.get("pinned_commit"), "pinned_commit", 64).lower()
        if not _SHA_RE.fullmatch(pinned):
            raise RemediationError("pinned_commit must be a full 40-character Git SHA")
        base_branch = _validate_branch(_require_str(raw.get("base_branch"), "base_branch", MAX_BRANCH_CHARS))
        head_branch = _validate_branch(_require_str(raw.get("head_branch"), "head_branch", MAX_BRANCH_CHARS))
        if head_branch == base_branch:
            raise RemediationError("head_branch must differ from base_branch")
        if not head_branch.startswith("cybersnipe/"):
            raise RemediationError("head_branch must start with 'cybersnipe/'")
        allowed_paths = _validate_allowed_paths(raw.get("allowed_paths"))
        allowed_test_commands = _validate_test_commands(raw.get("allowed_test_commands"))
        test_target_dir = _validate_relative_path(
            raw.get("test_target_dir", "fix-test"), "test_target_dir"
        )
        if not _path_allowed(test_target_dir, allowed_paths):
            raise RemediationError("test_target_dir must be covered by allowed_paths")
        sandbox_profile = _require_str(
            raw.get("sandbox_profile", "source_python"), "sandbox_profile", 64
        )
        if sandbox_profile not in _SOURCE_PROFILES:
            raise RemediationError(f"unsupported sandbox_profile: {sandbox_profile!r}")
        expires_at = _parse_time(raw.get("expires_at"), "expires_at")
        current = now or datetime.now(timezone.utc)
        if expires_at <= current:
            raise RemediationError("remediation grant has expired")
        allow_push = _strict_bool(raw.get("allow_push", False), "allow_push")
        allow_open_pr = _strict_bool(raw.get("allow_open_pr", False), "allow_open_pr")
        if allow_open_pr and not allow_push:
            raise RemediationError("allow_open_pr requires allow_push")
        if allow_open_pr and not _is_github_url(repo_url):
            raise RemediationError("allow_open_pr requires a GitHub https repository URL")
        if allow_push and not allow_pr_actor(repo_url):
            raise RemediationError("allow_push requires https:// or file:// local repository URL")
        pr_title = _optional_text(raw.get("pr_title", ""), "pr_title", MAX_PR_TITLE_CHARS)
        if _CONTROL_RE.search(pr_title):
            raise RemediationError("pr_title must be a single line without control characters")
        pr_body = _optional_text(raw.get("pr_body", ""), "pr_body", MAX_PR_BODY_CHARS)
        if "\x00" in pr_body:
            raise RemediationError("pr_body must not contain NUL bytes")
        timeout_raw = raw.get("timeout_seconds", 120)
        if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, int):
            raise RemediationError("timeout_seconds must be an integer")
        if not (MIN_STAGE_TIMEOUT_SECONDS <= timeout_raw <= MAX_STAGE_TIMEOUT_SECONDS):
            raise RemediationError("timeout_seconds is outside the allowed range")

        return cls(
            finding_id=finding_id,
            repo_url=repo_url,
            pinned_commit=pinned,
            base_branch=base_branch,
            head_branch=head_branch,
            allowed_paths=allowed_paths,
            allowed_test_commands=allowed_test_commands,
            expires_at=expires_at,
            owner_approved=True,
            test_target_dir=test_target_dir,
            sandbox_profile=sandbox_profile,
            allow_push=allow_push,
            allow_open_pr=allow_open_pr,
            pr_title=pr_title,
            pr_body=pr_body,
            timeout_seconds=timeout_raw,
            schema=1,
        )

    def check_expiry(self, now: Optional[datetime] = None) -> None:
        if not isinstance(self.expires_at, datetime) or self.expires_at.tzinfo is None:
            raise RemediationError("expires_at must be a timezone-aware datetime")
        current = now or datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise RemediationError("current time must be timezone-aware")
        if current >= self.expires_at.astimezone(timezone.utc):
            raise RemediationError("remediation grant has expired")

    def validate(self, *, now: Optional[datetime] = None) -> "RemediationGrant":
        """Re-validate a directly constructed grant before any repository access."""
        if type(self.schema) is not int or self.schema != 1:
            raise RemediationError("unsupported remediation grant schema")
        if self.owner_approved is not True:
            raise RemediationError("grant requires explicit owner_approved=true")
        if not isinstance(self.finding_id, str) or not _FINDING_ID_RE.fullmatch(self.finding_id):
            raise RemediationError("finding_id contains unsafe characters")
        if not isinstance(self.repo_url, str):
            raise RemediationError("repo_url must be a string")
        if _validate_repo_url(self.repo_url) != self.repo_url:
            raise RemediationError("repo_url is not canonical")
        if not isinstance(self.pinned_commit, str) or not _SHA_RE.fullmatch(self.pinned_commit):
            raise RemediationError("pinned_commit must be a full 40-character Git SHA")
        if self.pinned_commit != self.pinned_commit.lower():
            raise RemediationError("pinned_commit must be lowercase")
        if not isinstance(self.base_branch, str) or not isinstance(self.head_branch, str):
            raise RemediationError("branch names must be strings")
        _validate_branch(self.base_branch)
        _validate_branch(self.head_branch)
        if self.head_branch == self.base_branch:
            raise RemediationError("head_branch must differ from base_branch")
        if not self.head_branch.startswith("cybersnipe/"):
            raise RemediationError("head_branch must start with 'cybersnipe/'")
        if not isinstance(self.allowed_paths, (tuple, list)):
            raise RemediationError("allowed_paths must be a non-empty list")
        if _validate_allowed_paths(list(self.allowed_paths)) != tuple(self.allowed_paths):
            raise RemediationError("allowed_paths must be a normalized non-empty list")
        if not isinstance(self.allowed_test_commands, (tuple, list)):
            raise RemediationError("allowed_test_commands must be a non-empty list")
        if _validate_test_commands(list(self.allowed_test_commands)) != tuple(
            self.allowed_test_commands
        ):
            raise RemediationError("allowed_test_commands must be a normalized non-empty list")
        test_target_dir = _validate_relative_path(self.test_target_dir, "test_target_dir")
        if test_target_dir != self.test_target_dir or not _path_allowed(
            test_target_dir, self.allowed_paths
        ):
            raise RemediationError("test_target_dir must be covered by allowed_paths")
        if self.sandbox_profile not in _SOURCE_PROFILES:
            raise RemediationError(f"unsupported sandbox_profile: {self.sandbox_profile!r}")
        if type(self.allow_push) is not bool or type(self.allow_open_pr) is not bool:
            raise RemediationError("allow_push and allow_open_pr must be booleans")
        if self.allow_open_pr and not self.allow_push:
            raise RemediationError("allow_open_pr requires allow_push")
        if self.allow_open_pr and not _is_github_url(self.repo_url):
            raise RemediationError("allow_open_pr requires a GitHub https repository URL")
        if not isinstance(self.pr_title, str) or _CONTROL_RE.search(self.pr_title):
            raise RemediationError("pr_title must be a single line without control characters")
        if len(self.pr_title) > MAX_PR_TITLE_CHARS:
            raise RemediationError("pr_title is too long")
        if not isinstance(self.pr_body, str) or "\x00" in self.pr_body:
            raise RemediationError("pr_body must be a string without NUL bytes")
        if len(self.pr_body) > MAX_PR_BODY_CHARS:
            raise RemediationError("pr_body is too long")
        if type(self.timeout_seconds) is not int or not (
            MIN_STAGE_TIMEOUT_SECONDS <= self.timeout_seconds <= MAX_STAGE_TIMEOUT_SECONDS
        ):
            raise RemediationError("timeout_seconds is outside the allowed range")
        if now is not None:
            self.check_expiry(now)
        return self


@dataclass
class RemediationOutcome:
    """Structured result of one successful remediation run."""

    finding_id: str
    repo_url: str
    pinned_commit: str
    base_branch: str
    head_branch: str
    patch_paths: list[str]
    test_paths: list[str]
    before_exit_code: int
    after_exit_code: int
    commit_sha: str
    pushed: bool = False
    pr_url: str = ""
    pr_ready: bool = False
    applied: bool = False
    dry_run: bool = True
    report: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload.pop("report", None)
        return payload


@dataclass(frozen=True)
class _Command:
    argv: tuple[str, ...]
    cwd: Optional[Path] = None
    timeout: int = 120


def _strict_bool(value: Any, name: str) -> bool:
    if type(value) is not bool:
        raise RemediationError(f"{name} must be a boolean")
    return value


def _require_str(value: Any, name: str, max_len: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RemediationError(f"{name} must be a non-empty string")
    if len(value) > max_len:
        raise RemediationError(f"{name} is too long")
    if _CONTROL_RE.search(value):
        raise RemediationError(f"{name} must not contain control characters")
    return value.strip()


def _optional_text(value: Any, name: str, max_len: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise RemediationError(f"{name} must be a string")
    if len(value) > max_len:
        raise RemediationError(f"{name} is too long")
    return value


def _parse_time(value: Any, name: str) -> datetime:
    raw = _require_str(value, name, 128)
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise RemediationError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise RemediationError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _validate_repo_url(url: str) -> str:
    if any(ch.isspace() for ch in url) or "\\" in url:
        raise RemediationError("repo_url contains unsafe whitespace or backslashes")
    parsed = urlsplit(url)
    if not parsed.scheme or not url:
        raise RemediationError("repo_url must be an absolute URL")
    if parsed.username is not None or parsed.password is not None:
        raise RemediationError("repo_url must not contain credentials")
    if parsed.query or parsed.fragment:
        raise RemediationError("repo_url must not contain a query or fragment")
    if parsed.port is not None:
        raise RemediationError("repo_url must not specify an explicit port")
    if parsed.scheme not in ("https", "file"):
        raise RemediationError("repo_url must use https:// or file://")
    if any(seg in (".", "..") for seg in parsed.path.split("/")):
        raise RemediationError("repo_url must not contain dot path segments")
    if parsed.scheme == "https":
        if not parsed.hostname or not parsed.path or parsed.path == "/":
            raise RemediationError("repo_url must include a host and repository path")
        return url
    if (parsed.hostname or "").lower() not in ("", "localhost"):
        raise RemediationError("file:// repository URLs must be local")
    if not parsed.path or not parsed.path.startswith("/"):
        raise RemediationError("file:// repository URL must use an absolute path")
    return url


def _github_parts(url: str) -> tuple[str, str]:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "github.com":
        raise RemediationError("opening a PR requires a GitHub https repository URL")
    if parsed.port is not None:
        raise RemediationError("invalid GitHub repository URL")
    parts = parsed.path.split("/")
    if len(parts) != 3 or parts[0] != "" or not parts[1] or not parts[2]:
        raise RemediationError("invalid GitHub repository URL")
    owner, repo = parts[1], parts[2]
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not _GH_PART_RE.fullmatch(owner) or not _GH_PART_RE.fullmatch(repo):
        raise RemediationError("invalid GitHub repository URL")
    return owner, repo


def _is_github_url(url: str) -> bool:
    try:
        _github_parts(url)
    except RemediationError:
        return False
    return True


def _github_repo_slug(url: str) -> str:
    owner, repo = _github_parts(url)
    return f"{owner}/{repo}"


def allow_pr_actor(url: str) -> bool:
    return urlsplit(url).scheme in ("https", "file")


def _validate_branch(value: str) -> str:
    if _CONTROL_RE.search(value) or _PARAM_RE.search(value) or ".." in value:
        raise RemediationError(f"unsafe branch name: {value!r}")
    if value.startswith(("-", "/", ".")) or value.endswith(("/", ".")) or "//" in value:
        raise RemediationError(f"unsafe branch name: {value!r}")
    if value.endswith(".lock") or value == "@" or "@{" in value:
        raise RemediationError(f"unsafe branch name: {value!r}")
    if not _BRANCH_RE.fullmatch(value):
        raise RemediationError(f"unsafe branch name: {value!r}")
    for part in value.split("/"):
        if part.startswith(".") or part.endswith((".lock", ".")):
            raise RemediationError(f"unsafe branch name: {value!r}")
    return value


def _validate_relative_path(value: Any, name: str) -> str:
    raw = _require_str(value, name, 4096)
    if raw.startswith("/") or raw.endswith("/") or "\\" in raw or "\x00" in raw:
        raise RemediationError(f"{name} must be a relative POSIX path")
    parts = raw.split("/")
    if not raw or any(part in ("", ".", "..") for part in parts):
        raise RemediationError(f"{name} contains an unsafe path component")
    if any(part == ".git" for part in parts):
        raise RemediationError(f"{name} must not target .git")
    return raw


def _validate_allowed_paths(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise RemediationError("allowed_paths must be a non-empty list")
    if len(value) > 100:
        raise RemediationError("allowed_paths has too many entries")
    normalized: list[str] = []
    for item in value:
        path = _validate_relative_path(item, "allowed_paths entry")
        if path not in normalized:
            normalized.append(path)
    return tuple(normalized)


def _validate_test_commands(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise RemediationError("allowed_test_commands must be a non-empty list")
    if len(value) > 20:
        raise RemediationError("allowed_test_commands has too many entries")
    commands: list[str] = []
    for item in value:
        command = _require_str(item, "allowed_test_commands entry", MAX_TEST_COMMAND_CHARS)
        if command not in commands:
            commands.append(command)
    return tuple(commands)


def _path_allowed(path: str, allowed_paths: Sequence[str]) -> bool:
    return any(path == prefix or path.startswith(prefix + "/") for prefix in allowed_paths)


def _safe_repo_target(repo: Path, rel: str) -> Path:
    current = repo
    parts = rel.split("/")
    for index, part in enumerate(parts):
        candidate = current / part
        if candidate.is_symlink():
            raise RemediationError(f"refusing symlink in repository path: {rel}")
        if index < len(parts) - 1 and candidate.exists() and not candidate.is_dir():
            raise RemediationError(f"path component is not a directory: {rel}")
        current = candidate
    try:
        current.relative_to(repo)
    except ValueError as exc:
        raise RemediationError(f"path escapes repository: {rel}") from exc
    return current


def _parse_patch_header(line: str, prefix: str) -> Optional[str]:
    raw_target = line[4:].split("\t", 1)[0].strip()
    if raw_target == "/dev/null":
        return None
    if raw_target.startswith('"'):
        raise RemediationError("quoted paths in fix.patch are not supported")
    if not raw_target.startswith(prefix):
        raise RemediationError(f"patch path must be repository-relative with {prefix} prefix")
    rel = raw_target[len(prefix):]
    return _validate_relative_path(rel, "patch path")


def _patch_paths(patch_text: str) -> list[str]:
    lines = patch_text.splitlines()
    if not lines or not patch_text.strip():
        raise RemediationError("fix.patch is empty")
    paths: list[str] = []
    pending_header = False
    old_path: Optional[str] = None
    hunk_old = 0
    hunk_new = 0
    in_hunk = False
    saw_header = False

    for line in lines:
        if in_hunk:
            if line.startswith("\\"):
                continue
            if line == "":
                if hunk_old > 0 and hunk_new > 0:
                    hunk_old -= 1
                    hunk_new -= 1
                else:
                    raise RemediationError("malformed hunk in fix.patch")
            elif line.startswith(" "):
                if hunk_old <= 0 or hunk_new <= 0:
                    raise RemediationError("malformed hunk in fix.patch")
                hunk_old -= 1
                hunk_new -= 1
            elif line.startswith("-"):
                if hunk_old <= 0:
                    raise RemediationError("malformed hunk in fix.patch")
                hunk_old -= 1
            elif line.startswith("+"):
                if hunk_new <= 0:
                    raise RemediationError("malformed hunk in fix.patch")
                hunk_new -= 1
            else:
                raise RemediationError("malformed hunk in fix.patch")
            if hunk_old == 0 and hunk_new == 0:
                in_hunk = False
            continue

        if line.startswith(_PATCH_UNSAFE_PREFIXES):
            raise RemediationError("binary, rename/copy, or file mode changes are not supported")
        if line.startswith("--- "):
            if pending_header:
                raise RemediationError("malformed patch: missing +++ header")
            old_path = _parse_patch_header(line, "a/")
            pending_header = True
        elif line.startswith("+++ "):
            if not pending_header:
                raise RemediationError("malformed patch: +++ without --- header")
            new_path = _parse_patch_header(line, "b/")
            if old_path is not None and new_path is not None and old_path != new_path:
                raise RemediationError("rename patches are not supported")
            rel = new_path if new_path is not None else old_path
            if rel is None:
                raise RemediationError("fix.patch header does not name a file")
            if rel not in paths:
                paths.append(rel)
                if len(paths) > MAX_PATCH_PATHS:
                    raise RemediationError("fix.patch touches too many files")
            pending_header = False
            old_path = None
            saw_header = True
        elif line.startswith("@@"):
            if pending_header or not saw_header:
                raise RemediationError("malformed patch: hunk before +++ header")
            match = _HUNK_RE.match(line)
            if not match:
                raise RemediationError("malformed hunk header in fix.patch")
            hunk_old = int(match.group(2)) if match.group(2) is not None else 1
            hunk_new = int(match.group(4)) if match.group(4) is not None else 1
            if hunk_old == 0 and hunk_new == 0:
                raise RemediationError("malformed empty hunk in fix.patch")
            in_hunk = True
        elif line.startswith("diff --git "):
            if pending_header or in_hunk:
                raise RemediationError("malformed patch file boundary")
        elif line.startswith("index "):
            parts = line.split()
            if len(parts) >= 3 and parts[2] not in ("100644", "100755"):
                raise RemediationError("unsupported file mode in fix.patch")
        elif line == "":
            continue
        else:
            raise RemediationError("unsupported content in fix.patch")
    if pending_header:
        raise RemediationError("malformed patch: missing +++ header")
    if in_hunk and (hunk_old != 0 or hunk_new != 0):
        raise RemediationError("unterminated hunk in fix.patch")
    if not paths or not saw_header:
        raise RemediationError("fix.patch has no repository paths")
    return paths


def _test_files(finding_dir: Path) -> dict[str, bytes]:
    test_dir = finding_dir / fix_guard.TEST_DIR
    if test_dir.is_symlink() or not test_dir.is_dir():
        raise RemediationError("missing regular fix-test/ directory")
    files: dict[str, bytes] = {}
    total = 0
    for path in sorted(test_dir.rglob("*")):
        if path.is_symlink():
            raise RemediationError("fix-test/ must not contain symlinks")
        try:
            info = path.lstat()
        except OSError as exc:
            raise RemediationError("cannot inspect fix-test/ file") from exc
        if stat.S_ISDIR(info.st_mode):
            continue
        if not stat.S_ISREG(info.st_mode):
            raise RemediationError("fix-test/ must contain only regular files")
        if info.st_size > MAX_TEST_FILE_BYTES:
            raise RemediationError("fix-test/ contains a file that is too large")
        total += info.st_size
        if total > MAX_TOTAL_TEST_BYTES:
            raise RemediationError("fix-test/ is too large")
        rel = path.relative_to(test_dir).as_posix()
        rel = _validate_relative_path(rel, "fix-test path")
        try:
            files[rel] = path.read_bytes()
        except OSError as exc:
            raise RemediationError("cannot read fix-test/ file") from exc
        if len(files) > MAX_TEST_FILES:
            raise RemediationError("fix-test/ contains too many files")
    if not files:
        raise RemediationError("fix-test/ contains no files")
    return files


def _copy_test_files(repo: Path, target_dir: str, files: Mapping[str, bytes]) -> list[str]:
    written: list[str] = []
    for rel, data in files.items():
        destination_rel = f"{target_dir}/{rel}"
        destination = _safe_repo_target(repo, destination_rel)
        if destination.exists() or destination.is_symlink():
            raise RemediationError(f"refusing to overwrite existing file: {destination_rel}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        _safe_repo_target(repo, destination_rel)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(destination, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
        except Exception:
            try:
                destination.unlink()
            except OSError:
                pass
            raise
        written.append(destination_rel)
    return written


def _default_sandbox_factory(spec: SandboxSpec) -> ExecutionSandbox:
    from bounty_hunter.sandboxes import create_sandbox

    return create_sandbox(spec, backend="bwrap")


class RemediationWorkflow:
    """Authorized clone -> patch -> offline test -> commit -> optional PR."""

    def __init__(
        self,
        *,
        runner: Callable[..., Any] = subprocess.run,
        sandbox_factory: Optional[Callable[[SandboxSpec], ExecutionSandbox]] = None,
        now: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self._runner = runner
        self._sandbox_factory = sandbox_factory or _default_sandbox_factory
        self._now = now or (lambda: datetime.now(timezone.utc))

    def _run(self, command: _Command, *, env: Optional[Mapping[str, str]] = None) -> subprocess.CompletedProcess:
        run_env = os.environ.copy()
        run_env.update(
            {
                "GIT_TERMINAL_PROMPT": "0",
                "GIT_ASKPASS": "/bin/false",
                "SSH_ASKPASS": "/bin/false",
                "GIT_SSH_COMMAND": "/bin/false",
                "GIT_LFS_SKIP_SMUDGE": "1",
                "GH_PROMPT_DISABLED": "1",
                "GH_NO_UPDATE_NOTIFIER": "1",
            }
        )
        if env:
            run_env.update({str(k): str(v) for k, v in env.items()})
        try:
            result = self._runner(
                list(command.argv),
                cwd=str(command.cwd) if command.cwd is not None else None,
                capture_output=True,
                text=True,
                timeout=command.timeout,
                env=run_env,
            )
        except subprocess.TimeoutExpired as exc:
            raise RemediationError(f"command timed out: {command.argv[0]}", stage="command") from exc
        except OSError as exc:
            raise RemediationError(f"cannot run {command.argv[0]}: {exc}", stage="command") from exc
        return result

    @staticmethod
    def _output(result: Any) -> str:
        return redact_secrets(
            ((getattr(result, "stdout", "") or "") + (getattr(result, "stderr", "") or "")).strip()
        )[:2000]

    def _git(
        self,
        repo: Path,
        args: Sequence[str],
        *,
        check: bool = True,
        env: Optional[Mapping[str, str]] = None,
    ) -> subprocess.CompletedProcess:
        argv = (
            "git",
            "-C",
            str(repo),
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "submodule.recurse=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.file.allow=always",
            *args,
        )
        result = self._run(_Command(tuple(argv), timeout=120), env=env)
        if check and getattr(result, "returncode", 1) != 0:
            raise RemediationError(
                f"git {' '.join(args[:2])} failed: {self._output(result)}", stage="git"
            )
        return result

    def _tracked_changes(self, repo: Path) -> set[str]:
        output = self._git(repo, ["diff", "--name-only", "HEAD", "--"]).stdout
        return {line.strip() for line in output.splitlines() if line.strip()}

    def _staged_changes(self, repo: Path) -> set[str]:
        output = self._git(repo, ["diff", "--cached", "--name-only", "HEAD", "--"]).stdout
        return {line.strip() for line in output.splitlines() if line.strip()}

    def _assert_head_pinned(self, grant: RemediationGrant, repo: Path) -> None:
        head = self._git(repo, ["rev-parse", "HEAD"]).stdout.strip()
        if head != grant.pinned_commit:
            raise RemediationError(
                "regression test changed repository HEAD away from pinned_commit",
                stage="test",
            )
        branch = self._git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"], check=False)
        if (
            getattr(branch, "returncode", 1) != 0
            or branch.stdout.strip() != grant.head_branch
        ):
            raise RemediationError(
                "regression test changed the checked-out remediation branch",
                stage="test",
            )

    @staticmethod
    def _config_bytes(repo: Path) -> bytes:
        try:
            return (repo / ".git" / "config").read_bytes()
        except OSError as exc:
            raise RemediationError("repository config is unreadable after test", stage="test") from exc

    def _assert_config_unchanged(self, repo: Path, baseline: bytes) -> None:
        if self._config_bytes(repo) != baseline:
            raise RemediationError("regression test modified git repository config", stage="test")

    def _verify_test_files(
        self,
        repo: Path,
        target_dir: str,
        written_tests: Sequence[str],
        test_files: Mapping[str, bytes],
    ) -> None:
        prefix = target_dir + "/"
        for destination_rel in written_tests:
            target = _safe_repo_target(repo, destination_rel)
            if not target.is_file():
                raise RemediationError(
                    f"regression test removed expected test file: {destination_rel}",
                    stage="test",
                )
            if not destination_rel.startswith(prefix):
                raise RemediationError(f"unexpected test file path: {destination_rel}", stage="test")
            rel_in_tests = destination_rel[len(prefix):]
            expected = test_files.get(rel_in_tests)
            if expected is None:
                raise RemediationError(f"unexpected test file path: {destination_rel}", stage="test")
            try:
                actual = target.read_bytes()
            except OSError as exc:
                raise RemediationError(
                    f"cannot read test file after execution: {destination_rel}", stage="test"
                ) from exc
            if actual != expected:
                raise RemediationError(
                    f"regression test modified fix-test file: {destination_rel}",
                    stage="test",
                )

    def _tree_for_paths(
        self,
        repo: Path,
        paths: Sequence[str],
        *,
        base_ref: str,
        index_path: Path,
    ) -> str:
        if index_path.exists() or index_path.is_symlink():
            index_path.unlink()
        env = {"GIT_INDEX_FILE": str(index_path)}
        self._git(repo, ["read-tree", base_ref], env=env)
        self._git(repo, ["--literal-pathspecs", "add", "--", *paths], env=env)
        tree = self._git(repo, ["write-tree"], env=env).stdout.strip()
        if not _SHA_RE.fullmatch(tree):
            raise RemediationError("could not compute expected git tree", stage="commit")
        return tree

    def _tree_diff_paths(self, repo: Path, base_ref: str, tree: str) -> set[str]:
        output = self._git(
            repo, ["diff-tree", "--no-commit-id", "--name-only", "-r", base_ref, tree]
        ).stdout
        return {line.strip() for line in output.splitlines() if line.strip()}

    def run(
        self,
        finding_dir: Path | str,
        grant: RemediationGrant | Mapping[str, Any],
        *,
        apply: bool = False,
        output_dir: Optional[Path | str] = None,
    ) -> RemediationOutcome:
        if not isinstance(grant, RemediationGrant):
            grant = RemediationGrant.from_mapping(grant, now=self._now())
        else:
            grant.validate(now=self._now())
        grant.check_expiry(self._now())

        fdir = Path(finding_dir)
        try:
            fix = fix_guard.verify_fix(fdir)
        except fix_guard.FixError as exc:
            raise RemediationError(f"fix packet invalid: {exc}", stage="fix") from exc
        if fix["finding_id"] != grant.finding_id:
            raise RemediationError("grant finding_id does not match fix.json")
        patch_text = (fdir / fix_guard.PATCH_NAME).read_text(encoding="utf-8", errors="replace")
        patch_paths = _patch_paths(patch_text)
        declared = {str(name) for name in fix["files_changed"]}
        if set(patch_paths) != declared:
            raise RemediationError(
                "fix.json files_changed must exactly match the paths in fix.patch"
            )
        for rel in patch_paths:
            if not _path_allowed(rel, grant.allowed_paths):
                raise RemediationError(f"patch path is outside allowed_paths: {rel}")
        test_command = str(fix["test_command"]).strip()
        if test_command not in grant.allowed_test_commands:
            raise RemediationError("fix.json test_command is not in grant allowed_test_commands")
        test_files = _test_files(fdir)

        with tempfile.TemporaryDirectory(prefix="bh-remediate-") as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            self._clone(grant, repo, tmp_path)
            config_baseline = self._config_bytes(repo)
            self._verify_pinned_ref(grant, repo, str(fix["pinned_ref"]))
            for rel in patch_paths:
                _safe_repo_target(repo, rel)

            test_targets = {
                f"{grant.test_target_dir}/{rel}": data for rel, data in test_files.items()
            }
            collision = set(test_targets) & set(patch_paths)
            if collision:
                raise RemediationError(
                    f"fix-test/ files overlap patched paths: {sorted(collision)}"
                )
            written_tests = _copy_test_files(repo, grant.test_target_dir, test_files)
            self._assert_config_unchanged(repo, config_baseline)
            before_rc, before_out = self._run_test(
                repo, test_command, grant, tmp_path, label="before"
            )
            self._assert_config_unchanged(repo, config_baseline)
            self._assert_head_pinned(grant, repo)
            before_changes = self._tracked_changes(repo)
            if before_changes:
                raise RemediationError(
                    f"regression test modified unexpected files before patch: {sorted(before_changes)}",
                    stage="test",
                )
            before_staged = self._staged_changes(repo)
            if before_staged:
                raise RemediationError(
                    f"regression test staged unexpected changes: {sorted(before_staged)}",
                    stage="test",
                )
            self._verify_test_files(
                repo, grant.test_target_dir, written_tests, test_files
            )
            if before_rc == 0:
                raise RemediationError(
                    "regression test unexpectedly passed before the patch",
                    stage="test",
                )

            self._git(repo, ["apply", "--check", str(fdir / fix_guard.PATCH_NAME)])
            self._git(repo, ["apply", str(fdir / fix_guard.PATCH_NAME)])
            after_apply_changes = self._tracked_changes(repo)
            extra_after_apply = after_apply_changes - set(patch_paths)
            if extra_after_apply:
                raise RemediationError(
                    f"patch modified unexpected files: {sorted(extra_after_apply)}"
                )
            for rel in patch_paths:
                _safe_repo_target(repo, rel)

            all_paths = patch_paths + written_tests
            expected_tree = self._tree_for_paths(
                repo,
                all_paths,
                base_ref=grant.pinned_commit,
                index_path=tmp_path / "expected.index",
            )
            if self._tree_diff_paths(repo, grant.pinned_commit, expected_tree) != set(all_paths):
                raise RemediationError("expected commit tree does not match verified patch/tests")

            after_rc, after_out = self._run_test(
                repo, test_command, grant, tmp_path, label="after"
            )
            self._assert_config_unchanged(repo, config_baseline)
            self._assert_head_pinned(grant, repo)
            after_changes = self._tracked_changes(repo)
            extra_after_test = after_changes - set(patch_paths)
            if extra_after_test:
                raise RemediationError(
                    f"regression test modified unexpected files: {sorted(extra_after_test)}",
                    stage="test",
                )
            after_staged = self._staged_changes(repo)
            if after_staged:
                raise RemediationError(
                    f"regression test staged unexpected changes: {sorted(after_staged)}",
                    stage="test",
                )
            self._verify_test_files(
                repo, grant.test_target_dir, written_tests, test_files
            )
            if after_rc != 0:
                raise RemediationError(
                    f"regression test failed after the patch (exit {after_rc})",
                    stage="test",
                )

            for rel in all_paths:
                _safe_repo_target(repo, rel)
            actual_tree = self._tree_for_paths(
                repo,
                all_paths,
                base_ref=grant.pinned_commit,
                index_path=tmp_path / "actual.index",
            )
            if actual_tree != expected_tree:
                raise RemediationError(
                    "regression test modified the tested files", stage="test"
                )

            self._git(repo, ["read-tree", expected_tree])
            message = grant.pr_title.strip() or f"Fix {grant.finding_id}"
            if len(message) > MAX_PR_TITLE_CHARS:
                message = message[:MAX_PR_TITLE_CHARS]
            message = redact_secrets(message)
            self._git(
                repo,
                [
                    "-c",
                    "user.name=CyberSnipe Remediation",
                    "-c",
                    "user.email=remediation@cybersnipe.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "--no-verify",
                    "-m",
                    message,
                ],
            )
            commit_sha = self._git(repo, ["rev-parse", "HEAD"]).stdout.strip()
            if not _SHA_RE.fullmatch(commit_sha):
                raise RemediationError("could not resolve remediation commit", stage="commit")
            parent = self._git(repo, ["rev-parse", "HEAD^"]).stdout.strip()
            if parent != grant.pinned_commit:
                raise RemediationError("remediation commit parent is not the pinned commit", stage="commit")
            commit_tree = self._git(repo, ["rev-parse", "HEAD^{tree}"]).stdout.strip()
            if commit_tree != expected_tree:
                raise RemediationError("remediation commit tree does not match verified files", stage="commit")
            committed = {
                line.strip()
                for line in self._git(
                    repo, ["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"]
                ).stdout.splitlines()
                if line.strip()
            }
            if committed != set(all_paths):
                raise RemediationError("committed file set does not match the verified patch/tests")
            if self._git(repo, ["status", "--porcelain", "--untracked-files=no"]).stdout.strip():
                raise RemediationError("repository has unexpected tracked changes after commit")
            full_diff = self._git(repo, ["show", "--no-ext-diff", "--format=", "--binary", "HEAD"]).stdout

            grant.check_expiry(self._now())
            pushed = False
            pr_url = ""
            delivered = False
            if apply and grant.allow_push:
                pushed = self._push(grant, repo)
                delivered = True
            if apply and grant.allow_open_pr:
                if not pushed:
                    raise RemediationError("allow_open_pr requires a successful push", stage="pr")
                pr_url = self._open_pr(grant, repo, tmp_path, fix, commit_sha)
                delivered = True

            outcome = RemediationOutcome(
                finding_id=grant.finding_id,
                repo_url=grant.repo_url,
                pinned_commit=grant.pinned_commit,
                base_branch=grant.base_branch,
                head_branch=grant.head_branch,
                patch_paths=patch_paths,
                test_paths=written_tests,
                before_exit_code=int(before_rc),
                after_exit_code=int(after_rc),
                commit_sha=commit_sha,
                pushed=pushed,
                pr_url=pr_url,
                pr_ready=bool(grant.allow_push or grant.allow_open_pr),
                applied=bool(apply),
                dry_run=not bool(apply),
                report={
                    "schema": 1,
                    "finding_id": grant.finding_id,
                    "repo_url": grant.repo_url,
                    "pinned_commit": grant.pinned_commit,
                    "base_branch": grant.base_branch,
                    "head_branch": grant.head_branch,
                    "patch_paths": patch_paths,
                    "test_paths": written_tests,
                    "before": {"exit_code": int(before_rc), "output": before_out},
                    "after": {"exit_code": int(after_rc), "output": after_out},
                    "commit_sha": commit_sha,
                    "pushed": pushed,
                    "pr_url": pr_url,
                    "delivered": delivered,
                    "diff": redact_secrets(full_diff)[:MAX_PR_BODY_CHARS],
                },
            )
            if output_dir is not None:
                self._write_report(Path(output_dir), outcome.report)
            return outcome

    def _clone(self, grant: RemediationGrant, repo: Path, tmp: Path) -> None:
        argv = (
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "submodule.recurse=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "protocol.file.allow=always",
            "clone",
            "--quiet",
            "--no-checkout",
            grant.repo_url,
            str(repo),
        )
        result = self._run(_Command(argv, timeout=180))
        if getattr(result, "returncode", 1) != 0:
            raise RemediationError(
                f"git clone failed: {self._output(result)}", stage="clone"
            )
        self._git(repo, ["config", "core.hooksPath", "/dev/null"])
        self._git(repo, ["config", "submodule.recurse", "false"])
        self._git(repo, ["config", "core.fsmonitor", "false"])
        fetch = self._git(repo, ["fetch", "--quiet", "origin", grant.pinned_commit], check=False)
        if getattr(fetch, "returncode", 1) != 0:
            # The initial clone may already have the commit; checkout below is the authority.
            pass
        self._git(repo, ["checkout", "--quiet", "--detach", grant.pinned_commit])
        head = self._git(repo, ["rev-parse", "HEAD"]).stdout.strip()
        if head != grant.pinned_commit:
            raise RemediationError("cloned HEAD does not match grant pinned_commit", stage="clone")
        self._git(repo, ["checkout", "--quiet", "-b", grant.head_branch])
        branch = self._git(repo, ["symbolic-ref", "--quiet", "--short", "HEAD"]).stdout.strip()
        if branch != grant.head_branch:
            raise RemediationError("cloned repository is not on the granted branch", stage="clone")

    def _verify_pinned_ref(self, grant: RemediationGrant, repo: Path, pinned_ref: str) -> None:
        if not pinned_ref or len(pinned_ref) > 256 or pinned_ref.startswith("-") or _CONTROL_RE.search(pinned_ref):
            raise RemediationError("fix.json pinned_ref is not a safe Git ref", stage="clone")
        result = self._git(repo, ["rev-parse", "--verify", f"{pinned_ref}^{{commit}}"], check=False)
        if getattr(result, "returncode", 1) != 0:
            raise RemediationError("fix.json pinned_ref does not resolve in repository", stage="clone")
        resolved = result.stdout.strip()
        if resolved != grant.pinned_commit:
            raise RemediationError(
                "fix.json pinned_ref resolves to a different commit than grant pinned_commit",
                stage="clone",
            )

    def _run_test(
        self,
        repo: Path,
        command: str,
        grant: RemediationGrant,
        tmp: Path,
        *,
        label: str,
    ) -> tuple[int, str]:
        spec = SandboxSpec(
            task_id=f"remediate-{grant.finding_id}-{label}",
            profile_name=grant.sandbox_profile,
            workspace=repo,
            workspace_mode="rw",
            allow_proxy=False,
            resource_limits=ResourceLimits(timeout_seconds=grant.timeout_seconds),
        )
        sandbox = self._sandbox_factory(spec)
        try:
            if not getattr(sandbox, "is_isolated", False):
                raise RemediationError("sandbox does not attest isolation", stage="test")
            preflight: PreflightResult = sandbox.preflight()
            if not getattr(preflight, "ok", False):
                raise RemediationError(
                    f"offline sandbox preflight failed: {getattr(preflight, 'details', '')}",
                    stage="test",
                )
            result = sandbox.execute(command, timeout=grant.timeout_seconds)
            if getattr(result, "timed_out", False):
                raise RemediationError(
                    f"regression test timed out during {label} run", stage="test"
                )
            output = redact_secrets(str(getattr(result, "output", "") or ""))[:MAX_TEST_OUTPUT_CHARS]
            return int(getattr(result, "returncode", 1)), output
        finally:
            try:
                sandbox.cleanup()
            except Exception:
                pass

    def _push(self, grant: RemediationGrant, repo: Path) -> bool:
        grant.check_expiry(self._now())
        urls = self._git(repo, ["config", "--get-all", "remote.origin.url"], check=False)
        if getattr(urls, "returncode", 1) != 0 or urls.stdout.strip().splitlines() != [grant.repo_url]:
            raise RemediationError("local git remote URL no longer matches grant", stage="push")
        pushurls = self._git(repo, ["config", "--get-all", "remote.origin.pushurl"], check=False)
        if getattr(pushurls, "returncode", 1) == 0 and pushurls.stdout.strip():
            raise RemediationError("local git remote has an unexpected pushurl", stage="push")
        rewrite = self._git(
            repo, ["config", "--local", "--get-regexp", r"^url\..*\.insteadof$"], check=False
        )
        if getattr(rewrite, "returncode", 1) == 0 and rewrite.stdout.strip():
            raise RemediationError("local git config contains URL rewrites", stage="push")
        remote_ref = f"refs/heads/{grant.head_branch}"
        exists = self._git(
            repo,
            ["ls-remote", "--exit-code", "--heads", "origin", remote_ref],
            check=False,
        )
        if getattr(exists, "returncode", 1) == 0:
            raise RemediationError(
                f"remote branch already exists: {grant.head_branch}", stage="push"
            )
        if getattr(exists, "returncode", 1) != 2:
            raise RemediationError(
                f"could not verify remote branch absence: {self._output(exists)}", stage="push"
            )
        result = self._git(
            repo,
            ["push", "--porcelain", "origin", f"HEAD:{remote_ref}"],
            check=False,
        )
        if getattr(result, "returncode", 1) != 0:
            raise RemediationError(f"git push failed: {self._output(result)}", stage="push")
        return True

    def _open_pr(
        self,
        grant: RemediationGrant,
        repo: Path,
        tmp: Path,
        fix: Mapping[str, Any],
        commit_sha: str,
    ) -> str:
        grant.check_expiry(self._now())
        slug = _github_repo_slug(grant.repo_url)
        title = redact_secrets(grant.pr_title.strip() or f"Fix {grant.finding_id}")[:MAX_PR_TITLE_CHARS]
        if not title:
            title = f"Fix {grant.finding_id}"
        body = grant.pr_body.strip()
        if not body:
            rationale = redact_secrets(str(fix.get("rationale") or "")).strip()
            files = ", ".join(str(item) for item in fix.get("files_changed") or [])
            body = (
                f"## Summary\n\n{rationale}\n\n"
                f"## Verification\n\n"
                f"- Finding: `{grant.finding_id}`\n"
                f"- Pinned commit: `{grant.pinned_commit}`\n"
                f"- Files: {files}\n"
                f"- Regression test command: `{redact_secrets(str(fix.get('test_command') or ''))}`\n"
            )
        body = redact_secrets(body)[:MAX_PR_BODY_CHARS]
        body_path = tmp / "pr-body.md"
        body_path.write_text(body, encoding="utf-8")
        result = self._run(
            _Command(
                (
                    "gh",
                    "pr",
                    "create",
                    "--repo",
                    slug,
                    "--base",
                    grant.base_branch,
                    "--head",
                    grant.head_branch,
                    "--title",
                    title,
                    "--body-file",
                    str(body_path),
                ),
                cwd=repo,
                timeout=120,
            )
        )
        if getattr(result, "returncode", 1) != 0:
            raise RemediationError(
                f"gh pr create failed: {self._output(result)}", stage="pr"
            )
        url = (getattr(result, "stdout", "") or "").strip().splitlines()
        pr_url = url[-1].strip() if url else ""
        expected_re = rf"https://github\.com/{re.escape(slug)}/pull/[0-9]+"
        if not re.fullmatch(expected_re, pr_url):
            raise RemediationError(
                "gh did not return a valid pull request URL for the granted repository",
                stage="pr",
            )
        return pr_url

    @staticmethod
    def _write_report(output_dir: Path, report: Mapping[str, Any]) -> None:
        if output_dir.is_symlink():
            raise RemediationError("refusing symlink remediation report directory", stage="report")
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise RemediationError("cannot create remediation report directory", stage="report") from exc
        target = output_dir / "remediation-report.json"
        if target.is_symlink():
            raise RemediationError("refusing symlink remediation report path", stage="report")
        data = json.dumps(report, indent=2, sort_keys=True) + "\n"
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags, 0o600)
        except OSError as exc:
            raise RemediationError("cannot write remediation report", stage="report") from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(data)
        except OSError as exc:
            raise RemediationError("cannot write remediation report", stage="report") from exc


def load_grant_file(
    path: Path | str,
    *,
    now: Optional[datetime] = None,
) -> RemediationGrant:
    """Read a bounded regular grant JSON file (no symlinks) and validate it."""
    raw_path = Path(path)
    try:
        link_info = raw_path.lstat()
    except OSError as exc:
        raise RemediationError("cannot read remediation grant file") from exc
    if stat.S_ISLNK(link_info.st_mode):
        raise RemediationError("remediation grant must not be a symlink")
    if not stat.S_ISREG(link_info.st_mode):
        raise RemediationError("remediation grant must be a regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(raw_path, flags)
    except OSError as exc:
        raise RemediationError("cannot read remediation grant file") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RemediationError("remediation grant must be a regular file")
        if info.st_size > MAX_GRANT_BYTES:
            raise RemediationError("remediation grant file is too large")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_GRANT_BYTES:
                raise RemediationError("remediation grant file is too large")
            chunks.append(chunk)
        data = b"".join(chunks)
    except OSError as exc:
        raise RemediationError("cannot read remediation grant file") from exc
    finally:
        os.close(fd)
    try:
        raw = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RemediationError("remediation grant is not valid JSON") from exc
    return RemediationGrant.from_mapping(raw, now=now)


__all__ = [
    "MAX_GRANT_BYTES",
    "RemediationError",
    "RemediationGrant",
    "RemediationOutcome",
    "RemediationWorkflow",
    "load_grant_file",
]
