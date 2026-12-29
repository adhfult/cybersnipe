"""Shared base classes, safety gates, secret redaction, and bounded subprocess execution."""

from __future__ import annotations

import os
import re
import subprocess
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

MAX_RPS_CEILING = 10.0
DEFAULT_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 120

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{16,})\b"), "[REDACTED:GITHUB_TOKEN]"),
    (re.compile(r"\b(github_pat_[A-Za-z0-9_]{20,})\b"), "[REDACTED:GITHUB_PAT]"),
    (re.compile(r"\b(glpat-[A-Za-z0-9\-_]{16,})\b"), "[REDACTED:GITLAB_TOKEN]"),
    (re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "[REDACTED:AWS_ACCESS_KEY]"),
    (re.compile(r"\b(sk-[A-Za-z0-9\-_]{20,})\b"), "[REDACTED:API_KEY]"),
    (re.compile(r"\b(AIza[0-9A-Za-z\-_]{30,})\b"), "[REDACTED:GOOGLE_API_KEY]"),
    (re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b"), "[REDACTED:SLACK_TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED:PRIVATE_KEY]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED:BEARER]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*['\"]?)([A-Za-z0-9\-._~+/]{12,})(['\"]?)"), r"\1[REDACTED:SECRET]\3"),
)


class ToolUnavailable(RuntimeError):
    """Raised when an optional security CLI binary is missing or fails version validation."""


class ToolSafetyError(ValueError):
    """Raised when a tool invocation violates proxy, scope, rate-limit, or non-destructive rules."""


@dataclass(frozen=True)
class ToolFinding:
    """Normalized finding emitted by any passive or active security SDK."""

    tool: str
    rule_id: str
    severity: str = "medium"
    file: str = ""
    line: int = 0
    message: str = ""
    snippet: str = ""
    cwe: str = ""
    url: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolResult:
    """Structured output returned by every SDK invocation."""

    tool: str
    ok: bool
    exit_code: int = 0
    findings: tuple[ToolFinding, ...] = ()
    raw_output: str = ""
    truncated: bool = False
    used_fallback: bool = False
    error: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


def redact_secrets(text: str) -> str:
    """Scrub secret tokens and private keys from logs, snippets, and raw tool outputs."""
    if not text:
        return ""
    scrubbed = text
    for pattern, replacement in _SECRET_PATTERNS:
        scrubbed = pattern.sub(replacement, scrubbed)
    return scrubbed


def _default_path_exists(path_str: str) -> bool:
    try:
        return Path(path_str).exists()
    except OSError:
        return False


def verify_binary_version(
    binary_path: str,
    *,
    expected_substring: str,
    version_flag: str = "--version",
    timeout: int = 10,
    runner: Callable[..., Any] = subprocess.run,
) -> bool:
    """Execute ``binary_path <version_flag>`` and verify stdout/stderr contains *expected_substring*."""
    try:
        done = runner([binary_path, version_flag], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return False
    combined = f"{getattr(done, 'stdout', '') or ''}\n{getattr(done, 'stderr', '') or ''}".lower()
    return getattr(done, "returncode", 1) == 0 and expected_substring.lower() in combined


def run_bounded_subprocess(
    cmd: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    env: Optional[Mapping[str, str]] = None,
    runner: Callable[..., Any] = subprocess.run,
) -> tuple[int, str, str, bool]:
    """Buffer child output and truncate the returned text after the process exits."""
    run_env = os.environ.copy()
    if env:
        run_env.update({str(k): str(v) for k, v in env.items()})
    try:
        done = runner(
            list(cmd),
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=run_env,
        )
    except subprocess.TimeoutExpired:
        return -1, "", f"command timed out after {timeout}s", False
    except OSError as exc:
        return -1, "", f"subprocess error: {exc}", False

    stdout = getattr(done, "stdout", "") or ""
    stderr = getattr(done, "stderr", "") or ""
    truncated = len(stdout.encode("utf-8", "ignore")) > max_output_bytes
    if truncated:
        stdout = stdout.encode("utf-8", "ignore")[:max_output_bytes].decode("utf-8", "ignore")
    if len(stderr.encode("utf-8", "ignore")) > 65536:
        stderr = stderr.encode("utf-8", "ignore")[:65536].decode("utf-8", "ignore")
        truncated = True
    return int(getattr(done, "returncode", 1)), stdout, stderr, truncated


@dataclass(frozen=True)
class ActiveGrantConfig:
    """Mandatory fail-closed safety envelope for active web testing SDKs."""

    proxy_url: str
    max_rps: float
    safe_harbor_headers: Mapping[str, str]
    granted_origins: tuple[str, ...]
    granted_prefixes: tuple[str, ...] = ()
    max_rps_ceiling: float = MAX_RPS_CEILING

    def __post_init__(self) -> None:
        if not self.proxy_url or not self.proxy_url.strip():
            raise ToolSafetyError("active web SDK requires an explicit loopback proxy_url")
        parsed_proxy = urllib.parse.urlparse(self.proxy_url.strip())
        if parsed_proxy.scheme not in ("http", "https", "socks5", "socks5h"):
            raise ToolSafetyError(f"unsupported proxy scheme {parsed_proxy.scheme!r}")
        if (parsed_proxy.hostname or "").lower() not in _LOOPBACK_HOSTS:
            raise ToolSafetyError(
                f"active web SDK proxy_url must bind loopback host, got {parsed_proxy.hostname!r}"
            )
        if not parsed_proxy.port:
            raise ToolSafetyError("active web SDK proxy_url must specify an explicit port")

        if not (0.0 < float(self.max_rps) <= float(self.max_rps_ceiling)):
            raise ToolSafetyError(
                f"max_rps must be in (0, {self.max_rps_ceiling}], got {self.max_rps!r}"
            )

        if not self.safe_harbor_headers or not any(
            str(k).strip() and str(v).strip() for k, v in self.safe_harbor_headers.items()
        ):
            raise ToolSafetyError("active web SDK requires non-empty safe_harbor_headers")

        norm_origins: list[str] = []
        for orig in self.granted_origins:
            p = urllib.parse.urlparse(str(orig).strip())
            if p.scheme in ("http", "https") and p.netloc:
                norm_origins.append(f"{p.scheme.lower()}://{p.netloc.lower()}")
        if not norm_origins:
            raise ToolSafetyError("active web SDK requires at least one valid granted_origin")
        object.__setattr__(self, "granted_origins", tuple(dict.fromkeys(norm_origins)))

    def validate_target_url(self, url: str) -> str:
        """Fail closed if *url* is outside granted origins or granted path prefixes."""
        raw = str(url or "").strip()
        parsed = urllib.parse.urlparse(raw)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
            raise ToolSafetyError(f"invalid target URL {url!r}")
        origin = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
        if origin not in self.granted_origins:
            raise ToolSafetyError(f"target origin {origin!r} not in granted_origins {self.granted_origins}")
        if self.granted_prefixes:
            clean_url = f"{origin}{parsed.path or '/'}"
            matched = False
            for prefix in self.granted_prefixes:
                p = urllib.parse.urlparse(prefix.strip())
                p_norm = f"{p.scheme.lower()}://{p.netloc.lower()}{(p.path or '/').rstrip('/')}"
                c_norm = clean_url.rstrip("/")
                if c_norm == p_norm or c_norm.startswith(p_norm + "/"):
                    matched = True
                    break
            if not matched:
                raise ToolSafetyError(f"target URL {raw!r} outside granted_prefixes {self.granted_prefixes}")
        return raw


class BaseToolSDK:
    """Base class for optional security CLI wrappers."""

    tool_name: str = "tool"
    binary_names: tuple[str, ...] = ()
    forbidden_basenames: tuple[str, ...] = ()
    expected_version_substring: str = ""
    version_flag: str = "--version"

    def __init__(
        self,
        *,
        runner: Callable[..., Any] = subprocess.run,
        binary_candidates: Optional[Sequence[str]] = None,
        path_exists: Optional[Callable[[str], bool]] = None,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    ) -> None:
        self.runner = runner
        self._explicit_candidates = tuple(binary_candidates) if binary_candidates is not None else None
        self._path_exists = path_exists or _default_path_exists
        self.timeout = int(timeout)
        self.max_output_bytes = int(max_output_bytes)

    def _default_candidates(self) -> list[str]:
        import shutil

        candidates: list[str] = []
        ws = os.environ.get("BOUNTY_WORKSPACE")
        for name in self.binary_names:
            found = shutil.which(name)
            if found:
                candidates.append(found)
            if ws:
                candidates.append(str(Path(ws) / "toolchains" / "bin" / name))
            candidates.append(str(Path.home() / ".local" / "bin" / name))
            candidates.append(f"/usr/local/bin/{name}")
        return candidates

    def resolve_binary(self) -> Optional[str]:
        """Return validated executable path or None when unavailable."""
        candidates = (
            list(self._explicit_candidates)
            if self._explicit_candidates is not None
            else self._default_candidates()
        )
        for cand in candidates:
            if not cand:
                continue
            base = Path(cand).name.lower()
            if base in self.forbidden_basenames:
                continue
            if not self._path_exists(cand):
                continue
            if self.expected_version_substring:
                if not verify_binary_version(
                    cand,
                    expected_substring=self.expected_version_substring,
                    version_flag=self.version_flag,
                    runner=self.runner,
                ):
                    continue
            return cand
        return None

    def is_available(self) -> bool:
        return self.resolve_binary() is not None

    def _unavailable_result(self, *, strict: bool = False, used_fallback: bool = False) -> ToolResult:
        msg = f"ToolUnavailable: {self.tool_name} binary is not installed or failed version verification"
        if strict:
            raise ToolUnavailable(msg)
        return ToolResult(
            tool=self.tool_name,
            ok=False,
            exit_code=-1,
            used_fallback=used_fallback,
            error=msg,
        )

    @staticmethod
    def _reject_forbidden_flags(args: Sequence[str], forbidden: Iterable[str]) -> None:
        bad_opts = {str(f).strip().lower().lstrip("-") for f in forbidden if str(f).strip()}
        for raw in args:
            token = str(raw).strip()
            if not token.startswith("-"):
                continue
            opt = token.lstrip("-").split("=", 1)[0].lower()
            if opt in bad_opts:
                raise ToolSafetyError(f"forbidden flag {raw!r} rejected")

    @staticmethod
    def _require_grant(grant: Optional[ActiveGrantConfig], targets: Sequence[str]) -> ActiveGrantConfig:
        if not isinstance(grant, ActiveGrantConfig):
            raise ToolSafetyError("active web SDK requires a valid ActiveGrantConfig with proxy_url")
        if not targets:
            raise ToolSafetyError("at least one in-scope target URL is required")
        for url in targets:
            grant.validate_target_url(url)
        return grant
