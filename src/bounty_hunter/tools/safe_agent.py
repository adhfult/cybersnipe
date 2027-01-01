"""Safe typed tool bridge for the NativeHarness autonomous researcher.

Exposes the existing typed security SDKs plus contained file write/edit tools to
an LLM through provider-neutral :class:`bounty_hunter.llm.types.ToolDef`
definitions and an async ``execute(name, args)`` method matching NativeHarness.

Safety model (fail closed):
- Active network tools require a valid owner active grant **and** a valid
  ``scope.json`` authorization for every target URL.  They are paced per host
  through :class:`bounty_hunter.security.scope_guard.RateLimiter`.
- Local static tools only operate on regular files/directories contained under
  ``case_dir``/``workspace``.  Path traversal and symlinks are rejected.
- File write/edit tools are contained under ``case_dir``, reject symlinks,
  reject secret/config paths, and enforce a bounded size.
- Importing this module never resolves binaries or performs network I/O.
"""

from __future__ import annotations

import json
import math
import os
import stat
import time
import urllib.parse
from dataclasses import asdict, is_dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.llm.types import ToolDef
from bounty_hunter.security import scope_guard
from bounty_hunter.security.active_grant import GrantError
from bounty_hunter.tools.sdk import (
    ActiveGrantConfig,
    AstGrepSDK,
    FfufSDK,
    FoundrySDK,
    HttpxSDK,
    JSEndpointSDK,
    KatanaSDK,
    NucleiSDK,
    SecretScanSDK,
    SemgrepSDK,
    SlitherSDK,
    ToolFinding,
    ToolResult,
    ToolSafetyError,
    ToolUnavailable,
    redact_secrets,
)
from bounty_hunter.tools.sdk.base import MAX_RPS_CEILING

MAX_WRITE_BYTES = 512 * 1024
MAX_OUTPUT_CHARS = 16384
MAX_FINDINGS_RETURNED = 200
MAX_LOCAL_FILES = 100
MAX_LOCAL_FILE_BYTES = 1_000_000
MAX_LOCAL_TOTAL_BYTES = 5_000_000
MAX_TREE_ENTRIES = 50_000
MAX_WORDLIST_BYTES = 10 * 1024 * 1024
MAX_EXTRA_ARGS = 30
MAX_URLS = 50
MAX_TARGETS = 20
MAX_URL_LENGTH = 4096

_JS_EXTENSIONS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx"})
_JS_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "vendor",
        "dist",
        "build",
        "target",
        "__pycache__",
        ".venv",
        "venv",
        "coverage",
    }
)

_DENIED_BASENAMES = frozenset({".env", "auth.json", "authorization.json"})
_DENIED_SUFFIXES = (".key", ".pem")
_DENIED_PATH_PAIRS = frozenset({("state", "secrets"), ("state", "active-testing")})
_PROTECTED_ROOT_FILES = frozenset({"scope.json", "researcher-scope.json"})
_FOUNDRY_FORBIDDEN_PATH_FLAGS = frozenset(
    {
        "--root",
        "--contracts",
        "--config-path",
        "--lib-paths",
        "--cache-path",
        "--out",
    }
)


class SafeToolError(Exception):
    """Typed denial/validation failure returned as structured JSON."""

    def __init__(self, message: str, *, code: str = "denied", status: int = 403) -> None:
        super().__init__(message)
        self.code = code
        self.status = int(status)


def _json_safe(value: Any) -> Any:
    """Return a JSON-serializable copy of *value*."""
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value):
        return _json_safe(asdict(value))
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    try:
        json.dumps(value)
        return value
    except TypeError:
        return str(value)


def _check_no_secret_path(parts: Sequence[str]) -> None:
    lowered = tuple(str(p).lower() for p in parts if str(p) not in ("", "."))
    if not lowered:
        return
    base = lowered[-1]
    if base == ".env" or base.startswith(".env."):
        raise SafeToolError(f"path {base!r} is a denied secret file", code="secret_path", status=403)
    if base in _DENIED_BASENAMES:
        raise SafeToolError(f"path {base!r} is a denied secrets/auth/config file", code="secret_path", status=403)
    if any(base.endswith(suffix) for suffix in _DENIED_SUFFIXES):
        raise SafeToolError(f"path {base!r} has a denied key/certificate suffix", code="secret_path", status=403)
    if "secrets" in lowered:
        raise SafeToolError("paths under secrets/ are denied", code="secret_path", status=403)
    for idx in range(len(lowered) - 1):
        if (lowered[idx], lowered[idx + 1]) in _DENIED_PATH_PAIRS:
            raise SafeToolError(
                f"path {'/'.join(lowered[idx:idx + 2])!r} is a denied protected state path",
                code="secret_path",
                status=403,
            )
    if lowered in (("scope.json",), ("researcher-scope.json",)):
        raise SafeToolError(f"path {lowered[0]!r} is a protected scope file", code="protected_path", status=403)


def _parse_extra_args(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, (str, bytes)) or not isinstance(raw, (list, tuple)):
        raise SafeToolError("extra_args must be an array of strings", code="invalid_arguments", status=400)
    if len(raw) > MAX_EXTRA_ARGS:
        raise SafeToolError(f"too many extra_args (limit {MAX_EXTRA_ARGS})", code="invalid_arguments", status=400)
    cleaned: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise SafeToolError("extra_args entries must be strings", code="invalid_arguments", status=400)
        if not item.strip() or "\x00" in item or len(item) > 300:
            raise SafeToolError("extra_args entry is empty, too long, or invalid", code="invalid_arguments", status=400)
        cleaned.append(item)
    return tuple(cleaned)


def _string_list(
    raw: Any,
    label: str,
    *,
    allow_str: bool = False,
    max_items: int = 30,
) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        if not allow_str:
            raise SafeToolError(f"{label} must be an array of strings", code="invalid_arguments", status=400)
        raw = [raw]
    if isinstance(raw, bytes) or not isinstance(raw, (list, tuple)):
        raise SafeToolError(f"{label} must be an array of strings", code="invalid_arguments", status=400)
    if len(raw) > max_items:
        raise SafeToolError(f"too many {label} entries (limit {max_items})", code="invalid_arguments", status=400)
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise SafeToolError(f"{label} entries must be strings", code="invalid_arguments", status=400)
        text = item.strip()
        if not text or "\x00" in text or len(text) > 300:
            raise SafeToolError(f"{label} contains an empty or invalid entry", code="invalid_arguments", status=400)
        out.append(text)
    return tuple(out)


def _collect_urls(*values: Any, label: str = "target", max_items: int = MAX_TARGETS) -> list[str]:
    urls: list[str] = []
    for value in values:
        if value is None:
            continue
        if isinstance(value, str):
            items = [value]
        elif isinstance(value, (list, tuple)):
            items = list(value)
        else:
            raise SafeToolError(f"{label} must be a URL string or array of URLs", code="invalid_arguments", status=400)
        for item in items:
            if not isinstance(item, str) or not item.strip():
                raise SafeToolError(f"{label} entries must be non-empty URL strings", code="invalid_arguments", status=400)
            clean = item.strip()
            if len(clean) > MAX_URL_LENGTH or any(ord(ch) < 0x20 for ch in clean):
                raise SafeToolError(f"invalid {label} URL", code="invalid_arguments", status=400)
            if clean not in urls:
                urls.append(clean)
    if not urls:
        raise SafeToolError(f"at least one {label} URL is required", code="invalid_arguments", status=400)
    if len(urls) > max_items:
        raise SafeToolError(f"too many {label} URLs (limit {max_items})", code="invalid_arguments", status=400)
    return urls


def _sdk_result_dict(result: Any, tool: str) -> dict[str, Any]:
    """Normalize a ToolResult (or mapping) into bounded, redacted, JSON-safe data."""
    if isinstance(result, Mapping):
        data = dict(result)
        data.setdefault("ok", True)
        data.setdefault("tool", tool)
        return _json_safe(data)
    if not isinstance(result, ToolResult):
        if hasattr(result, "__dict__"):
            return _json_safe({"ok": True, "tool": tool, **vars(result)})
        raise SafeToolError(f"{tool} SDK returned an unsupported result type", code="sdk_error", status=500)

    findings_raw = list(result.findings)
    findings = []
    for finding in findings_raw[:MAX_FINDINGS_RETURNED]:
        if isinstance(finding, ToolFinding):
            findings.append(_json_safe(asdict(finding)))
        elif is_dataclass(finding):
            findings.append(_json_safe(asdict(finding)))
        elif isinstance(finding, Mapping):
            findings.append(_json_safe(dict(finding)))
        else:
            findings.append(_json_safe(finding))
    raw = redact_secrets(result.raw_output or "")
    out: dict[str, Any] = {
        "ok": bool(result.ok),
        "tool": tool,
        "sdk_tool": result.tool,
        "exit_code": int(result.exit_code),
        "findings": findings,
        "raw_output": raw[:MAX_OUTPUT_CHARS],
        "truncated": bool(result.truncated) or len(raw) > MAX_OUTPUT_CHARS,
        "used_fallback": bool(result.used_fallback),
        "error": redact_secrets(result.error or "")[:2000],
        "metadata": _json_safe(dict(result.metadata or {})),
    }
    if len(findings_raw) > MAX_FINDINGS_RETURNED:
        out["findings_truncated"] = True
    return out


class SafeTypedTools:
    """Fail-closed typed tool bridge with contained file tools and per-host pacing."""

    def __init__(
        self,
        case_dir: Path | str | None = None,
        workspace: Path | str | None = None,
        *,
        scope: Optional[Mapping[str, Any]] = None,
        active_grant: Optional[ActiveGrantConfig | Mapping[str, Any]] = None,
        sandbox: Any = None,
        proxy_url: str = "",
        safe_harbor_headers: Optional[Mapping[str, str]] = None,
        max_rps: Optional[float] = None,
        rate_limiter: Any = None,
        pacing_interval: Optional[float] = None,
        clock: Any = time.monotonic,
        sleep: Any = time.sleep,
        now: Optional[datetime] = None,
        sdk_overrides: Optional[Mapping[str, Any]] = None,
        max_file_bytes: int = MAX_WRITE_BYTES,
    ) -> None:
        if case_dir is None and workspace is None:
            raise ValueError("SafeTypedTools requires case_dir and/or workspace")
        raw_case = case_dir if case_dir is not None else workspace
        assert raw_case is not None
        self.case_root = Path(raw_case).resolve(strict=False)
        self.workspace_root = (
            Path(workspace).resolve(strict=False) if workspace is not None else self.case_root
        )
        self._roots: list[Path] = [self.case_root]
        if self.workspace_root != self.case_root:
            self._roots.append(self.workspace_root)

        self.scope = dict(scope) if isinstance(scope, Mapping) else None
        self.active_grant = active_grant
        self.sandbox = sandbox
        self._proxy_url = str(proxy_url or "").strip()
        self._safe_harbor_headers = (
            {str(k): str(v) for k, v in safe_harbor_headers.items()}
            if isinstance(safe_harbor_headers, Mapping)
            else None
        )
        self._max_rps = float(max_rps) if max_rps is not None else None
        self._rate_limiter = rate_limiter
        self._limiter: Any = None
        self._pacing_interval = float(pacing_interval) if pacing_interval is not None else None
        self._clock = clock
        self._sleep = sleep
        self._now = now
        self.max_file_bytes = min(max(1, int(max_file_bytes)), MAX_WRITE_BYTES)

        overrides = dict(sdk_overrides or {})
        self.nuclei_sdk = overrides.get("nuclei") or NucleiSDK()
        self.httpx_sdk = overrides.get("httpx") or HttpxSDK()
        self.ffuf_sdk = overrides.get("ffuf") or FfufSDK()
        self.katana_sdk = overrides.get("katana") or KatanaSDK()
        self.semgrep_sdk = overrides.get("semgrep") or SemgrepSDK()
        self.ast_grep_sdk = overrides.get("ast_grep") or AstGrepSDK()
        self.gitleaks_sdk = overrides.get("gitleaks") or SecretScanSDK()
        self.slither_sdk = overrides.get("slither") or SlitherSDK()
        self.foundry_sdk = overrides.get("foundry") or FoundrySDK()
        self.js_sdk = overrides.get("js_endpoints") or JSEndpointSDK()

    # ------------------------------------------------------------------
    # Tool schema definitions
    # ------------------------------------------------------------------
    def definitions(self) -> tuple[ToolDef, ...]:
        """Return ToolDef schemas compatible with NativeHarness/LLMRouter."""
        return SAFE_TYPED_TOOL_DEFINITIONS

    # ------------------------------------------------------------------
    # Path containment helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_relative_path(raw: Any, *, allow_dot: bool = True) -> Path:
        if not isinstance(raw, str):
            raise SafeToolError("path must be a string", code="invalid_path", status=400)
        text = raw.strip()
        if not text or "\x00" in text:
            raise SafeToolError("path must be a non-empty relative path", code="invalid_path", status=400)
        if "\\" in text:
            raise SafeToolError("backslashes are not permitted in paths", code="path_denied", status=403)
        p = Path(text)
        if p.is_absolute():
            raise SafeToolError(f"absolute path rejected: {raw!r}", code="path_denied", status=403)
        if any(part == ".." for part in p.parts):
            raise SafeToolError(f"path traversal rejected: {raw!r}", code="path_denied", status=403)
        parts = [part for part in p.parts if part not in ("", ".")]
        if not parts:
            if not allow_dot:
                raise SafeToolError("path must name a file or directory", code="invalid_path", status=400)
            return Path(".")
        return Path(*parts)

    def _resolve_in_root(
        self,
        root: Path,
        rel: Path,
        *,
        must_exist: bool,
        want: str = "any",
    ) -> Path:
        """Resolve *rel* under *root*, rejecting symlinks and non-regular targets."""
        root_res = root.resolve(strict=False)
        parts = [p for p in rel.parts if p not in ("", ".")]
        cursor = root_res

        if not parts:
            if not os.path.lexists(cursor):
                if must_exist:
                    raise SafeToolError(f"path does not exist: {cursor}", code="not_found", status=404)
                return cursor
            st = os.lstat(cursor)
            if stat.S_ISLNK(st.st_mode):
                raise SafeToolError(f"symlink rejected: {cursor}", code="symlink", status=403)
            if want == "file" and not stat.S_ISREG(st.st_mode):
                raise SafeToolError(f"expected a regular file: {cursor}", code="invalid_path", status=400)
            if want == "dir" and not stat.S_ISDIR(st.st_mode):
                raise SafeToolError(f"expected a directory: {cursor}", code="invalid_path", status=400)
            return cursor

        for idx, part in enumerate(parts):
            cursor = cursor / part
            is_last = idx == len(parts) - 1
            if os.path.lexists(cursor):
                st = os.lstat(cursor)
                if stat.S_ISLNK(st.st_mode):
                    raise SafeToolError(f"symlink rejected: {cursor}", code="symlink", status=403)
                if not is_last:
                    if not stat.S_ISDIR(st.st_mode):
                        raise SafeToolError(
                            f"parent path is not a directory: {cursor}",
                            code="path_denied",
                            status=403,
                        )
                elif want == "file":
                    if not stat.S_ISREG(st.st_mode):
                        raise SafeToolError(
                            f"expected a regular file: {cursor}",
                            code="path_denied",
                            status=403,
                        )
                elif want == "dir":
                    if not stat.S_ISDIR(st.st_mode):
                        raise SafeToolError(
                            f"expected a directory: {cursor}",
                            code="path_denied",
                            status=403,
                        )
                elif not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                    raise SafeToolError(
                        f"special file rejected: {cursor}",
                        code="path_denied",
                        status=403,
                    )
            elif must_exist:
                raise SafeToolError(f"path does not exist: {cursor}", code="not_found", status=404)

        resolved = (root_res / rel).resolve(strict=False)
        try:
            resolved.relative_to(root_res)
        except ValueError as exc:
            raise SafeToolError(f"resolved path escapes containment root: {rel}", code="path_denied", status=403) from exc
        return resolved

    @staticmethod
    def _assert_no_symlinks_under(target: Path) -> None:
        if not os.path.lexists(target):
            return
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode):
            raise SafeToolError(f"symlink rejected: {target}", code="symlink", status=403)
        if not stat.S_ISDIR(st.st_mode):
            return
        seen = 0
        for base, dirs, files in os.walk(target, followlinks=False):
            for name in list(dirs) + list(files):
                entry = Path(base) / name
                try:
                    est = os.lstat(entry)
                except OSError as exc:
                    raise SafeToolError(f"cannot inspect path entry: {entry}", code="path_denied", status=403) from exc
                if stat.S_ISLNK(est.st_mode):
                    raise SafeToolError(f"symlink rejected in scan tree: {entry}", code="symlink", status=403)
                seen += 1
                if seen > MAX_TREE_ENTRIES:
                    raise SafeToolError(
                        f"scan tree exceeds bound of {MAX_TREE_ENTRIES} entries",
                        code="path_denied",
                        status=400,
                    )

    def _resolve_local(self, raw_path: Any, *, default_path: str = ".") -> tuple[Path, Path]:
        """Resolve a contained local path for static tools. Returns (resolved, rel)."""
        text = default_path if raw_path is None or raw_path == "" else raw_path
        rel = self._validate_relative_path(text, allow_dot=True)
        found_existing: Optional[Path] = None
        for root in self._roots:
            # Resolve containment/symlinks even if the path does not exist yet so
            # a symlink in an earlier allowed root cannot be silently bypassed.
            candidate = self._resolve_in_root(root, rel, must_exist=False, want="any")
            if os.path.lexists(candidate):
                found_existing = candidate
                break
        if found_existing is None:
            raise SafeToolError(f"path does not exist under case_dir/workspace: {text!r}", code="not_found", status=404)
        # Ensure not a special file and validate no symlinks in tree.
        st = os.lstat(found_existing)
        if stat.S_ISLNK(st.st_mode):
            raise SafeToolError(f"symlink rejected: {found_existing}", code="symlink", status=403)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise SafeToolError(f"special file rejected: {found_existing}", code="path_denied", status=403)
        self._assert_no_symlinks_under(found_existing)
        try:
            rel_out = found_existing.relative_to(self._roots[0])
        except ValueError:
            # Workspace root may be distinct; use workspace-relative path.
            for root in self._roots[1:]:
                try:
                    rel_out = found_existing.relative_to(root)
                    break
                except ValueError:
                    continue
            else:
                rel_out = Path(found_existing.name)
        return found_existing, rel_out

    def _resolve_write(self, raw_path: Any, *, must_exist: bool) -> tuple[Path, Path]:
        rel = self._validate_relative_path(raw_path, allow_dot=False)
        _check_no_secret_path(rel.parts)
        resolved = self._resolve_in_root(
            self.case_root,
            rel,
            must_exist=must_exist,
            want="file",
        )
        if resolved == self.case_root.resolve(strict=False):
            raise SafeToolError("path must name a file, not case_dir", code="path_denied", status=403)
        return resolved, rel

    def _ensure_parents(self, parent: Path) -> None:
        parent_res = parent.resolve(strict=False)
        try:
            rel = parent_res.relative_to(self.case_root)
        except ValueError as exc:
            raise SafeToolError(f"parent escapes case_dir: {parent}", code="path_denied", status=403) from exc
        cursor = self.case_root
        for part in rel.parts:
            if part in ("", "."):
                continue
            cursor = cursor / part
            if os.path.lexists(cursor):
                st = os.lstat(cursor)
                if stat.S_ISLNK(st.st_mode):
                    raise SafeToolError(f"symlink rejected: {cursor}", code="symlink", status=403)
                if not stat.S_ISDIR(st.st_mode):
                    raise SafeToolError(f"parent path is not a directory: {cursor}", code="path_denied", status=403)
            else:
                try:
                    os.mkdir(cursor)
                except FileExistsError:
                    pass
                st = os.lstat(cursor)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    raise SafeToolError(f"unsafe parent directory: {cursor}", code="path_denied", status=403)

    def _atomic_write(self, target: Path, data: bytes) -> None:
        if os.path.lexists(target):
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise SafeToolError(f"target must be a regular file: {target}", code="path_denied", status=403)
        parent = target.parent
        if not parent.exists() or parent.is_symlink() or not parent.is_dir():
            raise SafeToolError(f"parent directory is missing or unsafe: {parent}", code="path_denied", status=403)
        tmp = parent / f".{target.name}.tmp.{os.getpid()}.{time.time_ns()}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(tmp, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            os.replace(tmp, target)
        except SafeToolError:
            raise
        except OSError as exc:
            raise SafeToolError(f"write failed: {exc}", code="write_error", status=500) from exc
        finally:
            if os.path.lexists(tmp):
                try:
                    tmp.unlink()
                except OSError:
                    pass

    # ------------------------------------------------------------------
    # Active grant + scope + pacing
    # ------------------------------------------------------------------
    def _grant_doc_to_config(self, doc: Mapping[str, Any]) -> ActiveGrantConfig:
        now = self._now or datetime.now(timezone.utc)
        if doc.get("owner_approved") is not True:
            raise SafeToolError("active grant must carry owner_approved: true", code="invalid_grant", status=403)
        try:
            granted = scope_guard.parse_time(doc.get("granted_at"), "grant.granted_at")
            expires = scope_guard.parse_time(doc.get("expires_at"), "grant.expires_at")
        except ValueError as exc:
            raise SafeToolError(f"active grant timestamps invalid: {exc}", code="invalid_grant", status=403) from exc
        if expires <= granted:
            raise SafeToolError("active grant expiry must be after granted_at", code="invalid_grant", status=403)
        if now >= expires:
            raise SafeToolError(f"active grant expired at {expires.isoformat()}", code="invalid_grant", status=403)
        if (granted - now) > timedelta(minutes=5):
            raise SafeToolError("active grant is dated in the future", code="invalid_grant", status=403)

        assets = doc.get("eligible_http_assets")
        if not isinstance(assets, list) or not assets or len(assets) > 100:
            raise SafeToolError("active grant needs a bounded non-empty eligible_http_assets list", code="invalid_grant", status=403)
        origins: list[str] = []
        prefixes: list[str] = []
        for item in assets:
            if not isinstance(item, Mapping):
                raise SafeToolError("active grant eligible asset must be an object", code="invalid_grant", status=403)
            origin = item.get("origin")
            paths = item.get("paths")
            if (
                not isinstance(origin, str)
                or not origin.startswith("https://")
                or not isinstance(paths, list)
                or not paths
            ):
                raise SafeToolError("active grant asset must be an https origin with paths", code="invalid_grant", status=403)
            origin_clean = origin.rstrip("/")
            origins.append(origin_clean)
            for prefix in paths:
                if not isinstance(prefix, str) or not prefix.startswith("/") or not prefix.endswith("/"):
                    raise SafeToolError("active grant asset paths must start and end with '/'", code="invalid_grant", status=403)
                if ".." in prefix.split("/") or "//" in prefix:
                    raise SafeToolError("active grant asset path contains traversal/empty segments", code="invalid_grant", status=403)
                prefixes.append(f"{origin_clean}{prefix}")

        rate_limits = doc.get("rate_limits") if isinstance(doc.get("rate_limits"), Mapping) else {}
        rps = self._max_rps
        if rps is None:
            raw_rps = rate_limits.get("requests_per_second")
            raw_interval = rate_limits.get("min_interval_seconds")
            if isinstance(raw_rps, (int, float)) and not isinstance(raw_rps, bool) and raw_rps > 0:
                rps = float(raw_rps)
            elif isinstance(raw_interval, (int, float)) and not isinstance(raw_interval, bool) and raw_interval > 0:
                rps = 1.0 / float(raw_interval)
            else:
                rps = 1.0
        if not math.isfinite(rps) or rps <= 0:
            raise SafeToolError("active grant max RPS must be positive and finite", code="invalid_grant", status=403)
        rps = min(float(rps), MAX_RPS_CEILING)

        headers_raw = (
            self._safe_harbor_headers
            or doc.get("safe_harbor_headers")
            or doc.get("headers")
            or (self.scope.get("required_headers") if self.scope else None)
        )
        if not isinstance(headers_raw, Mapping):
            raise SafeToolError("active grant requires non-empty safe_harbor_headers", code="invalid_grant", status=403)
        headers = {str(k): str(v) for k, v in headers_raw.items()}
        proxy = self._proxy_url or str(doc.get("proxy_url") or "")
        if not proxy.strip():
            raise SafeToolError("active grant requires an explicit loopback proxy_url", code="invalid_grant", status=403)
        try:
            return ActiveGrantConfig(
                proxy_url=proxy,
                max_rps=rps,
                safe_harbor_headers=headers,
                granted_origins=tuple(origins),
                granted_prefixes=tuple(prefixes),
            )
        except ToolSafetyError as exc:
            raise SafeToolError(f"active grant invalid: {exc}", code="invalid_grant", status=403) from exc

    def _require_grant_config(self) -> ActiveGrantConfig:
        ag = self.active_grant
        if isinstance(ag, ActiveGrantConfig):
            cfg = ag
            if self._max_rps is not None and math.isfinite(self._max_rps):
                if self._max_rps <= 0:
                    raise SafeToolError("max_rps must be positive", code="invalid_grant", status=403)
                if self._max_rps < float(cfg.max_rps):
                    cfg = replace(cfg, max_rps=float(self._max_rps))
            return cfg
        if isinstance(ag, Mapping):
            return self._grant_doc_to_config(ag)
        raise SafeToolError(
            "active tool denied: no valid active testing grant is configured",
            code="no_active_grant",
            status=403,
        )

    def _authorize_active_inputs(
        self,
        urls: Sequence[str],
        *,
        method: str = "GET",
    ) -> tuple[ActiveGrantConfig, list[str]]:
        cfg = self._require_grant_config()
        if not isinstance(self.scope, Mapping) or not self.scope:
            raise SafeToolError(
                "active tool denied: missing or invalid scope authorization",
                code="missing_scope",
                status=403,
            )
        clean: list[str] = []
        for raw in urls:
            url = str(raw).strip()
            try:
                cfg.validate_target_url(url)
            except ToolSafetyError as exc:
                raise SafeToolError(f"active grant denied target: {exc}", code="scope_denied", status=403) from exc
            try:
                scope_guard.authorize(self.scope, url, now=self._now, method=method)
            except (ValueError, TypeError) as exc:
                raise SafeToolError(f"scope denied target: {exc}", code="scope_denied", status=403) from exc
            clean.append(url)
        return cfg, clean

    def _pace(self, cfg: ActiveGrantConfig, urls: Sequence[str]) -> None:
        hosts: list[str] = []
        for url in urls:
            host = (urllib.parse.urlsplit(url).hostname or "").lower()
            if not host:
                raise SafeToolError(f"target URL has no host: {url!r}", code="scope_denied", status=403)
            if host not in hosts:
                hosts.append(host)
        limiter = self._rate_limiter
        if limiter is None:
            if self._limiter is None:
                try:
                    scope_interval = scope_guard.min_interval(self.scope or {}, now=self._now)
                except (ValueError, TypeError) as exc:
                    raise SafeToolError(f"scope rate limit invalid: {exc}", code="scope_denied", status=403) from exc
                grant_interval = 1.0 / max(float(cfg.max_rps), 0.0001)
                configured = float(self._pacing_interval or 0.0)
                interval = max(scope_interval, grant_interval, configured, scope_guard.MIN_INTERVAL)
                self._limiter = scope_guard.RateLimiter(
                    interval,
                    clock=self._clock,
                    sleep=self._sleep,
                )
            limiter = self._limiter
        for host in hosts:
            limiter.wait(host)

    # ------------------------------------------------------------------
    # Active SDK tools
    # ------------------------------------------------------------------
    def _impl_nuclei_scan(
        self,
        target: Any = None,
        targets: Any = None,
        tags: Any = None,
        templates: Any = None,
        extra_args: Any = (),
    ) -> dict[str, Any]:
        urls = _collect_urls(target, targets, label="target", max_items=MAX_TARGETS)
        extra = _parse_extra_args(extra_args)
        clean_templates = _string_list(templates, "templates", allow_str=True, max_items=30)
        if tags is None:
            clean_tags = () if clean_templates else ("misconfig", "exposures")
        else:
            clean_tags = _string_list(tags, "tags", allow_str=True, max_items=30)
        cfg, clean_urls = self._authorize_active_inputs(urls, method="GET")
        self._pace(cfg, clean_urls)
        result = self.nuclei_sdk.scan(
            clean_urls,
            grant=cfg,
            tags=clean_tags,
            templates=clean_templates,
            extra_args=extra,
        )
        return _sdk_result_dict(result, "nuclei_scan")

    def _impl_httpx_probe(
        self,
        url: Any = None,
        urls: Any = None,
        extra_args: Any = (),
    ) -> dict[str, Any]:
        targets = _collect_urls(url, urls, label="target", max_items=MAX_URLS)
        extra = _parse_extra_args(extra_args)
        cfg, clean_urls = self._authorize_active_inputs(targets, method="GET")
        self._pace(cfg, clean_urls)
        result = self.httpx_sdk.probe(clean_urls, grant=cfg, extra_args=extra)
        return _sdk_result_dict(result, "httpx_probe")

    def _impl_katana_scan(
        self,
        url: Any = None,
        seed_url: Any = None,
        depth: Any = 2,
        extra_args: Any = (),
    ) -> dict[str, Any]:
        if url is not None and seed_url is not None and str(url).strip() != str(seed_url).strip():
            raise SafeToolError("provide either url or seed_url, not both", code="invalid_arguments", status=400)
        raw_seed = url if url is not None else seed_url
        targets = _collect_urls(raw_seed, label="target", max_items=1)
        extra = _parse_extra_args(extra_args)
        if isinstance(depth, bool):
            raise SafeToolError("depth must be an integer", code="invalid_arguments", status=400)
        try:
            clean_depth = int(depth)
        except (TypeError, ValueError) as exc:
            raise SafeToolError("depth must be an integer", code="invalid_arguments", status=400) from exc
        clean_depth = min(max(1, clean_depth), 3)
        cfg, clean_urls = self._authorize_active_inputs(targets, method="GET")
        self._pace(cfg, clean_urls)
        result = self.katana_sdk.crawl(
            clean_urls[0],
            grant=cfg,
            depth=clean_depth,
            extra_args=extra,
        )
        return _sdk_result_dict(result, "katana_scan")

    def _resolve_wordlist(self, wordlist: Any) -> Path:
        if wordlist is None or wordlist == "":
            raise SafeToolError("ffuf_scan requires a concrete wordlist path", code="invalid_arguments", status=400)
        if isinstance(wordlist, (list, tuple, set, dict)):
            raise SafeToolError("ffuf_scan requires a wordlist file path, not a list", code="invalid_arguments", status=400)
        if not isinstance(wordlist, (str, Path)):
            raise SafeToolError("wordlist must be a path string", code="invalid_arguments", status=400)
        resolved, _rel = self._resolve_local(str(wordlist))
        st = os.lstat(resolved)
        if not stat.S_ISREG(st.st_mode):
            raise SafeToolError("wordlist must be a regular file", code="path_denied", status=403)
        if st.st_size <= 0:
            raise SafeToolError("wordlist is empty", code="invalid_arguments", status=400)
        if st.st_size > MAX_WORDLIST_BYTES:
            raise SafeToolError("wordlist exceeds size bound", code="invalid_arguments", status=400)
        return resolved

    def _impl_ffuf_scan(
        self,
        url_template: Any = None,
        url: Any = None,
        wordlist: Any = None,
        method: Any = "GET",
        extra_args: Any = (),
    ) -> dict[str, Any]:
        if url_template is not None and url is not None and str(url_template).strip() != str(url).strip():
            raise SafeToolError("provide either url_template or url, not both", code="invalid_arguments", status=400)
        template = url_template if url_template is not None else url
        if not isinstance(template, str) or not template.strip():
            raise SafeToolError("ffuf_scan requires a URL template", code="invalid_arguments", status=400)
        template = template.strip()
        if len(template) > MAX_URL_LENGTH or any(ord(ch) < 0x20 for ch in template):
            raise SafeToolError("invalid ffuf URL template", code="invalid_arguments", status=400)
        if not isinstance(method, str):
            raise SafeToolError("method must be a string", code="invalid_arguments", status=400)
        clean_method = method.strip().upper()
        if clean_method not in ("GET", "HEAD"):
            raise SafeToolError("ffuf_scan only permits GET or HEAD", code="scope_denied", status=403)
        extra = _parse_extra_args(extra_args)
        wordlist_path = self._resolve_wordlist(wordlist)
        check_url = template.replace("FUZZ", "probe")
        cfg, _clean = self._authorize_active_inputs([check_url], method=clean_method)
        self._pace(cfg, [check_url])
        result = self.ffuf_sdk.fuzz(
            template,
            wordlist=wordlist_path,
            grant=cfg,
            method=clean_method,
            extra_args=extra,
        )
        return _sdk_result_dict(result, "ffuf_scan")

    # ------------------------------------------------------------------
    # Local static SDK tools
    # ------------------------------------------------------------------
    def _impl_semgrep_scan(
        self,
        path: Any = ".",
        config: Any = "auto",
    ) -> dict[str, Any]:
        resolved, _rel = self._resolve_local(path)
        if not isinstance(config, str) or not config.strip():
            raise SafeToolError("config must be a non-empty string", code="invalid_arguments", status=400)
        config_clean = config.strip()
        if config_clean != "auto":
            if (
                "://" in config_clean
                or config_clean.startswith("-")
                or Path(config_clean).is_absolute()
                or ".." in Path(config_clean).parts
            ):
                raise SafeToolError(
                    "semgrep config must be 'auto' or a contained local rules path",
                    code="path_denied",
                    status=403,
                )
            cfg_path, _cfg_rel = self._resolve_local(config_clean)
            config_clean = str(cfg_path)
        result = self.semgrep_sdk.scan(resolved, config=config_clean)
        return _sdk_result_dict(result, "semgrep_scan")

    def _impl_ast_grep_scan(
        self,
        path: Any = ".",
        use_fallback: Any = True,
    ) -> dict[str, Any]:
        resolved, _rel = self._resolve_local(path)
        result = self.ast_grep_sdk.scan(resolved, use_fallback=bool(use_fallback))
        return _sdk_result_dict(result, "ast_grep_scan")

    def _impl_gitleaks_scan(
        self,
        path: Any = ".",
        use_fallback: Any = True,
    ) -> dict[str, Any]:
        resolved, _rel = self._resolve_local(path)
        result = self.gitleaks_sdk.scan(resolved, use_fallback=bool(use_fallback))
        return _sdk_result_dict(result, "gitleaks_scan")

    def _impl_slither_scan(
        self,
        path: Any = ".",
        enable_fallback: Any = True,
        fallback: Any = None,
    ) -> dict[str, Any]:
        resolved, _rel = self._resolve_local(path)
        use_fallback = bool(enable_fallback if fallback is None else fallback)
        result = self.slither_sdk.analyze(resolved, enable_fallback=use_fallback)
        return _sdk_result_dict(result, "slither_scan")

    def _impl_foundry_test(
        self,
        path: Any = ".",
        project_dir: Any = None,
        match_test: Any = "",
        fork_url: Any = "",
        extra_args: Any = (),
    ) -> dict[str, Any]:
        raw_path = project_dir if project_dir is not None else path
        resolved, _rel = self._resolve_local(raw_path)
        st = os.lstat(resolved)
        if not stat.S_ISDIR(st.st_mode):
            raise SafeToolError("foundry_test path must be a directory", code="path_denied", status=403)
        extra = _parse_extra_args(extra_args)
        for token in extra:
            opt = token.split("=", 1)[0].strip().lower()
            if opt in _FOUNDRY_FORBIDDEN_PATH_FLAGS:
                raise SafeToolError(
                    f"foundry_test rejects path-overriding flag {token!r}",
                    code="scope_denied",
                    status=403,
                )
        if match_test is None:
            match_test = ""
        if not isinstance(match_test, str) or len(match_test) > 200 or any(ch in match_test for ch in "\r\n\x00"):
            raise SafeToolError("match_test must be a bounded single-line string", code="invalid_arguments", status=400)
        if match_test.startswith("-"):
            raise SafeToolError("match_test must not start with '-'", code="invalid_arguments", status=400)
        if fork_url is None:
            fork_url = ""
        if not isinstance(fork_url, str) or len(fork_url) > MAX_URL_LENGTH:
            raise SafeToolError("fork_url must be a bounded string", code="invalid_arguments", status=400)
        result = self.foundry_sdk.forge_test(
            resolved,
            match_test=match_test,
            fork_url=fork_url.strip(),
            extra_args=extra,
        )
        return _sdk_result_dict(result, "foundry_test")

    def _impl_js_extract(
        self,
        path: Any = ".",
        source_url: Any = "",
    ) -> dict[str, Any]:
        resolved, rel = self._resolve_local(path)
        if source_url is None:
            source_url = ""
        if not isinstance(source_url, str) or len(source_url) > MAX_URL_LENGTH:
            raise SafeToolError("source_url must be a bounded string", code="invalid_arguments", status=400)

        st = os.lstat(resolved)
        if stat.S_ISREG(st.st_mode):
            if st.st_size > MAX_LOCAL_FILE_BYTES:
                raise SafeToolError(
                    f"file exceeds js_extract size bound ({MAX_LOCAL_FILE_BYTES} bytes)",
                    code="invalid_arguments",
                    status=400,
                )
            report = self.js_sdk.analyze_text(
                resolved.read_text(encoding="utf-8", errors="replace"),
                source_url=source_url,
            )
            payload = _json_safe(asdict(report)) if is_dataclass(report) else _json_safe(report)
            return {
                "ok": True,
                "tool": "js_extract",
                "path": rel.as_posix(),
                "files_scanned": 1,
                "truncated": False,
                "reports": [payload],
            }

        reports: list[dict[str, Any]] = []
        files_scanned = 0
        skipped_large = 0
        total_bytes = 0
        truncated = False
        for base, dirs, files in os.walk(resolved, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in _JS_SKIP_DIRS and not d.startswith("."))
            for name in sorted(files):
                fpath = Path(base) / name
                if fpath.suffix.lower() not in _JS_EXTENSIONS:
                    continue
                if files_scanned >= MAX_LOCAL_FILES:
                    truncated = True
                    break
                try:
                    fst = os.lstat(fpath)
                except OSError:
                    continue
                if stat.S_ISLNK(fst.st_mode):
                    raise SafeToolError(f"symlink rejected in js_extract tree: {fpath}", code="symlink", status=403)
                if not stat.S_ISREG(fst.st_mode):
                    continue
                if fst.st_size > MAX_LOCAL_FILE_BYTES:
                    skipped_large += 1
                    continue
                if total_bytes + fst.st_size > MAX_LOCAL_TOTAL_BYTES:
                    truncated = True
                    break
                try:
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                total_bytes += fst.st_size
                files_scanned += 1
                report = self.js_sdk.analyze_text(
                    text,
                    source_url=source_url or fpath.relative_to(resolved).as_posix(),
                )
                payload = _json_safe(asdict(report)) if is_dataclass(report) else _json_safe(report)
                if isinstance(payload, dict):
                    payload.setdefault("file", fpath.relative_to(resolved).as_posix())
                reports.append(payload)
            if truncated:
                break
        return {
            "ok": True,
            "tool": "js_extract",
            "path": rel.as_posix(),
            "files_scanned": files_scanned,
            "skipped_large": skipped_large,
            "truncated": truncated,
            "reports": reports,
        }

    # ------------------------------------------------------------------
    # Contained file write/edit tools
    # ------------------------------------------------------------------
    def _impl_write_file(
        self,
        path: Any,
        content: Any,
        create_parents: Any = True,
    ) -> dict[str, Any]:
        if not isinstance(content, str):
            raise SafeToolError("content must be a string", code="invalid_arguments", status=400)
        try:
            data = content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise SafeToolError("content is not valid UTF-8 text", code="invalid_arguments", status=400) from exc
        if len(data) > self.max_file_bytes:
            raise SafeToolError(
                f"content exceeds max file size ({self.max_file_bytes} bytes)",
                code="size_limit",
                status=413,
            )
        target, rel = self._resolve_write(path, must_exist=False)
        existed = os.path.lexists(target)
        parent = target.parent
        if not parent.exists():
            if not bool(create_parents):
                raise SafeToolError(
                    f"parent directory does not exist (create_parents=false): {parent}",
                    code="not_found",
                    status=400,
                )
            self._ensure_parents(parent)
        # Re-check target containment after parent creation.
        target = self._resolve_in_root(self.case_root, rel, must_exist=False, want="file")
        self._atomic_write(target, data)
        return {
            "ok": True,
            "tool": "write_file",
            "path": rel.as_posix(),
            "bytes": len(data),
            "created": not existed,
            "replaced": existed,
        }

    def _impl_edit_file(
        self,
        path: Any,
        old_string: Any,
        new_string: Any,
    ) -> dict[str, Any]:
        if not isinstance(old_string, str) or not old_string:
            raise SafeToolError("old_string must be a non-empty string", code="invalid_arguments", status=400)
        if not isinstance(new_string, str):
            raise SafeToolError("new_string must be a string", code="invalid_arguments", status=400)
        if len(old_string.encode("utf-8", "ignore")) > self.max_file_bytes:
            raise SafeToolError("old_string is too large", code="size_limit", status=413)
        if len(new_string.encode("utf-8", "ignore")) > self.max_file_bytes:
            raise SafeToolError("new_string is too large", code="size_limit", status=413)
        target, rel = self._resolve_write(path, must_exist=True)
        st = os.lstat(target)
        if not stat.S_ISREG(st.st_mode):
            raise SafeToolError("edit_file target must be a regular file", code="path_denied", status=403)
        if st.st_size > self.max_file_bytes:
            raise SafeToolError(
                f"file exceeds edit size bound ({self.max_file_bytes} bytes)",
                code="size_limit",
                status=413,
            )
        raw = target.read_bytes()
        if len(raw) > self.max_file_bytes:
            raise SafeToolError("file exceeds edit size bound", code="size_limit", status=413)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SafeToolError("edit_file only supports UTF-8 text files", code="invalid_arguments", status=400) from exc
        matches = text.count(old_string)
        if matches != 1:
            raise SafeToolError(
                f"old_string must match exactly once (found {matches})",
                code="non_unique_match",
                status=400,
            )
        updated = text.replace(old_string, new_string, 1)
        data = updated.encode("utf-8")
        if len(data) > self.max_file_bytes:
            raise SafeToolError(
                f"resulting file exceeds max size ({self.max_file_bytes} bytes)",
                code="size_limit",
                status=413,
            )
        target = self._resolve_in_root(self.case_root, rel, must_exist=True, want="file")
        self._atomic_write(target, data)
        return {
            "ok": True,
            "tool": "edit_file",
            "path": rel.as_posix(),
            "bytes": len(data),
            "replacements": 1,
        }

    # ------------------------------------------------------------------
    # Error handling + public methods
    # ------------------------------------------------------------------
    def _call_impl(self, tool: str, impl: Any, **kwargs: Any) -> dict[str, Any]:
        try:
            result = impl(**kwargs)
        except SafeToolError as exc:
            return {
                "ok": False,
                "tool": tool,
                "error": redact_secrets(str(exc)),
                "code": exc.code,
                "status": exc.status,
            }
        except ToolSafetyError as exc:
            return {
                "ok": False,
                "tool": tool,
                "error": redact_secrets(str(exc)),
                "code": "safety_denied",
                "status": 403,
            }
        except GrantError as exc:
            return {
                "ok": False,
                "tool": tool,
                "error": redact_secrets(str(exc)),
                "code": "grant_denied",
                "status": 403,
            }
        except ToolUnavailable as exc:
            return {
                "ok": False,
                "tool": tool,
                "error": redact_secrets(str(exc)),
                "code": "unavailable",
                "status": 503,
            }
        except (ValueError, TypeError) as exc:
            return {
                "ok": False,
                "tool": tool,
                "error": redact_secrets(str(exc)),
                "code": "invalid_arguments",
                "status": 400,
            }
        except Exception as exc:  # noqa: BLE001 - tool errors must never crash the harness
            return {
                "ok": False,
                "tool": tool,
                "error": redact_secrets(f"{type(exc).__name__}: {exc}"),
                "code": "tool_error",
                "status": 500,
            }
        if not isinstance(result, dict):
            return {
                "ok": False,
                "tool": tool,
                "error": "tool implementation returned a non-object result",
                "code": "tool_error",
                "status": 500,
            }
        clean = _json_safe(result)
        clean.setdefault("tool", tool)
        clean.setdefault("ok", True)
        return clean

    def nuclei_scan(self, target: Any = None, targets: Any = None, tags: Any = None, templates: Any = None, extra_args: Any = (), **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("nuclei_scan", self._impl_nuclei_scan, target=target, targets=targets, tags=tags, templates=templates, extra_args=extra_args, **kwargs)

    def httpx_probe(self, url: Any = None, urls: Any = None, extra_args: Any = (), **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("httpx_probe", self._impl_httpx_probe, url=url, urls=urls, extra_args=extra_args, **kwargs)

    def ffuf_scan(self, url_template: Any = None, url: Any = None, wordlist: Any = None, method: Any = "GET", extra_args: Any = (), **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("ffuf_scan", self._impl_ffuf_scan, url_template=url_template, url=url, wordlist=wordlist, method=method, extra_args=extra_args, **kwargs)

    def katana_scan(self, url: Any = None, seed_url: Any = None, depth: Any = 2, extra_args: Any = (), **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("katana_scan", self._impl_katana_scan, url=url, seed_url=seed_url, depth=depth, extra_args=extra_args, **kwargs)

    def semgrep_scan(self, path: Any = ".", config: Any = "auto", **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("semgrep_scan", self._impl_semgrep_scan, path=path, config=config, **kwargs)

    def ast_grep_scan(self, path: Any = ".", use_fallback: Any = True, **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("ast_grep_scan", self._impl_ast_grep_scan, path=path, use_fallback=use_fallback, **kwargs)

    def gitleaks_scan(self, path: Any = ".", use_fallback: Any = True, **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("gitleaks_scan", self._impl_gitleaks_scan, path=path, use_fallback=use_fallback, **kwargs)

    def slither_scan(self, path: Any = ".", enable_fallback: Any = True, **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("slither_scan", self._impl_slither_scan, path=path, enable_fallback=enable_fallback, **kwargs)

    def foundry_test(self, path: Any = ".", project_dir: Any = None, match_test: Any = "", fork_url: Any = "", extra_args: Any = (), **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("foundry_test", self._impl_foundry_test, path=path, project_dir=project_dir, match_test=match_test, fork_url=fork_url, extra_args=extra_args, **kwargs)

    def js_extract(self, path: Any = ".", source_url: Any = "", **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("js_extract", self._impl_js_extract, path=path, source_url=source_url, **kwargs)

    def write_file(self, path: Any, content: Any, create_parents: Any = True, **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("write_file", self._impl_write_file, path=path, content=content, create_parents=create_parents, **kwargs)

    def edit_file(self, path: Any, old_string: Any, new_string: Any, **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("edit_file", self._impl_edit_file, path=path, old_string=old_string, new_string=new_string, **kwargs)

    # ------------------------------------------------------------------
    # NativeHarness execution convention
    # ------------------------------------------------------------------
    def execute_sync(
        self,
        name: str,
        args: Mapping[str, Any] | None = None,
    ) -> tuple[str, bool, Optional[int]]:
        """Synchronous execution returning ``(output_json, has_progress, err_status)``."""
        if not isinstance(name, str) or not hasattr(self, name) or name not in _TOOL_NAMES:
            return (
                json.dumps({"ok": False, "tool": str(name), "error": f"unknown tool {name!r}"}, sort_keys=True),
                False,
                400,
            )
        if args is None:
            args = {}
        if not isinstance(args, Mapping):
            return (
                json.dumps({"ok": False, "tool": name, "error": "tool arguments must be a JSON object"}, sort_keys=True),
                False,
                400,
            )
        try:
            result = getattr(self, name)(**dict(args))
        except TypeError as exc:
            result = {
                "ok": False,
                "tool": name,
                "error": f"invalid arguments: {exc}",
                "code": "invalid_arguments",
                "status": 400,
            }
        if not isinstance(result, dict):
            result = {
                "ok": False,
                "tool": name,
                "error": "tool returned a non-object result",
                "code": "tool_error",
                "status": 500,
            }
        result = _json_safe(result)
        output = json.dumps(result, sort_keys=True, ensure_ascii=False)
        ok = bool(result.get("ok"))
        status = result.get("status")
        err_status = int(status) if (not ok and isinstance(status, int) and status >= 400) else None
        progress = bool(result.get("progress", ok))
        return output, progress, err_status

    async def execute(
        self,
        name: str,
        args: Mapping[str, Any] | None = None,
    ) -> tuple[str, bool, Optional[int]]:
        """Async NativeHarness-compatible tool execution."""
        return self.execute_sync(name, args)


SAFE_TYPED_TOOL_DEFINITIONS: tuple[ToolDef, ...] = (
    ToolDef(
        name="nuclei_scan",
        description=(
            "Run non-destructive allowlisted Nuclei templates against an in-scope URL through the "
            "scope proxy. Requires a valid owner active grant and scope authorization."
        ),
        parameters={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "In-scope target URL."},
                "targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of in-scope target URLs.",
                },
                "tags": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowlisted non-destructive Nuclei tags (default misconfig, exposures).",
                },
                "templates": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Allowlisted safe template paths under http/misconfiguration, http/exposures, http/technologies, http/takeovers, dns, or ssl.",
                },
                "extra_args": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="httpx_probe",
        description=(
            "Probe in-scope URLs with httpx through the scope proxy and safe-harbor headers. "
            "Requires a valid owner active grant and scope authorization."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "In-scope target URL."},
                "urls": {"type": "array", "items": {"type": "string"}},
                "extra_args": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="ffuf_scan",
        description=(
            "Run bounded read-only GET/HEAD ffuf discovery against an in-scope URL template containing "
            "FUZZ, using a contained wordlist file. Requires a valid owner active grant and scope authorization."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url_template": {"type": "string", "description": "In-scope URL template containing FUZZ."},
                "wordlist": {"type": "string", "description": "Contained relative wordlist path under case_dir/workspace."},
                "method": {"type": "string", "enum": ["GET", "HEAD"]},
                "extra_args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["url_template", "wordlist"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="katana_scan",
        description=(
            "Crawl an in-scope URL with bounded depth through the scope proxy. "
            "Requires a valid owner active grant and scope authorization."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "In-scope seed URL."},
                "depth": {"type": "integer", "minimum": 1, "maximum": 3},
                "extra_args": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="semgrep_scan",
        description="Run offline Semgrep (--metrics=off) against a contained path under case_dir/workspace.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Contained relative path to scan (default '.')."},
                "config": {"type": "string", "description": "'auto' or a contained local rules path."},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="ast_grep_scan",
        description="Run ast-grep (with regex fallback) against a contained path under case_dir/workspace.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Contained relative path to scan (default '.')."},
                "use_fallback": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="gitleaks_scan",
        description="Run gitleaks/redacted secret scanning against a contained path under case_dir/workspace.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Contained relative path to scan (default '.')."},
                "use_fallback": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="slither_scan",
        description="Run offline Slither static analysis against a contained Solidity path under case_dir/workspace.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Contained relative path to analyze (default '.')."},
                "enable_fallback": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="foundry_test",
        description=(
            "Run offline/local-fork forge test inside a contained project directory. "
            "Live broadcast, signing flags, non-loopback RPC/fork URLs, and path-overriding flags are refused."
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Contained Foundry project directory (default '.')."},
                "match_test": {"type": "string"},
                "fork_url": {"type": "string", "description": "Optional loopback anvil/fork URL only."},
                "extra_args": {"type": "array", "items": {"type": "string"}},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="js_extract",
        description=(
            "Statically extract API routes, GraphQL operations, hidden params, source maps, and "
            "redacted possible secrets from contained JS/TS files or a contained directory."
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Contained relative file or directory path."},
                "source_url": {"type": "string", "description": "Optional source URL label."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="write_file",
        description=(
            "Write a UTF-8 text file contained under case_dir (max 512KB). Rejects absolute paths, "
            "path traversal, symlinks, and secret/config paths such as .env, auth.json, *.key, *.pem, and state/secrets."
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Contained relative file path."},
                "content": {"type": "string"},
                "create_parents": {"type": "boolean", "description": "Create missing parent directories within case_dir (default true)."},
            },
            "required": ["path", "content"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="edit_file",
        description=(
            "Edit a contained UTF-8 regular file under case_dir by replacing an exact old_string that "
            "must occur exactly once. Rejects absolute paths, traversal, symlinks, secret paths, and oversized results."
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Contained relative file path."},
                "old_string": {"type": "string"},
                "new_string": {"type": "string"},
            },
            "required": ["path", "old_string", "new_string"],
            "additionalProperties": False,
        },
    ),
)

_TOOL_NAMES = frozenset(d.name for d in SAFE_TYPED_TOOL_DEFINITIONS)

__all__ = [
    "MAX_WRITE_BYTES",
    "SAFE_TYPED_TOOL_DEFINITIONS",
    "SafeToolError",
    "SafeTypedTools",
]
