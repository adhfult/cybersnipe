"""Safe typed tool bridge for the NativeHarness autonomous researcher.

Exposes the existing typed security SDKs plus contained general HTTP/file tools
to an LLM through provider-neutral :class:`bounty_hunter.llm.types.ToolDef`
definitions and an async ``execute(name, args)`` method matching NativeHarness.

Safety model (fail closed):
- Active network tools (including ``http_request``) require a valid owner active
  grant **and** a valid ``scope.json`` authorization for every target URL.  They
  are paced per host through :class:`bounty_hunter.security.scope_guard.RateLimiter`
  and always route through the grant's explicit loopback proxy.
- Local read-only tools only operate on regular files/directories contained
  under ``case_dir``/``workspace``.  Path traversal and symlinks are rejected;
  listing skips symlinks and denied secret paths instead of following them.
- File write/edit/move/delete tools are contained under ``case_dir``, reject
  symlinks, reject secret/config/protected paths, and enforce bounded sizes.
- Importing this module never resolves binaries or performs network I/O.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import math
import os
import re
import stat
import threading
import time
import urllib.parse
from dataclasses import asdict, is_dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.core.models import ProgramDetail, ProgramSummary, ScopeAsset
from bounty_hunter.llm.types import ToolDef
from bounty_hunter.security import active_grant, scope_guard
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
MAX_HTTP_BODY_BYTES = 256 * 1024
MAX_HTTP_RESPONSE_BYTES = 16 * 1024
MAX_PROTOCOL_RESPONSE_BYTES = 128 * 1024
DEFAULT_HTTP_TIMEOUT_SECONDS = 15.0
MIN_HTTP_TIMEOUT_SECONDS = 0.1
MAX_HTTP_TIMEOUT_SECONDS = 60.0
MAX_HTTP_HEADERS = 50
MAX_HTTP_HEADER_NAME_LENGTH = 100
MAX_HTTP_HEADER_VALUE_LENGTH = 4096
MAX_RESPONSE_HEADERS = 100
MAX_RESPONSE_HEADER_VALUE_CHARS = 2048
DEFAULT_LIST_RESULTS = 200
MAX_LIST_RESULTS = 1000
MAX_GLOB_LENGTH = 300

BROWSER_JOB_ACTIONS = frozenset(
    {
        "extract_policy",
        "collect_endpoints",
        "inspect_dom",
        "verify_client_sink",
    }
)
BROWSER_JOB_MODES = frozenset({"inspect_and_draft", "scout", "active_test"})
BROWSER_JOB_BLOCKED_ACTIONS = frozenset({"stage_submission_draft"})
BROWSER_JOB_BLOCKED_MODES = frozenset({"submit"})
DEFAULT_BROWSER_TIMEOUT_SECONDS = 20.0
MIN_BROWSER_TIMEOUT_SECONDS = 0.1
MAX_BROWSER_TIMEOUT_SECONDS = 60.0
MAX_BROWSER_TEXT_CHARS = MAX_OUTPUT_CHARS
MAX_BROWSER_TITLE_CHARS = 300
MAX_BROWSER_ENDPOINTS = 100
MAX_BROWSER_ENDPOINT_CHARS = 500
MAX_BROWSER_AUDIT_EVENTS = 100
MAX_BROWSER_STRUCT_CHARS = 8192
MAX_BROWSER_STRUCT_ITEMS = 100
MAX_BROWSER_STRUCT_STR = 1000

MIN_STATEFUL_TIMEOUT_SECONDS = 0.1
MAX_STATEFUL_TIMEOUT_SECONDS = 30.0
DEFAULT_STATEFUL_TIMEOUT_SECONDS = 10.0
MAX_STATEFUL_REPORT_CHARS = 32768
MAX_STATEFUL_STRUCT_ITEMS = 100
MAX_STATEFUL_STRUCT_STR = 1000
MAX_STATEFUL_STRUCT_DEPTH = 10

_SAFE_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
_MUTATING_HTTP_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_FORBIDDEN_REQUEST_HEADERS = frozenset(
    {
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "expect",
    }
)
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")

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


_COOKIE_HEADER_RE = re.compile(r"(?i)\b(set-cookie|cookie)(\s*:\s*)([^;\r\n]+)")
_STATEFUL_KV_REDACT_RE = re.compile(
    r"(?i)((?:token|secret|password|passwd|session|csrf|state|code|auth|sid)"
    r"[\"']?\s*[:=]\s*[\"']?)([^\"'\s,&;]{3,})"
)
_STATEFUL_QUERY_REDACT_RE = re.compile(r"([?&][^=\s&?#]+=)([^&\s#)]+)")


def _redact_finding_text(text: str) -> str:
    """Redact secret tokens and raw cookie values from finding text."""
    redacted = redact_secrets(text)
    return _COOKIE_HEADER_RE.sub(r"\1\2[REDACTED:COOKIE]", redacted)


def _collect_stateful_sensitive_values(scenario: Any) -> tuple[str, ...]:
    """Collect bounded string values from a scenario that must never be echoed."""
    values: list[str] = []
    seen: set[str] = set()

    def _add(value: Any) -> None:
        if isinstance(value, str):
            if 3 <= len(value) <= 4096 and value not in seen:
                seen.add(value)
                values.append(value)
            return
        if isinstance(value, Mapping):
            for item in value.values():
                _add(item)
            return
        if isinstance(value, (list, tuple)):
            for item in value:
                _add(item)

    if isinstance(scenario, Mapping):
        _add(scenario.get("variables"))
        identities = scenario.get("identities")
        if isinstance(identities, Mapping):
            for identity in identities.values():
                if isinstance(identity, Mapping):
                    _add(identity.get("cookies"))
                    _add(identity.get("headers"))
    values.sort(key=len, reverse=True)
    return tuple(values)


def _redact_stateful_text(text: str, sensitive: Sequence[str]) -> str:
    redacted = _redact_finding_text(str(text))
    redacted = _STATEFUL_KV_REDACT_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _STATEFUL_QUERY_REDACT_RE.sub(r"\1[REDACTED]", redacted)
    for value in sensitive:
        if value and value in redacted:
            redacted = redacted.replace(value, "[REDACTED:SECRET]")
    return redacted


def _scrub_stateful_value(value: Any, sensitive: Sequence[str], *, _depth: int = 0) -> Any:
    if _depth > 20:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for raw_key, raw_value in value.items():
            raw_key_text = str(raw_key)
            key = _redact_stateful_text(raw_key_text, sensitive)[:200]
            if raw_key_text == "body_snippet" and raw_value:
                # Raw response snippets can contain credentials or tenant data
                # that were not known in advance; never return their contents.
                out[key] = "[EVIDENCE_REDACTED]"
                continue
            out[key] = _scrub_stateful_value(raw_value, sensitive, _depth=_depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_scrub_stateful_value(item, sensitive, _depth=_depth + 1) for item in value]
    if isinstance(value, Path):
        return _redact_stateful_text(str(value), sensitive)
    if isinstance(value, str):
        return _redact_stateful_text(value, sensitive)
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if is_dataclass(value):
        return _scrub_stateful_value(asdict(value), sensitive, _depth=_depth + 1)
    return _scrub_stateful_value(_json_safe(value), sensitive, _depth=_depth + 1)


def _compact_stateful_result(result: Mapping[str, Any], *, max_chars: int) -> dict[str, Any]:
    """Return a bounded, deterministic summary when the full report exceeds *max_chars*."""
    steps_raw = result.get("steps")
    step_list = list(steps_raw) if isinstance(steps_raw, list) else []
    compact: dict[str, Any] = {
        "ok": bool(result.get("ok")),
        "tool": "stateful_scenario",
        "truncated": True,
        "output_truncated": True,
        "steps_count": len(step_list),
    }
    for key in ("name", "program_key", "authorization", "limits", "assertions"):
        if key in result:
            compact[key] = result[key]
    variables = result.get("variables")
    if isinstance(variables, list):
        compact["variables"] = variables[:200]
        if len(variables) > 200:
            compact["variables_truncated"] = True
    errors = result.get("errors")
    if isinstance(errors, list):
        compact["errors"] = [
            item[:300] if isinstance(item, str) else item for item in errors[:20]
        ]
        if len(errors) > 20:
            compact["errors_truncated"] = True
    races = result.get("race_observations")
    if isinstance(races, list):
        compact["race_observations"] = races[:10]

    kept: list[dict[str, Any]] = []
    step_keys = (
        "index",
        "name",
        "kind",
        "identity",
        "method",
        "url",
        "status",
        "sent",
        "ok",
        "skipped",
        "count",
        "workers",
        "barrier",
    )
    for step in step_list:
        if not isinstance(step, Mapping):
            continue
        summary: dict[str, Any] = {}
        for key in step_keys:
            if key not in step:
                continue
            value = step[key]
            if isinstance(value, str) and len(value) > 500:
                value = value[:500]
            summary[key] = value
        step_errors = step.get("errors")
        if isinstance(step_errors, list):
            summary["errors"] = [
                item[:200] if isinstance(item, str) else item for item in step_errors[:5]
            ]
        step_assertions = step.get("assertions")
        if isinstance(step_assertions, list):
            summary["assertions"] = step_assertions[:5]
        trial = dict(compact)
        trial["steps"] = kept + [summary]
        try:
            trial_len = len(json.dumps(trial, sort_keys=True, ensure_ascii=False))
        except (TypeError, ValueError):
            trial_len = max_chars + 1
        if trial_len > max_chars - 64:
            compact["steps_truncated"] = True
            break
        kept.append(summary)
    compact["steps"] = kept
    if len(kept) < len(step_list):
        compact["steps_truncated"] = True
    try:
        encoded = json.dumps(compact, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        encoded = "x" * (max_chars + 1)
    if len(encoded) <= max_chars:
        return compact
    return {
        "ok": bool(result.get("ok")),
        "tool": "stateful_scenario",
        "name": compact.get("name"),
        "program_key": compact.get("program_key"),
        "steps_count": len(step_list),
        "steps_truncated": True,
        "truncated": True,
        "output_truncated": True,
        "error": "stateful scenario report exceeded output size bound",
    }


def _bound_stateful_result(
    result: Mapping[str, Any],
    sensitive: Sequence[str],
) -> dict[str, Any]:
    """Deeply redact, JSON-safely bound, and flag a stateful scenario report."""
    scrubbed = _scrub_stateful_value(result, sensitive)
    if not isinstance(scrubbed, Mapping):
        scrubbed = {"value": scrubbed}
    bounded, truncated = _bounded_redacted_value(
        scrubbed,
        max_str=MAX_STATEFUL_STRUCT_STR,
        max_items=MAX_STATEFUL_STRUCT_ITEMS,
        max_depth=MAX_STATEFUL_STRUCT_DEPTH,
    )
    if not isinstance(bounded, Mapping):
        bounded = {"value": bounded}
        truncated = True
    out = dict(bounded)
    out["tool"] = "stateful_scenario"
    out["ok"] = bool(out.get("ok"))
    out["truncated"] = bool(out.get("truncated")) or bool(truncated)
    try:
        encoded = json.dumps(out, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        return _compact_stateful_result(out, max_chars=MAX_STATEFUL_REPORT_CHARS)
    if len(encoded) > MAX_STATEFUL_REPORT_CHARS:
        out = _compact_stateful_result(out, max_chars=MAX_STATEFUL_REPORT_CHARS)
    return out


def _bound_tool_result(
    result: Mapping[str, Any],
    tool: str,
    *,
    sensitive: Sequence[str] = (),
) -> dict[str, Any]:
    """Deeply redact, JSON-safely bound, and label a non-stateful tool result."""
    value: Any = result
    if sensitive:
        value = _scrub_stateful_value(value, sensitive)
    bounded, truncated = _bounded_redacted_value(
        value,
        max_str=MAX_STATEFUL_STRUCT_STR,
        max_items=MAX_STATEFUL_STRUCT_ITEMS,
        max_depth=MAX_STATEFUL_STRUCT_DEPTH,
    )
    if not isinstance(bounded, Mapping):
        bounded = {"value": bounded}
        truncated = True
    out = dict(bounded)
    out["tool"] = tool
    out["ok"] = bool(out.get("ok", True))
    out["truncated"] = bool(out.get("truncated")) or bool(truncated)
    return out


def _redact_json_value(value: Any) -> Any:
    """Recursively redact secrets from string keys and values in JSON-like data."""
    if isinstance(value, Mapping):
        return {
            _redact_finding_text(str(k)): _redact_json_value(v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_redact_json_value(v) for v in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, str):
        return _redact_finding_text(value)
    if is_dataclass(value):
        return _redact_json_value(asdict(value))
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return _redact_json_value(_json_safe(value))


def _bounded_redacted_value(
    value: Any,
    *,
    max_str: int = MAX_BROWSER_STRUCT_STR,
    max_items: int = MAX_BROWSER_STRUCT_ITEMS,
    max_depth: int = 5,
    _depth: int = 0,
) -> tuple[Any, bool]:
    """Return a JSON-safe, secret-redacted, bounded copy of *value* and a truncation flag."""
    if _depth > max_depth:
        return "[TRUNCATED]", True
    if value is None or isinstance(value, (bool, int, float)):
        return value, False
    if isinstance(value, str):
        redacted = _redact_finding_text(value)
        if len(redacted) > max_str:
            return redacted[:max_str], True
        return redacted, False
    if isinstance(value, Path):
        return _bounded_redacted_value(str(value), max_str=max_str, max_items=max_items, max_depth=max_depth, _depth=_depth)
    if is_dataclass(value):
        return _bounded_redacted_value(
            asdict(value),
            max_str=max_str,
            max_items=max_items,
            max_depth=max_depth,
            _depth=_depth + 1,
        )
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        truncated = False
        items = list(value.items())
        for idx, (raw_key, raw_val) in enumerate(items):
            if idx >= max_items:
                out["_truncated"] = True
                truncated = True
                break
            key = _redact_finding_text(str(raw_key))
            if len(key) > 200:
                key = key[:200]
                truncated = True
            clean_val, was_truncated = _bounded_redacted_value(
                raw_val,
                max_str=max_str,
                max_items=max_items,
                max_depth=max_depth,
                _depth=_depth + 1,
            )
            out[key] = clean_val
            truncated = truncated or was_truncated
        return out, truncated
    if isinstance(value, (list, tuple, set, frozenset)):
        seq = list(value)
        out_list: list[Any] = []
        truncated = False
        for idx, item in enumerate(seq):
            if idx >= max_items:
                out_list.append("[TRUNCATED]")
                truncated = True
                break
            clean_item, was_truncated = _bounded_redacted_value(
                item,
                max_str=max_str,
                max_items=max_items,
                max_depth=max_depth,
                _depth=_depth + 1,
            )
            out_list.append(clean_item)
            truncated = truncated or was_truncated
        return out_list, truncated
    return _bounded_redacted_value(
        _json_safe(value),
        max_str=max_str,
        max_items=max_items,
        max_depth=max_depth,
        _depth=_depth + 1,
    )


def _bounded_browser_mapping(
    value: Any,
    *,
    max_chars: int = MAX_BROWSER_STRUCT_CHARS,
) -> tuple[dict[str, Any], bool]:
    """Return a bounded redacted object for browser result mappings."""
    if not value:
        return {}, False
    bounded, truncated = _bounded_redacted_value(value)
    if isinstance(bounded, Mapping):
        out = dict(bounded)
    else:
        out = {"value": bounded}
    try:
        encoded = json.dumps(out, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        return {"truncated": True, "preview": str(out)[:max_chars]}, True
    if len(encoded) > max_chars:
        return {"truncated": True, "preview": encoded[:max_chars]}, True
    return out, truncated


def _secret_path_reason(parts: Sequence[str]) -> Optional[tuple[str, str]]:
    """Return ``(message, code)`` when *parts* names a denied secret/protected path."""
    lowered = tuple(str(p).lower() for p in parts if str(p) not in ("", "."))
    if not lowered:
        return None
    base = lowered[-1]
    if base == ".env" or base.startswith(".env."):
        return (f"path {base!r} is a denied secret file", "secret_path")
    if base in _DENIED_BASENAMES:
        return (f"path {base!r} is a denied secrets/auth/config file", "secret_path")
    if any(base.endswith(suffix) for suffix in _DENIED_SUFFIXES):
        return (f"path {base!r} has a denied key/certificate suffix", "secret_path")
    if "secrets" in lowered:
        return ("paths under secrets/ are denied", "secret_path")
    for idx in range(len(lowered) - 1):
        if (lowered[idx], lowered[idx + 1]) in _DENIED_PATH_PAIRS:
            return (
                f"path {'/'.join(lowered[idx:idx + 2])!r} is a denied protected state path",
                "secret_path",
            )
    if lowered in (("scope.json",), ("researcher-scope.json",)):
        return (f"path {lowered[0]!r} is a protected scope file", "protected_path")
    return None


def _is_denied_secret_path(parts: Sequence[str]) -> bool:
    return _secret_path_reason(parts) is not None


def _check_no_secret_path(parts: Sequence[str]) -> None:
    reason = _secret_path_reason(parts)
    if reason is not None:
        message, code = reason
        raise SafeToolError(message, code=code, status=403)


def _parse_http_headers(
    raw: Any,
    *,
    label: str = "headers",
    forbidden_names: frozenset[str] = frozenset(),
) -> dict[str, str]:
    """Validate a bounded string->string header mapping without secret leakage."""
    if raw is None:
        return {}
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Mapping):
        raise SafeToolError(f"{label} must be an object of string header names to values", code="invalid_arguments", status=400)
    if len(raw) > MAX_HTTP_HEADERS:
        raise SafeToolError(f"too many {label} (limit {MAX_HTTP_HEADERS})", code="invalid_arguments", status=400)
    clean: dict[str, str] = {}
    seen_lower: set[str] = set()
    for raw_name, raw_value in raw.items():
        if not isinstance(raw_name, str) or not isinstance(raw_value, str):
            raise SafeToolError(f"{label} names and values must be strings", code="invalid_arguments", status=400)
        name = raw_name.strip()
        if (
            not name
            or len(name) > MAX_HTTP_HEADER_NAME_LENGTH
            or not _HEADER_NAME_RE.fullmatch(name)
        ):
            raise SafeToolError(f"invalid header name in {label}", code="invalid_arguments", status=400)
        if (
            len(raw_value) > MAX_HTTP_HEADER_VALUE_LENGTH
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_value)
        ):
            raise SafeToolError(f"invalid header value for {name!r}", code="invalid_arguments", status=400)
        lower = name.lower()
        if lower in seen_lower:
            raise SafeToolError(f"duplicate header name {name!r}", code="invalid_arguments", status=400)
        seen_lower.add(lower)
        if lower in forbidden_names:
            raise SafeToolError(
                f"header {name!r} is forbidden or would override a safe-harbor header",
                code="header_denied",
                status=403,
            )
        clean[name] = raw_value
    return clean


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    out: list[str] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            if i + 1 < len(pattern) and pattern[i + 1] == "*":
                i += 2
                while i < len(pattern) and pattern[i] == "*":
                    i += 1
                if i < len(pattern) and pattern[i] == "/":
                    out.append("(?:.*/)?")
                    i += 1
                else:
                    out.append(".*")
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < len(pattern) and pattern[j] in "!^":
                j += 1
            if j < len(pattern) and pattern[j] == "]":
                j += 1
            while j < len(pattern) and pattern[j] != "]":
                j += 1
            if j >= len(pattern):
                out.append(r"\[")
                i += 1
            else:
                stuff = pattern[i + 1 : j]
                if stuff.startswith("!"):
                    stuff = "^" + stuff[1:]
                elif stuff.startswith("^"):
                    stuff = r"\^" + stuff[1:]
                out.append("[" + stuff + "]")
                i = j + 1
        else:
            out.append(re.escape(ch))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _parse_list_glob(raw: Any) -> Optional[tuple[re.Pattern[str], bool]]:
    if raw is None:
        return None
    if not isinstance(raw, str):
        raise SafeToolError("glob must be a string", code="invalid_arguments", status=400)
    pattern = raw.strip()
    if not pattern or len(pattern) > MAX_GLOB_LENGTH or "\x00" in pattern or "\\" in pattern:
        raise SafeToolError("glob must be a non-empty bounded relative pattern", code="invalid_arguments", status=400)
    if pattern.startswith("/") or ".." in pattern.split("/"):
        raise SafeToolError(f"glob must be relative without traversal: {raw!r}", code="path_denied", status=403)
    return _glob_to_regex(pattern), "/" in pattern


def _glob_matches(compiled: Optional[tuple[re.Pattern[str], bool]], rel_path: str) -> bool:
    if compiled is None:
        return True
    regex, has_slash = compiled
    if has_slash:
        return bool(regex.fullmatch(rel_path))
    return bool(regex.fullmatch(rel_path.rsplit("/", 1)[-1]) or regex.fullmatch(rel_path))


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
        http_client_factory: Any = None,
        browser_job_runner: Any = None,
        browser_engine: Any = None,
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
        self._limiter_lock = threading.RLock()
        self._pacing_interval = float(pacing_interval) if pacing_interval is not None else None
        self._clock = clock
        self._sleep = sleep
        self._now = now
        self.max_file_bytes = min(max(1, int(max_file_bytes)), MAX_WRITE_BYTES)
        self._http_client_factory = http_client_factory

        overrides = dict(sdk_overrides or {})
        self._browser_job_runner = (
            browser_job_runner
            if browser_job_runner is not None
            else overrides.get("browser_job_runner")
        )
        self._browser_engine = (
            browser_engine
            if browser_engine is not None
            else overrides.get("browser_engine")
        )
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
        has_persistent_marker = (
            doc.get("persistent") is True
            or doc.get("approval_source") is not None
            or doc.get("blanket_approval") is not None
        )
        persistent = False
        if "expires_at" in doc:
            if has_persistent_marker:
                raise SafeToolError(
                    "active grant cannot mix expires_at with persistent/blanket approval markers",
                    code="invalid_grant",
                    status=403,
                )
            if active_grant.blanket_approval_present(self.workspace_root):
                raise SafeToolError(
                    "persistent blanket approval is active; expiring grant fallback is disabled",
                    code="invalid_grant",
                    status=403,
                )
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
        else:
            persistent = True
            if doc.get("persistent") is not True:
                raise SafeToolError(
                    "persistent active grant must carry persistent: true",
                    code="invalid_grant",
                    status=403,
                )
            if (
                doc.get("approval_source") != active_grant.BLANKET_APPROVAL_NAME
                and doc.get("blanket_approval") != active_grant.BLANKET_APPROVAL_NAME
            ):
                raise SafeToolError(
                    f"persistent active grant must reference {active_grant.BLANKET_APPROVAL_NAME}",
                    code="invalid_grant",
                    status=403,
                )
            try:
                granted = scope_guard.parse_time(doc.get("granted_at"), "grant.granted_at")
            except ValueError as exc:
                raise SafeToolError(f"active grant timestamps invalid: {exc}", code="invalid_grant", status=403) from exc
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
        if persistent:
            try:
                checked = active_grant.validate_persistent_grant(
                    doc,
                    workspace=self.workspace_root,
                    now=now,
                )
            except GrantError as exc:
                raise SafeToolError(
                    f"persistent active grant invalid: {exc}",
                    code="invalid_grant",
                    status=403,
                ) from exc
            rate_limits = checked["rate_limits"]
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

    @staticmethod
    def _grant_document_allows_method(doc: Mapping[str, Any], url: str, method: str) -> bool:
        """Fail closed unless a raw grant document authorizes *method* for *url*."""
        try:
            parsed = urllib.parse.urlsplit(url)
        except ValueError:
            return False
        host = (parsed.hostname or "").lower()
        if not host:
            return False
        origin = f"https://{host}"
        path = parsed.path or "/"
        assets = doc.get("eligible_http_assets")
        if not isinstance(assets, list) or not assets:
            return False
        candidates: list[Mapping[str, Any]] = []
        for item in assets:
            if not isinstance(item, Mapping):
                return False
            item_origin = item.get("origin")
            if not isinstance(item_origin, str):
                return False
            if item_origin.rstrip("/").lower() != origin:
                continue
            paths = item.get("paths")
            if not isinstance(paths, list) or not paths:
                return False
            if not all(isinstance(prefix, str) for prefix in paths):
                return False
            if any(path.startswith(prefix) for prefix in paths):
                candidates.append(item)
        if not candidates:
            return False
        for item in candidates:
            excluded = item.get("excluded_paths") or []
            if not isinstance(excluded, list) or not all(isinstance(prefix, str) for prefix in excluded):
                return False
            if any(path.startswith(prefix) for prefix in excluded):
                return False
        permitted: set[str] = set()
        for item in candidates:
            raw_methods = item.get("methods")
            if raw_methods is None:
                permitted.update(("GET", "HEAD"))
            elif isinstance(raw_methods, list) and raw_methods:
                for entry in raw_methods:
                    if not isinstance(entry, str):
                        return False
                    clean = entry.strip().upper()
                    if not clean or clean not in _SAFE_HTTP_METHODS:
                        return False
                    permitted.add(clean)
            else:
                return False
        return method in permitted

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
            # Lazy limiter creation can run concurrently from stateful scenario
            # parallel groups; guard it so two threads cannot install separate
            # limiters and bypass per-host pacing.
            with self._limiter_lock:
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

    def _build_scoped_fetcher(
        self,
        *,
        label: str,
        default_timeout: float = 10.0,
        min_timeout: float = 0.1,
        max_timeout: float = 30.0,
        max_body_bytes: int = MAX_PROTOCOL_RESPONSE_BYTES,
        require_grant_doc: bool = False,
    ) -> tuple[Any, dict[str, Any], ActiveGrantConfig, dict[str, str], ProgramDetail]:
        """Build a fail-closed per-request fetcher plus validated program reference.

        Every request revalidates the active grant, the raw grant document methods
        (when a document is provided), scope authorization, method allowlists,
        safe-harbor headers, body bounds, and per-host pacing before transport.
        """
        live_cfg = self._require_grant_config()
        if require_grant_doc and not isinstance(self.active_grant, Mapping):
            raise SafeToolError(
                f"{label} requires a raw owner-approved active testing grant document",
                code="invalid_grant",
                status=403,
            )
        try:
            safe_harbor = _parse_http_headers(
                live_cfg.safe_harbor_headers,
                label="safe-harbor headers",
                forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
            )
        except SafeToolError as exc:
            raise SafeToolError(
                f"active grant safe-harbor headers invalid: {exc}",
                code="invalid_grant",
                status=403,
            ) from exc
        if not safe_harbor:
            raise SafeToolError(
                "active grant requires non-empty safe_harbor_headers",
                code="invalid_grant",
                status=403,
            )
        harbor_lower = {name.lower() for name in safe_harbor}

        if not isinstance(self.scope, Mapping) or not self.scope:
            raise SafeToolError(
                "active tool denied: missing or invalid scope authorization",
                code="missing_scope",
                status=403,
            )
        try:
            scope_dict = dict(self.scope)
            scope_guard.validate_scope(scope_dict)
            if scope_dict.get("status") != "active" or not scope_dict.get("allow_active_testing"):
                raise ValueError("active HTTP testing is not authorized by scope")
            scope_guard.check_fresh(scope_dict, now=self._now)
            scope_guard.min_interval(scope_dict, now=self._now)
            scope_guard.cash_eligible(scope_dict)
            key = scope_guard.program_key(scope_dict)
            platform, handle = key.split(":", 1)
            evaluated_assets = scope_guard.eligible_assets(scope_dict)
            verified_at = scope_guard.parse_time(scope_dict.get("verified_at"), "scope.verified_at")
            try:
                scope_hash = scope_guard.scope_hash(scope_dict)
            except (TypeError, ValueError):
                scope_hash = ""
            summary = ProgramSummary(
                platform=platform,
                handle=handle,
                name=str(scope_dict.get("program_name") or ""),
                program_url=str(scope_dict.get("program_url") or ""),
                policy_url=str(scope_dict.get("policy_url") or ""),
                submission_state="open",
                offers_bounties=True,
                has_live_surface=True,
                updated_at=verified_at,
            )
            program_assets = tuple(
                ScopeAsset(
                    platform=platform,
                    program_handle=handle,
                    asset_type="http",
                    identifier=str(asset["origin"]),
                    origin=str(asset["origin"]),
                    paths=tuple(asset.get("paths") or ()),
                    excluded_paths=tuple(asset.get("excluded_paths") or ()),
                    bounty_eligible=True,
                )
                for asset in evaluated_assets
            )
            raw_rate_limits = scope_dict.get("rate_limits")
            program = ProgramDetail(
                summary=summary,
                policy_evidence=str(scope_dict.get("policy_evidence") or ""),
                cash_paying=True,
                cash_bounty_verified=True,
                allow_active_testing=True,
                rate_limits=dict(raw_rate_limits) if isinstance(raw_rate_limits, Mapping) else {},
                required_headers=dict(safe_harbor),
                assets=program_assets,
                verified_at=verified_at,
                scope_hash=scope_hash,
            )
        except (ValueError, TypeError, KeyError) as exc:
            raise SafeToolError(
                f"scope authorization invalid for {label}: {exc}",
                code="scope_denied",
                status=403,
            ) from exc

        def adapter_fetcher(
            url: str,
            *,
            method: str = "GET",
            headers: Optional[Mapping[str, str]] = None,
            body: Any = None,
            timeout: float = default_timeout,
        ) -> tuple[int, dict[str, str], str]:
            if not isinstance(url, str) or not url.strip():
                raise SafeToolError(
                    f"{label} request requires a non-empty URL",
                    code="invalid_arguments",
                    status=400,
                )
            raw_url = url.strip()
            if len(raw_url) > MAX_URL_LENGTH or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw_url):
                raise SafeToolError(
                    f"{label} request URL is invalid",
                    code="scope_denied",
                    status=403,
                )
            try:
                parsed = urllib.parse.urlsplit(raw_url)
                parsed_port = parsed.port
            except ValueError as exc:
                raise SafeToolError(
                    f"{label} request URL is malformed",
                    code="scope_denied",
                    status=403,
                ) from exc
            if parsed.scheme.lower() != "https" or not parsed.hostname:
                raise SafeToolError(
                    f"{label} requires an absolute https URL with a host",
                    code="scope_denied",
                    status=403,
                )
            if (
                parsed.username is not None
                or parsed.password is not None
                or parsed_port is not None
                or parsed.fragment
            ):
                raise SafeToolError(
                    f"{label} URL must not include credentials, explicit port, or fragment",
                    code="scope_denied",
                    status=403,
                )
            if not isinstance(method, str):
                raise SafeToolError(
                    f"{label} requested an invalid HTTP method",
                    code="scope_denied",
                    status=403,
                )
            clean_method = method.strip().upper()
            if clean_method not in _SAFE_HTTP_METHODS:
                raise SafeToolError(
                    f"{label} requested an unsupported HTTP method",
                    code="scope_denied",
                    status=403,
                )
            request_cfg = self._require_grant_config()
            try:
                request_cfg.validate_target_url(raw_url)
            except ToolSafetyError as exc:
                raise SafeToolError(
                    f"active grant denied {label} request",
                    code="scope_denied",
                    status=403,
                ) from exc
            try:
                scope_guard.authorize(scope_dict, raw_url, now=self._now, method=clean_method)
            except (ValueError, TypeError) as exc:
                raise SafeToolError(
                    f"scope denied {label} request: {exc}",
                    code="scope_denied",
                    status=403,
                ) from exc
            if isinstance(self.active_grant, Mapping) and not self._grant_document_allows_method(
                self.active_grant, raw_url, clean_method
            ):
                raise SafeToolError(
                    f"active grant denied {label} HTTP method",
                    code="scope_denied",
                    status=403,
                )
            request_headers = _parse_http_headers(
                headers,
                label=f"{label} headers",
                forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
            )
            merged_headers = {
                name: value
                for name, value in request_headers.items()
                if name.lower() not in harbor_lower
            }
            merged_headers.update(safe_harbor)
            if body is None:
                data: Optional[bytes] = None
            elif isinstance(body, (bytes, bytearray)):
                data = bytes(body)
            elif isinstance(body, str):
                data = body.encode("utf-8")
            else:
                raise SafeToolError(
                    f"{label} request body must be text or bytes",
                    code="invalid_arguments",
                    status=400,
                )
            if data is not None and len(data) > MAX_HTTP_BODY_BYTES:
                raise SafeToolError(
                    f"{label} request body exceeds max size ({MAX_HTTP_BODY_BYTES} bytes)",
                    code="size_limit",
                    status=413,
                )
            if timeout is None:
                timeout_value = default_timeout
            else:
                if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                    raise SafeToolError(
                        "timeout_seconds must be a number",
                        code="invalid_arguments",
                        status=400,
                    )
                timeout_value = float(timeout)
                if not math.isfinite(timeout_value) or timeout_value <= 0:
                    raise SafeToolError(
                        "timeout_seconds must be positive and finite",
                        code="invalid_arguments",
                        status=400,
                    )
                timeout_value = min(max(timeout_value, min_timeout), max_timeout)
            self._pace(request_cfg, [raw_url])
            try:
                status, response_headers, _location, body_bytes, _truncated = self._http_send(
                    cfg=request_cfg,
                    method=clean_method,
                    url=raw_url,
                    headers=merged_headers,
                    data=data,
                    timeout=timeout_value,
                    max_body_bytes=max_body_bytes,
                )
            except SafeToolError as exc:
                if exc.code in {"timeout", "proxy_error", "connection_error", "request_error"}:
                    return 0, {}, ""
                raise
            return status, response_headers, body_bytes.decode("utf-8", "replace")

        return adapter_fetcher, scope_dict, live_cfg, safe_harbor, program

    # ------------------------------------------------------------------
    # General active HTTP tool (proxy + grant + scope enforced)
    # ------------------------------------------------------------------
    @staticmethod
    def _extract_http_response(
        response: Any,
        *,
        max_body_bytes: int = MAX_HTTP_RESPONSE_BYTES,
    ) -> tuple[int, dict[str, str], Optional[str], bytes, bool]:
        try:
            body_limit = max(0, min(int(max_body_bytes), MAX_PROTOCOL_RESPONSE_BYTES))
        except (TypeError, ValueError):
            body_limit = MAX_HTTP_RESPONSE_BYTES
        try:
            status = int(getattr(response, "status_code", 0) or 0)
        except (TypeError, ValueError):
            status = 0
        raw_headers: list[tuple[Any, Any]] = []
        headers_obj = getattr(response, "headers", None)
        if headers_obj is not None:
            if hasattr(headers_obj, "multi_items") and callable(headers_obj.multi_items):
                raw_headers = list(headers_obj.multi_items())
            elif isinstance(headers_obj, Mapping):
                raw_headers = list(headers_obj.items())
            elif hasattr(headers_obj, "items"):
                try:
                    raw_headers = list(headers_obj.items())
                except Exception:  # noqa: BLE001 - malformed response headers are ignored
                    raw_headers = []
        response_headers: dict[str, str] = {}
        for raw_key, raw_val in raw_headers:
            key = str(raw_key).strip().lower()
            if not key:
                continue
            value = redact_secrets(str(raw_val))[:MAX_RESPONSE_HEADER_VALUE_CHARS]
            if key in response_headers:
                combined = f"{response_headers[key]}, {value}"
                response_headers[key] = combined[:MAX_RESPONSE_HEADER_VALUE_CHARS]
            elif len(response_headers) < MAX_RESPONSE_HEADERS:
                response_headers[key] = value
        body = bytearray()
        truncated = False
        iter_bytes = getattr(response, "iter_bytes", None)
        if callable(iter_bytes):
            for chunk in iter_bytes():
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", "replace")
                else:
                    chunk = bytes(chunk)
                remaining = body_limit - len(body)
                if remaining <= 0:
                    truncated = True
                    break
                if len(chunk) > remaining:
                    body.extend(chunk[:remaining])
                    truncated = True
                    break
                body.extend(chunk)
        else:
            content = getattr(response, "content", b"")
            if isinstance(content, str):
                content = content.encode("utf-8", "replace")
            content = bytes(content or b"")
            if len(content) > body_limit:
                truncated = True
                content = content[:body_limit]
            body.extend(content)
        try:
            declared = int(response_headers.get("content-length", ""))
            if declared > len(body):
                truncated = True
        except (TypeError, ValueError):
            pass
        return status, response_headers, response_headers.get("location"), bytes(body), truncated

    @staticmethod
    def _classify_http_error(exc: Exception) -> SafeToolError:
        name = type(exc).__name__
        module = type(exc).__module__
        low = name.lower()
        if "timeout" in low:
            code, status = "timeout", 504
        elif "proxy" in low:
            code, status = "proxy_error", 502
        elif "connect" in low or "network" in low:
            code, status = "connection_error", 502
        else:
            code, status = "request_error", 502
        return SafeToolError(
            f"http request failed ({module}.{name})",
            code=code,
            status=status,
        )

    def _http_send(
        self,
        *,
        cfg: ActiveGrantConfig,
        method: str,
        url: str,
        headers: Mapping[str, str],
        data: Optional[bytes],
        timeout: float,
        max_body_bytes: int = MAX_HTTP_RESPONSE_BYTES,
    ) -> tuple[int, dict[str, str], Optional[str], bytes, bool]:
        client_kwargs = {
            "proxy": cfg.proxy_url,
            "follow_redirects": False,
            "timeout": timeout,
            "trust_env": False,
        }
        try:
            if self._http_client_factory is not None:
                client = self._http_client_factory(**client_kwargs)
            else:
                import httpx  # imported lazily: no I/O at module import time

                client = httpx.Client(**client_kwargs)
        except Exception as exc:  # noqa: BLE001 - setup failures are classified safely
            raise SafeToolError(
                f"http client setup failed ({type(exc).__name__})",
                code="request_error",
                status=502,
            ) from exc
        try:
            stream = getattr(client, "stream", None)
            if callable(stream):
                with stream(method, url, headers=headers, content=data) as response:
                    return self._extract_http_response(
                        response, max_body_bytes=max_body_bytes
                    )
            response = client.request(method, url, headers=headers, content=data)
            return self._extract_http_response(response, max_body_bytes=max_body_bytes)
        except SafeToolError:
            raise
        except Exception as exc:  # noqa: BLE001 - never leak raw headers/secrets
            raise self._classify_http_error(exc) from exc
        finally:
            close = getattr(client, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:  # noqa: BLE001 - best-effort cleanup
                    pass

    def _impl_http_request(
        self,
        url: Any = None,
        method: Any = "GET",
        headers: Any = None,
        body: Any = None,
        timeout_seconds: Any = None,
    ) -> dict[str, Any]:
        if not isinstance(url, str) or not url.strip():
            raise SafeToolError("url must be a non-empty string", code="invalid_arguments", status=400)
        raw_url = url.strip()
        if len(raw_url) > MAX_URL_LENGTH or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw_url):
            raise SafeToolError("invalid URL", code="invalid_arguments", status=400)
        parsed = urllib.parse.urlsplit(raw_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise SafeToolError(
                "url must be an absolute http(s) URL with a host",
                code="invalid_arguments",
                status=400,
            )

        if method is None:
            method = "GET"
        if not isinstance(method, str):
            raise SafeToolError("method must be a string", code="invalid_arguments", status=400)
        clean_method = method.strip().upper()
        if clean_method not in _SAFE_HTTP_METHODS:
            raise SafeToolError(
                f"unsupported HTTP method {method!r}",
                code="invalid_arguments",
                status=400,
            )

        if timeout_seconds is None:
            timeout = DEFAULT_HTTP_TIMEOUT_SECONDS
        else:
            if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
                raise SafeToolError("timeout_seconds must be a number", code="invalid_arguments", status=400)
            timeout = float(timeout_seconds)
            if not math.isfinite(timeout) or timeout <= 0:
                raise SafeToolError("timeout_seconds must be positive and finite", code="invalid_arguments", status=400)
            timeout = min(max(timeout, MIN_HTTP_TIMEOUT_SECONDS), MAX_HTTP_TIMEOUT_SECONDS)

        if body is None:
            data: Optional[bytes] = None
        else:
            if not isinstance(body, str):
                raise SafeToolError("body must be a UTF-8 string", code="invalid_arguments", status=400)
            try:
                data = body.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise SafeToolError("body is not valid UTF-8 text", code="invalid_arguments", status=400) from exc
            if len(data) > MAX_HTTP_BODY_BYTES:
                raise SafeToolError(
                    f"body exceeds max size ({MAX_HTTP_BODY_BYTES} bytes)",
                    code="size_limit",
                    status=413,
                )

        model_headers = _parse_http_headers(
            headers,
            label="headers",
            forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
        )
        cfg, clean_urls = self._authorize_active_inputs([raw_url], method=clean_method)
        try:
            safe_harbor = _parse_http_headers(
                cfg.safe_harbor_headers,
                label="safe-harbor headers",
                forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
            )
        except SafeToolError as exc:
            raise SafeToolError(
                f"active grant safe-harbor headers invalid: {exc}",
                code="invalid_grant",
                status=403,
            ) from exc
        if not safe_harbor:
            raise SafeToolError(
                "active grant requires non-empty safe_harbor_headers",
                code="invalid_grant",
                status=403,
            )
        harbor_lower = {name.lower() for name in safe_harbor}
        for name in model_headers:
            if name.lower() in harbor_lower:
                raise SafeToolError(
                    f"header {name!r} cannot override a safe-harbor header",
                    code="header_denied",
                    status=403,
                )
        merged_headers = {**model_headers, **safe_harbor}

        self._pace(cfg, clean_urls)
        status, response_headers, location, body_bytes, truncated = self._http_send(
            cfg=cfg,
            method=clean_method,
            url=clean_urls[0],
            headers=merged_headers,
            data=data,
            timeout=timeout,
        )
        redacted_body = redact_secrets(body_bytes.decode("utf-8", "replace"))
        if len(redacted_body) > MAX_OUTPUT_CHARS:
            redacted_body = redacted_body[:MAX_OUTPUT_CHARS]
            truncated = True
        result: dict[str, Any] = {
            "ok": True,
            "tool": "http_request",
            "url": clean_urls[0],
            "method": clean_method,
            "status": status,
            "status_code": status,
            "headers": response_headers,
            "location": location,
            "redirected": False,
            "body": redacted_body,
            "bytes": len(body_bytes),
            "truncated": truncated,
        }
        # Online response signals + methodology cues are attached automatically
        # so the autonomous agent sees framework/error hints without a second
        # tool call.  Advisory only; never breaks a successful fetch.
        try:
            from bounty_hunter.discovery.response_signals import evaluate_signals

            header_text = "\n".join(
                f"{name}: {value}" for name, value in (response_headers or {}).items()
            )
            combined = f"{header_text}\n{redacted_body}".strip()
            signal_report = evaluate_signals(
                text=redacted_body,
                args_text=f"{clean_method} {clean_urls[0]}",
                result_text=combined,
            )
            hits = signal_report.get("signals") or []
            if hits:
                result["signals"] = [
                    {"name": hit.get("name"), "label": hit.get("label"), "snippet": hit.get("snippet")}
                    for hit in hits[:24]
                ]
            cues = signal_report.get("cues") or []
            if cues:
                result["playbook_cues"] = [
                    {
                        "playbook_id": cue.get("playbook_id"),
                        "name": cue.get("name"),
                        "summary": cue.get("summary"),
                        "related_skills": cue.get("related_skills", []),
                        "evidence": cue.get("evidence", ""),
                        "untrusted": True,
                    }
                    for cue in cues[:8]
                ]
        except Exception:  # noqa: BLE001 - advisory enrichment must not lose live data
            pass
        return result

    # ------------------------------------------------------------------
    # Deterministic protocol exposure scanner (delegates to discovery)
    # ------------------------------------------------------------------
    def _impl_protocol_scan(
        self,
        target: Any = None,
        urls: Any = None,
    ) -> dict[str, Any]:
        raw_urls = _collect_urls(target, urls, label="target", max_items=MAX_TARGETS)

        cfg: Optional[ActiveGrantConfig] = None
        clean_urls: list[str] = []
        for raw_url in raw_urls:
            cfg, clean = self._authorize_active_inputs([raw_url], method="GET")
            clean_urls.extend(clean)
        if cfg is None:
            raise SafeToolError("at least one target URL is required", code="invalid_arguments", status=400)

        try:
            safe_harbor = _parse_http_headers(
                cfg.safe_harbor_headers,
                label="safe-harbor headers",
                forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
            )
        except SafeToolError as exc:
            raise SafeToolError(
                f"active grant safe-harbor headers invalid: {exc}",
                code="invalid_grant",
                status=403,
            ) from exc
        if not safe_harbor:
            raise SafeToolError(
                "active grant requires non-empty safe_harbor_headers",
                code="invalid_grant",
                status=403,
            )
        harbor_lower = {name.lower() for name in safe_harbor}

        if not isinstance(self.scope, Mapping) or not self.scope:
            raise SafeToolError(
                "active tool denied: missing or invalid scope authorization",
                code="missing_scope",
                status=403,
            )
        try:
            scope_dict = dict(self.scope)
            scope_guard.validate_scope(scope_dict)
            key = scope_guard.program_key(scope_dict)
            platform, handle = key.split(":", 1)
            evaluated_assets = scope_guard.eligible_assets(scope_dict)
            verified_at = scope_guard.parse_time(scope_dict.get("verified_at"), "scope.verified_at")
            try:
                scope_hash = scope_guard.scope_hash(scope_dict)
            except (TypeError, ValueError):
                scope_hash = ""
            summary = ProgramSummary(
                platform=platform,
                handle=handle,
                name=str(scope_dict.get("program_name") or ""),
                program_url=str(scope_dict.get("program_url") or ""),
                policy_url=str(scope_dict.get("policy_url") or ""),
                submission_state="open",
                offers_bounties=True,
                has_live_surface=True,
                updated_at=verified_at,
            )
            program_assets = tuple(
                ScopeAsset(
                    platform=platform,
                    program_handle=handle,
                    asset_type="http",
                    identifier=str(asset["origin"]),
                    origin=str(asset["origin"]),
                    paths=tuple(asset.get("paths") or ()),
                    excluded_paths=tuple(asset.get("excluded_paths") or ()),
                    bounty_eligible=True,
                )
                for asset in evaluated_assets
            )
            raw_rate_limits = scope_dict.get("rate_limits")
            program = ProgramDetail(
                summary=summary,
                policy_evidence=str(scope_dict.get("policy_evidence") or ""),
                cash_paying=True,
                cash_bounty_verified=True,
                allow_active_testing=True,
                rate_limits=dict(raw_rate_limits) if isinstance(raw_rate_limits, Mapping) else {},
                required_headers=dict(safe_harbor),
                assets=program_assets,
                verified_at=verified_at,
                scope_hash=scope_hash,
            )
        except (ValueError, TypeError, KeyError) as exc:
            raise SafeToolError(
                f"scope authorization invalid for protocol scan: {exc}",
                code="scope_denied",
                status=403,
            ) from exc

        def adapter_fetcher(
            url: str,
            *,
            method: str = "GET",
            headers: Optional[Mapping[str, str]] = None,
            body: Any = None,
            timeout: float = 12,
        ) -> tuple[int, dict[str, str], str]:
            raw_url = str(url or "").strip()
            if not isinstance(method, str):
                raise SafeToolError(
                    "protocol scanner requested an invalid HTTP method",
                    code="scope_denied",
                    status=403,
                )
            clean_method = method.strip().upper()
            if clean_method not in _SAFE_HTTP_METHODS:
                raise SafeToolError(
                    f"protocol scanner requested unsupported HTTP method {method!r}",
                    code="scope_denied",
                    status=403,
                )
            # Revalidate the active grant (including its expiry) on every request so
            # a long paced scan cannot keep sending after it lapses.
            live_cfg = self._require_grant_config()
            try:
                live_cfg.validate_target_url(raw_url)
            except ToolSafetyError as exc:
                raise SafeToolError(
                    f"active grant denied protocol scan request: {exc}",
                    code="scope_denied",
                    status=403,
                ) from exc
            try:
                scope_guard.authorize(scope_dict, raw_url, now=self._now, method=clean_method)
            except (ValueError, TypeError) as exc:
                # ProtocolScanner normalizes directory bases by stripping the trailing
                # slash, so its base-relative probes can request a path prefix without
                # the slash (e.g. "/api" for the granted "/api/"). Retry the equivalent
                # slash-terminated in-scope directory URL only when both scope and grant
                # authorize that actual request URL; otherwise fail closed.
                alt_url = ""
                try:
                    parsed_request = urllib.parse.urlsplit(raw_url)
                    if parsed_request.path and not parsed_request.path.endswith("/"):
                        alt_url = urllib.parse.urlunsplit(
                            (
                                parsed_request.scheme,
                                parsed_request.netloc,
                                parsed_request.path + "/",
                                parsed_request.query,
                                "",
                            )
                        )
                except ValueError:
                    alt_url = ""
                alt_authorized = False
                if alt_url and alt_url != raw_url:
                    try:
                        live_cfg.validate_target_url(alt_url)
                        scope_guard.authorize(scope_dict, alt_url, now=self._now, method=clean_method)
                        alt_authorized = True
                    except (ToolSafetyError, ValueError, TypeError):
                        alt_authorized = False
                if not alt_authorized:
                    raise SafeToolError(
                        f"scope denied protocol scan request: {exc}",
                        code="scope_denied",
                        status=403,
                    ) from exc
                raw_url = alt_url

            request_headers = _parse_http_headers(
                headers,
                label="protocol scanner headers",
                forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
            )
            merged_headers = {
                name: value
                for name, value in request_headers.items()
                if name.lower() not in harbor_lower
            }
            merged_headers.update(safe_harbor)

            if body is None:
                data: Optional[bytes] = None
            elif isinstance(body, bytes):
                data = body
            elif isinstance(body, bytearray):
                data = bytes(body)
            elif isinstance(body, str):
                try:
                    data = body.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise SafeToolError(
                        "protocol scanner request body is not valid UTF-8",
                        code="invalid_arguments",
                        status=400,
                    ) from exc
            else:
                raise SafeToolError(
                    "protocol scanner request body must be text or bytes",
                    code="invalid_arguments",
                    status=400,
                )
            if data is not None and len(data) > MAX_HTTP_BODY_BYTES:
                raise SafeToolError(
                    f"protocol scanner request body exceeds max size ({MAX_HTTP_BODY_BYTES} bytes)",
                    code="size_limit",
                    status=413,
                )

            try:
                timeout_value = float(timeout if timeout is not None else 12)
            except (TypeError, ValueError):
                timeout_value = 12.0
            if not math.isfinite(timeout_value) or timeout_value <= 0:
                timeout_value = 12.0
            timeout_value = min(max(timeout_value, MIN_HTTP_TIMEOUT_SECONDS), MAX_HTTP_TIMEOUT_SECONDS)

            self._pace(live_cfg, [raw_url])
            try:
                status, response_headers, _location, body_bytes, _truncated = self._http_send(
                    cfg=live_cfg,
                    method=clean_method,
                    url=raw_url,
                    headers=merged_headers,
                    data=data,
                    timeout=timeout_value,
                    max_body_bytes=MAX_PROTOCOL_RESPONSE_BYTES,
                )
            except SafeToolError as exc:
                # One probe's transport failure must not discard findings from other
                # probes. Authorization denials still propagate and fail closed.
                if exc.code in {"timeout", "proxy_error", "connection_error", "request_error"}:
                    return 0, {}, ""
                raise
            return status, response_headers, body_bytes.decode("utf-8", "replace")

        from bounty_hunter.discovery.protocol_scanner import ProtocolScanner

        scanner = ProtocolScanner(http_fetcher=adapter_fetcher, throttle_seconds=0.0)

        findings: list[dict[str, Any]] = []
        seen_dedup: set[str] = set()
        truncated_findings = False
        for url in clean_urls:
            allow_post = False
            try:
                self._authorize_active_inputs([url], method="POST")
                allow_post = True
            except SafeToolError:
                allow_post = False
            raw_findings = scanner.scan(url, program=program, allow_post=allow_post)
            if isinstance(raw_findings, (str, bytes)) or not isinstance(raw_findings, (list, tuple)):
                raise SafeToolError(
                    "protocol scanner returned an unsupported findings result",
                    code="sdk_error",
                    status=500,
                )
            for raw_finding in raw_findings:
                if not isinstance(raw_finding, Mapping):
                    continue
                item = _redact_json_value(_json_safe(dict(raw_finding)))
                if not isinstance(item, dict):
                    item = {"value": item}
                dedup_key = item.get("dedup_key")
                if isinstance(dedup_key, str) and dedup_key:
                    if dedup_key in seen_dedup:
                        continue
                    seen_dedup.add(dedup_key)
                if len(findings) >= MAX_FINDINGS_RETURNED:
                    truncated_findings = True
                    break
                findings.append(item)
            if truncated_findings:
                break

        result: dict[str, Any] = {
            "ok": True,
            "tool": "protocol_scan",
            "targets": clean_urls,
            "scanned": len(clean_urls),
            "findings": findings,
            "findings_count": len(findings),
        }
        if truncated_findings:
            result["findings_truncated"] = True
        return result

    # ------------------------------------------------------------------
    # Deterministic stateful scenario engine (delegates to discovery)
    # ------------------------------------------------------------------
    def _impl_stateful_scenario(
        self,
        scenario: Any = None,
        timeout_seconds: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"stateful_scenario only accepts scenario and timeout_seconds (got {names})",
                code="invalid_arguments",
                status=400,
            )
        if not isinstance(scenario, Mapping) or isinstance(scenario, (str, bytes)):
            raise SafeToolError(
                "scenario must be a JSON object",
                code="invalid_arguments",
                status=400,
            )

        timeout_override: Optional[float] = None
        if timeout_seconds is not None:
            if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
                raise SafeToolError(
                    "timeout_seconds must be a number",
                    code="invalid_arguments",
                    status=400,
                )
            timeout_override = float(timeout_seconds)
            if (
                not math.isfinite(timeout_override)
                or timeout_override < MIN_STATEFUL_TIMEOUT_SECONDS
                or timeout_override > MAX_STATEFUL_TIMEOUT_SECONDS
            ):
                raise SafeToolError(
                    f"timeout_seconds must be in {MIN_STATEFUL_TIMEOUT_SECONDS}..{MAX_STATEFUL_TIMEOUT_SECONDS}",
                    code="invalid_arguments",
                    status=400,
                )

        base_scenario = dict(scenario)
        sensitive = _collect_stateful_sensitive_values(base_scenario)
        from bounty_hunter.discovery.stateful_scenarios import (
            ScenarioValidationError,
            StatefulScenarioEngine,
            parse_scenario,
        )

        try:
            parse_scenario(base_scenario)
        except ScenarioValidationError as exc:
            raise SafeToolError(
                _redact_stateful_text(str(exc), sensitive)[:2000],
                code="invalid_arguments",
                status=400,
            ) from exc
        except ToolSafetyError as exc:
            raise SafeToolError(
                _redact_stateful_text(str(exc), sensitive)[:2000],
                code="safety_denied",
                status=403,
            ) from exc

        scenario_copy = dict(base_scenario)
        if timeout_override is not None:
            scenario_copy["timeout_seconds"] = timeout_override

        # Every execution path requires a live owner active grant plus a valid,
        # fresh, cash-paying scope authorization before any request is made.
        live_cfg = self._require_grant_config()
        try:
            safe_harbor = _parse_http_headers(
                live_cfg.safe_harbor_headers,
                label="safe-harbor headers",
                forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
            )
        except SafeToolError as exc:
            raise SafeToolError(
                f"active grant safe-harbor headers invalid: {exc}",
                code="invalid_grant",
                status=403,
            ) from exc
        if not safe_harbor:
            raise SafeToolError(
                "active grant requires non-empty safe_harbor_headers",
                code="invalid_grant",
                status=403,
            )

        if not isinstance(self.scope, Mapping) or not self.scope:
            raise SafeToolError(
                "active tool denied: missing or invalid scope authorization",
                code="missing_scope",
                status=403,
            )
        try:
            scope_dict = dict(self.scope)
            scope_guard.validate_scope(scope_dict)
            if scope_dict.get("status") != "active" or not scope_dict.get("allow_active_testing"):
                raise ValueError("active HTTP testing is not authorized by scope")
            scope_guard.check_fresh(scope_dict, now=self._now)
            scope_guard.min_interval(scope_dict, now=self._now)
            scope_guard.cash_eligible(scope_dict)
            key = scope_guard.program_key(scope_dict)
            platform, handle = key.split(":", 1)
            evaluated_assets = scope_guard.eligible_assets(scope_dict)
            verified_at = scope_guard.parse_time(scope_dict.get("verified_at"), "scope.verified_at")
            try:
                scope_hash = scope_guard.scope_hash(scope_dict)
            except (TypeError, ValueError):
                scope_hash = ""
            summary = ProgramSummary(
                platform=platform,
                handle=handle,
                name=str(scope_dict.get("program_name") or ""),
                program_url=str(scope_dict.get("program_url") or ""),
                policy_url=str(scope_dict.get("policy_url") or ""),
                submission_state="open",
                offers_bounties=True,
                has_live_surface=True,
                updated_at=verified_at,
            )
            program_assets = tuple(
                ScopeAsset(
                    platform=platform,
                    program_handle=handle,
                    asset_type="http",
                    identifier=str(asset["origin"]),
                    origin=str(asset["origin"]),
                    paths=tuple(asset.get("paths") or ()),
                    excluded_paths=tuple(asset.get("excluded_paths") or ()),
                    bounty_eligible=True,
                )
                for asset in evaluated_assets
            )
            raw_rate_limits = scope_dict.get("rate_limits")
            program = ProgramDetail(
                summary=summary,
                policy_evidence=str(scope_dict.get("policy_evidence") or ""),
                cash_paying=True,
                cash_bounty_verified=True,
                allow_active_testing=True,
                rate_limits=dict(raw_rate_limits) if isinstance(raw_rate_limits, Mapping) else {},
                required_headers=dict(safe_harbor),
                assets=program_assets,
                verified_at=verified_at,
                scope_hash=scope_hash,
            )
        except (ValueError, TypeError, KeyError) as exc:
            raise SafeToolError(
                f"scope authorization invalid for stateful scenario: {_redact_stateful_text(str(exc), sensitive)[:1000]}",
                code="scope_denied",
                status=403,
            ) from exc

        def adapter_fetcher(
            url: str,
            *,
            method: str = "GET",
            headers: Optional[Mapping[str, str]] = None,
            body: Any = None,
            timeout: float = DEFAULT_STATEFUL_TIMEOUT_SECONDS,
        ) -> tuple[int, dict[str, str], str]:
            if not isinstance(url, str) or not url.strip():
                raise SafeToolError(
                    "stateful scenario request requires a non-empty URL",
                    code="invalid_arguments",
                    status=400,
                )
            raw_url = url.strip()
            if len(raw_url) > MAX_URL_LENGTH or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw_url):
                raise SafeToolError(
                    "stateful scenario request URL is invalid",
                    code="scope_denied",
                    status=403,
                )
            try:
                parsed = urllib.parse.urlsplit(raw_url)
                parsed_port = parsed.port
            except ValueError as exc:
                raise SafeToolError(
                    "stateful scenario request URL is malformed",
                    code="scope_denied",
                    status=403,
                ) from exc
            if parsed.scheme.lower() != "https" or not parsed.hostname:
                raise SafeToolError(
                    "stateful scenario requires an absolute https URL with a host",
                    code="scope_denied",
                    status=403,
                )
            if (
                parsed.username is not None
                or parsed.password is not None
                or parsed_port is not None
                or parsed.fragment
            ):
                raise SafeToolError(
                    "stateful scenario URL must not include credentials, explicit port, or fragment",
                    code="scope_denied",
                    status=403,
                )

            if not isinstance(method, str):
                raise SafeToolError(
                    "stateful scenario requested an invalid HTTP method",
                    code="scope_denied",
                    status=403,
                )
            clean_method = method.strip().upper()
            if clean_method not in _SAFE_HTTP_METHODS:
                raise SafeToolError(
                    "stateful scenario requested an unsupported HTTP method",
                    code="scope_denied",
                    status=403,
                )

            # Revalidate the active grant (including raw-grant expiry) on every
            # request so a multi-step or parallel scenario cannot outlive it.
            request_cfg = self._require_grant_config()
            try:
                request_cfg.validate_target_url(raw_url)
            except ToolSafetyError as exc:
                raise SafeToolError(
                    "active grant denied stateful scenario request",
                    code="scope_denied",
                    status=403,
                ) from exc
            try:
                scope_guard.authorize(scope_dict, raw_url, now=self._now, method=clean_method)
            except (ValueError, TypeError) as exc:
                raise SafeToolError(
                    "scope denied stateful scenario request",
                    code="scope_denied",
                    status=403,
                ) from exc
            if isinstance(self.active_grant, Mapping) and not self._grant_document_allows_method(
                self.active_grant, raw_url, clean_method
            ):
                raise SafeToolError(
                    "active grant denied stateful scenario HTTP method",
                    code="scope_denied",
                    status=403,
                )

            try:
                request_headers = _parse_http_headers(
                    headers,
                    label="stateful scenario headers",
                    forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
                )
            except SafeToolError as exc:
                raise SafeToolError(
                    _redact_stateful_text(f"stateful scenario headers invalid: {exc}", sensitive)[:1000],
                    code=exc.code,
                    status=exc.status,
                ) from exc
            try:
                harbor = _parse_http_headers(
                    request_cfg.safe_harbor_headers,
                    label="safe-harbor headers",
                    forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
                )
            except SafeToolError as exc:
                raise SafeToolError(
                    "active grant safe-harbor headers invalid",
                    code="invalid_grant",
                    status=403,
                ) from exc
            if not harbor:
                raise SafeToolError(
                    "active grant requires non-empty safe_harbor_headers",
                    code="invalid_grant",
                    status=403,
                )
            harbor_lower = {name.lower() for name in harbor}
            merged_headers = {
                name: value
                for name, value in request_headers.items()
                if name.lower() not in harbor_lower
            }
            merged_headers.update(harbor)

            if body is None:
                data: Optional[bytes] = None
            elif isinstance(body, bytes):
                data = body
            elif isinstance(body, bytearray):
                data = bytes(body)
            elif isinstance(body, str):
                try:
                    data = body.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise SafeToolError(
                        "stateful scenario request body is not valid UTF-8",
                        code="invalid_arguments",
                        status=400,
                    ) from exc
            else:
                raise SafeToolError(
                    "stateful scenario request body must be text or bytes",
                    code="invalid_arguments",
                    status=400,
                )
            if data is not None and len(data) > MAX_HTTP_BODY_BYTES:
                raise SafeToolError(
                    f"stateful scenario request body exceeds max size ({MAX_HTTP_BODY_BYTES} bytes)",
                    code="size_limit",
                    status=413,
                )

            if timeout is None:
                timeout_value = DEFAULT_STATEFUL_TIMEOUT_SECONDS
            else:
                if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                    raise SafeToolError(
                        "timeout_seconds must be a number",
                        code="invalid_arguments",
                        status=400,
                    )
                timeout_value = float(timeout)
                if not math.isfinite(timeout_value) or timeout_value <= 0:
                    raise SafeToolError(
                        "timeout_seconds must be positive and finite",
                        code="invalid_arguments",
                        status=400,
                    )
                timeout_value = min(
                    max(timeout_value, MIN_STATEFUL_TIMEOUT_SECONDS),
                    MAX_STATEFUL_TIMEOUT_SECONDS,
                )

            self._pace(request_cfg, [raw_url])
            try:
                status, response_headers, _location, body_bytes, _truncated = self._http_send(
                    cfg=request_cfg,
                    method=clean_method,
                    url=raw_url,
                    headers=merged_headers,
                    data=data,
                    timeout=timeout_value,
                    max_body_bytes=MAX_PROTOCOL_RESPONSE_BYTES,
                )
            except SafeToolError as exc:
                # A single transport failure is reported by the engine as a failed
                # step; authorization and validation denials still fail closed.
                if exc.code in {"timeout", "proxy_error", "connection_error", "request_error"}:
                    return 0, {}, ""
                raise
            return status, response_headers, body_bytes.decode("utf-8", "replace")

        engine = StatefulScenarioEngine(http_fetcher=adapter_fetcher, throttle_seconds=0.0)
        try:
            report = engine.run(
                scenario_copy,
                program=program,
                authorization=live_cfg,
                now=self._now,
                workspace=self.workspace_root,
            )
        except ScenarioValidationError as exc:
            raise SafeToolError(
                _redact_stateful_text(str(exc), sensitive)[:2000],
                code="invalid_arguments",
                status=400,
            ) from exc
        except SafeToolError as exc:
            raise SafeToolError(
                _redact_stateful_text(str(exc), sensitive)[:2000],
                code=exc.code,
                status=exc.status,
            ) from exc
        except ToolSafetyError as exc:
            # Engine safety errors may quote a request URL that contains an
            # extracted secret substituted mid-run; never echo the raw message.
            # Classify only by generic terms so the returned error can never
            # contain scenario/response secret material.
            low = str(exc).lower()
            scope_related = any(
                term in low
                for term in (
                    "scope",
                    "excluded",
                    "eligible",
                    "target",
                    "url",
                    "method",
                    "grant",
                    "authorization",
                    "cash",
                    "active testing",
                )
            )
            raise SafeToolError(
                "stateful scenario denied by safety policy",
                code="scope_denied" if scope_related else "safety_denied",
                status=403,
            ) from exc
        except (OSError, TimeoutError) as exc:
            raise SafeToolError(
                f"stateful scenario transport error ({type(exc).__name__})",
                code="request_error",
                status=502,
            ) from exc
        except Exception as exc:  # noqa: BLE001 - never leak raw engine errors/secrets
            raise SafeToolError(
                f"stateful scenario failed safely ({type(exc).__name__})",
                code="tool_error",
                status=500,
            ) from exc

        if not isinstance(report, Mapping):
            raise SafeToolError(
                "stateful scenario engine returned an unsupported result",
                code="sdk_error",
                status=500,
            )
        result = dict(report)
        result["ok"] = bool(result.get("ok"))
        result["tool"] = "stateful_scenario"
        return _bound_stateful_result(result, sensitive)

    # ------------------------------------------------------------------
    # Scoped browser plane tool (read-only / inspection actions only)
    # ------------------------------------------------------------------
    @staticmethod
    def _run_coro_sync(coro_factory: Any) -> Any:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(coro_factory())
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(asyncio.run, coro_factory()).result()

    @staticmethod
    def _browser_error_status(blocker_kind: str) -> int:
        if blocker_kind in {
            "scope_denied",
            "submit_gate_denied",
            "submission_only_human_action",
            "invalid_action",
            "invalid_mode",
            "action_denied",
            "mode_denied",
        }:
            return 403
        if blocker_kind in {"engine_unavailable", "unavailable"}:
            return 503
        if blocker_kind in {"engine_error", "browser_engine_error"}:
            return 502
        return 502

    def _impl_browser_job(
        self,
        url: Any = None,
        action: Any = "inspect_dom",
        mode: Any = "inspect_and_draft",
        timeout_seconds: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"browser_job only accepts url, action, mode, and timeout_seconds (got {names})",
                code="invalid_arguments",
                status=400,
            )

        raw_mode = "inspect_and_draft" if mode is None else mode
        if not isinstance(raw_mode, str):
            raise SafeToolError("mode must be a string", code="invalid_arguments", status=400)
        clean_mode = raw_mode.strip().lower()
        if not clean_mode:
            raise SafeToolError("mode must be a non-empty string", code="invalid_arguments", status=400)
        if clean_mode in BROWSER_JOB_BLOCKED_MODES or clean_mode == "submit":
            raise SafeToolError(
                "browser_job does not permit submit mode; public submission requires the owner approval path",
                code="mode_denied",
                status=403,
            )
        if clean_mode not in BROWSER_JOB_MODES:
            raise SafeToolError(
                f"unsupported browser_job mode {mode!r}; allowed: {', '.join(sorted(BROWSER_JOB_MODES))}",
                code="invalid_arguments",
                status=400,
            )

        raw_action = "inspect_dom" if action is None else action
        if not isinstance(raw_action, str):
            raise SafeToolError("action must be a string", code="invalid_arguments", status=400)
        clean_action = raw_action.strip().lower()
        if not clean_action:
            raise SafeToolError("action must be a non-empty string", code="invalid_arguments", status=400)
        if clean_action in BROWSER_JOB_BLOCKED_ACTIONS or clean_action == "stage_submission_draft":
            raise SafeToolError(
                "browser_job does not permit stage_submission_draft; draft staging is unavailable to autonomous tools",
                code="action_denied",
                status=403,
            )
        if clean_action not in BROWSER_JOB_ACTIONS:
            raise SafeToolError(
                f"unsupported browser_job action {action!r}; allowed: {', '.join(sorted(BROWSER_JOB_ACTIONS))}",
                code="invalid_arguments",
                status=400,
            )

        if not isinstance(url, str) or not url.strip():
            raise SafeToolError("url must be a non-empty string", code="invalid_arguments", status=400)
        raw_url = url.strip()
        if len(raw_url) > MAX_URL_LENGTH or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw_url):
            raise SafeToolError("invalid browser_job URL", code="invalid_arguments", status=400)
        try:
            parsed = urllib.parse.urlsplit(raw_url)
        except ValueError as exc:
            raise SafeToolError("invalid browser_job URL", code="invalid_arguments", status=400) from exc
        if parsed.scheme != "https":
            raise SafeToolError(
                "browser_job requires an absolute https:// URL",
                code="scope_denied",
                status=403,
            )
        if not parsed.hostname:
            raise SafeToolError("browser_job URL must include a host", code="invalid_arguments", status=400)
        if parsed.username is not None or parsed.password is not None:
            raise SafeToolError(
                "browser_job URL must not contain credentials",
                code="scope_denied",
                status=403,
            )
        if parsed.fragment:
            raise SafeToolError(
                "browser_job URL must not contain a fragment",
                code="scope_denied",
                status=403,
            )

        if timeout_seconds is None:
            timeout = DEFAULT_BROWSER_TIMEOUT_SECONDS
        else:
            if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
                raise SafeToolError("timeout_seconds must be a number", code="invalid_arguments", status=400)
            timeout = float(timeout_seconds)
            if not math.isfinite(timeout) or timeout <= 0:
                raise SafeToolError(
                    "timeout_seconds must be positive and finite",
                    code="invalid_arguments",
                    status=400,
                )
            timeout = min(
                max(timeout, MIN_BROWSER_TIMEOUT_SECONDS),
                MAX_BROWSER_TIMEOUT_SECONDS,
            )

        # Every browser_job navigates to a network URL. Fail closed unless both a
        # valid owner active grant and scope authorization cover the target, even
        # for inspect_and_draft/scout modes.
        cfg, clean_urls = self._authorize_active_inputs([raw_url], method="GET")
        clean_url = clean_urls[0]

        try:
            safe_harbor = _parse_http_headers(
                cfg.safe_harbor_headers,
                label="safe-harbor headers",
                forbidden_names=_FORBIDDEN_REQUEST_HEADERS,
            )
        except SafeToolError as exc:
            raise SafeToolError(
                f"active grant safe-harbor headers invalid: {exc}",
                code="invalid_grant",
                status=403,
            ) from exc
        if not safe_harbor:
            raise SafeToolError(
                "active grant requires non-empty safe_harbor_headers",
                code="invalid_grant",
                status=403,
            )
        for header_name, header_value in safe_harbor.items():
            if len(header_name) > 64 or len(header_value) > 256:
                raise SafeToolError(
                    "active grant safe-harbor headers exceed browser limits",
                    code="invalid_grant",
                    status=403,
                )

        from bounty_hunter.browser.actions import BrowserJob, BrowserJobResult, run_browser_job
        from bounty_hunter.browser.engine import (
            EngineError,
            EngineUnavailableError,
            validate_loopback_proxy_url,
        )

        try:
            proxy_url = validate_loopback_proxy_url(cfg.proxy_url)
        except (TypeError, ValueError) as exc:
            raise SafeToolError(
                f"active grant proxy_url is not a valid loopback HTTP proxy for browser_job: {exc}",
                code="invalid_grant",
                status=403,
            ) from exc
        if not proxy_url:
            raise SafeToolError(
                "active grant requires an explicit loopback proxy_url",
                code="invalid_grant",
                status=403,
            )

        job_scope = dict(self.scope) if isinstance(self.scope, Mapping) else {}
        job_scope["required_headers"] = dict(safe_harbor)

        directory_hosts: tuple[str, ...] = ()
        directory_paths: tuple[str, ...] = ("/",)
        if clean_mode == "scout":
            host = (parsed.hostname or "").lower()
            try:
                target_path = scope_guard.safe_path(parsed)
                evaluated_assets = scope_guard.eligible_assets(dict(self.scope or {}))
            except (TypeError, ValueError) as exc:
                raise SafeToolError(
                    f"scope denied browser_job target: {exc}",
                    code="scope_denied",
                    status=403,
                ) from exc
            excluded_paths = [
                excluded
                for asset in evaluated_assets
                if str(asset.get("host") or "").lower() == host
                for excluded in (asset.get("excluded_paths") or [])
            ]
            target_prefix = target_path if target_path.endswith("/") else target_path + "/"
            if any(
                excluded == target_path or str(excluded).startswith(target_prefix)
                for excluded in excluded_paths
            ):
                raise SafeToolError(
                    "scout mode cannot express excluded scope paths for this URL; use inspect_and_draft mode",
                    code="scope_denied",
                    status=403,
                )
            directory_hosts = (host,)
            directory_paths = (target_path,)

        job = BrowserJob(
            action=clean_action,
            url=clean_url,
            mode=clean_mode,
            scope=job_scope,
            directory_hosts=directory_hosts,
            directory_paths=directory_paths,
            require_visual=False,
            require_chromium_parser=False,
            zero_js=False,
            form_fields={},
            submit_context=None,
            audit_path=None,
            case_name="safe-agent-browser",
            state_dir=None,
            proxy_socket=None,
            proxy_url=proxy_url,
            allow_loopback_http=False,
            allowed_loopback_ports=(),
            timeout_seconds=timeout,
            sink_expression="",
        )

        self._pace(cfg, clean_urls)

        async def _invoke() -> Any:
            try:
                if self._browser_job_runner is not None:
                    created = self._browser_job_runner(job, engine=self._browser_engine)
                else:
                    created = run_browser_job(job, engine=self._browser_engine)
                if hasattr(created, "__await__"):
                    return await asyncio.wait_for(created, timeout=timeout)
                return created
            except SafeToolError as exc:
                raise SafeToolError(
                    _redact_finding_text(str(exc))[:2000],
                    code=exc.code,
                    status=exc.status,
                ) from exc
            except ToolSafetyError as exc:
                raise SafeToolError(
                    _redact_finding_text(str(exc))[:2000],
                    code="safety_denied",
                    status=403,
                ) from exc
            except asyncio.TimeoutError as exc:
                raise SafeToolError("browser job timed out", code="timeout", status=504) from exc
            except EngineUnavailableError as exc:
                raise SafeToolError(
                    _redact_finding_text(f"browser engine unavailable: {exc}")[:2000],
                    code="unavailable",
                    status=503,
                ) from exc
            except EngineError as exc:
                raise SafeToolError(
                    _redact_finding_text(f"browser engine error: {exc}")[:2000],
                    code="browser_engine_error",
                    status=502,
                ) from exc
            except Exception as exc:  # noqa: BLE001 - never leak raw browser errors/secrets
                raise SafeToolError(
                    _redact_finding_text(f"{type(exc).__name__}: {exc}")[:2000],
                    code="tool_error",
                    status=500,
                ) from exc

        result = self._run_coro_sync(_invoke)
        if not isinstance(result, (BrowserJobResult, Mapping)):
            raise SafeToolError(
                "browser job returned an unsupported result type",
                code="sdk_error",
                status=500,
            )

        is_mapping = isinstance(result, Mapping)

        def _field(name: str, default: Any = None) -> Any:
            if is_mapping:
                return result.get(name, default)
            return getattr(result, name, default)

        try:
            page_status = int(_field("status", 0) or 0)
        except (TypeError, ValueError):
            page_status = 0

        out_url = _redact_finding_text(clean_url)[:MAX_URL_LENGTH]
        raw_final_url = str(_field("final_url", "") or clean_url)
        out_final_url = _redact_finding_text(raw_final_url)[:MAX_URL_LENGTH]

        truncated = False
        raw_text = _redact_finding_text(str(_field("raw_text", "") or ""))
        if len(raw_text) > MAX_BROWSER_TEXT_CHARS:
            raw_text = raw_text[:MAX_BROWSER_TEXT_CHARS]
            truncated = True
        html_excerpt = _redact_finding_text(str(_field("html_excerpt", "") or ""))
        if len(html_excerpt) > 2000:
            html_excerpt = html_excerpt[:2000]
            truncated = True
        title = _redact_finding_text(str(_field("title", "") or ""))
        if len(title) > MAX_BROWSER_TITLE_CHARS:
            title = title[:MAX_BROWSER_TITLE_CHARS]
            truncated = True
        engine_used = _redact_finding_text(str(_field("engine_used", "") or ""))[:200]
        error_text = _redact_finding_text(str(_field("error", "") or ""))
        if len(error_text) > 2000:
            error_text = error_text[:2000]
            truncated = True

        raw_endpoints = _field("endpoints", ()) or ()
        if isinstance(raw_endpoints, (str, bytes)) or not isinstance(raw_endpoints, (list, tuple)):
            raw_endpoints = ()
        endpoints: list[str] = []
        endpoints_truncated = False
        for idx, endpoint in enumerate(raw_endpoints):
            if idx >= MAX_BROWSER_ENDPOINTS:
                endpoints_truncated = True
                truncated = True
                break
            text = _redact_finding_text(str(endpoint))
            if len(text) > MAX_BROWSER_ENDPOINT_CHARS:
                text = text[:MAX_BROWSER_ENDPOINT_CHARS]
                truncated = True
            endpoints.append(text)

        dom_summary, dom_truncated = _bounded_browser_mapping(_field("dom_summary", {}))
        sink_findings, sink_truncated = _bounded_browser_mapping(_field("sink_findings", {}))
        truncated = truncated or dom_truncated or sink_truncated

        raw_events = _field("audit_events", ()) or ()
        if isinstance(raw_events, (str, bytes)) or not isinstance(raw_events, (list, tuple)):
            raw_events = ()
        audit_events: list[Any] = []
        audit_events_truncated = False
        for idx, event in enumerate(raw_events):
            if idx >= MAX_BROWSER_AUDIT_EVENTS:
                audit_events_truncated = True
                truncated = True
                break
            bounded_event, event_truncated = _bounded_redacted_value(
                event,
                max_str=500,
                max_items=20,
                max_depth=4,
            )
            audit_events.append(bounded_event)
            if event_truncated:
                truncated = True

        raw_blocker = _field("blocker", None)
        blocker: dict[str, Any] = {}
        if raw_blocker is not None:
            bounded_blocker, blocker_truncated = _bounded_redacted_value(
                raw_blocker,
                max_str=1000,
                max_items=20,
                max_depth=4,
            )
            if isinstance(bounded_blocker, Mapping):
                blocker = dict(bounded_blocker)
            else:
                blocker = {"value": bounded_blocker}
            if blocker_truncated:
                truncated = True

        ok = bool(_field("ok", False)) and not blocker
        if not ok:
            blocker_kind = str(blocker.get("kind") or "") if blocker else ""
            if not blocker_kind:
                blocker_kind = "browser_job_failed"
            error_status = self._browser_error_status(blocker_kind)
            return {
                "ok": False,
                "tool": "browser_job",
                "action": clean_action,
                "mode": clean_mode,
                "url": out_url,
                "final_url": out_final_url,
                "status": error_status,
                "page_status": page_status,
                "code": blocker_kind,
                "error": error_text or f"browser job failed: {blocker_kind}",
                "blocker": blocker,
                "title": title,
                "raw_text": raw_text,
                "html_excerpt": html_excerpt,
                "audit_events": audit_events,
                "audit_events_count": len(audit_events),
                "audit_events_truncated": audit_events_truncated,
                "engine_used": engine_used,
                "truncated": truncated,
            }

        return {
            "ok": True,
            "tool": "browser_job",
            "action": clean_action,
            "mode": clean_mode,
            "url": out_url,
            "final_url": out_final_url,
            "status": page_status,
            "status_code": page_status,
            "title": title,
            "raw_text": raw_text,
            "html_excerpt": html_excerpt,
            "endpoints": endpoints,
            "endpoints_count": len(endpoints),
            "endpoints_truncated": endpoints_truncated,
            "dom_summary": dom_summary,
            "sink_findings": sink_findings,
            "audit_events": audit_events,
            "audit_events_count": len(audit_events),
            "audit_events_truncated": audit_events_truncated,
            "engine_used": engine_used,
            "truncated": truncated,
        }

    # ------------------------------------------------------------------
    # Local deterministic methodology evaluators
    # ------------------------------------------------------------------
    def _impl_response_signals(
        self,
        text: Any = "",
        args_text: Any = "",
        result_text: Any = "",
        playbooks: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"response_signals got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        for name, value in (("text", text), ("args_text", args_text), ("result_text", result_text)):
            if value is not None and not isinstance(value, str):
                raise SafeToolError(
                    f"{name} must be a string", code="invalid_arguments", status=400
                )
        from bounty_hunter.discovery.response_signals import evaluate_signals

        result = evaluate_signals(
            text or "",
            args_text=args_text or "",
            result_text=result_text or "",
            playbooks=playbooks,
        )
        return _bound_tool_result({"ok": True, **result}, "response_signals")

    def _impl_cvss_score(
        self,
        vector: Any = None,
        metrics: Any = None,
        capabilities: Any = None,
        max_score: Any = None,
        dubious: Any = False,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"cvss_score got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        from bounty_hunter.security import cvss

        result = cvss.evaluate_cvss(
            vector=vector,
            metrics=metrics,
            capabilities=capabilities,
            max_score=max_score,
            dubious=dubious,
        )
        return _bound_tool_result({"ok": True, **result}, "cvss_score")

    def _impl_security_rules(
        self,
        action: Any = "list",
        rule_id: Any = "",
        category: Any = "",
        search: Any = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"security_rules got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if not isinstance(action, str) or action not in {"list", "show", "validate"}:
            raise SafeToolError(
                "action must be one of list/show/validate",
                code="invalid_arguments",
                status=400,
            )
        for name, value in (("rule_id", rule_id), ("category", category), ("search", search)):
            if value is not None and not isinstance(value, str):
                raise SafeToolError(
                    f"{name} must be a string", code="invalid_arguments", status=400
                )
        from bounty_hunter.autonomy.security_checks import (
            filter_rules,
            load_security_checks,
            render_rule_prompt_block,
            snapshot_rules,
            validate_snapshot,
        )

        candidates: list[Path] = [self.workspace_root / "rules" / "security-checks"]
        try:
            from bounty_hunter.core.settings import default_repo_root

            repo_dir = Path(default_repo_root()) / "rules" / "security-checks"
            if repo_dir not in candidates:
                candidates.append(repo_dir)
        except Exception:  # noqa: BLE001
            pass
        rules_dir = next((path for path in candidates if path.is_dir()), None)
        if rules_dir is None:
            raise SafeToolError(
                "no security-check rules directory available inside workspace or repo",
                code="unavailable",
                status=404,
            )
        rules = load_security_checks(rules_dir)
        if action == "list":
            selected = filter_rules(rules, category=category or None, search=search or None)
            return _bound_tool_result(
                {
                    "ok": True,
                    "rules": [rule.to_dict(include_body=False) for rule in selected],
                    "count": len(selected),
                    "untrusted": True,
                },
                "security_rules",
            )
        if action == "show":
            raw_id = (rule_id or "").strip()
            rule = next((item for item in rules if item.id == raw_id), None)
            if rule is None:
                raise SafeToolError(
                    f"unknown security-check rule: {raw_id}",
                    code="not_found",
                    status=404,
                )
            body_limit = 8000
            entry = rule.to_dict(include_body=False)
            entry["body"] = rule.body[:body_limit]
            entry["body_truncated"] = len(rule.body) > body_limit
            entry["prompt_block"] = render_rule_prompt_block(rule)[:12000]
            return _bound_tool_result({"ok": True, "rule": entry, "untrusted": True}, "security_rules")
        snapshot = snapshot_rules(rules)
        errors = validate_snapshot(snapshot)
        return _bound_tool_result(
            {
                "ok": not errors,
                "count": len(rules),
                "snapshot_digest": snapshot["snapshot_digest"],
                "errors": errors,
                "untrusted": True,
            },
            "security_rules",
        )

    def _impl_classify_response(
        self,
        status: Any = None,
        headers: Any = None,
        body: Any = "",
        url: Any = "",
        method: Any = "GET",
        request_headers: Any = None,
        request_body: Any = None,
        request_query: Any = None,
        request_inputs: Any = (),
        content_type: Any = "",
        approved_hosts: Any = (),
        owner_markers: Any = (),
        other_owner_markers: Any = (),
        public_markers: Any = (),
        sample_markers: Any = (),
        shared_markers: Any = (),
        guest_markers: Any = (),
        expected_owner_label: Any = None,
        expected_total: Any = None,
        authenticated: Any = False,
        extra_secrets: Any = (),
        max_body_bytes: Any = None,
        max_fields: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"classify_response got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if isinstance(status, bool) or not isinstance(status, int) or not (0 <= status <= 999):
            raise SafeToolError(
                "status must be an integer in 0..999",
                code="invalid_arguments",
                status=400,
            )
        if headers is not None and not isinstance(headers, Mapping):
            raise SafeToolError("headers must be an object", code="invalid_arguments", status=400)
        if not isinstance(body, str):
            raise SafeToolError("body must be a string", code="invalid_arguments", status=400)
        if not isinstance(url, str) or not isinstance(method, str):
            raise SafeToolError("url and method must be strings", code="invalid_arguments", status=400)
        if request_headers is not None and not isinstance(request_headers, Mapping):
            raise SafeToolError(
                "request_headers must be an object", code="invalid_arguments", status=400
            )
        if request_body is not None and not isinstance(request_body, str):
            raise SafeToolError(
                "request_body must be a string", code="invalid_arguments", status=400
            )
        if request_query is not None and not isinstance(request_query, str):
            raise SafeToolError(
                "request_query must be a string", code="invalid_arguments", status=400
            )
        if not isinstance(authenticated, bool):
            raise SafeToolError(
                "authenticated must be a boolean", code="invalid_arguments", status=400
            )
        if expected_total is not None and (
            isinstance(expected_total, bool) or not isinstance(expected_total, int) or expected_total < 0
        ):
            raise SafeToolError(
                "expected_total must be a non-negative integer",
                code="invalid_arguments",
                status=400,
            )
        if expected_owner_label is not None and not isinstance(expected_owner_label, str):
            raise SafeToolError(
                "expected_owner_label must be a string",
                code="invalid_arguments",
                status=400,
            )
        if max_body_bytes is None:
            body_limit = 256 * 1024
        else:
            if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or not (1 <= max_body_bytes <= MAX_PROTOCOL_RESPONSE_BYTES):
                raise SafeToolError(
                    f"max_body_bytes must be 1..{MAX_PROTOCOL_RESPONSE_BYTES}",
                    code="invalid_arguments",
                    status=400,
                )
            body_limit = max_body_bytes
        if max_fields is None:
            field_limit = 100
        else:
            if isinstance(max_fields, bool) or not isinstance(max_fields, int) or not (1 <= max_fields <= 300):
                raise SafeToolError(
                    "max_fields must be 1..300", code="invalid_arguments", status=400
                )
            field_limit = max_fields
        if request_inputs is None:
            request_inputs = ()
        elif isinstance(request_inputs, (str, bytes)) or not isinstance(request_inputs, (list, tuple)):
            raise SafeToolError(
                "request_inputs must be an array", code="invalid_arguments", status=400
            )
        from bounty_hunter.discovery.response_semantics import classify_response

        summary = classify_response(
            status,
            headers,
            body,
            url=url,
            method=method,
            request_headers=dict(request_headers) if isinstance(request_headers, Mapping) else None,
            request_body=request_body,
            request_query=request_query,
            request_inputs=request_inputs,
            content_type=str(content_type or ""),
            approved_hosts=_string_list(approved_hosts, "approved_hosts", allow_str=True, max_items=20),
            owner_markers=_string_list(owner_markers, "owner_markers", allow_str=True, max_items=30),
            other_owner_markers=_string_list(
                other_owner_markers, "other_owner_markers", allow_str=True, max_items=30
            ),
            public_markers=_string_list(public_markers, "public_markers", allow_str=True, max_items=30),
            sample_markers=_string_list(sample_markers, "sample_markers", allow_str=True, max_items=30),
            shared_markers=_string_list(shared_markers, "shared_markers", allow_str=True, max_items=30),
            guest_markers=_string_list(guest_markers, "guest_markers", allow_str=True, max_items=30),
            expected_owner_label=expected_owner_label,
            expected_total=expected_total,
            authenticated=authenticated,
            extra_secrets=_string_list(extra_secrets, "extra_secrets", allow_str=True, max_items=50),
            max_body_bytes=body_limit,
            max_fields=field_limit,
        )
        return _bound_tool_result({"ok": True, **summary}, "classify_response")

    def _impl_oauth_redirect_eval(
        self,
        redirect_uri: Any = None,
        duplicate_values: Any = None,
        query: Any = None,
        policy: Any = None,
        request_url: Any = "",
        status: Any = None,
        headers: Any = None,
        body: Any = "",
        chain: Any = None,
        approved_origins: Any = (),
        approved_hosts: Any = (),
        approved_redirect_uris: Any = (),
        allow_localhost: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"oauth_redirect_eval got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if policy is not None and not isinstance(policy, Mapping):
            raise SafeToolError("policy must be an object", code="invalid_arguments", status=400)
        if redirect_uri is not None and not isinstance(redirect_uri, str):
            raise SafeToolError("redirect_uri must be a string", code="invalid_arguments", status=400)
        if query is not None and not isinstance(query, str):
            raise SafeToolError("query must be a string", code="invalid_arguments", status=400)
        if not isinstance(request_url, str) or not isinstance(body, str):
            raise SafeToolError("request_url and body must be strings", code="invalid_arguments", status=400)
        if headers is not None and not isinstance(headers, Mapping):
            raise SafeToolError("headers must be an object", code="invalid_arguments", status=400)
        if allow_localhost is not None and not isinstance(allow_localhost, bool):
            raise SafeToolError("allow_localhost must be a boolean", code="invalid_arguments", status=400)
        if status is not None and (
            isinstance(status, bool) or not isinstance(status, int) or not (0 <= status <= 999)
        ):
            raise SafeToolError("status must be an integer in 0..999", code="invalid_arguments", status=400)
        origins = _string_list(approved_origins, "approved_origins", allow_str=True, max_items=50)
        hosts = _string_list(approved_hosts, "approved_hosts", allow_str=True, max_items=50)
        redirects = _string_list(
            approved_redirect_uris, "approved_redirect_uris", allow_str=True, max_items=50
        )
        dupes = _string_list(duplicate_values, "duplicate_values", allow_str=False, max_items=20)
        chain_list = _string_list(chain, "chain", allow_str=False, max_items=20)
        from bounty_hunter.discovery.oauth_redirects import (
            evaluate_oauth_response,
            evaluate_redirect_uri,
        )

        out: dict[str, Any] = {"ok": True}
        has_redirect_input = (
            redirect_uri is not None or duplicate_values is not None or query is not None
        )
        has_response_input = status is not None or headers is not None or bool(body) or bool(chain_list)
        if not has_redirect_input and not has_response_input:
            raise SafeToolError(
                "provide redirect_uri, duplicate_values, or query, and/or response fields",
                code="invalid_arguments",
                status=400,
            )
        if has_redirect_input:
            out["redirect_evaluation"] = evaluate_redirect_uri(
                redirect_uri or "",
                policy,
                approved_origins=origins,
                approved_hosts=hosts,
                approved_redirect_uris=redirects,
                allow_localhost=allow_localhost,
                query=query,
                duplicate_values=tuple(dupes) if duplicate_values is not None else None,
            )
        if has_response_input:
            out["response_evaluation"] = evaluate_oauth_response(
                request_url=request_url,
                status=status if status is not None else 0,
                headers=headers,
                body=body,
                policy=policy,
                approved_origins=origins,
                approved_hosts=hosts,
                approved_redirect_uris=redirects,
                allow_localhost=allow_localhost,
                chain=tuple(chain_list) if chain_list else None,
                redirect_values=tuple(dupes) if duplicate_values is not None and redirect_uri is None else None,
                redirect_uri=redirect_uri,
            )
        return _bound_tool_result(out, "oauth_redirect_eval")

    def _impl_mass_assignment_eval(
        self,
        field_name: Any = None,
        phase: Any = "harmless",
        status_code: Any = 200,
        response_body: Any = "",
        echoed: Any = None,
        accepted: Any = None,
        rejected: Any = None,
        state_before: Any = None,
        state_after: Any = None,
        cleanup: Any = None,
        inventory: Any = None,
        fields: Any = None,
        kind: Any = "json",
        max_variants: Any = 20,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"mass_assignment_eval got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if not isinstance(response_body, str):
            raise SafeToolError("response_body must be a string", code="invalid_arguments", status=400)
        if state_before is not None and not isinstance(state_before, Mapping):
            raise SafeToolError("state_before must be an object", code="invalid_arguments", status=400)
        if state_after is not None and not isinstance(state_after, Mapping):
            raise SafeToolError("state_after must be an object", code="invalid_arguments", status=400)
        for label, value in (("echoed", echoed), ("accepted", accepted), ("rejected", rejected)):
            if value is not None and not isinstance(value, bool):
                raise SafeToolError(f"{label} must be a boolean", code="invalid_arguments", status=400)
        from bounty_hunter.discovery.mass_assignment import (
            CleanupResult,
            MassAssignmentPolicy,
            build_field_inventory,
            evaluate_variant,
            generate_variants,
        )
        del MassAssignmentPolicy

        out: dict[str, Any] = {"ok": True}
        if inventory is not None:
            if not isinstance(inventory, Mapping):
                raise SafeToolError("inventory must be an object", code="invalid_arguments", status=400)
            allowed_inv = {"html", "js", "openapi", "graphql_schema", "json_samples"}
            unknown = set(inventory) - allowed_inv
            if unknown:
                raise SafeToolError(
                    f"inventory has unsupported keys: {', '.join(sorted(str(k) for k in unknown))}",
                    code="invalid_arguments",
                    status=400,
                )
            html = inventory.get("html", "")
            js = inventory.get("js", "")
            if not isinstance(html, str) or not isinstance(js, str):
                raise SafeToolError("inventory html/js must be strings", code="invalid_arguments", status=400)
            openapi = inventory.get("openapi")
            graphql_schema = inventory.get("graphql_schema")
            if openapi is not None and not isinstance(openapi, Mapping):
                raise SafeToolError("inventory.openapi must be an object", code="invalid_arguments", status=400)
            if graphql_schema is not None and not isinstance(graphql_schema, Mapping):
                raise SafeToolError(
                    "inventory.graphql_schema must be an object", code="invalid_arguments", status=400
                )
            samples = inventory.get("json_samples", [])
            if isinstance(samples, (str, bytes)) or not isinstance(samples, (list, tuple)):
                raise SafeToolError("inventory.json_samples must be an array", code="invalid_arguments", status=400)
            inv = build_field_inventory(
                html=html,
                js=js,
                openapi=openapi,
                graphql_schema=graphql_schema,
                json_samples=list(samples),
            )
            out["inventory"] = {
                "fields": list(inv.fields),
                "privileged_fields": list(inv.privileged_fields()),
                "by_category": {k: list(v) for k, v in inv.by_category().items()},
                "sources": {k: list(v) for k, v in inv.sources.items()},
                "truncated": inv.truncated,
            }
        if fields is not None:
            field_list = _string_list(fields, "fields", allow_str=False, max_items=200)
            if isinstance(max_variants, bool) or not isinstance(max_variants, int) or not (1 <= max_variants <= 50):
                raise SafeToolError(
                    "max_variants must be 1..50", code="invalid_arguments", status=400
                )
            plan = generate_variants(field_list, kind=str(kind), max_variants=max_variants)
            out["variants"] = {
                "kind": plan.kind,
                "harmless": [v.to_dict() for v in plan.harmless],
                "privileged": [v.to_dict() for v in plan.privileged],
                "notes": list(plan.notes),
            }
        if field_name is not None:
            if not isinstance(field_name, str) or not field_name.strip():
                raise SafeToolError("field_name must be a non-empty string", code="invalid_arguments", status=400)
            if isinstance(status_code, bool) or not isinstance(status_code, int) or status_code < 0:
                raise SafeToolError(
                    "status_code must be a non-negative integer", code="invalid_arguments", status=400
                )
            cleanup_result = None
            if cleanup is not None:
                if not isinstance(cleanup, Mapping):
                    raise SafeToolError("cleanup must be an object", code="invalid_arguments", status=400)
                cleanup_result = CleanupResult(
                    attempted=bool(cleanup.get("attempted", False)),
                    ok=bool(cleanup.get("ok", True)),
                    detail=str(cleanup.get("detail", ""))[:500],
                )
            evaluation = evaluate_variant(
                field_name=field_name,
                phase=str(phase or "harmless"),
                status_code=status_code,
                response_body=response_body,
                echoed=echoed,
                accepted=accepted,
                rejected=rejected,
                state_before=state_before,
                state_after=state_after,
                cleanup=cleanup_result,
            )
            out["evaluation"] = evaluation.to_dict()
        if "inventory" not in out and "variants" not in out and "evaluation" not in out:
            raise SafeToolError(
                "provide inventory, fields, or field_name",
                code="invalid_arguments",
                status=400,
            )
        return _bound_tool_result(out, "mass_assignment_eval")

    def _impl_stored_marker_eval(
        self,
        inventory: Any = None,
        surface: Any = None,
        marker_seed: Any = None,
        marker_kind: Any = "text",
        label: Any = "",
        rendered: Any = None,
        template: Any = None,
        mode: Any = "unescaped",
        context: Any = None,
        sanitizer: Any = "untouched",
        csp: Any = (),
        trusted_types: Any = "unknown",
        self_only: Any = None,
        cleanup: Any = None,
        field: Any = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"stored_marker_eval got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if not isinstance(marker_kind, str) or not isinstance(label, str):
            raise SafeToolError("marker_kind and label must be strings", code="invalid_arguments", status=400)
        if not isinstance(mode, str):
            raise SafeToolError("mode must be a string", code="invalid_arguments", status=400)
        if rendered is not None and not isinstance(rendered, str):
            raise SafeToolError("rendered must be a string", code="invalid_arguments", status=400)
        if template is not None and not isinstance(template, str):
            raise SafeToolError("template must be a string", code="invalid_arguments", status=400)
        if context is not None and not isinstance(context, str):
            raise SafeToolError("context must be a string", code="invalid_arguments", status=400)
        if not isinstance(sanitizer, str) or not isinstance(trusted_types, str):
            raise SafeToolError(
                "sanitizer and trusted_types must be strings", code="invalid_arguments", status=400
            )
        if self_only is not None and not isinstance(self_only, bool):
            raise SafeToolError("self_only must be a boolean", code="invalid_arguments", status=400)
        if not isinstance(field, str):
            raise SafeToolError("field must be a string", code="invalid_arguments", status=400)
        from bounty_hunter.discovery.stored_markers import (
            RenderCleanup,
            RenderObservation,
            StoredMarkerError,
            build_surface_inventory,
            evaluate_render,
            generate_marker,
            render_fixture,
        )
        del StoredMarkerError

        out: dict[str, Any] = {"ok": True}
        if inventory is not None:
            if not isinstance(inventory, Mapping):
                raise SafeToolError("inventory must be an object", code="invalid_arguments", status=400)
            unknown = set(inventory) - {"fields", "surfaces"}
            if unknown:
                raise SafeToolError(
                    f"inventory has unsupported keys: {', '.join(sorted(str(k) for k in unknown))}",
                    code="invalid_arguments",
                    status=400,
                )
            fields = _string_list(inventory.get("fields", []), "inventory.fields", allow_str=False, max_items=100)
            surfaces = None
            if inventory.get("surfaces") is not None:
                surfaces = _string_list(
                    inventory.get("surfaces"), "inventory.surfaces", allow_str=False, max_items=50
                )
            inv = build_surface_inventory(fields=fields, surfaces=surfaces)
            out["inventory"] = {
                "surfaces": [
                    {
                        "name": item.name,
                        "field": item.field,
                        "category": item.category,
                        "victim_reachable": item.victim_reachable,
                        "privileged": item.privileged,
                        "self_only": item.self_only,
                    }
                    for item in inv.surfaces
                ],
                "custom_fields": list(inv.custom_fields),
                "stored_fields": list(inv.stored_fields),
            }
        if surface is not None or marker_seed is not None:
            if not isinstance(surface, str) or not isinstance(marker_seed, str):
                raise SafeToolError(
                    "surface and marker_seed must be strings", code="invalid_arguments", status=400
                )
            marker = generate_marker(marker_seed, kind=marker_kind, label=label)
            if rendered is None:
                if template is None:
                    raise SafeToolError(
                        "provide rendered output or a local fixture template",
                        code="invalid_arguments",
                        status=400,
                    )
                rendered = render_fixture(template, marker, mode=mode)
            cleanup_result = None
            if cleanup is not None:
                if not isinstance(cleanup, Mapping):
                    raise SafeToolError("cleanup must be an object", code="invalid_arguments", status=400)
                cleanup_result = RenderCleanup(
                    attempted=bool(cleanup.get("attempted", False)),
                    ok=bool(cleanup.get("ok", True)),
                    detail=str(cleanup.get("detail", ""))[:500],
                )
            observation = RenderObservation(
                surface=surface,
                marker=marker,
                rendered=rendered,
                context=context,
                sanitizer=sanitizer,
                csp=csp if csp is not None else (),
                trusted_types=trusted_types,
                self_only=self_only,
                cleanup=cleanup_result,
                field=field,
            )
            out["marker"] = marker.to_dict()
            out["evaluation"] = evaluate_render(observation).to_dict()
        if "inventory" not in out and "evaluation" not in out:
            raise SafeToolError(
                "provide inventory and/or surface + marker_seed",
                code="invalid_arguments",
                status=400,
            )
        return _bound_tool_result(out, "stored_marker_eval")

    def _impl_risky_surface_scan(
        self,
        specs: Any = None,
        text: Any = None,
        config: Any = None,
        include_canary_plan: Any = False,
        proof: Any = None,
        program_approved_proof: Any = False,
        manual_validation_complete: Any = False,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"risky_surface_scan got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if not isinstance(include_canary_plan, bool):
            raise SafeToolError(
                "include_canary_plan must be a boolean", code="invalid_arguments", status=400
            )
        if not isinstance(program_approved_proof, bool) or not isinstance(
            manual_validation_complete, bool
        ):
            raise SafeToolError(
                "proof flags must be booleans", code="invalid_arguments", status=400
            )
        if config is not None and not isinstance(config, Mapping):
            raise SafeToolError("config must be an object", code="invalid_arguments", status=400)
        if proof is not None and not isinstance(proof, Mapping):
            raise SafeToolError("proof must be an object", code="invalid_arguments", status=400)
        if text is not None and not isinstance(text, str):
            raise SafeToolError("text must be a string", code="invalid_arguments", status=400)
        if specs is not None and (
            isinstance(specs, (str, bytes)) or not isinstance(specs, (list, tuple))
        ):
            raise SafeToolError("specs must be an array", code="invalid_arguments", status=400)
        if specs is None and text is None and config is None:
            raise SafeToolError(
                "provide specs, text, and/or config", code="invalid_arguments", status=400
            )
        from bounty_hunter.discovery.risky_surfaces import (
            build_canary_plan,
            detect_surfaces,
            detect_text_surfaces,
            evaluate_promotion,
            find_forbidden_actions,
        )

        forbidden: tuple[str, ...] = ()
        if config is not None:
            forbidden = find_forbidden_actions(config)
            if forbidden:
                raise SafeToolError(
                    "forbidden_action_refused: " + ", ".join(forbidden),
                    code="forbidden_action",
                    status=403,
                )
        surfaces = []
        if specs is not None:
            surfaces = list(detect_surfaces(list(specs), text=text or ""))
        elif text is not None:
            surfaces = list(detect_text_surfaces(text))
        rendered_surfaces = []
        for surface in surfaces:
            item: dict[str, Any] = {"surface": surface.to_dict()}
            item["promotion"] = evaluate_promotion(
                surface,
                proof=proof,
                program_approved_proof=program_approved_proof,
                manual_validation_complete=manual_validation_complete,
            ).to_dict()
            if include_canary_plan:
                item["canary_plan"] = build_canary_plan(surface).to_dict()
            rendered_surfaces.append(item)
        return _bound_tool_result(
            {
                "ok": True,
                "count": len(rendered_surfaces),
                "surfaces": rendered_surfaces,
                "forbidden_actions": list(forbidden),
                "live_target_validated": False,
            },
            "risky_surface_scan",
        )

    def _impl_workflow_integrity_checklist(
        self,
        workflow_id: Any = None,
        request_type: Any = None,
        approval: Any = None,
        resources: Any = None,
        policy: Any = None,
        checks: Any = None,
        state_before: Any = None,
        state_after: Any = None,
        action: Any = "",
        confirmations: Any = None,
        cleanup: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"workflow_integrity_checklist got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if not isinstance(workflow_id, str) or not isinstance(request_type, str):
            raise SafeToolError(
                "workflow_id and request_type must be strings", code="invalid_arguments", status=400
            )
        if approval is not None and not isinstance(approval, Mapping):
            raise SafeToolError("approval must be an object", code="invalid_arguments", status=400)
        if resources is not None and not isinstance(resources, Mapping):
            raise SafeToolError("resources must be an object", code="invalid_arguments", status=400)
        if policy is not None and not isinstance(policy, Mapping):
            raise SafeToolError("policy must be an object", code="invalid_arguments", status=400)
        if checks is not None and not isinstance(checks, Mapping):
            raise SafeToolError("checks must be an object", code="invalid_arguments", status=400)
        if state_before is not None and not isinstance(state_before, Mapping):
            raise SafeToolError("state_before must be an object", code="invalid_arguments", status=400)
        if state_after is not None and not isinstance(state_after, Mapping):
            raise SafeToolError("state_after must be an object", code="invalid_arguments", status=400)
        if cleanup is not None and not isinstance(cleanup, Mapping):
            raise SafeToolError("cleanup must be an object", code="invalid_arguments", status=400)
        if not isinstance(action, str):
            raise SafeToolError("action must be a string", code="invalid_arguments", status=400)
        from bounty_hunter.discovery.workflow_integrity import (
            ChecklistItem,
            CleanupRecord,
            ManualApproval,
            WorkflowChecklist,
            WorkflowPolicy,
            WorkflowResources,
        )

        pol = WorkflowPolicy()
        if policy is not None:
            allowed_pol = {
                "allow_state_changes",
                "require_manual_approval",
                "require_tester_ownership",
                "max_evidence_len",
            }
            unknown = set(policy) - allowed_pol
            if unknown:
                raise SafeToolError(
                    f"policy has unsupported keys: {', '.join(sorted(str(k) for k in unknown))}",
                    code="invalid_arguments",
                    status=400,
                )
            pol = WorkflowPolicy(
                allow_state_changes=bool(policy.get("allow_state_changes", False)),
                require_manual_approval=bool(policy.get("require_manual_approval", True)),
                require_tester_ownership=bool(policy.get("require_tester_ownership", True)),
                max_evidence_len=policy.get("max_evidence_len", 280),
            )
        approval_obj = None
        if approval is not None:
            allowed_ap = {"approved_by", "approval_id", "scope", "approved_at", "expires_at"}
            unknown = set(approval) - allowed_ap
            if unknown:
                raise SafeToolError(
                    f"approval has unsupported keys: {', '.join(sorted(str(k) for k in unknown))}",
                    code="invalid_arguments",
                    status=400,
                )
            try:
                approval_obj = ManualApproval(
                    approved_by=approval.get("approved_by"),
                    approval_id=approval.get("approval_id"),
                    scope=approval.get("scope"),
                    approved_at=approval.get("approved_at"),
                    expires_at=approval.get("expires_at"),
                )
            except Exception as exc:  # noqa: BLE001 - normalize validation errors
                raise SafeToolError(
                    f"invalid approval: {type(exc).__name__}: {exc}",
                    code="invalid_arguments",
                    status=400,
                ) from exc
        resources_obj = None
        if resources is not None:
            allowed_res = {"accounts", "mailboxes", "orders", "payment_sandbox"}
            unknown = set(resources) - allowed_res
            if unknown:
                raise SafeToolError(
                    f"resources has unsupported keys: {', '.join(sorted(str(k) for k in unknown))}",
                    code="invalid_arguments",
                    status=400,
                )
            resources_obj = WorkflowResources(
                accounts=tuple(resources.get("accounts", ())),
                mailboxes=tuple(resources.get("mailboxes", ())),
                orders=tuple(resources.get("orders", ())),
                payment_sandbox=bool(resources.get("payment_sandbox", False)),
            )
        checklist = WorkflowChecklist(
            workflow_id=workflow_id,
            request_type=request_type,
            policy=pol,
            approval=approval_obj,
            resources=resources_obj,
        )
        if checks is not None:
            for key, value in checks.items():
                if not isinstance(key, str):
                    raise SafeToolError("check keys must be strings", code="invalid_arguments", status=400)
                if isinstance(value, str):
                    checklist.verify_item(key, value)
                elif isinstance(value, Mapping):
                    verified = bool(value.get("verified", True))
                    evidence = str(value.get("evidence", ""))
                    if verified:
                        if not evidence.strip():
                            raise SafeToolError(
                                f"verified check {key!r} requires evidence",
                                code="invalid_arguments",
                                status=400,
                            )
                        checklist.verify_item(key, evidence)
                    else:
                        checklist.mark_item_failed(key, evidence)
                elif isinstance(value, bool):
                    if value:
                        raise SafeToolError(
                            f"check {key!r} requires evidence text",
                            code="invalid_arguments",
                            status=400,
                        )
                    checklist.mark_item_failed(key)
                else:
                    raise SafeToolError(
                        f"unsupported check value for {key!r}",
                        code="invalid_arguments",
                        status=400,
                    )
        if action:
            checklist.record_action(action)
        if confirmations is not None:
            for message in _string_list(
                confirmations, "confirmations", allow_str=False, max_items=20
            ):
                checklist.record_confirmation(message)
        if state_before is not None:
            checklist.set_state_before(state_before)
        if state_after is not None:
            checklist.set_state_after(state_after)
        if cleanup is not None:
            try:
                checklist.record_cleanup(cleanup)
            except Exception as exc:  # noqa: BLE001 - normalize validation errors
                raise SafeToolError(
                    f"invalid cleanup: {type(exc).__name__}",
                    code="invalid_arguments",
                    status=400,
                ) from exc
        runnable, reasons = checklist.can_run()
        data = checklist.to_dict()
        return _bound_tool_result(
            {
                "ok": True,
                "workflow_id": workflow_id,
                "request_type": request_type,
                "runnable": bool(runnable),
                "blocking_reasons": list(reasons),
                "stop_conditions": [c.to_dict() for c in checklist.check_stop_conditions()],
                "checklist": data,
                "live_target_validated": False,
            },
            "workflow_integrity_checklist",
        )

    def _impl_false_positive_memory(
        self,
        action: Any = None,
        finding: Any = None,
        query: Any = None,
        reason: Any = "",
        category: Any = "",
        asset: Any = "",
        limit: Any = 5,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"false_positive_memory got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if not isinstance(action, str) or action.strip().lower() not in {
            "scan",
            "record",
            "lookup",
            "list",
            "catalog",
        }:
            raise SafeToolError(
                "action must be one of scan, record, lookup, list, catalog",
                code="invalid_arguments",
                status=400,
            )
        clean_action = action.strip().lower()
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 50):
            raise SafeToolError("limit must be 1..50", code="invalid_arguments", status=400)
        if not isinstance(reason, str) or not isinstance(category, str) or not isinstance(asset, str):
            raise SafeToolError(
                "reason, category, and asset must be strings", code="invalid_arguments", status=400
            )
        if finding is not None and not isinstance(finding, Mapping):
            raise SafeToolError("finding must be an object", code="invalid_arguments", status=400)
        if query is not None and not isinstance(query, (Mapping, str)):
            raise SafeToolError("query must be a string or object", code="invalid_arguments", status=400)
        from bounty_hunter.discovery.fp_ledger import (
            FALSE_POSITIVE_CATALOG,
            FalsePositiveLedger,
            false_positive_scan,
            record_finding_false_positive,
        )

        if clean_action == "catalog":
            return _bound_tool_result(
                {
                    "ok": True,
                    "catalog": [item.to_dict() for item in FALSE_POSITIVE_CATALOG],
                },
                "false_positive_memory",
            )
        ledger = FalsePositiveLedger(self.workspace_root)
        if clean_action == "scan":
            if finding is None:
                raise SafeToolError("scan requires finding", code="invalid_arguments", status=400)
            matches = false_positive_scan(finding, ledger=ledger, limit=limit)
            return _bound_tool_result(
                {"ok": True, "matches": matches, "count": len(matches)},
                "false_positive_memory",
            )
        if clean_action == "record":
            if finding is None:
                raise SafeToolError("record requires finding", code="invalid_arguments", status=400)
            entry = record_finding_false_positive(
                ledger, finding, reason=reason, category=category
            )
            return _bound_tool_result(
                {"ok": True, "entry": entry.to_dict()}, "false_positive_memory"
            )
        if clean_action == "lookup":
            if query is None:
                raise SafeToolError("lookup requires query", code="invalid_arguments", status=400)
            matches = ledger.lookup_matches(query, asset=asset, category=category, limit=limit)
            return _bound_tool_result(
                {"ok": True, "matches": matches, "count": len(matches)},
                "false_positive_memory",
            )
        entries = [entry.to_dict() for entry in ledger.list_entries()[:limit]]
        return _bound_tool_result(
            {"ok": True, "entries": entries, "count": len(entries)},
            "false_positive_memory",
        )

    # ------------------------------------------------------------------
    # Live CORS actual-response proof (scoped/preflight separate)
    # ------------------------------------------------------------------
    def _impl_cors_proof(
        self,
        url: Any = None,
        approved_origins: Any = (),
        unapproved_origin: Any = None,
        probe_null_origin: Any = None,
        timeout_seconds: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"cors_proof got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if not isinstance(url, str) or not url.strip():
            raise SafeToolError("url must be a non-empty string", code="invalid_arguments", status=400)
        origins = _string_list(approved_origins, "approved_origins", allow_str=True, max_items=20)
        if unapproved_origin is not None and not isinstance(unapproved_origin, str):
            raise SafeToolError(
                "unapproved_origin must be a string", code="invalid_arguments", status=400
            )
        if probe_null_origin is not None and not isinstance(probe_null_origin, bool):
            raise SafeToolError(
                "probe_null_origin must be a boolean", code="invalid_arguments", status=400
            )
        if timeout_seconds is None:
            timeout = 12.0
        else:
            if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
                raise SafeToolError(
                    "timeout_seconds must be a number", code="invalid_arguments", status=400
                )
            timeout = float(timeout_seconds)
            if not math.isfinite(timeout) or timeout < 0.1 or timeout > 60.0:
                raise SafeToolError(
                    "timeout_seconds must be in 0.1..60", code="invalid_arguments", status=400
                )
        # Validate the target and explicit OPTIONS/GET authorization up front.
        self._authorize_active_inputs([url.strip()], method="GET")
        self._authorize_active_inputs([url.strip()], method="OPTIONS")
        fetcher, _scope_dict, _live_cfg, safe_harbor, _program = self._build_scoped_fetcher(
            label="cors_proof",
            default_timeout=timeout,
            max_timeout=60.0,
            max_body_bytes=MAX_PROTOCOL_RESPONSE_BYTES,
        )
        from bounty_hunter.discovery.cors_proof import CorsProofScanner

        scanner = CorsProofScanner(
            http_fetcher=fetcher,
            safe_harbor_headers=safe_harbor,
            throttle_seconds=0.0,
            timeout=max(1, int(round(timeout))),
        )
        report = scanner.check(
            url.strip(),
            approved_origins=origins,
            unapproved_origin=unapproved_origin or "https://evil.example",
            probe_null_origin=probe_null_origin,
        )
        return _bound_tool_result({"ok": True, **dict(report)}, "cors_proof")

    # ------------------------------------------------------------------
    # Live differential authorization harness (read-only default)
    # ------------------------------------------------------------------
    def _impl_differential_auth(
        self,
        tip: Any = None,
        identities: Any = None,
        timeout_seconds: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        if kwargs:
            names = ", ".join(sorted(str(k) for k in kwargs))
            raise SafeToolError(
                f"differential_auth got unsupported arguments: {names}",
                code="invalid_arguments",
                status=400,
            )
        if not isinstance(tip, Mapping):
            raise SafeToolError("tip must be an object", code="invalid_arguments", status=400)
        if not isinstance(identities, Mapping):
            raise SafeToolError(
                "identities must be an object", code="invalid_arguments", status=400
            )
        timeout_override: Optional[float] = None
        if timeout_seconds is not None:
            if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
                raise SafeToolError(
                    "timeout_seconds must be a number", code="invalid_arguments", status=400
                )
            timeout_override = float(timeout_seconds)
            if (
                not math.isfinite(timeout_override)
                or timeout_override < MIN_STATEFUL_TIMEOUT_SECONDS
                or timeout_override > MAX_STATEFUL_TIMEOUT_SECONDS
            ):
                raise SafeToolError(
                    f"timeout_seconds must be in {MIN_STATEFUL_TIMEOUT_SECONDS}..{MAX_STATEFUL_TIMEOUT_SECONDS}",
                    code="invalid_arguments",
                    status=400,
                )
        sensitive: list[str] = []
        for identity in identities.values():
            if isinstance(identity, Mapping):
                for section in ("headers", "cookies"):
                    values = identity.get(section)
                    if isinstance(values, Mapping):
                        for value in values.values():
                            if isinstance(value, str) and 3 <= len(value) <= 4096:
                                sensitive.append(value)
        tip_headers = tip.get("headers")
        if isinstance(tip_headers, Mapping):
            for value in tip_headers.values():
                if isinstance(value, str) and 3 <= len(value) <= 4096:
                    sensitive.append(value)
        sensitive_tuple = tuple(dict.fromkeys(sensitive))
        tip_copy = dict(tip)
        if timeout_override is not None:
            options = tip_copy.get("options")
            if isinstance(options, Mapping):
                merged_options = dict(options)
                merged_options["timeout"] = timeout_override
                tip_copy["options"] = merged_options
            else:
                tip_copy["options"] = {"timeout_seconds": timeout_override}

        fetcher, _scope_dict, live_cfg, safe_harbor, program = self._build_scoped_fetcher(
            label="differential_auth",
            default_timeout=timeout_override or DEFAULT_STATEFUL_TIMEOUT_SECONDS,
            min_timeout=MIN_STATEFUL_TIMEOUT_SECONDS,
            max_timeout=MAX_STATEFUL_TIMEOUT_SECONDS,
            max_body_bytes=MAX_PROTOCOL_RESPONSE_BYTES,
            require_grant_doc=True,
        )
        from bounty_hunter.discovery.differential_auth import (
            DifferentialAuthError,
            DifferentialAuthHarness,
        )

        try:
            harness = DifferentialAuthHarness(
                http_fetcher=fetcher,
                safe_harbor_headers=safe_harbor,
                throttle_seconds=0.0,
            )
            report = harness.run(
                tip_copy,
                program=program,
                grant=dict(self.active_grant),  # type: ignore[arg-type]
                identities=dict(identities),
                authorization=live_cfg,
                now=self._now,
                workspace=self.workspace_root,
            )
        except DifferentialAuthError as exc:
            raise SafeToolError(
                _redact_stateful_text(str(exc), sensitive_tuple)[:1000],
                code="invalid_arguments",
                status=400,
            ) from exc
        except ToolSafetyError as exc:
            raise SafeToolError(
                _redact_stateful_text(str(exc), sensitive_tuple)[:1000],
                code="scope_denied",
                status=403,
            ) from exc
        except (OSError, TimeoutError) as exc:
            raise SafeToolError(
                f"differential_auth transport error ({type(exc).__name__})",
                code="request_error",
                status=502,
            ) from exc
        except SafeToolError:
            raise
        except Exception as exc:  # noqa: BLE001 - never leak raw engine errors/secrets
            raise SafeToolError(
                f"differential_auth failed safely ({type(exc).__name__})",
                code="tool_error",
                status=500,
            ) from exc
        if not isinstance(report, Mapping):
            raise SafeToolError(
                "differential_auth returned an unsupported result",
                code="sdk_error",
                status=500,
            )
        result = dict(report)
        result["ok"] = bool(result.get("ok", False))
        return _bound_tool_result(
            result,
            "differential_auth",
            sensitive=sensitive_tuple,
        )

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
    # Contained file listing / move / delete tools
    # ------------------------------------------------------------------
    def _resolve_list_target(self, raw_path: Any, *, default_path: str = ".") -> tuple[Path, Path, Path]:
        """Resolve a read-only listing target under case_dir/workspace without tree symlink rejection."""
        text = default_path if raw_path is None or raw_path == "" else raw_path
        rel = self._validate_relative_path(text, allow_dot=True)
        _check_no_secret_path(rel.parts)
        found_existing: Optional[tuple[Path, Path]] = None
        for root in self._roots:
            candidate = self._resolve_in_root(root, rel, must_exist=False, want="any")
            if os.path.lexists(candidate):
                found_existing = (root, candidate)
                break
        if found_existing is None:
            raise SafeToolError(
                f"path does not exist under case_dir/workspace: {text!r}",
                code="not_found",
                status=404,
            )
        root, resolved = found_existing
        st = os.lstat(resolved)
        if stat.S_ISLNK(st.st_mode):
            raise SafeToolError(f"symlink rejected: {resolved}", code="symlink", status=403)
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise SafeToolError(f"special file rejected: {resolved}", code="path_denied", status=403)
        return root.resolve(strict=False), resolved, rel

    def _impl_list_files(
        self,
        path: Any = ".",
        glob: Any = None,
        max_results: Any = DEFAULT_LIST_RESULTS,
        include_hidden: Any = False,
    ) -> dict[str, Any]:
        if isinstance(max_results, bool) or not isinstance(max_results, int):
            raise SafeToolError("max_results must be an integer", code="invalid_arguments", status=400)
        if max_results < 1:
            raise SafeToolError("max_results must be >= 1", code="invalid_arguments", status=400)
        limit = min(max_results, MAX_LIST_RESULTS)
        if not isinstance(include_hidden, bool):
            raise SafeToolError("include_hidden must be a boolean", code="invalid_arguments", status=400)
        compiled_glob = _parse_list_glob(glob)
        root_res, target, rel = self._resolve_list_target(path)

        entries: list[dict[str, Any]] = []
        truncated = False
        try:
            target_st = os.lstat(target)
        except OSError:
            target_st = None
        if target_st is None:
            raise SafeToolError(f"path does not exist: {rel.as_posix()}", code="not_found", status=404)

        if stat.S_ISREG(target_st.st_mode):
            target_rel = target.relative_to(root_res)
            if not _is_denied_secret_path(target_rel.parts):
                if include_hidden or not target.name.startswith("."):
                    rel_s = target_rel.as_posix()
                    if _glob_matches(compiled_glob, rel_s):
                        entries.append(
                            {
                                "path": rel_s,
                                "type": "file",
                                "size": int(target_st.st_size),
                            }
                        )
        else:
            stack: list[Path] = [target]
            scanned = 0
            while stack and not truncated:
                current = stack.pop()
                try:
                    names = sorted(os.listdir(current))
                except OSError:
                    continue
                for name in names:
                    child = current / name
                    scanned += 1
                    if scanned > MAX_TREE_ENTRIES:
                        truncated = True
                        break
                    try:
                        child_st = os.lstat(child)
                    except OSError:
                        continue
                    if stat.S_ISLNK(child_st.st_mode):
                        continue
                    is_file = stat.S_ISREG(child_st.st_mode)
                    is_dir = stat.S_ISDIR(child_st.st_mode)
                    if not (is_file or is_dir):
                        continue
                    child_rel = child.relative_to(root_res)
                    if _is_denied_secret_path(child_rel.parts):
                        continue
                    if not include_hidden and name.startswith("."):
                        continue
                    rel_s = child_rel.as_posix()
                    if _glob_matches(compiled_glob, rel_s):
                        entries.append(
                            {
                                "path": rel_s,
                                "type": "file" if is_file else "dir",
                                "size": int(child_st.st_size),
                            }
                        )
                    if is_dir:
                        stack.append(child)

        entries.sort(key=lambda item: item["path"])
        if len(entries) > limit:
            entries = entries[:limit]
            truncated = True
        return {
            "ok": True,
            "tool": "list_files",
            "path": rel.as_posix(),
            "entries": entries,
            "count": len(entries),
            "max_results": limit,
            "truncated": truncated,
        }

    def _impl_move_file(
        self,
        source: Any = None,
        destination: Any = None,
        overwrite: Any = False,
        create_parents: Any = True,
    ) -> dict[str, Any]:
        if not isinstance(overwrite, bool):
            raise SafeToolError("overwrite must be a boolean", code="invalid_arguments", status=400)
        if not isinstance(create_parents, bool):
            raise SafeToolError("create_parents must be a boolean", code="invalid_arguments", status=400)
        src, src_rel = self._resolve_write(source, must_exist=True)
        src_st = os.lstat(src)
        if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISREG(src_st.st_mode):
            raise SafeToolError("move_file source must be a regular file", code="path_denied", status=403)
        dest, dest_rel = self._resolve_write(destination, must_exist=False)
        if src == dest:
            raise SafeToolError("source and destination must differ", code="invalid_arguments", status=400)
        existed = os.path.lexists(dest)
        if existed:
            dest_st = os.lstat(dest)
            if stat.S_ISLNK(dest_st.st_mode) or not stat.S_ISREG(dest_st.st_mode):
                raise SafeToolError("move_file destination must be a regular file", code="path_denied", status=403)
            if not overwrite:
                raise SafeToolError(
                    f"destination already exists: {dest_rel.as_posix()}",
                    code="already_exists",
                    status=409,
                )
        parent = dest.parent
        if not parent.exists():
            if not create_parents:
                raise SafeToolError(
                    f"parent directory does not exist (create_parents=false): {dest_rel.as_posix()}",
                    code="not_found",
                    status=400,
                )
            self._ensure_parents(parent)
        src = self._resolve_in_root(self.case_root, src_rel, must_exist=True, want="file")
        dest = self._resolve_in_root(self.case_root, dest_rel, must_exist=False, want="file")
        existed = os.path.lexists(dest)
        if existed:
            dest_st = os.lstat(dest)
            if stat.S_ISLNK(dest_st.st_mode) or not stat.S_ISREG(dest_st.st_mode):
                raise SafeToolError("move_file destination must be a regular file", code="path_denied", status=403)
            if not overwrite:
                raise SafeToolError(
                    f"destination already exists: {dest_rel.as_posix()}",
                    code="already_exists",
                    status=409,
                )
        try:
            os.replace(src, dest)
        except OSError as exc:
            raise SafeToolError(
                f"move failed: {exc.strerror or type(exc).__name__}",
                code="move_error",
                status=500,
            ) from exc
        return {
            "ok": True,
            "tool": "move_file",
            "source": src_rel.as_posix(),
            "destination": dest_rel.as_posix(),
            "bytes": int(src_st.st_size),
            "size": int(src_st.st_size),
            "overwritten": existed,
            "moved": True,
        }

    def _impl_delete_file(self, path: Any = None) -> dict[str, Any]:
        target, rel = self._resolve_write(path, must_exist=True)
        st = os.lstat(target)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise SafeToolError("delete_file target must be a regular file", code="path_denied", status=403)
        target = self._resolve_in_root(self.case_root, rel, must_exist=True, want="file")
        try:
            os.unlink(target)
        except OSError as exc:
            raise SafeToolError(
                f"delete failed: {exc.strerror or type(exc).__name__}",
                code="delete_error",
                status=500,
            ) from exc
        return {
            "ok": True,
            "tool": "delete_file",
            "path": rel.as_posix(),
            "bytes": int(st.st_size),
            "removed_bytes": int(st.st_size),
            "deleted": True,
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

    def http_request(
        self,
        url: Any = None,
        method: Any = "GET",
        headers: Any = None,
        body: Any = None,
        timeout_seconds: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "http_request",
            self._impl_http_request,
            url=url,
            method=method,
            headers=headers,
            body=body,
            timeout_seconds=timeout_seconds,
            **kwargs,
        )

    def protocol_scan(
        self,
        target: Any = None,
        urls: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "protocol_scan",
            self._impl_protocol_scan,
            target=target,
            urls=urls,
            **kwargs,
        )

    def stateful_scenario(
        self,
        scenario: Any = None,
        timeout_seconds: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "stateful_scenario",
            self._impl_stateful_scenario,
            scenario=scenario,
            timeout_seconds=timeout_seconds,
            **kwargs,
        )

    def browser_job(
        self,
        url: Any = None,
        action: Any = "inspect_dom",
        mode: Any = "inspect_and_draft",
        timeout_seconds: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "browser_job",
            self._impl_browser_job,
            url=url,
            action=action,
            mode=mode,
            timeout_seconds=timeout_seconds,
            **kwargs,
        )

    def list_files(
        self,
        path: Any = ".",
        glob: Any = None,
        max_results: Any = DEFAULT_LIST_RESULTS,
        include_hidden: Any = False,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "list_files",
            self._impl_list_files,
            path=path,
            glob=glob,
            max_results=max_results,
            include_hidden=include_hidden,
            **kwargs,
        )

    def move_file(
        self,
        source: Any = None,
        destination: Any = None,
        overwrite: Any = False,
        create_parents: Any = True,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "move_file",
            self._impl_move_file,
            source=source,
            destination=destination,
            overwrite=overwrite,
            create_parents=create_parents,
            **kwargs,
        )

    def delete_file(self, path: Any = None, **kwargs: Any) -> dict[str, Any]:
        return self._call_impl("delete_file", self._impl_delete_file, path=path, **kwargs)

    def response_signals(
        self,
        text: Any = "",
        args_text: Any = "",
        result_text: Any = "",
        playbooks: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "response_signals",
            self._impl_response_signals,
            text=text,
            args_text=args_text,
            result_text=result_text,
            playbooks=playbooks,
            **kwargs,
        )

    def cvss_score(
        self,
        vector: Any = None,
        metrics: Any = None,
        capabilities: Any = None,
        max_score: Any = None,
        dubious: Any = False,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "cvss_score",
            self._impl_cvss_score,
            vector=vector,
            metrics=metrics,
            capabilities=capabilities,
            max_score=max_score,
            dubious=dubious,
            **kwargs,
        )

    def security_rules(
        self,
        action: Any = "list",
        rule_id: Any = "",
        category: Any = "",
        search: Any = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "security_rules",
            self._impl_security_rules,
            action=action,
            rule_id=rule_id,
            category=category,
            search=search,
            **kwargs,
        )

    def classify_response(
        self,
        status: Any = None,
        headers: Any = None,
        body: Any = "",
        url: Any = "",
        method: Any = "GET",
        request_headers: Any = None,
        request_body: Any = None,
        request_query: Any = None,
        request_inputs: Any = (),
        content_type: Any = "",
        approved_hosts: Any = (),
        owner_markers: Any = (),
        other_owner_markers: Any = (),
        public_markers: Any = (),
        sample_markers: Any = (),
        shared_markers: Any = (),
        guest_markers: Any = (),
        expected_owner_label: Any = None,
        expected_total: Any = None,
        authenticated: Any = False,
        extra_secrets: Any = (),
        max_body_bytes: Any = None,
        max_fields: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "classify_response",
            self._impl_classify_response,
            status=status,
            headers=headers,
            body=body,
            url=url,
            method=method,
            request_headers=request_headers,
            request_body=request_body,
            request_query=request_query,
            request_inputs=request_inputs,
            content_type=content_type,
            approved_hosts=approved_hosts,
            owner_markers=owner_markers,
            other_owner_markers=other_owner_markers,
            public_markers=public_markers,
            sample_markers=sample_markers,
            shared_markers=shared_markers,
            guest_markers=guest_markers,
            expected_owner_label=expected_owner_label,
            expected_total=expected_total,
            authenticated=authenticated,
            extra_secrets=extra_secrets,
            max_body_bytes=max_body_bytes,
            max_fields=max_fields,
            **kwargs,
        )

    def oauth_redirect_eval(
        self,
        redirect_uri: Any = None,
        duplicate_values: Any = None,
        query: Any = None,
        policy: Any = None,
        request_url: Any = "",
        status: Any = None,
        headers: Any = None,
        body: Any = "",
        chain: Any = None,
        approved_origins: Any = (),
        approved_hosts: Any = (),
        approved_redirect_uris: Any = (),
        allow_localhost: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "oauth_redirect_eval",
            self._impl_oauth_redirect_eval,
            redirect_uri=redirect_uri,
            duplicate_values=duplicate_values,
            query=query,
            policy=policy,
            request_url=request_url,
            status=status,
            headers=headers,
            body=body,
            chain=chain,
            approved_origins=approved_origins,
            approved_hosts=approved_hosts,
            approved_redirect_uris=approved_redirect_uris,
            allow_localhost=allow_localhost,
            **kwargs,
        )

    def mass_assignment_eval(
        self,
        field_name: Any = None,
        phase: Any = "harmless",
        status_code: Any = 200,
        response_body: Any = "",
        echoed: Any = None,
        accepted: Any = None,
        rejected: Any = None,
        state_before: Any = None,
        state_after: Any = None,
        cleanup: Any = None,
        inventory: Any = None,
        fields: Any = None,
        kind: Any = "json",
        max_variants: Any = 20,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "mass_assignment_eval",
            self._impl_mass_assignment_eval,
            field_name=field_name,
            phase=phase,
            status_code=status_code,
            response_body=response_body,
            echoed=echoed,
            accepted=accepted,
            rejected=rejected,
            state_before=state_before,
            state_after=state_after,
            cleanup=cleanup,
            inventory=inventory,
            fields=fields,
            kind=kind,
            max_variants=max_variants,
            **kwargs,
        )

    def stored_marker_eval(
        self,
        inventory: Any = None,
        surface: Any = None,
        marker_seed: Any = None,
        marker_kind: Any = "text",
        label: Any = "",
        rendered: Any = None,
        template: Any = None,
        mode: Any = "unescaped",
        context: Any = None,
        sanitizer: Any = "untouched",
        csp: Any = (),
        trusted_types: Any = "unknown",
        self_only: Any = None,
        cleanup: Any = None,
        field: Any = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "stored_marker_eval",
            self._impl_stored_marker_eval,
            inventory=inventory,
            surface=surface,
            marker_seed=marker_seed,
            marker_kind=marker_kind,
            label=label,
            rendered=rendered,
            template=template,
            mode=mode,
            context=context,
            sanitizer=sanitizer,
            csp=csp,
            trusted_types=trusted_types,
            self_only=self_only,
            cleanup=cleanup,
            field=field,
            **kwargs,
        )

    def risky_surface_scan(
        self,
        specs: Any = None,
        text: Any = None,
        config: Any = None,
        include_canary_plan: Any = False,
        proof: Any = None,
        program_approved_proof: Any = False,
        manual_validation_complete: Any = False,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "risky_surface_scan",
            self._impl_risky_surface_scan,
            specs=specs,
            text=text,
            config=config,
            include_canary_plan=include_canary_plan,
            proof=proof,
            program_approved_proof=program_approved_proof,
            manual_validation_complete=manual_validation_complete,
            **kwargs,
        )

    def workflow_integrity_checklist(
        self,
        workflow_id: Any = None,
        request_type: Any = None,
        approval: Any = None,
        resources: Any = None,
        policy: Any = None,
        checks: Any = None,
        state_before: Any = None,
        state_after: Any = None,
        action: Any = "",
        confirmations: Any = None,
        cleanup: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "workflow_integrity_checklist",
            self._impl_workflow_integrity_checklist,
            workflow_id=workflow_id,
            request_type=request_type,
            approval=approval,
            resources=resources,
            policy=policy,
            checks=checks,
            state_before=state_before,
            state_after=state_after,
            action=action,
            confirmations=confirmations,
            cleanup=cleanup,
            **kwargs,
        )

    def false_positive_memory(
        self,
        action: Any = None,
        finding: Any = None,
        query: Any = None,
        reason: Any = "",
        category: Any = "",
        asset: Any = "",
        limit: Any = 5,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "false_positive_memory",
            self._impl_false_positive_memory,
            action=action,
            finding=finding,
            query=query,
            reason=reason,
            category=category,
            asset=asset,
            limit=limit,
            **kwargs,
        )

    def cors_proof(
        self,
        url: Any = None,
        approved_origins: Any = (),
        unapproved_origin: Any = None,
        probe_null_origin: Any = None,
        timeout_seconds: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "cors_proof",
            self._impl_cors_proof,
            url=url,
            approved_origins=approved_origins,
            unapproved_origin=unapproved_origin,
            probe_null_origin=probe_null_origin,
            timeout_seconds=timeout_seconds,
            **kwargs,
        )

    def differential_auth(
        self,
        tip: Any = None,
        identities: Any = None,
        timeout_seconds: Any = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        return self._call_impl(
            "differential_auth",
            self._impl_differential_auth,
            tip=tip,
            identities=identities,
            timeout_seconds=timeout_seconds,
            **kwargs,
        )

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
    ToolDef(
        name="http_request",
        description=(
            "Send a bounded HTTP request to an in-scope URL through the active-grant loopback proxy "
            "with authoritative safe-harbor headers. Never follows redirects (returns status and Location), "
            "bounds the response to 16KB, and redacts secrets. Requires a valid owner active grant and scope authorization."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "In-scope absolute http(s) URL."},
                "method": {
                    "type": "string",
                    "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
                    "default": "GET",
                    "description": "HTTP method (default GET).",
                },
                "headers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                    "description": (
                        "Optional request headers. Hop-by-hop/proxy-authorization/Host headers and "
                        "overrides of safe-harbor headers are rejected."
                    ),
                },
                "body": {"type": "string", "description": "Optional UTF-8 request body (max 256KB)."},
                "timeout_seconds": {
                    "type": "number",
                    "minimum": 0.1,
                    "maximum": 60,
                    "description": "Optional bounded request timeout in seconds.",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="protocol_scan",
        description=(
            "Run deterministic protocol exposure probes (GraphQL introspection, OpenAPI/Swagger exposure, "
            "RFC 9116 security.txt, OIDC/OAuth well-known discovery, security headers/cookies) against "
            "in-scope URLs through the scope proxy and safe-harbor headers. Requires a valid owner active "
            "grant and scope authorization."
        ),
        parameters={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "In-scope base URL."},
                "urls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": MAX_TARGETS,
                    "description": "Optional list of in-scope base URLs.",
                },
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="stateful_scenario",
        description=(
            "Run a bounded deterministic stateful multi-step/parallel HTTP scenario against an "
            "in-scope https:// target through the active-grant loopback proxy and safe-harbor "
            "headers. Requires a valid owner active grant and scope authorization; mutating "
            "methods require explicit grant and scope permission, redirects are refused, and "
            "secrets/cookies/evidence are redacted with bounded output."
        ),
        parameters={
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "object",
                    "description": (
                        "Bounded scenario object (base_url, identities, variables, allowed_methods, "
                        "steps/parallel requests, extracts, assertions). Validated fail-closed by "
                        "the deterministic scenario engine; values and response evidence are never returned."
                    ),
                },
                "timeout_seconds": {
                    "type": "number",
                    "minimum": MIN_STATEFUL_TIMEOUT_SECONDS,
                    "maximum": MAX_STATEFUL_TIMEOUT_SECONDS,
                    "description": "Optional bounded per-request/scenario timeout in seconds (0.1..30).",
                },
            },
            "required": ["scenario"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="browser_job",
        description=(
            "Run a bounded read-only scoped browser job against an in-scope https:// URL through the "
            "active-grant loopback proxy and scope interceptor. Supports extract_policy, collect_endpoints, "
            "inspect_dom, and verify_client_sink actions in inspect_and_draft, scout, or active_test modes. "
            "submit mode, stage_submission_draft, custom scripts/sink expressions, and form posting are "
            "unavailable. Requires a valid owner active grant and scope authorization."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "In-scope absolute https:// URL."},
                "action": {
                    "type": "string",
                    "enum": [
                        "extract_policy",
                        "collect_endpoints",
                        "inspect_dom",
                        "verify_client_sink",
                    ],
                    "default": "inspect_dom",
                    "description": "Built-in read-only browser action (default inspect_dom).",
                },
                "mode": {
                    "type": "string",
                    "enum": ["inspect_and_draft", "scout", "active_test"],
                    "default": "inspect_and_draft",
                    "description": "Scoped browser mode (submit mode is not permitted).",
                },
                "timeout_seconds": {
                    "type": "number",
                    "minimum": MIN_BROWSER_TIMEOUT_SECONDS,
                    "maximum": MAX_BROWSER_TIMEOUT_SECONDS,
                    "default": DEFAULT_BROWSER_TIMEOUT_SECONDS,
                    "description": "Optional bounded browser job timeout in seconds (default 20, max 60).",
                },
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="list_files",
        description=(
            "List contained files/directories under case_dir/workspace with optional glob filtering "
            "(e.g. '**/*.py'). Skips symlinks and denied secret/protected paths, returns deterministic "
            "sorted relative paths with type and size, and bounds results."
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "default": ".",
                    "description": "Contained relative directory or file path (default '.').",
                },
                "glob": {"type": "string", "description": "Optional relative glob pattern such as '**/*.py'."},
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1000,
                    "default": 200,
                    "description": "Maximum entries to return (default 200, max 1000).",
                },
                "include_hidden": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include non-secret hidden entries (default false).",
                },
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="move_file",
        description=(
            "Atomically move/rename a contained regular file under case_dir. Rejects absolute paths, "
            "traversal, symlinks, secret/protected paths, directories, and special files; refuses "
            "overwrites unless overwrite=true."
        ),
        parameters={
            "type": "object",
            "properties": {
                "source": {"type": "string", "description": "Contained relative source file path."},
                "destination": {"type": "string", "description": "Contained relative destination file path."},
                "overwrite": {
                    "type": "boolean",
                    "default": False,
                    "description": "Allow replacing an existing regular file (default false).",
                },
                "create_parents": {
                    "type": "boolean",
                    "default": True,
                    "description": "Create missing parent directories within case_dir (default true).",
                },
            },
            "required": ["source", "destination"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="delete_file",
        description=(
            "Delete a contained regular non-symlink file under case_dir. Rejects directories, symlinks, "
            "special files, secret/protected paths, and scope files."
        ),
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Contained relative file path to delete."},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="response_signals",
        description=(
            "Deterministic response-signal detector and methodology playbook cue matcher used on live "
            "autonomous hunts (http_request results also attach signals/playbook_cues automatically). "
            "Scans bounded untrusted target text for tech/framework/error signals and returns matching "
            "playbook cards with redacted evidence snippets. Never returns raw bodies/secrets and makes no "
            "network calls of its own."
        ),
        parameters={
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Response or page text to scan."},
                "args_text": {"type": "string", "description": "Tool-call arguments side for cue matching."},
                "result_text": {"type": "string", "description": "Tool-call result side for cue matching."},
                "playbooks": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Optional validated custom playbook cards; defaults to built-ins.",
                },
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="cvss_score",
        description=(
            "Deterministic CVSS v3.1 base-score calculator used during autonomous finding drafts and "
            "verification (finding_draft/gate compute the same rating from cvss_vector). Supports "
            "evidence-capability clipping and max-score/dubious caps. Returns canonical vector, score, "
            "and severity label; makes no network calls."
        ),
        parameters={
            "type": "object",
            "properties": {
                "vector": {"type": "string", "description": "CVSS 3.0/3.1 base vector string."},
                "metrics": {"type": "object", "description": "Base metrics object (or nested vector)."},
                "capabilities": {
                    "type": "object",
                    "properties": {
                        "read": {"type": "string", "enum": ["none", "partial", "total"]},
                        "write": {"type": "boolean"},
                        "down": {"type": "boolean"},
                        "cross": {"type": "boolean"},
                    },
                    "additionalProperties": False,
                },
                "max_score": {"type": "number", "minimum": 0.0, "maximum": 10.0},
                "dubious": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="security_rules",
        description=(
            "Read versioned markdown security-check rules as untrusted reference data during autonomous "
            "runs, with SHA256 content versions and snapshot digest validation. The rule catalog is also "
            "injected into the researcher system prompt. Actions: list, show, validate. No network access."
        ),
        parameters={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "show", "validate"], "default": "list"},
                "rule_id": {"type": "string"},
                "category": {"type": "string"},
                "search": {"type": "string"},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="classify_response",
        description=(
            "Offline deterministic response-semantics classifier. Summarizes GraphQL, REST lists, "
            "errors, auth redirects, and CORS into a compact bounded summary with stable fingerprint; "
            "never returns raw bodies, tokens, or secrets. No network access."
        ),
        parameters={
            "type": "object",
            "properties": {
                "status": {"type": "integer", "minimum": 0, "maximum": 999},
                "headers": {"type": "object"},
                "body": {"type": "string"},
                "url": {"type": "string"},
                "method": {"type": "string", "default": "GET"},
                "request_headers": {"type": "object"},
                "request_body": {"type": "string"},
                "request_query": {"type": "string"},
                "request_inputs": {"type": "array", "items": {"type": "string"}},
                "content_type": {"type": "string"},
                "approved_hosts": {"type": "array", "items": {"type": "string"}},
                "owner_markers": {"type": "array", "items": {"type": "string"}},
                "other_owner_markers": {"type": "array", "items": {"type": "string"}},
                "public_markers": {"type": "array", "items": {"type": "string"}},
                "sample_markers": {"type": "array", "items": {"type": "string"}},
                "shared_markers": {"type": "array", "items": {"type": "string"}},
                "guest_markers": {"type": "array", "items": {"type": "string"}},
                "expected_owner_label": {"type": "string"},
                "expected_total": {"type": "integer", "minimum": 0},
                "authenticated": {"type": "boolean", "default": False},
                "extra_secrets": {"type": "array", "items": {"type": "string"}},
                "max_body_bytes": {"type": "integer", "minimum": 1, "maximum": MAX_PROTOCOL_RESPONSE_BYTES},
                "max_fields": {"type": "integer", "minimum": 1, "maximum": 300},
            },
            "required": ["status"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="oauth_redirect_eval",
        description=(
            "Offline OAuth/OIDC redirect parser matrix and response evaluator: checks redirect_uri "
            "parser differentials, duplicate parameter ambiguity, and authorize-response redirect/"
            "code/token delivery against a strict fail-closed allowlist. No network access."
        ),
        parameters={
            "type": "object",
            "properties": {
                "redirect_uri": {"type": "string"},
                "duplicate_values": {"type": "array", "items": {"type": "string"}},
                "query": {"type": "string"},
                "policy": {"type": "object"},
                "request_url": {"type": "string"},
                "status": {"type": "integer", "minimum": 0, "maximum": 999},
                "headers": {"type": "object"},
                "body": {"type": "string"},
                "chain": {"type": "array", "items": {"type": "string"}},
                "approved_origins": {"type": "array", "items": {"type": "string"}},
                "approved_hosts": {"type": "array", "items": {"type": "string"}},
                "approved_redirect_uris": {"type": "array", "items": {"type": "string"}},
                "allow_localhost": {"type": "boolean"},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="mass_assignment_eval",
        description=(
            "Offline mass-assignment/merge guardrail evaluator: builds deterministic field inventories "
            "and harmless/privileged probe plans and evaluates responses using pre/post state diffs, "
            "echo-vs-state separation, and cleanup validation. No network mutations."
        ),
        parameters={
            "type": "object",
            "properties": {
                "field_name": {"type": "string"},
                "phase": {"type": "string", "enum": ["harmless", "privileged"], "default": "harmless"},
                "status_code": {"type": "integer", "minimum": 0},
                "response_body": {"type": "string"},
                "echoed": {"type": "boolean"},
                "accepted": {"type": "boolean"},
                "rejected": {"type": "boolean"},
                "state_before": {"type": "object"},
                "state_after": {"type": "object"},
                "cleanup": {"type": "object"},
                "inventory": {"type": "object"},
                "fields": {"type": "array", "items": {"type": "string"}},
                "kind": {"type": "string", "default": "json"},
                "max_variants": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="stored_marker_eval",
        description=(
            "Offline stored-rendering marker workflow evaluator: generates deterministic benign markers, "
            "evaluates local fixture or supplied rendered output for context/escaping/sanitizer/CSP/"
            "self-only status, and reports reportable vs killed_false_positive. No network access."
        ),
        parameters={
            "type": "object",
            "properties": {
                "inventory": {"type": "object"},
                "surface": {"type": "string"},
                "marker_seed": {"type": "string"},
                "marker_kind": {"type": "string", "default": "text"},
                "label": {"type": "string"},
                "rendered": {"type": "string"},
                "template": {"type": "string"},
                "mode": {"type": "string", "default": "unescaped"},
                "context": {"type": "string"},
                "sanitizer": {"type": "string", "default": "untouched"},
                "csp": {"type": "array", "items": {"type": "string"}},
                "trusted_types": {"type": "string", "default": "unknown"},
                "self_only": {"type": "boolean"},
                "cleanup": {"type": "object"},
                "field": {"type": "string"},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="risky_surface_scan",
        description=(
            "Detection-only high-risk surface classification (command injection, deserialization, "
            "sandbox escape, code runners, template engines, file parsers). Never exploits; refuses "
            "forbidden actions, blocks promotion without program-approved proof, and can emit benign "
            "local loopback canary plans. No network access."
        ),
        parameters={
            "type": "object",
            "properties": {
                "specs": {"type": "array", "items": {"type": "object"}},
                "text": {"type": "string"},
                "config": {"type": "object"},
                "include_canary_plan": {"type": "boolean", "default": False},
                "proof": {"type": "object"},
                "program_approved_proof": {"type": "boolean", "default": False},
                "manual_validation_complete": {"type": "boolean", "default": False},
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="workflow_integrity_checklist",
        description=(
            "Offline workflow-integrity manual checklist evaluator with fail-closed policy defaults, "
            "required checks, manual approval and owned-resource validation, stop-condition detection, "
            "and state-change/cleanup tracking. Does not perform actions or network access."
        ),
        parameters={
            "type": "object",
            "properties": {
                "workflow_id": {"type": "string"},
                "request_type": {"type": "string"},
                "approval": {"type": "object"},
                "resources": {"type": "object"},
                "policy": {"type": "object"},
                "checks": {"type": "object"},
                "state_before": {"type": "object"},
                "state_after": {"type": "object"},
                "action": {"type": "string"},
                "confirmations": {"type": "array", "items": {"type": "string"}},
                "cleanup": {"type": "object"},
            },
            "required": ["workflow_id", "request_type"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="false_positive_memory",
        description=(
            "Search, record, or list workspace killed-false-positive patterns using the bounded redacted "
            "ledger/catalog. Actions: scan, record, lookup, list, catalog. No network access."
        ),
        parameters={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["scan", "record", "lookup", "list", "catalog"]},
                "finding": {"type": "object"},
                "query": {"type": ["string", "object"]},
                "reason": {"type": "string"},
                "category": {"type": "string"},
                "asset": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 5},
            },
            "required": ["action"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="cors_proof",
        description=(
            "Prove or refute CORS misconfiguration from actual HTTP responses (preflight OPTIONS vs "
            "actual GET, unapproved origin, approved origin, null-origin for local/dev, Vary/credentials) "
            "against an in-scope https:// URL through the active-grant loopback proxy and safe-harbor "
            "headers. Requires a valid owner active grant and scope authorization."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "In-scope https:// URL."},
                "approved_origins": {"type": "array", "items": {"type": "string"}},
                "unapproved_origin": {"type": "string"},
                "probe_null_origin": {"type": "boolean"},
                "timeout_seconds": {"type": "number", "minimum": 0.1, "maximum": 60},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="differential_auth",
        description=(
            "Run a bounded deterministic differential-authorization harness (owner vs anonymous vs "
            "non-owner vs empty-account semantics, read-only by default) against an in-scope https:// "
            "target through the active-grant loopback proxy and safe-harbor headers. Requires a valid "
            "owner-approved raw active grant document and scope authorization; secrets and response "
            "bodies are redacted."
        ),
        parameters={
            "type": "object",
            "properties": {
                "tip": {
                    "type": "object",
                    "description": (
                        "Differential authorization tip (endpoint, method, synthetic ids, labels, "
                        "identities/roles, options). Validated fail-closed; values are never returned."
                    ),
                },
                "identities": {
                    "type": "object",
                    "description": (
                        "Per-role identity objects (owner, non_owner, empty_account) containing "
                        "bounded headers/cookies/label; values are redacted from output."
                    ),
                },
                "timeout_seconds": {
                    "type": "number",
                    "minimum": MIN_STATEFUL_TIMEOUT_SECONDS,
                    "maximum": MAX_STATEFUL_TIMEOUT_SECONDS,
                },
            },
            "required": ["tip", "identities"],
            "additionalProperties": False,
        },
    ),
)

_TOOL_NAMES = frozenset(d.name for d in SAFE_TYPED_TOOL_DEFINITIONS)

__all__ = [
    "BROWSER_JOB_ACTIONS",
    "BROWSER_JOB_MODES",
    "MAX_BROWSER_AUDIT_EVENTS",
    "MAX_BROWSER_ENDPOINTS",
    "MAX_BROWSER_ENDPOINT_CHARS",
    "MAX_BROWSER_TEXT_CHARS",
    "MAX_BROWSER_TIMEOUT_SECONDS",
    "MAX_HTTP_BODY_BYTES",
    "MAX_HTTP_RESPONSE_BYTES",
    "MAX_LIST_RESULTS",
    "MAX_STATEFUL_REPORT_CHARS",
    "MAX_STATEFUL_TIMEOUT_SECONDS",
    "MAX_WRITE_BYTES",
    "MIN_STATEFUL_TIMEOUT_SECONDS",
    "SAFE_TYPED_TOOL_DEFINITIONS",
    "SafeToolError",
    "SafeTypedTools",
]
