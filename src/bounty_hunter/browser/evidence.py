"""Bounded, secret-redacted evidence helpers for browser jobs and sessions.

This module intentionally has no dependency on browser actions or session
managers so both can share redaction without creating an import cycle.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from bounty_hunter.tools.sdk.base import redact_secrets

MAX_STRUCT_ITEMS = 100
MAX_STRUCT_STR = 1000
MAX_STRUCT_DEPTH = 10

_COOKIE_HEADER_RE = re.compile(r"(?i)\b(set-cookie|cookie)(\s*:\s*)([^\r\n]+)")
_KV_REDACT_RE = re.compile(
    r"(?i)((?:authorization|token|secret|password|passwd|session|csrf|state|code|auth|sid|"
    r"access_token|refresh_token|id_token|jwt|api[_-]?key|apikey)"
    r"[\"']?\s*[:=]\s*[\"']?)([^\"'\s,&;]{2,})"
)
_QUERY_REDACT_RE = re.compile(r"([?&][^=\s&?#]+=)([^&\s#)]+)")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_BLOCKED_EVIDENCE_KEYS = frozenset(
    {
        "cookie",
        "cookies",
        "set-cookie",
        "set_cookie",
        "setcookies",
        "set_cookies",
        "raw_cookie",
        "raw_cookies",
        "cookie_value",
        "cookie_header",
        "authorization",
        "proxy-authorization",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "password",
        "passwd",
        "secret",
        "client_secret",
        "localstorage",
        "local_storage",
        "sessionstorage",
        "session_storage",
        "raw_storage",
        "storage",
    }
)
_BLOCKED_KEY_SUFFIXES = ("_secret", "_token", "_password", "_passwd", "_cookie")


def _scrub_sensitive(text: str, sensitive: Sequence[str] = ()) -> str:
    scrubbed = redact_secrets(text or "")
    scrubbed = _COOKIE_HEADER_RE.sub(r"\1\2[REDACTED:COOKIE]", scrubbed)
    scrubbed = _KV_REDACT_RE.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _QUERY_REDACT_RE.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _JWT_RE.sub("[REDACTED:JWT]", scrubbed)
    for value in sorted({v for v in sensitive if isinstance(v, str) and len(v) >= 3}, key=len, reverse=True):
        if value in scrubbed:
            scrubbed = scrubbed.replace(value, "[REDACTED:SECRET]")
    return scrubbed


def redact_session_text(value: Any, *, sensitive: Sequence[str] = ()) -> str:
    """Redact secrets, raw cookie headers, tokens, and known sensitive values."""
    return _scrub_sensitive(str(value if value is not None else ""), sensitive)


def redact_cookie_evidence(text: Any, *, sensitive: Sequence[str] = ()) -> str:
    """Redact raw cookie/Set-Cookie headers and token values from *text*."""
    return redact_session_text(text, sensitive=sensitive)


def _safe_url(value: Any, *, sensitive: Sequence[str] = ()) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
        if parsed.scheme and parsed.netloc:
            host = parsed.hostname or ""
            try:
                port = parsed.port
            except ValueError:
                port = None
            if port is not None:
                host = f"{host}:{port}"
            raw = f"{parsed.scheme}://{host}{parsed.path}"
            if parsed.query:
                raw += "?[QUERY_REDACTED]"
    except ValueError:
        pass
    return redact_session_text(raw, sensitive=sensitive)[:2048]


def _is_blocked_evidence_key(key: str) -> bool:
    low = str(key).strip().lower()
    if low in _BLOCKED_EVIDENCE_KEYS:
        return True
    return any(low.endswith(suffix) for suffix in _BLOCKED_KEY_SUFFIXES)


def sanitize_session_evidence(
    value: Any,
    *,
    sensitive: Sequence[str] = (),
    max_items: int = MAX_STRUCT_ITEMS,
    max_str: int = MAX_STRUCT_STR,
    max_depth: int = MAX_STRUCT_DEPTH,
    _depth: int = 0,
) -> Any:
    """Recursively redact and bound JSON-like evidence/audit payloads."""
    if _depth > max_depth:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for idx, (raw_key, raw_val) in enumerate(value.items()):
            if idx >= max_items:
                out["_truncated"] = True
                break
            key_text = redact_session_text(str(raw_key), sensitive=sensitive)[:200]
            if _is_blocked_evidence_key(str(raw_key)):
                out[key_text] = "[REDACTED]"
                continue
            low = str(raw_key).lower()
            if low in ("url", "final_url"):
                out[key_text] = _safe_url(raw_val, sensitive=sensitive)
            else:
                out[key_text] = sanitize_session_evidence(
                    raw_val,
                    sensitive=sensitive,
                    max_items=max_items,
                    max_str=max_str,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                )
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        items = list(value)
        bounded = [
            sanitize_session_evidence(
                item,
                sensitive=sensitive,
                max_items=max_items,
                max_str=max_str,
                max_depth=max_depth,
                _depth=_depth + 1,
            )
            for item in items[:max_items]
        ]
        if len(items) > max_items:
            bounded.append("[TRUNCATED]")
        return bounded
    if isinstance(value, Path):
        return redact_session_text(str(value), sensitive=sensitive)[:max_str]
    if isinstance(value, str):
        return redact_session_text(value, sensitive=sensitive)[:max_str]
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if is_dataclass(value):
        return sanitize_session_evidence(
            asdict(value),
            sensitive=sensitive,
            max_items=max_items,
            max_str=max_str,
            max_depth=max_depth,
            _depth=_depth + 1,
        )
    return redact_session_text(str(value), sensitive=sensitive)[:max_str]


def _contains_raw_cookie_text(text: str, sensitive: Sequence[str] = ()) -> bool:
    if not text:
        return False
    for match in _COOKIE_HEADER_RE.finditer(text):
        val = match.group(3).strip()
        if val and not val.startswith("[REDACTED"):
            return True
    for value in sensitive:
        if isinstance(value, str) and len(value) >= 3 and value in text:
            return True
    return False


def contains_raw_cookie_evidence(value: Any, *, sensitive: Sequence[str] = ()) -> bool:
    """Return True when a payload contains unredacted raw cookie/secret evidence."""
    if isinstance(value, Mapping):
        for key, item in value.items():
            if _is_blocked_evidence_key(str(key)):
                if isinstance(item, str) and item and item != "[REDACTED]":
                    return True
                if item not in (None, "", [], {}, ()):
                    if not isinstance(item, str):
                        return True
            if contains_raw_cookie_evidence(item, sensitive=sensitive):
                return True
        return False
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(contains_raw_cookie_evidence(item, sensitive=sensitive) for item in value)
    if isinstance(value, str):
        return _contains_raw_cookie_text(value, sensitive=sensitive)
    return False
