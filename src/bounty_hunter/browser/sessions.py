"""Stateful, fail-closed multi-identity browser session manager.

Each identity gets an isolated in-memory session context (cookie jar, headers,
localStorage, sessionStorage) that persists across multiple pages/jobs for that
identity and is never shared with another identity. Raw cookie/token/storage
values are used only inside this process to drive browser requests and are
never emitted in result objects, evidence mappings, traces, or audit files;
public output contains only labels, names/keys, counts, flags, and redacted
semantic summaries.

The manager uses the existing dual-layer scope gates (``CDPScopeInterceptor``
pre-evaluation plus every engine's own interceptor/proxy enforcement), has no
submit mode / autonomous submission path, and is bounded in steps, timeouts,
identity count, pages, and output size.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import math
import re
import threading
import time
from dataclasses import asdict, dataclass, field, is_dataclass, replace
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from bounty_hunter.browser.actions import (
    BrowserBlocker,
    BrowserJob,
    BrowserJobResult,
    VALID_ACTIONS,
    _action_eval_js,
    _extract_endpoints,
    _page_to_result,
    _parse_json_eval,
)
from bounty_hunter.browser.engine import (
    BrowserEngine,
    EngineError,
    EnginePageResult,
    EngineUnavailableError,
    extract_html_text,
    select_engine,
    validate_loopback_proxy_url,
)
from bounty_hunter.browser.interceptor import (
    CDPScopeInterceptor,
    DetectedWall,
    InterceptDecision,
    detect_human_action_wall,
)
from bounty_hunter.browser.evidence import (
    MAX_STRUCT_DEPTH,
    MAX_STRUCT_ITEMS,
    MAX_STRUCT_STR,
    _is_blocked_evidence_key,
    _safe_url,
    _scrub_sensitive,
    contains_raw_cookie_evidence,
    redact_cookie_evidence,
    redact_session_text,
    sanitize_session_evidence,
)
from bounty_hunter.tools.sdk.base import redact_secrets

# ---------------------------------------------------------------------------
# Bounds and constants
# ---------------------------------------------------------------------------

SESSION_MODES: frozenset[str] = frozenset({"inspect_and_draft", "scout", "active_test"})
SESSION_READ_ONLY_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
SESSION_ACTIONS: frozenset[str] = frozenset(
    {
        "visit",
        "fetch",
        "navigate",
        "inspect_dom",
        "collect_endpoints",
        "extract_policy",
        "verify_client_sink",
        "evaluate",
    }
)
SESSION_BLOCKED_ACTIONS: frozenset[str] = frozenset({"stage_submission_draft"})
SESSION_BLOCKED_MODES: frozenset[str] = frozenset({"submit"})

MAX_IDENTITIES = 32
MAX_STEPS = 50
MAX_PAGES_PER_IDENTITY = 200
MIN_TIMEOUT_SECONDS = 0.1
MAX_TIMEOUT_SECONDS = 60.0
MAX_TEXT_CHARS = 16384
MAX_HTML_CHARS = 2000
MAX_TITLE_CHARS = 300
MAX_EVAL_CHARS = 8192
MAX_AUDIT_EVENTS = 100
MAX_TRACE_EVENTS = 500
MAX_ENDPOINTS = 100
MAX_SENSITIVE_VALUES = 200
MAX_HEADERS = 40
MAX_COOKIES = 50
MAX_STORAGE_ITEMS = 100
MAX_HEADER_VALUE = 2048
MAX_COOKIE_VALUE = 4096
MAX_STORAGE_VALUE = 4096

_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@/-]{0,63}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_!#$%&'*+.^`|~-]{1,64}$")
_STORAGE_KEY_RE = re.compile(r"^[^\x00-\x1f]{1,200}$")
_FORBIDDEN_IDENTITY_HEADERS = frozenset(
    {
        "host",
        "cookie",
        "set-cookie",
        "content-length",
        "transfer-encoding",
        "connection",
        "proxy-authorization",
        "proxy-connection",
        "upgrade",
        "te",
        "trailer",
    }
)
_SENSITIVE_HEADER_HINTS = (
    "authorization",
    "cookie",
    "token",
    "secret",
    "api-key",
    "apikey",
    "session",
    "auth",
)

_EMPTY_HASH = hashlib.sha256(b"").hexdigest()[:16]


class BrowserSessionError(ValueError):
    """Base validation/policy error for browser session management."""


class SessionValidationError(BrowserSessionError):
    """Invalid identity/session configuration or step definition."""


class SessionEvidenceError(BrowserSessionError):
    """Raw cookie/token evidence was rejected instead of being redacted."""


# ---------------------------------------------------------------------------
# Redaction helpers
# ---------------------------------------------------------------------------




def reject_raw_cookie_evidence(value: Any, *, sensitive: Sequence[str] = ()) -> Any:
    """Fail closed with :class:`SessionEvidenceError` if raw cookie evidence is present."""
    if contains_raw_cookie_evidence(value, sensitive=sensitive):
        raise SessionEvidenceError("raw cookie/token evidence is not permitted in session output")
    return value


assert_no_raw_cookie_evidence = reject_raw_cookie_evidence


def _secret_snapshot(values: Sequence[str], limit: int = MAX_SENSITIVE_VALUES) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for value in sorted((v for v in values if isinstance(v, str) and len(v) >= 3), key=len, reverse=True):
        if value in seen:
            continue
        seen.add(value)
        out.append(value)
        if len(out) >= limit:
            break
    return tuple(out)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _check_label(label: Any) -> str:
    if not isinstance(label, str) or not _LABEL_RE.fullmatch(label):
        raise SessionValidationError(
            f"identity label must be a safe 1..64 char identifier, got {label!r}"
        )
    return label


def _validate_headers(raw: Any, label: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise SessionValidationError(f"{label} headers must be a mapping")
    if len(raw) > MAX_HEADERS:
        raise SessionValidationError(f"{label} headers exceed {MAX_HEADERS} entries")
    out: dict[str, str] = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not _HEADER_NAME_RE.fullmatch(name):
            raise SessionValidationError(f"{label} has invalid header name: {name!r}")
        if name.lower() in _FORBIDDEN_IDENTITY_HEADERS:
            raise SessionValidationError(f"{label} header {name!r} is not permitted")
        if not isinstance(value, str):
            raise SessionValidationError(f"{label}.headers.{name} must be a string")
        if len(value) > MAX_HEADER_VALUE or any(ch in value for ch in "\r\n\x00"):
            raise SessionValidationError(f"{label}.headers.{name} has invalid value")
        out[name] = value
    return out


def _validate_cookies(raw: Any, label: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise SessionValidationError(f"{label} cookies must be a mapping")
    if len(raw) > MAX_COOKIES:
        raise SessionValidationError(f"{label} cookies exceed {MAX_COOKIES} entries")
    out: dict[str, str] = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not _COOKIE_NAME_RE.fullmatch(name):
            raise SessionValidationError(f"{label} has invalid cookie name: {name!r}")
        if not isinstance(value, str):
            raise SessionValidationError(f"{label}.cookies.{name} must be a string")
        if len(value) > MAX_COOKIE_VALUE or any(ch in value for ch in "\r\n;\x00"):
            raise SessionValidationError(f"{label}.cookies.{name} has invalid value")
        out[name] = value
    return out


def _validate_storage(raw: Any, label: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise SessionValidationError(f"{label} must be a mapping")
    if len(raw) > MAX_STORAGE_ITEMS:
        raise SessionValidationError(f"{label} exceeds {MAX_STORAGE_ITEMS} entries")
    out: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not _STORAGE_KEY_RE.fullmatch(key):
            raise SessionValidationError(f"{label} has invalid key: {key!r}")
        if not isinstance(value, str):
            raise SessionValidationError(f"{label}.{key} must be a string")
        if len(value) > MAX_STORAGE_VALUE or "\x00" in value:
            raise SessionValidationError(f"{label}.{key} has invalid value")
        out[key] = value
    return out


def _clamp_timeout(value: Any, *, maximum: float = MAX_TIMEOUT_SECONDS) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SessionValidationError("timeout_seconds must be a positive finite number")
    val = float(value)
    if not math.isfinite(val) or val <= 0:
        raise SessionValidationError("timeout_seconds must be a positive finite number")
    return max(MIN_TIMEOUT_SECONDS, min(val, float(maximum)))


def _bound_int(value: Any, name: str, *, minimum: int = 1, maximum: int = 10000) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        raise SessionValidationError(f"{name} must be an integer in {minimum}..{maximum}")
    return value


def _step_to_dict(step: "SessionStep", *, sensitive: Sequence[str] = ()) -> dict[str, Any]:
    out: dict[str, Any] = {
        "action": step.action,
        "url": _safe_url(step.url, sensitive=sensitive),
        "method": step.method,
    }
    if step.evaluate_js:
        out["evaluate_js"] = redact_session_text(step.evaluate_js, sensitive=sensitive)[:MAX_STRUCT_STR]
    if step.timeout_seconds is not None:
        out["timeout_seconds"] = step.timeout_seconds
    if step.name:
        out["name"] = redact_session_text(step.name, sensitive=sensitive)[:100]
    return out


@dataclass(frozen=True, repr=False)
class SessionStep:
    """One bounded read-only browser step in a session/bootstrap flow."""

    action: str
    url: str
    evaluate_js: str = ""
    method: str = "GET"
    timeout_seconds: Optional[float] = None
    name: str = ""

    def __post_init__(self) -> None:
        action = str(self.action or "").strip().lower()
        if action == "navigate":
            action = "visit"
        if action not in SESSION_ACTIONS:
            raise SessionValidationError(f"unsupported session step action: {self.action!r}")
        method = str(self.method or "GET").strip().upper()
        if method not in SESSION_READ_ONLY_METHODS:
            raise SessionValidationError("browser session steps are read-only (GET/HEAD only)")
        if not isinstance(self.url, str) or not self.url.strip() or len(self.url) > 4096:
            raise SessionValidationError("session step url must be a non-empty string <= 4096 chars")
        if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in self.url):
            raise SessionValidationError("session step url contains control or non-ASCII characters")
        expr = self.evaluate_js if isinstance(self.evaluate_js, str) else ""
        if len(expr) > MAX_EVAL_CHARS:
            raise SessionValidationError(f"evaluate_js exceeds {MAX_EVAL_CHARS} characters")
        if action == "evaluate" and not expr.strip():
            raise SessionValidationError("evaluate step requires a non-empty evaluate_js expression")
        timeout = self.timeout_seconds
        if timeout is not None:
            timeout = _clamp_timeout(timeout)
        object.__setattr__(self, "action", action)
        object.__setattr__(self, "method", method)
        object.__setattr__(self, "url", self.url.strip())
        object.__setattr__(self, "evaluate_js", expr)
        object.__setattr__(self, "timeout_seconds", timeout)

    @classmethod
    def from_value(cls, raw: Any) -> "SessionStep":
        if isinstance(raw, SessionStep):
            return raw
        if isinstance(raw, str):
            return cls(action="visit", url=raw)
        if not isinstance(raw, Mapping):
            raise SessionValidationError("session step must be a mapping or SessionStep")
        allowed = {
            "action",
            "url",
            "evaluate_js",
            "expression",
            "js",
            "script",
            "method",
            "timeout_seconds",
            "name",
            "label",
        }
        unknown = sorted(set(raw) - allowed)
        if unknown:
            raise SessionValidationError(f"session step has unknown keys: {', '.join(map(str, unknown))}")
        action = raw.get("action", "visit")
        expr = raw.get(
            "evaluate_js",
            raw.get("expression", raw.get("js", raw.get("script", ""))),
        )
        return cls(
            action=str(action),
            url=str(raw.get("url", "")),
            evaluate_js=str(expr or ""),
            method=str(raw.get("method", "GET")),
            timeout_seconds=raw.get("timeout_seconds"),
            name=str(raw.get("name", raw.get("label", "")) or ""),
        )

    def to_dict(self, *, sensitive: Sequence[str] = ()) -> dict[str, Any]:
        return _step_to_dict(self, sensitive=sensitive)

    def __repr__(self) -> str:
        return (
            f"SessionStep(action={self.action!r}, url={_safe_url(self.url)!r}, "
            f"method={self.method!r}, name={self.name!r})"
        )


@dataclass(frozen=True, repr=False)
class BrowserIdentity:
    """Declarative identity configuration. Raw secret fields are never in repr/to_dict."""

    label: str
    role: str = ""
    description: str = ""
    headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    cookies: Mapping[str, str] = field(default_factory=dict, repr=False)
    local_storage: Mapping[str, str] = field(default_factory=dict, repr=False)
    session_storage: Mapping[str, str] = field(default_factory=dict, repr=False)
    cookie_metadata: Mapping[str, Mapping[str, Any]] = field(default_factory=dict, repr=False)
    bootstrap_steps: tuple[SessionStep, ...] = ()

    def __post_init__(self) -> None:
        label = _check_label(self.label)
        role = str(self.role or "")[:100]
        description = str(self.description or "")[:500]
        headers = _validate_headers(self.headers, f"identity[{label}]")
        cookies = _validate_cookies(self.cookies, f"identity[{label}]")
        local_storage = _validate_storage(self.local_storage, f"identity[{label}].local_storage")
        session_storage = _validate_storage(self.session_storage, f"identity[{label}].session_storage")
        raw_steps = self.bootstrap_steps or ()
        if isinstance(raw_steps, Mapping) or isinstance(raw_steps, (str, SessionStep)):
            raw_steps = (raw_steps,)
        if not isinstance(raw_steps, Sequence):
            raise SessionValidationError("bootstrap_steps must be a sequence of steps")
        if len(raw_steps) > MAX_STEPS:
            raise SessionValidationError(f"bootstrap_steps exceed {MAX_STEPS} steps")
        steps = tuple(SessionStep.from_value(step) for step in raw_steps)
        meta: dict[str, dict[str, Any]] = {}
        for cname, attrs in (self.cookie_metadata or {}).items():
            if isinstance(cname, str) and isinstance(attrs, Mapping):
                meta[cname] = {
                    str(k): (v if isinstance(v, (str, int, float, bool)) or v is None else str(v))
                    for k, v in attrs.items()
                    if str(k).lower() not in ("value", "raw", "secret")
                }
        object.__setattr__(self, "label", label)
        object.__setattr__(self, "role", role)
        object.__setattr__(self, "description", description)
        object.__setattr__(self, "headers", headers)
        object.__setattr__(self, "cookies", cookies)
        object.__setattr__(self, "local_storage", local_storage)
        object.__setattr__(self, "session_storage", session_storage)
        object.__setattr__(self, "cookie_metadata", meta)
        object.__setattr__(self, "bootstrap_steps", steps)

    @property
    def session_ref(self) -> str:
        digest = hashlib.sha256(("browser-identity:" + self.label).encode("utf-8")).hexdigest()[:16]
        return f"identity:{digest}"

    def sensitive_values(self) -> tuple[str, ...]:
        vals: list[str] = []
        vals.extend(str(v) for v in self.cookies.values())
        vals.extend(str(v) for v in self.local_storage.values())
        vals.extend(str(v) for v in self.session_storage.values())
        for name, value in self.headers.items():
            if any(hint in name.lower() for hint in _SENSITIVE_HEADER_HINTS):
                text = str(value)
                vals.append(text)
                # Also remember the bare token for "Bearer <token>" style headers.
                parts = text.split(None, 1)
                if len(parts) == 2 and parts[0].lower() in ("bearer", "basic", "token", "digest"):
                    vals.append(parts[1].strip())
                elif len(text) >= 3:
                    vals.append(text)
        return _secret_snapshot(vals)

    def to_dict(self) -> dict[str, Any]:
        sensitive = self.sensitive_values()
        return {
            "label": self.label,
            "session_ref": self.session_ref,
            "role": redact_session_text(self.role, sensitive=sensitive),
            "description": redact_session_text(self.description, sensitive=sensitive),
            "cookie_names": sorted(self.cookies),
            "header_names": sorted(self.headers),
            "local_storage_keys": sorted(self.local_storage),
            "session_storage_keys": sorted(self.session_storage),
            "bootstrap_steps": [_step_to_dict(s, sensitive=sensitive) for s in self.bootstrap_steps],
        }

    def __repr__(self) -> str:
        return (
            f"BrowserIdentity(label={self.label!r}, role={self.role!r}, "
            f"cookies={len(self.cookies)}, headers={len(self.headers)}, "
            f"bootstrap_steps={len(self.bootstrap_steps)})"
        )


def _parse_set_cookie(header_value: str) -> Optional[tuple[str, str, dict[str, Any]]]:
    if not isinstance(header_value, str) or not header_value.strip():
        return None
    first, *attrs = header_value.split(";")
    name, sep, value = first.partition("=")
    name = name.strip()
    value = value.strip().strip('"')
    if not sep or not _COOKIE_NAME_RE.fullmatch(name) or "\n" in value or "\r" in value:
        return None
    meta: dict[str, Any] = {
        "name": name,
        "path": "/",
        "domain": "",
        "httponly": False,
        "secure": False,
        "samesite": "",
        "expires": "",
        "max_age": None,
    }
    for attr in attrs:
        key, _, val = attr.strip().partition("=")
        low = key.strip().lower()
        v = val.strip().strip('"')
        if low == "path":
            meta["path"] = v or "/"
        elif low == "domain":
            meta["domain"] = v
        elif low == "httponly":
            meta["httponly"] = True
        elif low == "secure":
            meta["secure"] = True
        elif low == "samesite":
            meta["samesite"] = v
        elif low == "expires":
            meta["expires"] = v[:100]
        elif low == "max-age":
            try:
                meta["max_age"] = int(v)
            except ValueError:
                meta["max_age"] = None
    return name, value, meta


# ---------------------------------------------------------------------------
# Per-identity context
# ---------------------------------------------------------------------------


class IdentityContext:
    """Mutable private session state for exactly one identity.

    Public methods expose only redacted metadata; raw cookie/header/storage
    values live behind private attributes and are cleared on cleanup/close.
    """

    def __init__(self, identity: BrowserIdentity) -> None:
        if not isinstance(identity, BrowserIdentity):
            raise SessionValidationError("IdentityContext requires a BrowserIdentity")
        self.identity = identity
        self.label = identity.label
        self.context_ref = identity.session_ref
        self._raw_cookies: dict[str, str] = dict(identity.cookies)
        self._cookie_metadata: dict[str, dict[str, Any]] = {}
        for name in self._raw_cookies:
            declared = dict(identity.cookie_metadata.get(name, {}))
            declared.setdefault("name", name)
            declared.setdefault("path", "/")
            declared.setdefault("domain", "")
            declared.setdefault("httponly", False)
            declared.setdefault("secure", False)
            declared.setdefault("samesite", "")
            declared.setdefault("expires", "")
            declared.setdefault("max_age", None)
            self._cookie_metadata[name] = declared
        self._raw_headers: dict[str, str] = dict(identity.headers)
        self._raw_local_storage: dict[str, str] = dict(identity.local_storage)
        self._raw_session_storage: dict[str, str] = dict(identity.session_storage)
        self.bootstrap_complete: bool = len(identity.bootstrap_steps) == 0
        self.page_count: int = 0
        self.step_count: int = 0
        self.closed: bool = False
        self.cleanup: dict[str, Any] = {}
        self._pages: list[dict[str, Any]] = []
        self.last_page: Optional["SessionPageResult"] = None

    def __repr__(self) -> str:
        return (
            f"IdentityContext(label={self.label!r}, ref={self.context_ref!r}, "
            f"cookies={len(self._raw_cookies)}, pages={self.page_count}, closed={self.closed})"
        )

    @property
    def session_ref(self) -> str:
        return self.context_ref

    @property
    def cookie_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._raw_cookies))

    @property
    def header_names(self) -> tuple[str, ...]:
        return tuple(sorted(self._raw_headers))

    @property
    def local_storage_keys(self) -> tuple[str, ...]:
        return tuple(sorted(self._raw_local_storage))

    @property
    def session_storage_keys(self) -> tuple[str, ...]:
        return tuple(sorted(self._raw_session_storage))

    def cookie_metadata(self) -> dict[str, dict[str, Any]]:
        """Return cookie name/flags/scope/expiry metadata without raw values."""
        out: dict[str, dict[str, Any]] = {}
        for name, meta in self._cookie_metadata.items():
            if name not in self._raw_cookies:
                continue
            out[name] = {
                "name": name,
                "path": str(meta.get("path", "/")),
                "domain": str(meta.get("domain", "")),
                "httponly": bool(meta.get("httponly", False)),
                "secure": bool(meta.get("secure", False)),
                "samesite": str(meta.get("samesite", "")),
                "expires": str(meta.get("expires", ""))[:100],
                "max_age": meta.get("max_age"),
                "present": True,
            }
        return out

    def internal_state(self) -> dict[str, Any]:
        """Private runtime state for adapters; never serialize into evidence."""
        return {
            "headers": dict(self._raw_headers),
            "cookies": dict(self._raw_cookies),
            "local_storage": dict(self._raw_local_storage),
            "session_storage": dict(self._raw_session_storage),
        }

    def sensitive_values(self) -> tuple[str, ...]:
        vals = list(self.identity.sensitive_values())
        vals.extend(self._raw_cookies.values())
        vals.extend(self._raw_local_storage.values())
        vals.extend(self._raw_session_storage.values())
        return _secret_snapshot(vals)

    def apply_set_cookie(self, header_value: str) -> Optional[str]:
        parsed = _parse_set_cookie(header_value)
        if parsed is None:
            return None
        name, value, meta = parsed
        max_age = meta.get("max_age")
        if (isinstance(max_age, int) and max_age <= 0) or not value:
            self._raw_cookies.pop(name, None)
            self._cookie_metadata.pop(name, None)
            return name
        if len(self._raw_cookies) >= MAX_COOKIES and name not in self._raw_cookies:
            return None
        if len(value) > MAX_COOKIE_VALUE:
            return None
        self._raw_cookies[name] = value
        self._cookie_metadata[name] = meta
        return name

    def update_storage(
        self,
        *,
        local_storage: Optional[Mapping[str, Any]] = None,
        session_storage: Optional[Mapping[str, Any]] = None,
    ) -> None:
        for target, raw in (
            (self._raw_local_storage, local_storage),
            (self._raw_session_storage, session_storage),
        ):
            if not isinstance(raw, Mapping):
                continue
            for key, value in list(raw.items())[:MAX_STORAGE_ITEMS]:
                if not isinstance(key, str) or not isinstance(value, str):
                    continue
                if len(key) > 200 or len(value) > MAX_STORAGE_VALUE or "\x00" in key or "\x00" in value:
                    continue
                if len(target) >= MAX_STORAGE_ITEMS and key not in target:
                    continue
                target[key] = value

    def record_page(self, summary: Mapping[str, Any]) -> None:
        self.page_count += 1
        self._pages.append(dict(summary))
        if len(self._pages) > MAX_PAGES_PER_IDENTITY:
            self._pages = self._pages[-MAX_PAGES_PER_IDENTITY:]

    def clear_state(self) -> None:
        self._raw_cookies.clear()
        self._cookie_metadata.clear()
        self._raw_headers.clear()
        self._raw_local_storage.clear()
        self._raw_session_storage.clear()
        self.last_page = None
        self._pages.clear()
        self.closed = True

    def to_dict(self, *, sensitive: Sequence[str] = ()) -> dict[str, Any]:
        secrets = _secret_snapshot((*self.sensitive_values(), *sensitive))
        return sanitize_session_evidence(
            {
                "label": self.label,
                "session_ref": self.context_ref,
                "role": redact_session_text(self.identity.role, sensitive=secrets),
                "description": redact_session_text(self.identity.description, sensitive=secrets),
                "cookie_names": list(self.cookie_names),
                "cookie_count": len(self._raw_cookies),
                "cookie_metadata": self.cookie_metadata(),
                "header_names": list(self.header_names),
                "local_storage_keys": list(self.local_storage_keys),
                "session_storage_keys": list(self.session_storage_keys),
                "bootstrap_configured": len(self.identity.bootstrap_steps),
                "bootstrap_complete": self.bootstrap_complete,
                "page_count": self.page_count,
                "step_count": self.step_count,
                "closed": self.closed,
                "cleanup": self.cleanup,
                "recent_pages": self._pages[-10:],
            },
            sensitive=secrets,
        )


# ---------------------------------------------------------------------------
# Results
# ---------------------------------------------------------------------------


def _blocker_to_dict(blocker: Optional[BrowserBlocker]) -> Optional[dict[str, Any]]:
    if blocker is None:
        return None
    return {
        "kind": blocker.kind,
        "reason": blocker.reason,
        "url": blocker.url,
        "marker": blocker.marker,
        "details": dict(blocker.details),
    }


@dataclass(frozen=True, repr=False)
class SessionPageResult:
    """Redacted, bounded result of one session page operation."""

    ok: bool
    identity: str
    action: str
    url: str
    final_url: str = ""
    status: int = 0
    title: str = ""
    raw_text: str = ""
    html_excerpt: str = ""
    dom_summary: Mapping[str, Any] = field(default_factory=dict)
    endpoints: tuple[str, ...] = ()
    eval_result: Any = None
    audit_events: tuple[Mapping[str, Any], ...] = ()
    set_cookie_names: tuple[str, ...] = ()
    blocker: Optional[BrowserBlocker] = None
    engine_used: str = ""
    error: str = ""
    truncated: bool = False
    duration_ms: int = 0
    step_index: int = 0

    def to_dict(self) -> dict[str, Any]:
        return sanitize_session_evidence(
            {
                "ok": self.ok,
                "identity": self.identity,
                "action": self.action,
                "url": self.url,
                "final_url": self.final_url,
                "status": self.status,
                "title": self.title,
                "raw_text": self.raw_text,
                "html_excerpt": self.html_excerpt,
                "dom_summary": dict(self.dom_summary),
                "endpoints": list(self.endpoints),
                "eval_result": self.eval_result,
                "audit_events": [dict(e) for e in self.audit_events],
                "set_cookie_names": list(self.set_cookie_names),
                "blocker": _blocker_to_dict(self.blocker),
                "engine_used": self.engine_used,
                "error": self.error,
                "truncated": self.truncated,
                "duration_ms": self.duration_ms,
                "step_index": self.step_index,
            }
        )

    def __repr__(self) -> str:
        return (
            f"SessionPageResult(ok={self.ok}, identity={self.identity!r}, "
            f"action={self.action!r}, status={self.status}, "
            f"blocker={self.blocker.kind if self.blocker else None!r})"
        )


@dataclass(frozen=True, repr=False)
class SessionFlowResult:
    """Result of a bounded multi-step flow (or identity bootstrap/login)."""

    ok: bool
    identity: str
    pages: tuple[SessionPageResult, ...] = ()
    blocker: Optional[BrowserBlocker] = None
    error: str = ""
    bootstrap_run: bool = False
    steps_executed: int = 0

    def to_dict(self) -> dict[str, Any]:
        return sanitize_session_evidence(
            {
                "ok": self.ok,
                "identity": self.identity,
                "pages": [page.to_dict() for page in self.pages],
                "blocker": _blocker_to_dict(self.blocker),
                "error": self.error,
                "bootstrap_run": self.bootstrap_run,
                "steps_executed": self.steps_executed,
            }
        )

    def __repr__(self) -> str:
        return (
            f"SessionFlowResult(ok={self.ok}, identity={self.identity!r}, "
            f"pages={len(self.pages)}, steps_executed={self.steps_executed})"
        )


@dataclass(frozen=True, repr=False)
class SessionComparison:
    """Semantic cross-identity comparison using redacted summaries only."""

    identity_a: str
    identity_b: str
    url: str
    action: str = "inspect_dom"
    ok: bool = True
    different: bool = False
    status_a: int = 0
    status_b: int = 0
    title_a: str = ""
    title_b: str = ""
    summary_a: Mapping[str, Any] = field(default_factory=dict)
    summary_b: Mapping[str, Any] = field(default_factory=dict)
    differences: tuple[str, ...] = ()
    text_similarity: float = 1.0
    blocker_a: Optional[BrowserBlocker] = None
    blocker_b: Optional[BrowserBlocker] = None
    audit_events: tuple[Mapping[str, Any], ...] = ()
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return sanitize_session_evidence(
            {
                "identity_a": self.identity_a,
                "identity_b": self.identity_b,
                "url": self.url,
                "action": self.action,
                "ok": self.ok,
                "different": self.different,
                "status_a": self.status_a,
                "status_b": self.status_b,
                "title_a": self.title_a,
                "title_b": self.title_b,
                "summary_a": dict(self.summary_a),
                "summary_b": dict(self.summary_b),
                "differences": list(self.differences),
                "text_similarity": self.text_similarity,
                "blocker_a": _blocker_to_dict(self.blocker_a),
                "blocker_b": _blocker_to_dict(self.blocker_b),
                "audit_events": [dict(e) for e in self.audit_events],
                "error": self.error,
            }
        )

    def __repr__(self) -> str:
        return (
            f"SessionComparison(identity_a={self.identity_a!r}, identity_b={self.identity_b!r}, "
            f"different={self.different}, differences={self.differences!r})"
        )


# ---------------------------------------------------------------------------
# Request / page coercion helpers
# ---------------------------------------------------------------------------


@dataclass
class _SessionRequest:
    identity_label: str
    url: str
    action: str = "visit"
    mode: str = "inspect_and_draft"
    scope: Optional[Mapping[str, Any]] = None
    directory_hosts: tuple[str, ...] = ()
    directory_paths: tuple[str, ...] = ("/",)
    audit_path: Optional[Path | str] = None
    allow_loopback_http: bool = False
    allowed_loopback_ports: tuple[int, ...] = ()
    timeout: float = 20.0
    capture_screenshot: bool = False
    evaluate_js: Optional[str] = None
    method: str = "GET"
    proxy_socket: Optional[Path | str] = None
    proxy_url: Optional[str] = None


class _PageData:
    """Internal normalized page payload (pre-public result)."""

    def __init__(
        self,
        *,
        url: str,
        final_url: str = "",
        status: int = 0,
        raw_text: str = "",
        html: str = "",
        title: str = "",
        eval_result: Any = None,
        screenshot_b64: str = "",
        decisions: tuple[InterceptDecision, ...] = (),
        wall: Optional[DetectedWall] = None,
        engine_used: str = "",
        error: str = "",
        response_headers: Optional[Mapping[str, str]] = None,
        set_cookies: Sequence[str] = (),
        audit_events: Sequence[Mapping[str, Any]] = (),
        local_storage: Optional[Mapping[str, Any]] = None,
        session_storage: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.url = url
        self.final_url = final_url or url
        self.status = int(status or 0)
        self.raw_text = raw_text or ""
        self.html = html or ""
        self.title = title or ""
        self.eval_result = eval_result
        self.screenshot_b64 = screenshot_b64 or ""
        self.decisions = tuple(decisions or ())
        self.wall = wall
        self.engine_used = engine_used or ""
        self.error = error or ""
        self.response_headers = dict(response_headers or {})
        self.set_cookies = tuple(set_cookies or ())
        self.audit_events = tuple(audit_events or ())
        self.local_storage = dict(local_storage or {})
        self.session_storage = dict(session_storage or {})


def _coerce_decision(raw: Any) -> Optional[InterceptDecision]:
    if isinstance(raw, InterceptDecision):
        return raw
    if isinstance(raw, Mapping):
        try:
            return InterceptDecision(
                allowed=bool(raw.get("allowed")),
                url=str(raw.get("url") or ""),
                method=str(raw.get("method") or "GET"),
                resource_type=str(raw.get("resource_type") or "Document"),
                reason=str(raw.get("reason") or ""),
                headers_injected=tuple(str(x) for x in (raw.get("headers_injected") or ())),
            )
        except Exception:
            return None
    return None


def _coerce_wall(raw: Any) -> Optional[DetectedWall]:
    if isinstance(raw, DetectedWall):
        return raw
    if isinstance(raw, Mapping):
        return DetectedWall(
            reason=str(raw.get("reason") or "human_action_required"),
            marker=str(raw.get("marker") or ""),
            url=str(raw.get("url") or ""),
            kind=str(raw.get("kind") or "submission_only_human_action"),
        )
    return None


def _coerce_engine_page(raw: Any, *, url: str) -> _PageData:
    if isinstance(raw, EnginePageResult):
        return _PageData(
            url=url,
            final_url=raw.final_url or raw.url or url,
            status=raw.status,
            raw_text=raw.raw_text,
            html=raw.html,
            title=raw.title,
            eval_result=raw.eval_result,
            screenshot_b64=raw.screenshot_b64,
            decisions=tuple(raw.decisions or ()),
            wall=raw.wall,
            engine_used=raw.engine_name,
            error=raw.error,
            response_headers=dict(getattr(raw, "response_headers", {}) or {}),
            local_storage=getattr(raw, "local_storage", None)
            if isinstance(getattr(raw, "local_storage", None), Mapping)
            else None,
            session_storage=getattr(raw, "session_storage", None)
            if isinstance(getattr(raw, "session_storage", None), Mapping)
            else None,
        )
    if isinstance(raw, BrowserJobResult):
        return _PageData(
            url=url,
            final_url=raw.final_url or raw.url or url,
            status=raw.status,
            raw_text=raw.raw_text,
            html=raw.html_excerpt,
            title=raw.title,
            eval_result=dict(raw.dom_summary or raw.sink_findings) or None,
            engine_used=raw.engine_used,
            error=raw.error,
        )
    if isinstance(raw, Mapping):
        def _get(name: str, default: Any = None) -> Any:
            return raw.get(name, default)

        decisions = tuple(
            d for d in (_coerce_decision(x) for x in (_get("decisions") or ())) if d is not None
        )
        response_headers = _get("response_headers") or _get("headers") or {}
        if not isinstance(response_headers, Mapping):
            response_headers = {}
        set_cookies = _get("set_cookies") or _get("set_cookie") or ()
        if isinstance(set_cookies, str):
            set_cookies = (set_cookies,)
        audit_events = _get("audit_events") or ()
        return _PageData(
            url=url,
            final_url=str(_get("final_url") or _get("url") or url),
            status=int(_get("status") or 0),
            raw_text=str(_get("raw_text") or _get("text") or ""),
            html=str(_get("html") or _get("html_excerpt") or ""),
            title=str(_get("title") or ""),
            eval_result=_get("eval_result"),
            screenshot_b64=str(_get("screenshot_b64") or ""),
            decisions=decisions,
            wall=_coerce_wall(_get("wall")),
            engine_used=str(_get("engine_used") or _get("engine_name") or ""),
            error=str(_get("error") or ""),
            response_headers={str(k): str(v) for k, v in response_headers.items()},
            set_cookies=tuple(str(x) for x in set_cookies),
            audit_events=tuple(a for a in audit_events if isinstance(a, Mapping)),
            local_storage=_get("local_storage") if isinstance(_get("local_storage"), Mapping) else None,
            session_storage=_get("session_storage")
            if isinstance(_get("session_storage"), Mapping)
            else None,
        )
    if hasattr(raw, "status") and (
        hasattr(raw, "raw_text") or hasattr(raw, "title") or hasattr(raw, "url")
    ):
        # Duck-typed EnginePageResult from a lightweight injected engine.
        decisions = tuple(
            d
            for d in (
                _coerce_decision(x)
                for x in (getattr(raw, "decisions", ()) or ())
            )
            if d is not None
        )
        response_headers = getattr(raw, "response_headers", None) or {}
        if not isinstance(response_headers, Mapping):
            response_headers = {}
        set_cookies = getattr(raw, "set_cookies", None) or ()
        if isinstance(set_cookies, str):
            set_cookies = (set_cookies,)
        audit_events = getattr(raw, "audit_events", None) or ()
        local_storage = getattr(raw, "local_storage", None)
        session_storage = getattr(raw, "session_storage", None)
        return _PageData(
            url=url,
            final_url=str(getattr(raw, "final_url", "") or getattr(raw, "url", "") or url),
            status=int(getattr(raw, "status", 0) or 0),
            raw_text=str(getattr(raw, "raw_text", "") or getattr(raw, "text", "") or ""),
            html=str(getattr(raw, "html", "") or getattr(raw, "html_excerpt", "") or ""),
            title=str(getattr(raw, "title", "") or ""),
            eval_result=getattr(raw, "eval_result", None),
            screenshot_b64=str(getattr(raw, "screenshot_b64", "") or ""),
            decisions=decisions,
            wall=_coerce_wall(getattr(raw, "wall", None)),
            engine_used=str(
                getattr(raw, "engine_name", "")
                or getattr(raw, "engine_used", "")
                or ""
            ),
            error=str(getattr(raw, "error", "") or ""),
            response_headers={str(k): str(v) for k, v in response_headers.items()},
            set_cookies=tuple(str(x) for x in set_cookies),
            audit_events=tuple(a for a in audit_events if isinstance(a, Mapping)),
            local_storage=local_storage if isinstance(local_storage, Mapping) else None,
            session_storage=session_storage if isinstance(session_storage, Mapping) else None,
        )
    raise TypeError(f"unsupported browser engine page result type: {type(raw).__name__}")


# ---------------------------------------------------------------------------
# Engine / CDP adapters
# ---------------------------------------------------------------------------


class EngineSessionAdapter:
    """Adapter that binds per-identity state onto an existing ``BrowserEngine``.

    Only passes optional identity kwargs to engines whose ``fetch_page`` accepts
    them (``**kwargs`` or explicit keyword names); older/fake engines keep the
    original call signature. Identity state still persists in the manager and is
    fed on every call.
    """

    def __init__(self, engine: Any) -> None:
        self.engine = engine

    @property
    def name(self) -> str:
        return str(getattr(self.engine, "name", "engine") or "engine")

    def _supported_kwargs(self, callable_obj: Any) -> Optional[set[str]]:
        """Return accepted keyword names, or ``None`` when ``**kwargs`` is accepted."""
        if callable_obj is None:
            return set()
        try:
            sig = inspect.signature(callable_obj)
        except (TypeError, ValueError):
            return None
        params = sig.parameters
        if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()):
            return None
        return {
            name
            for name, param in params.items()
            if param.kind
            in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.KEYWORD_ONLY,
            )
        }

    async def fetch_page(self, ctx: IdentityContext, request: _SessionRequest) -> Any:
        state = ctx.internal_state()
        all_kwargs: dict[str, Any] = {
            "mode": request.mode,
            "scope": request.scope,
            "directory_hosts": request.directory_hosts,
            "directory_paths": request.directory_paths,
            "audit_path": request.audit_path,
            "allow_loopback_http": request.allow_loopback_http,
            "allowed_loopback_ports": request.allowed_loopback_ports,
            "timeout": request.timeout,
            "capture_screenshot": request.capture_screenshot,
            "evaluate_js": request.evaluate_js,
            "headers": state["headers"],
            "cookies": state["cookies"],
            "local_storage": state["local_storage"],
            "session_storage": state["session_storage"],
        }
        fetch = getattr(self.engine, "fetch_page", None)
        if fetch is None:
            # Allow a simple async callable adapter in offline tests.
            if callable(self.engine):
                fetch = self.engine
            else:
                raise EngineError("injected browser engine has no fetch_page method")
        accepted = self._supported_kwargs(fetch)
        if accepted is None:
            kwargs = dict(all_kwargs)
        else:
            kwargs = {k: v for k, v in all_kwargs.items() if k in accepted}
        result = fetch(request.url, **kwargs)
        if hasattr(result, "__await__"):
            result = await result
        return result

    async def cleanup_context(self, ctx: IdentityContext) -> None:
        for hook_name in ("clear_identity_context", "close_identity_context"):
            hook = getattr(self.engine, hook_name, None)
            if callable(hook):
                res = hook(ctx.context_ref)
                if hasattr(res, "__await__"):
                    await res
                return

    async def close(self, *, stop_engine: bool = False) -> None:
        if stop_engine:
            stop = getattr(self.engine, "stop", None)
            if callable(stop):
                res = stop()
                if hasattr(res, "__await__"):
                    await res


class _CDPTransportHost(BrowserEngine):
    """Minimal host exposing ``_CDPBrowserBase._run_cdp_navigation`` for a client."""

    def __init__(self, client: Any, *, name: str = "cdp-session") -> None:
        self._client = client
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    async def fetch_page(self, url: str, **kwargs: Any) -> EnginePageResult:  # pragma: no cover
        raise EngineError("CDPSessionAdapter uses _run_cdp_navigation directly")


def _cdp_nav_method(client: Any, host: Any) -> Any:
    """Return a bound CDP navigation helper for an existing client/engine."""
    if host is not None:
        from bounty_hunter.browser.engine import _CDPBrowserBase

        if isinstance(host, _CDPBrowserBase):
            return host._run_cdp_navigation
    # Import the helper without requiring the host to be an engine instance.
    from bounty_hunter.browser.engine import _CDPBrowserBase, _build_identity_headers  # noqa: F401

    class _NavProxy(_CDPBrowserBase):
        def __init__(self, client_obj: Any, name: str) -> None:
            self._client = client_obj
            self._name = name

        @property
        def name(self) -> str:
            return self._name

        async def start(self) -> None:
            return None

        async def stop(self) -> None:
            return None

        async def fetch_page(self, url: str, **kwargs: Any) -> EnginePageResult:  # pragma: no cover
            raise EngineError("CDPSessionAdapter uses _run_cdp_navigation directly")

    return _NavProxy(client, "cdp-session")._run_cdp_navigation


class CDPSessionAdapter:
    """Persistent per-identity CDP contexts for real engines / raw CDP clients.

    Each identity gets an isolated CDP browser context (when the browser
    supports ``Target.createBrowserContext``) or its own engine instance from
    ``engine_factory``; cookies/headers/storage are also injected explicitly on
    every navigation through interceptor extra-headers, ``Network.setCookies``,
    and ``Page.addScriptToEvaluateOnNewDocument``.
    """

    def __init__(
        self,
        client: Any = None,
        *,
        engine: Any = None,
        engine_factory: Any = None,
        name: str = "cdp-session",
    ) -> None:
        if sum(bool(x) for x in (client, engine, engine_factory)) != 1:
            raise SessionValidationError(
                "CDPSessionAdapter requires exactly one of client, engine, or engine_factory"
            )
        self._client = client
        self._engine = engine
        self._engine_factory = engine_factory
        self._name = name
        self._contexts: dict[str, dict[str, Any]] = {}
        self._owned_engines: list[Any] = []

    @property
    def name(self) -> str:
        return self._name

    async def _resolve_client_and_host(self, ctx: IdentityContext) -> tuple[Any, Any, dict[str, Any]]:
        entry = self._contexts.get(ctx.context_ref)
        if entry is None:
            entry = {"browser_context_id": None, "engine": None}
            if self._engine_factory is not None:
                engine = self._engine_factory(ctx.identity)
                start = getattr(engine, "start", None)
                if callable(start):
                    res = start()
                    if hasattr(res, "__await__"):
                        await res
                self._owned_engines.append(engine)
                entry["engine"] = engine
                client = getattr(engine, "_client", None)
                if client is None:
                    raise EngineError("engine_factory engine did not expose a CDP client")
                entry["client"] = client
            elif self._engine is not None:
                engine = self._engine
                start = getattr(engine, "start", None)
                if callable(start):
                    res = start()
                    if hasattr(res, "__await__"):
                        await res
                client = getattr(engine, "_client", None)
                if client is None:
                    raise EngineError("CDP engine did not expose a CDP client")
                entry["engine"] = engine
                entry["client"] = client
            else:
                entry["client"] = self._client
            client = entry["client"]
            # Try to create a truly isolated browser context per identity.
            try:
                created = await client.send("Target.createBrowserContext", {"disposeOnDetach": False})
                bc_id = created.get("browserContextId") if isinstance(created, Mapping) else None
            except Exception:
                bc_id = None
            entry["browser_context_id"] = str(bc_id) if bc_id else None
            if entry["browser_context_id"] is None:
                # Fallback isolation: clear shared cookie jar before each identity nav.
                try:
                    await client.send("Network.clearBrowserCookies", {})
                except Exception:
                    pass
            self._contexts[ctx.context_ref] = entry
        return entry["client"], entry["engine"], entry

    async def fetch_page(self, ctx: IdentityContext, request: _SessionRequest) -> EnginePageResult:
        client, engine, entry = await self._resolve_client_and_host(ctx)
        nav = _cdp_nav_method(client, engine)
        if entry.get("browser_context_id") is None:
            # Clear any previous identity storage in a shared context fallback.
            try:
                await client.send("Network.clearBrowserCookies", {})
            except Exception:
                pass
        state = ctx.internal_state()
        return await nav(
            client,
            request.url,
            mode=request.mode,
            scope=request.scope,
            directory_hosts=request.directory_hosts,
            directory_paths=request.directory_paths,
            audit_path=request.audit_path,
            block_images=not request.capture_screenshot,
            allow_loopback_http=request.allow_loopback_http,
            allowed_loopback_ports=request.allowed_loopback_ports,
            timeout=request.timeout,
            capture_screenshot=request.capture_screenshot,
            evaluate_js=request.evaluate_js,
            headers=state["headers"],
            cookies=state["cookies"],
            local_storage=state["local_storage"],
            session_storage=state["session_storage"],
            browser_context_id=entry.get("browser_context_id"),
        )

    async def cleanup_context(self, ctx: IdentityContext) -> None:
        entry = self._contexts.pop(ctx.context_ref, None)
        if entry is None:
            return
        client = entry.get("client")
        bc_id = entry.get("browser_context_id")
        if client is not None and bc_id:
            try:
                await client.send(
                    "Target.disposeBrowserContext", {"browserContextId": bc_id}, timeout=5.0
                )
            except Exception:
                pass
        engine = entry.get("engine")
        if engine is not None and engine in self._owned_engines:
            stop = getattr(engine, "stop", None)
            if callable(stop):
                try:
                    res = stop()
                    if hasattr(res, "__await__"):
                        await res
                except Exception:
                    pass
            self._owned_engines.remove(engine)

    async def close(self, *, stop_engine: bool = False) -> None:
        for entry in list(self._contexts.values()):
            engine = entry.get("engine")
            if engine is not None and engine in self._owned_engines:
                client = entry.get("client")
                bc_id = entry.get("browser_context_id")
                if client is not None and bc_id:
                    try:
                        await client.send(
                            "Target.disposeBrowserContext",
                            {"browserContextId": bc_id},
                            timeout=5.0,
                        )
                    except Exception:
                        pass
                stop = getattr(engine, "stop", None)
                if callable(stop):
                    try:
                        res = stop()
                        if hasattr(res, "__await__"):
                            await res
                    except Exception:
                        pass
                self._owned_engines.remove(engine)
        self._contexts.clear()
        if stop_engine:
            stop = getattr(self._engine, "stop", None)
            if callable(stop):
                res = stop()
                if hasattr(res, "__await__"):
                    await res


# ---------------------------------------------------------------------------
# Manager
# ---------------------------------------------------------------------------


class BrowserSessionManager:
    """Stateful multi-identity browser session manager (fail closed, read-only)."""

    def __init__(
        self,
        scope: Optional[Mapping[str, Any]] = None,
        *,
        mode: str = "inspect_and_draft",
        engine: Any = None,
        adapter: Any = None,
        identities: Optional[Any] = None,
        directory_hosts: Sequence[str] = (),
        directory_paths: Sequence[str] = ("/",),
        audit_path: Optional[Path | str] = None,
        proxy_url: Optional[str] = None,
        proxy_socket: Optional[Path | str] = None,
        allow_loopback_http: bool = False,
        allowed_loopback_ports: Sequence[int] = (),
        case_name: str = "browser-session",
        state_dir: Optional[Path | str] = None,
        max_identities: int = MAX_IDENTITIES,
        max_steps: int = MAX_STEPS,
        max_pages_per_identity: int = MAX_PAGES_PER_IDENTITY,
        default_timeout_seconds: float = 20.0,
        max_timeout_seconds: float = MAX_TIMEOUT_SECONDS,
        max_text_chars: int = MAX_TEXT_CHARS,
        max_html_chars: int = MAX_HTML_CHARS,
        max_eval_chars: int = MAX_EVAL_CHARS,
        max_items: int = MAX_STRUCT_ITEMS,
    ) -> None:
        # Convenience: allow passing an engine as the first positional argument.
        if scope is not None and not isinstance(scope, Mapping) and engine is None and adapter is None:
            if hasattr(scope, "fetch_page") or callable(scope):
                engine = scope
                scope = None
            else:
                raise SessionValidationError("scope must be a mapping")
        if scope is not None and not isinstance(scope, Mapping):
            raise SessionValidationError("scope must be a mapping or None")
        self.scope: Optional[dict[str, Any]] = dict(scope) if scope is not None else None
        self.mode = str(mode or "inspect_and_draft").strip().lower()
        self.engine = engine
        self.adapter = adapter
        self.directory_hosts = tuple(str(h).strip().lower() for h in directory_hosts if str(h).strip())
        self.directory_paths = tuple(str(p) for p in (directory_paths or ("/",)))
        self.audit_path = Path(audit_path) if audit_path is not None else None
        self.proxy_url = validate_loopback_proxy_url(proxy_url)
        self.proxy_socket = Path(proxy_socket) if proxy_socket is not None else None
        self.allow_loopback_http = bool(allow_loopback_http)
        self.allowed_loopback_ports = tuple(int(p) for p in allowed_loopback_ports)
        self.case_name = str(case_name or "browser-session")
        self.state_dir = Path(state_dir) if state_dir is not None else None
        self.max_identities = _bound_int(max_identities, "max_identities", minimum=1, maximum=256)
        self.max_steps = _bound_int(max_steps, "max_steps", minimum=1, maximum=500)
        self.max_pages_per_identity = _bound_int(
            max_pages_per_identity, "max_pages_per_identity", minimum=1, maximum=5000
        )
        self.default_timeout_seconds = _clamp_timeout(default_timeout_seconds)
        self.max_timeout_seconds = _clamp_timeout(max_timeout_seconds)
        self.max_text_chars = _bound_int(max_text_chars, "max_text_chars", minimum=64, maximum=1_000_000)
        self.max_html_chars = _bound_int(max_html_chars, "max_html_chars", minimum=64, maximum=1_000_000)
        self.max_eval_chars = _bound_int(max_eval_chars, "max_eval_chars", minimum=64, maximum=1_000_000)
        self.max_items = _bound_int(max_items, "max_items", minimum=1, maximum=1000)
        self.contexts: dict[str, IdentityContext] = {}
        self._secrets: list[str] = []
        self._trace: list[dict[str, Any]] = []
        self._trace_seq = 0
        self._audit_lock = threading.Lock()
        self._closed = False
        self._owned_engine = False
        self.cleanup_result: dict[str, Any] = {}
        if identities is not None:
            if isinstance(identities, Mapping):
                iterable = []
                for label, body in identities.items():
                    if isinstance(body, Mapping):
                        item = dict(body)
                        item.setdefault("label", label)
                        iterable.append(item)
                    else:
                        iterable.append(BrowserIdentity(label=str(label)))
                identities = iterable
            for ident in identities:
                self.add_identity(ident)

    # -- context manager helpers ------------------------------------------------

    async def __aenter__(self) -> "BrowserSessionManager":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.close()

    # -- identity management ----------------------------------------------------

    def _remember_identity_secrets(self, identity: BrowserIdentity) -> None:
        for value in identity.sensitive_values():
            self._remember_secret(value)

    def _remember_secret(self, value: Any) -> None:
        if not isinstance(value, str) or len(value) < 3:
            return
        if value in self._secrets:
            return
        if len(self._secrets) >= MAX_SENSITIVE_VALUES:
            return
        self._secrets.append(value)
        self._secrets.sort(key=len, reverse=True)

    def _sensitive_snapshot(self) -> tuple[str, ...]:
        vals = list(self._secrets)
        for ctx in self.contexts.values():
            vals.extend(ctx.sensitive_values())
        return _secret_snapshot(vals)

    def add_identity(self, identity: Any = None, **kwargs: Any) -> BrowserIdentity:
        """Register an identity (label-only metadata; raw values stay private)."""
        if self._closed:
            raise SessionValidationError("browser session manager is closed")
        if identity is None:
            if "label" in kwargs:
                identity = kwargs.pop("label")
            elif "name" in kwargs:
                identity = kwargs.pop("name")
            else:
                raise SessionValidationError("identity requires a label")
        if isinstance(identity, BrowserIdentity):
            if kwargs:
                raise SessionValidationError("cannot pass extra fields with a BrowserIdentity")
            ident = identity
        elif isinstance(identity, Mapping):
            body = dict(identity)
            if "label" not in body and "name" in body:
                body["label"] = body.pop("name")
            body.update(kwargs)
            label = body.pop("label", None)
            if label is None:
                raise SessionValidationError("identity mapping requires a label")
            ident = BrowserIdentity(label=label, **body)
        elif isinstance(identity, str):
            ident = BrowserIdentity(label=identity, **kwargs)
        else:
            raise SessionValidationError("identity must be a label, mapping, or BrowserIdentity")
        if ident.label in self.contexts:
            raise SessionValidationError(f"identity already registered: {ident.label!r}")
        if len(self.contexts) >= self.max_identities:
            raise SessionValidationError(f"identity limit exceeded ({self.max_identities})")
        ctx = IdentityContext(ident)
        self.contexts[ident.label] = ctx
        self._remember_identity_secrets(ident)
        return ident

    register_identity = add_identity

    @property
    def identities(self) -> dict[str, IdentityContext]:
        return dict(self.contexts)

    @property
    def identity_labels(self) -> tuple[str, ...]:
        return tuple(self.contexts)

    @property
    def closed(self) -> bool:
        return self._closed

    def identity_context(self, identity: str) -> Optional[IdentityContext]:
        if isinstance(identity, BrowserIdentity):
            identity = identity.label
        return self.contexts.get(str(identity))

    get_identity = identity_context
    context = identity_context

    def _resolve_identity(self, identity: Any) -> tuple[Optional[IdentityContext], Optional[str]]:
        if isinstance(identity, BrowserIdentity):
            existing = self.contexts.get(identity.label)
            if existing is None:
                try:
                    self.add_identity(identity)
                except SessionValidationError as exc:
                    return None, str(exc)
                existing = self.contexts[identity.label]
            return existing, None
        if not isinstance(identity, str) or identity not in self.contexts:
            return None, f"unknown identity: {identity!r}"
        return self.contexts[identity], None

    # -- adapter/engine resolution ---------------------------------------------

    async def _get_adapter(self, request: _SessionRequest) -> Any:
        if self.adapter is not None:
            return self.adapter
        if self.engine is not None:
            self.adapter = EngineSessionAdapter(self.engine)
            return self.adapter
        engine = select_engine(
            require_visual=False,
            require_chromium_parser=False,
            zero_js=False,
            case_name=self.case_name,
            state_dir=self.state_dir,
            proxy_socket=request.proxy_socket if request.proxy_socket is not None else self.proxy_socket,
            proxy_url=request.proxy_url if request.proxy_url is not None else self.proxy_url,
            allow_loopback_http=(request.allow_loopback_http or self.allow_loopback_http),
            allowed_loopback_ports=(
                request.allowed_loopback_ports or self.allowed_loopback_ports
            ),
        )
        self.engine = engine
        self._owned_engine = True
        self.adapter = EngineSessionAdapter(engine)
        return self.adapter

    # -- audit/trace ------------------------------------------------------------

    def _record_trace(
        self,
        *,
        identity: str,
        action: str,
        url: str,
        ok: bool,
        status: int = 0,
        blocker: Optional[BrowserBlocker] = None,
        detail: str = "",
    ) -> None:
        self._trace_seq += 1
        event = sanitize_session_evidence(
            {
                "seq": self._trace_seq,
                "identity": identity,
                "action": action,
                "url": _safe_url(url, sensitive=self._sensitive_snapshot()),
                "ok": bool(ok),
                "status": int(status or 0),
                "blocker_kind": blocker.kind if blocker is not None else "",
                "blocker_reason": blocker.reason if blocker is not None else "",
                "detail": detail,
            },
            sensitive=self._sensitive_snapshot(),
            max_items=self.max_items,
            max_str=500,
        )
        self._trace.append(event)
        if len(self._trace) > MAX_TRACE_EVENTS:
            self._trace = self._trace[-MAX_TRACE_EVENTS:]

    def _write_audit(
        self, record: Mapping[str, Any], *, path: Optional[Path | str] = None
    ) -> None:
        target = Path(path) if path is not None else self.audit_path
        if target is None:
            return
        safe = sanitize_session_evidence(
            record,
            sensitive=self._sensitive_snapshot(),
            max_items=self.max_items,
            max_str=MAX_STRUCT_STR,
        )
        if contains_raw_cookie_evidence(safe, sensitive=self._sensitive_snapshot()):
            safe = {
                "at": time.time(),
                "source": "browser_session",
                "decision": "redacted",
                "error": "raw_cookie_evidence_rejected",
            }
        with self._audit_lock:
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(safe) + "\n")
            except OSError:
                pass

    def trace(self) -> list[dict[str, Any]]:
        return sanitize_session_evidence(
            list(self._trace),
            sensitive=self._sensitive_snapshot(),
            max_items=MAX_TRACE_EVENTS,
        )

    # -- pre-checks -------------------------------------------------------------

    def _mode_action_blocker(
        self, mode: str, action: str, *, url: str = ""
    ) -> Optional[BrowserBlocker]:
        norm_mode = str(mode or "").strip().lower()
        norm_action = str(action or "").strip().lower()
        if self._closed:
            return BrowserBlocker(
                kind="session_closed",
                reason="browser session manager is closed",
                url=url,
            )
        if self.mode in SESSION_BLOCKED_MODES or norm_mode in SESSION_BLOCKED_MODES:
            return BrowserBlocker(
                kind="submit_denied",
                reason="submit mode is rejected by browser sessions (no autonomous submission)",
                url=url,
            )
        if norm_mode not in SESSION_MODES:
            return BrowserBlocker(
                kind="invalid_mode",
                reason=f"unknown session mode: {norm_mode!r}",
                url=url,
            )
        if norm_action in SESSION_BLOCKED_ACTIONS:
            return BrowserBlocker(
                kind="action_denied",
                reason=f"action {norm_action!r} is not allowed in browser sessions",
                url=url,
            )
        if norm_action and norm_action not in SESSION_ACTIONS:
            return BrowserBlocker(
                kind="invalid_action",
                reason=f"session action not permitted: {norm_action!r}",
                url=url,
            )
        return None

    def _precheck_request(
        self, ctx: IdentityContext, request: _SessionRequest
    ) -> tuple[Optional[InterceptDecision], Optional[BrowserBlocker]]:
        blocker = self._mode_action_blocker(request.mode, request.action, url=request.url)
        if blocker is not None:
            return None, blocker
        method = str(request.method or "GET").strip().upper()
        if method not in SESSION_READ_ONLY_METHODS:
            return None, BrowserBlocker(
                kind="method_denied",
                reason="browser sessions are read-only (GET/HEAD only)",
                url=self._goal_url(request.url),
            )
        if ctx.page_count >= self.max_pages_per_identity:
            return None, BrowserBlocker(
                kind="page_limit_exceeded",
                reason=f"identity page limit exceeded ({self.max_pages_per_identity})",
                url=self._goal_url(request.url),
            )
        effective_scope = request.scope if request.scope is not None else self.scope
        gate = CDPScopeInterceptor(
            client=None,  # type: ignore[arg-type]
            scope=effective_scope,
            directory_hosts=request.directory_hosts,
            directory_paths=request.directory_paths,
            mode=request.mode,
            audit_path=None,
            block_images=True,
            allow_loopback_http=request.allow_loopback_http,
            allowed_loopback_ports=request.allowed_loopback_ports,
        )
        decision = gate.evaluate(url=request.url, method=method, resource_type="Document")
        if not decision.allowed:
            blocker = BrowserBlocker(
                kind="scope_denied",
                reason=f"scope denied: {decision.reason}",
                url=self._goal_url(request.url),
            )
        return decision, blocker

    def _goal_url(self, url: str) -> str:
        return _safe_url(url, sensitive=self._sensitive_snapshot())

    # -- page-state absorption / redacted result building ----------------------

    @staticmethod
    def _effective_audit_events(
        ctx: IdentityContext,
        page: _PageData,
        *,
        sensitive: Sequence[str],
    ) -> tuple[list[dict[str, Any]], bool]:
        events: list[dict[str, Any]] = []
        truncated = False
        for decision in page.decisions[: MAX_AUDIT_EVENTS + 1]:
            if len(events) >= MAX_AUDIT_EVENTS:
                truncated = True
                break
            events.append(
                sanitize_session_evidence(
                    {
                        "allowed": bool(decision.allowed),
                        "url": _safe_url(decision.url, sensitive=sensitive),
                        "method": decision.method,
                        "resource_type": decision.resource_type,
                        "reason": decision.reason,
                        "headers_injected": list(decision.headers_injected),
                    },
                    sensitive=sensitive,
                )
            )
        for raw_event in page.audit_events[: MAX_AUDIT_EVENTS + 1]:
            if len(events) >= MAX_AUDIT_EVENTS:
                truncated = True
                break
            events.append(sanitize_session_evidence(dict(raw_event), sensitive=sensitive))
        return events, truncated

    def _absorb_page_state(self, ctx: IdentityContext, page: _PageData) -> tuple[list[str], list[str]]:
        set_cookie_names: list[str] = []
        headers: list[tuple[str, str]] = []
        for k, v in page.response_headers.items():
            if str(k).lower() == "set-cookie":
                headers.append((str(k), str(v)))
        for raw in page.set_cookies:
            headers.append(("Set-Cookie", str(raw)))
        for _k, v in headers:
            # Split combined Set-Cookie values conservatively only on newline;
            # commas inside Expires must stay intact.
            for chunk in v.replace("\r", "\n").split("\n"):
                if not chunk.strip():
                    continue
                name = ctx.apply_set_cookie(chunk.strip())
                if name is not None:
                    set_cookie_names.append(name)
                    if name in ctx._raw_cookies:
                        self._remember_secret(ctx._raw_cookies[name])
        if page.local_storage or page.session_storage:
            ctx.update_storage(
                local_storage=page.local_storage,
                session_storage=page.session_storage,
            )
            for val in list(ctx._raw_local_storage.values()) + list(ctx._raw_session_storage.values()):
                self._remember_secret(val)
        for value in ctx.sensitive_values():
            self._remember_secret(value)
        return sorted(set(set_cookie_names)), [n for n, _ in headers]

    def _build_redacted_page(
        self,
        ctx: IdentityContext,
        request: _SessionRequest,
        page: _PageData,
        *,
        set_cookie_names: Sequence[str],
        duration_ms: int,
        step_index: int = 0,
    ) -> tuple[SessionPageResult, EnginePageResult, bool]:
        sensitive = self._sensitive_snapshot()
        raw_text = page.raw_text
        html = page.html
        if not raw_text and html:
            _t, raw_text = extract_html_text(html)
        title = page.title or ""
        wall = page.wall or detect_human_action_wall(
            url=page.final_url or request.url,
            title=title,
            body_text=raw_text or html,
            status_code=page.status or 200,
        )
        denied_doc = next(
            (
                d
                for d in page.decisions
                if not d.allowed and str(d.resource_type).lower() == "document"
            ),
            None,
        )
        blocker: Optional[BrowserBlocker] = None
        error = page.error
        ok = True
        if wall is not None:
            ok = False
            blocker = BrowserBlocker(
                kind="submission_only_human_action",
                reason=redact_session_text(wall.reason, sensitive=sensitive),
                url=_safe_url(wall.url or request.url, sensitive=sensitive),
                marker=redact_session_text(wall.marker, sensitive=sensitive),
            )
            error = f"human action required ({blocker.reason}: {blocker.marker})" if not error else error
        elif denied_doc is not None and not page.error:
            ok = False
            blocker = BrowserBlocker(
                kind="scope_denied",
                reason=f"scope denied: {denied_doc.reason}",
                url=self._goal_url(request.url),
            )
            error = f"scope denied: {denied_doc.reason}"
        elif page.error:
            ok = False
            low = page.error.lower()
            kind = "scope_denied" if ("scope denied" in low or "blocked" in low) else "engine_error"
            blocker = BrowserBlocker(
                kind=kind,
                reason=redact_session_text(page.error, sensitive=sensitive),
                url=self._goal_url(request.url),
            )
            error = page.error

        raw_redacted = redact_session_text(raw_text, sensitive=sensitive)
        html_redacted = redact_session_text(html, sensitive=sensitive)
        title_redacted = redact_session_text(title, sensitive=sensitive)
        error_redacted = redact_session_text(error, sensitive=sensitive)
        eval_sanitized = sanitize_session_evidence(
            page.eval_result,
            sensitive=sensitive,
            max_items=self.max_items,
            max_str=self.max_eval_chars,
        )
        audit_events, audit_truncated = self._effective_audit_events(ctx, page, sensitive=sensitive)

        eval_data = _parse_json_eval(page.eval_result)
        dom_summary: Mapping[str, Any] = {}
        endpoints: tuple[str, ...] = ()
        if request.action == "inspect_dom":
            dom_summary = sanitize_session_evidence(
                eval_data,
                sensitive=sensitive,
                max_items=self.max_items,
                max_str=self.max_eval_chars,
            )
        elif request.action == "collect_endpoints":
            try:
                endpoints = _extract_endpoints(html, eval_data)[:MAX_ENDPOINTS]
            except Exception:
                endpoints = ()
            endpoints = tuple(
                sanitize_session_evidence(e, sensitive=sensitive, max_items=self.max_items, max_str=500)
                for e in endpoints
            )
        if not isinstance(dom_summary, Mapping):
            dom_summary = {}

        truncated = False
        if len(raw_redacted) > self.max_text_chars:
            raw_redacted = raw_redacted[: self.max_text_chars]
            truncated = True
        if len(html_redacted) > self.max_html_chars:
            html_redacted = html_redacted[: self.max_html_chars]
            truncated = True
        if len(title_redacted) > MAX_TITLE_CHARS:
            title_redacted = title_redacted[:MAX_TITLE_CHARS]
            truncated = True
        if len(error_redacted) > 2000:
            error_redacted = error_redacted[:2000]
            truncated = True
        if len(endpoints) >= MAX_ENDPOINTS or audit_truncated:
            truncated = True

        final_url = _safe_url(page.final_url or request.url, sensitive=sensitive)
        safe_request_url = _safe_url(request.url, sensitive=sensitive)
        safe_blocker = None
        if blocker is not None:
            safe_blocker = BrowserBlocker(
                kind=blocker.kind,
                reason=redact_session_text(blocker.reason, sensitive=sensitive),
                url=_safe_url(blocker.url, sensitive=sensitive),
                marker=redact_session_text(blocker.marker, sensitive=sensitive),
                details=sanitize_session_evidence(
                    dict(blocker.details), sensitive=sensitive, max_items=self.max_items
                ),
            )
        result = SessionPageResult(
            ok=ok,
            identity=ctx.label,
            action=request.action,
            url=safe_request_url,
            final_url=final_url,
            status=page.status,
            title=title_redacted,
            raw_text=raw_redacted,
            html_excerpt=html_redacted,
            dom_summary=dom_summary,
            endpoints=endpoints,
            eval_result=eval_sanitized,
            audit_events=tuple(audit_events),
            set_cookie_names=tuple(sorted(set(set_cookie_names))),
            blocker=safe_blocker,
            engine_used=redact_session_text(page.engine_used, sensitive=sensitive)[:200],
            error=error_redacted,
            truncated=truncated,
            duration_ms=max(0, int(duration_ms)),
            step_index=step_index,
        )
        engine_page = EnginePageResult(
            url=safe_request_url,
            final_url=final_url,
            status=page.status,
            raw_text=raw_redacted,
            title=title_redacted,
            html=html_redacted,
            eval_result=(
                eval_sanitized
                if request.action not in ("inspect_dom", "collect_endpoints")
                else page.eval_result
            ),
            screenshot_b64="",
            decisions=page.decisions,
            wall=wall,
            engine_name=result.engine_used,
            error=error_redacted,
            response_headers={},
        )
        return result, engine_page, audit_truncated

    async def _engine_fetch(
        self,
        ctx: IdentityContext,
        request: _SessionRequest,
        *,
        step_index: int = 0,
    ) -> tuple[SessionPageResult, EnginePageResult]:
        started = time.monotonic()
        decision, blocker = self._precheck_request(ctx, request)
        if blocker is not None:
            safe_blocker = self._sanitize_blocker(blocker)
            result = SessionPageResult(
                ok=False,
                identity=ctx.label,
                action=request.action,
                url=self._goal_url(request.url),
                final_url=self._goal_url(request.url),
                status=403 if safe_blocker.kind in ("scope_denied", "method_denied") else 0,
                blocker=safe_blocker,
                error=safe_blocker.reason,
                duration_ms=int((time.monotonic() - started) * 1000),
                step_index=step_index,
            )
            engine_page = EnginePageResult(
                url=result.url,
                final_url=result.final_url,
                status=result.status,
                decisions=(decision,) if decision is not None else (),
                engine_name="",
                error=result.error,
            )
            ctx.record_page(
                {
                    "action": request.action,
                    "url": result.url,
                    "ok": False,
                    "status": result.status,
                    "title": "",
                    "blocker_kind": safe_blocker.kind,
                }
            )
            ctx.last_page = result
            self._record_trace(
                identity=ctx.label,
                action=request.action,
                url=request.url,
                ok=False,
                status=result.status,
                blocker=safe_blocker,
            )
            self._write_audit(
                {
                    "at": time.time(),
                    "source": "browser_session",
                    "identity": ctx.label,
                    "action": request.action,
                    "decision": "deny",
                    "mode": request.mode,
                    "method": request.method,
                    "url": request.url,
                    "reason": safe_blocker.reason,
                    "blocker_kind": safe_blocker.kind,
                },
                path=request.audit_path if request.audit_path is not None else self.audit_path,
            )
            return result, engine_page

        try:
            adapter = await self._get_adapter(request)
            coro = adapter.fetch_page(ctx, request)
            raw = await asyncio.wait_for(coro, timeout=request.timeout)
            page = _coerce_engine_page(raw, url=request.url)
        except asyncio.TimeoutError:
            blocker = BrowserBlocker(
                kind="timeout",
                reason=f"browser session step timed out after {request.timeout:.3f}s",
                url=self._goal_url(request.url),
            )
            return self._blocked_page(
                ctx, request, blocker, status=0, step_index=step_index, started=started, decision=decision
            )
        except EngineUnavailableError as exc:
            blocker = BrowserBlocker(
                kind="engine_unavailable",
                reason=redact_session_text(
                    f"browser engine unavailable: {exc}", sensitive=self._sensitive_snapshot()
                ),
                url=self._goal_url(request.url),
            )
            return self._blocked_page(
                ctx, request, blocker, status=0, step_index=step_index, started=started, decision=decision
            )
        except EngineError as exc:
            blocker = BrowserBlocker(
                kind="engine_error",
                reason=redact_session_text(
                    f"browser engine error: {exc}", sensitive=self._sensitive_snapshot()
                ),
                url=self._goal_url(request.url),
            )
            return self._blocked_page(
                ctx, request, blocker, status=0, step_index=step_index, started=started, decision=decision
            )
        except Exception as exc:  # noqa: BLE001 - fail closed and redact all engine errors
            blocker = BrowserBlocker(
                kind="engine_error",
                reason=redact_session_text(
                    f"{type(exc).__name__}: {exc}", sensitive=self._sensitive_snapshot()
                ),
                url=self._goal_url(request.url),
            )
            return self._blocked_page(
                ctx, request, blocker, status=0, step_index=step_index, started=started, decision=decision
            )

        set_cookie_names, _header_names = self._absorb_page_state(ctx, page)
        duration_ms = int((time.monotonic() - started) * 1000)
        result, engine_page, _audit_truncated = self._build_redacted_page(
            ctx,
            request,
            page,
            set_cookie_names=set_cookie_names,
            duration_ms=duration_ms,
            step_index=step_index,
        )
        ctx.record_page(
            {
                "action": request.action,
                "url": result.url,
                "ok": result.ok,
                "status": result.status,
                "title": result.title[:120],
                "blocker_kind": result.blocker.kind if result.blocker else "",
            }
        )
        ctx.last_page = result
        self._record_trace(
            identity=ctx.label,
            action=request.action,
            url=request.url,
            ok=result.ok,
            status=result.status,
            blocker=result.blocker,
        )
        self._write_audit(
            {
                "at": time.time(),
                "source": "browser_session",
                "identity": ctx.label,
                "action": request.action,
                "decision": "allow" if result.ok else "deny",
                "mode": request.mode,
                "method": request.method,
                "url": request.url,
                "status": result.status,
                "blocker_kind": result.blocker.kind if result.blocker else "",
                "reason": result.error or "ok",
                "set_cookie_names": list(result.set_cookie_names),
                "audit_events": [dict(e) for e in result.audit_events],
            },
            path=request.audit_path if request.audit_path is not None else self.audit_path,
        )
        return result, engine_page

    def _blocked_page(
        self,
        ctx: IdentityContext,
        request: _SessionRequest,
        blocker: BrowserBlocker,
        *,
        status: int,
        step_index: int,
        started: float,
        decision: Optional[InterceptDecision],
    ) -> tuple[SessionPageResult, EnginePageResult]:
        safe_blocker = self._sanitize_blocker(blocker)
        result = SessionPageResult(
            ok=False,
            identity=ctx.label,
            action=request.action,
            url=self._goal_url(request.url),
            final_url=self._goal_url(request.url),
            status=status,
            blocker=safe_blocker,
            error=safe_blocker.reason,
            duration_ms=int((time.monotonic() - started) * 1000),
            step_index=step_index,
        )
        engine_page = EnginePageResult(
            url=result.url,
            final_url=result.final_url,
            status=status,
            decisions=(decision,) if decision is not None else (),
            engine_name="",
            error=result.error,
        )
        ctx.record_page(
            {
                "action": request.action,
                "url": result.url,
                "ok": False,
                "status": status,
                "title": "",
                "blocker_kind": safe_blocker.kind,
            }
        )
        ctx.last_page = result
        self._record_trace(
            identity=ctx.label,
            action=request.action,
            url=request.url,
            ok=False,
            status=status,
            blocker=safe_blocker,
        )
        self._write_audit(
            {
                "at": time.time(),
                "source": "browser_session",
                "identity": ctx.label,
                "action": request.action,
                "decision": "deny",
                "mode": request.mode,
                "method": request.method,
                "url": request.url,
                "reason": safe_blocker.reason,
                "blocker_kind": safe_blocker.kind,
            },
            path=request.audit_path if request.audit_path is not None else self.audit_path,
        )
        return result, engine_page

    # -- public request builders ------------------------------------------------

    def _request_from_values(
        self,
        ctx: IdentityContext,
        url: str,
        *,
        action: str = "visit",
        mode: Optional[str] = None,
        scope: Optional[Mapping[str, Any]] = None,
        directory_hosts: Optional[Sequence[str]] = None,
        directory_paths: Optional[Sequence[str]] = None,
        audit_path: Optional[Path | str] = None,
        timeout: Optional[float] = None,
        evaluate_js: Optional[str] = None,
        method: str = "GET",
        allow_loopback_http: Optional[bool] = None,
        allowed_loopback_ports: Optional[Sequence[int]] = None,
        proxy_url: Optional[str] = None,
        proxy_socket: Optional[Path | str] = None,
    ) -> _SessionRequest:
        norm_action = str(action or "visit").strip().lower()
        if norm_action == "navigate":
            norm_action = "visit"
        if norm_action not in SESSION_ACTIONS:
            raise SessionValidationError(f"session action not permitted: {norm_action!r}")
        if norm_action == "evaluate" and not (evaluate_js or "").strip():
            raise SessionValidationError("evaluate action requires a non-empty evaluate_js expression")
        expr = evaluate_js
        if norm_action not in ("visit", "fetch", "evaluate"):
            try:
                job = BrowserJob(action=norm_action, url=str(url), mode=mode or self.mode)
                default_expr = _action_eval_js(job)
            except Exception:
                default_expr = None
            if default_expr:
                expr = default_expr if not expr else expr
        if expr is not None:
            if not isinstance(expr, str) or len(expr) > MAX_EVAL_CHARS:
                raise SessionValidationError(f"evaluate_js exceeds {MAX_EVAL_CHARS} characters")
        requested_timeout = timeout if timeout is not None else self.default_timeout_seconds
        eff_timeout = _clamp_timeout(requested_timeout, maximum=self.max_timeout_seconds)
        return _SessionRequest(
            identity_label=ctx.label,
            url=str(url),
            action=norm_action,
            mode=str(mode or self.mode).strip().lower(),
            scope=scope if scope is not None else self.scope,
            directory_hosts=(
                tuple(directory_hosts) if directory_hosts is not None else self.directory_hosts
            ),
            directory_paths=(
                tuple(directory_paths) if directory_paths is not None else self.directory_paths
            ),
            audit_path=audit_path if audit_path is not None else self.audit_path,
            allow_loopback_http=(
                self.allow_loopback_http if allow_loopback_http is None else bool(allow_loopback_http)
            ),
            allowed_loopback_ports=(
                tuple(allowed_loopback_ports)
                if allowed_loopback_ports is not None
                else self.allowed_loopback_ports
            ),
            timeout=eff_timeout,
            capture_screenshot=False,
            evaluate_js=expr,
            method=str(method or "GET").strip().upper(),
            proxy_socket=proxy_socket if proxy_socket is not None else self.proxy_socket,
            proxy_url=proxy_url if proxy_url is not None else self.proxy_url,
        )

    def _unknown_identity_page(self, identity: Any, url: str, action: str) -> SessionPageResult:
        label = identity.label if isinstance(identity, BrowserIdentity) else str(identity)
        reason = f"unknown identity: {label!r}"
        safe_label = label if _LABEL_RE.fullmatch(label) else "unknown"
        blocker = BrowserBlocker(kind="unknown_identity", reason=reason, url=_safe_url(url))
        return SessionPageResult(
            ok=False,
            identity=safe_label,
            action=str(action),
            url=_safe_url(url, sensitive=self._sensitive_snapshot()),
            final_url=_safe_url(url, sensitive=self._sensitive_snapshot()),
            blocker=blocker,
            error=reason,
        )

    # -- bootstrap / flow -------------------------------------------------------

    async def bootstrap(
        self,
        identity: Any,
        steps: Optional[Sequence[Any]] = None,
    ) -> SessionFlowResult:
        ctx, err = self._resolve_identity(identity)
        if ctx is None:
            blocker = BrowserBlocker(kind="unknown_identity", reason=err or "unknown identity", url="")
            return SessionFlowResult(
                ok=False, identity=str(identity), blocker=blocker, error=blocker.reason
            )
        raw_steps = steps if steps is not None else ctx.identity.bootstrap_steps
        if not raw_steps:
            ctx.bootstrap_complete = True
            return SessionFlowResult(ok=True, identity=ctx.label, bootstrap_run=False)
        try:
            parsed = tuple(SessionStep.from_value(s) for s in raw_steps)
        except SessionValidationError as exc:
            blocker = BrowserBlocker(
                url="",
                kind="invalid_step",
                reason=redact_session_text(str(exc), sensitive=self._sensitive_snapshot()),
            )
            return SessionFlowResult(
                ok=False, identity=ctx.label, blocker=blocker, error=blocker.reason
            )
        if len(parsed) > self.max_steps:
            blocker = BrowserBlocker(
                url="",
                kind="step_limit_exceeded",
                reason=f"bootstrap steps exceed max_steps ({self.max_steps})",
            )
            return SessionFlowResult(
                ok=False, identity=ctx.label, blocker=blocker, error=blocker.reason
            )
        if self._closed:
            blocker = BrowserBlocker(kind="session_closed", reason="browser session manager is closed", url="")
            return SessionFlowResult(
                ok=False, identity=ctx.label, blocker=blocker, error=blocker.reason
            )
        pages: list[SessionPageResult] = []
        ctx.step_count += len(parsed)
        for idx, step in enumerate(parsed):
            try:
                request = self._request_from_values(
                    ctx,
                    step.url,
                    action=step.action,
                    mode=self.mode,
                    timeout=step.timeout_seconds or self.default_timeout_seconds,
                    evaluate_js=step.evaluate_js or None,
                    method=step.method,
                )
            except SessionValidationError as exc:
                blocker = BrowserBlocker(kind="invalid_step", reason=str(exc), url="")
                return SessionFlowResult(
                    ok=False,
                    identity=ctx.label,
                    pages=tuple(pages),
                    blocker=blocker,
                    error=str(exc),
                    bootstrap_run=True,
                    steps_executed=len(pages),
                )
            page, _engine_page = await self._engine_fetch(ctx, request, step_index=idx)
            pages.append(page)
            if not page.ok:
                return SessionFlowResult(
                    ok=False,
                    identity=ctx.label,
                    pages=tuple(pages),
                    blocker=page.blocker,
                    error=page.error
                    or (page.blocker.reason if page.blocker else "bootstrap failed"),
                    bootstrap_run=True,
                    steps_executed=len(pages),
                )
        ctx.bootstrap_complete = True
        return SessionFlowResult(
            ok=True,
            identity=ctx.label,
            pages=tuple(pages),
            bootstrap_run=True,
            steps_executed=len(pages),
        )

    async def login(self, identity: Any, steps: Optional[Sequence[Any]] = None) -> SessionFlowResult:
        """Alias for :meth:`bootstrap` for identity login/bootstrap steps."""
        return await self.bootstrap(identity, steps)

    async def _ensure_bootstrapped(self, ctx: IdentityContext) -> Optional[SessionFlowResult]:
        if ctx.bootstrap_complete:
            return None
        if not ctx.identity.bootstrap_steps:
            ctx.bootstrap_complete = True
            return None
        flow = await self.bootstrap(ctx.label)
        return flow

    async def run_flow(
        self,
        identity: Any,
        steps: Sequence[Any],
        *,
        mode: Optional[str] = None,
        scope: Optional[Mapping[str, Any]] = None,
        timeout: Optional[float] = None,
        auto_bootstrap: bool = True,
    ) -> SessionFlowResult:
        ctx, err = self._resolve_identity(identity)
        if ctx is None:
            blocker = BrowserBlocker(kind="unknown_identity", reason=err or "unknown identity", url="")
            return SessionFlowResult(
                ok=False, identity=str(identity), blocker=blocker, error=blocker.reason
            )
        blocker = self._mode_action_blocker(mode or self.mode, "visit")
        if blocker is not None:
            safe_blocker = self._sanitize_blocker(blocker)
            return SessionFlowResult(
                ok=False, identity=ctx.label, blocker=safe_blocker, error=safe_blocker.reason
            )
        if isinstance(steps, (str, Mapping, SessionStep)):
            steps = [steps]  # type: ignore[list-item]
        try:
            parsed = tuple(SessionStep.from_value(s) for s in (steps or ()))
        except SessionValidationError as exc:
            blocker = BrowserBlocker(
                url="",
                kind="invalid_step",
                reason=redact_session_text(str(exc), sensitive=self._sensitive_snapshot()),
            )
            return SessionFlowResult(
                ok=False, identity=ctx.label, blocker=blocker, error=blocker.reason
            )
        if not parsed:
            blocker = BrowserBlocker(kind="invalid_step", reason="flow has no steps", url="")
            return SessionFlowResult(
                ok=False, identity=ctx.label, blocker=blocker, error=blocker.reason
            )
        if len(parsed) > self.max_steps:
            blocker = BrowserBlocker(
                url="",
                kind="step_limit_exceeded",
                reason=f"flow has {len(parsed)} steps, exceeding max_steps ({self.max_steps})",
            )
            return SessionFlowResult(
                ok=False, identity=ctx.label, blocker=blocker, error=blocker.reason
            )
        bootstrap_run = False
        if auto_bootstrap:
            boot = await self._ensure_bootstrapped(ctx)
            if boot is not None:
                if not boot.ok:
                    return SessionFlowResult(
                        ok=False,
                        identity=ctx.label,
                        pages=boot.pages,
                        blocker=boot.blocker,
                        error=boot.error or "bootstrap failed",
                        bootstrap_run=True,
                        steps_executed=boot.steps_executed,
                    )
                bootstrap_run = True
        pages: list[SessionPageResult] = []
        ctx.step_count += len(parsed)
        for idx, step in enumerate(parsed):
            try:
                request = self._request_from_values(
                    ctx,
                    step.url,
                    action=step.action,
                    mode=mode or self.mode,
                    scope=scope,
                    timeout=step.timeout_seconds or timeout or self.default_timeout_seconds,
                    evaluate_js=step.evaluate_js or None,
                    method=step.method,
                )
            except SessionValidationError as exc:
                blocker = BrowserBlocker(kind="invalid_step", reason=str(exc), url="")
                return SessionFlowResult(
                    ok=False,
                    identity=ctx.label,
                    pages=tuple(pages),
                    blocker=blocker,
                    error=str(exc),
                    bootstrap_run=bootstrap_run,
                    steps_executed=len(pages),
                )
            page, _engine = await self._engine_fetch(ctx, request, step_index=idx)
            pages.append(page)
            if not page.ok:
                return SessionFlowResult(
                    ok=False,
                    identity=ctx.label,
                    pages=tuple(pages),
                    blocker=page.blocker,
                    error=page.error
                    or (page.blocker.reason if page.blocker else "flow step failed"),
                    bootstrap_run=bootstrap_run,
                    steps_executed=len(pages),
                )
        return SessionFlowResult(
            ok=True,
            identity=ctx.label,
            pages=tuple(pages),
            bootstrap_run=bootstrap_run,
            steps_executed=len(pages),
        )

    # -- public page operations -------------------------------------------------

    async def visit(
        self,
        identity: Any,
        url: str,
        *,
        action: str = "visit",
        mode: Optional[str] = None,
        scope: Optional[Mapping[str, Any]] = None,
        directory_hosts: Optional[Sequence[str]] = None,
        directory_paths: Optional[Sequence[str]] = None,
        audit_path: Optional[Path | str] = None,
        timeout: Optional[float] = None,
        evaluate_js: Optional[str] = None,
        method: str = "GET",
        allow_loopback_http: Optional[bool] = None,
        allowed_loopback_ports: Optional[Sequence[int]] = None,
        proxy_url: Optional[str] = None,
    ) -> SessionPageResult:
        ctx, _err = self._resolve_identity(identity)
        if ctx is None:
            return self._unknown_identity_page(identity, url, action)
        if self._closed:
            blocker = BrowserBlocker(
                kind="session_closed",
                reason="browser session manager is closed",
                url=_safe_url(url),
            )
            return SessionPageResult(
                ok=False,
                identity=ctx.label,
                action=action,
                url=_safe_url(url),
                blocker=blocker,
                error=blocker.reason,
            )
        boot = await self._ensure_bootstrapped(ctx)
        if boot is not None and not boot.ok:
            blocker = boot.blocker or BrowserBlocker(
                url="",
                kind="bootstrap_failed", reason="identity bootstrap failed"
            )
            return SessionPageResult(
                ok=False,
                identity=ctx.label,
                action=action,
                url=_safe_url(url),
                final_url=_safe_url(url),
                blocker=blocker,
                error=boot.error or blocker.reason,
            )
        try:
            request = self._request_from_values(
                ctx,
                url,
                action=action,
                mode=mode,
                scope=scope,
                directory_hosts=directory_hosts,
                directory_paths=directory_paths,
                audit_path=audit_path,
                timeout=timeout,
                evaluate_js=evaluate_js,
                method=method,
                allow_loopback_http=allow_loopback_http,
                allowed_loopback_ports=allowed_loopback_ports,
                proxy_url=proxy_url,
            )
        except SessionValidationError as exc:
            blocker = BrowserBlocker(kind="invalid_request", reason=str(exc), url=_safe_url(url))
            return SessionPageResult(
                ok=False,
                identity=ctx.label,
                action=action,
                url=_safe_url(url),
                blocker=blocker,
                error=str(exc),
            )
        page, _engine_page = await self._engine_fetch(ctx, request)
        return page

    async def fetch_page(self, identity: Any, url: str, **kwargs: Any) -> SessionPageResult:
        action = kwargs.pop("action", "fetch")
        return await self.visit(identity, url, action=action, **kwargs)

    async def fetch(self, identity: Any, url: str, **kwargs: Any) -> SessionPageResult:
        action = kwargs.pop("action", "fetch")
        return await self.visit(identity, url, action=action, **kwargs)

    async def navigate(self, identity: Any, url: str, **kwargs: Any) -> SessionPageResult:
        return await self.visit(identity, url, action="visit", **kwargs)

    async def inspect_dom(self, identity: Any, url: str, **kwargs: Any) -> SessionPageResult:
        return await self.visit(identity, url, action="inspect_dom", **kwargs)

    async def collect_endpoints(self, identity: Any, url: str, **kwargs: Any) -> SessionPageResult:
        return await self.visit(identity, url, action="collect_endpoints", **kwargs)

    async def extract_policy(self, identity: Any, url: str, **kwargs: Any) -> SessionPageResult:
        return await self.visit(identity, url, action="extract_policy", **kwargs)

    async def evaluate(
        self,
        identity: Any,
        url: str,
        expression: str,
        **kwargs: Any,
    ) -> SessionPageResult:
        return await self.visit(identity, url, action="evaluate", evaluate_js=expression, **kwargs)

    # -- BrowserJob integration -------------------------------------------------

    async def run_job(self, identity: Any, job: BrowserJob | Mapping[str, Any]) -> BrowserJobResult:
        if isinstance(job, Mapping):
            try:
                job = BrowserJob(**dict(job))
            except TypeError as exc:
                return BrowserJobResult(
                    ok=False,
                    action=str(job.get("action", "")),
                    url=_safe_url(str(job.get("url", ""))),
                    blocker=BrowserBlocker(kind="invalid_job", reason=f"invalid BrowserJob: {exc}", url=""),
                    error=f"invalid BrowserJob: {exc}",
                )
        if not isinstance(job, BrowserJob):
            return BrowserJobResult(
                ok=False,
                action="",
                url="",
                blocker=BrowserBlocker(kind="invalid_job", reason="run_job requires a BrowserJob", url=""),
                error="run_job requires a BrowserJob",
            )
        label = identity if isinstance(identity, str) else getattr(identity, "label", str(identity))
        ctx, err = self._resolve_identity(identity)
        if ctx is None:
            blocker = BrowserBlocker(
                kind="unknown_identity", reason=err or "unknown identity", url=job.url
            )
            safe_blocker = self._sanitize_blocker(blocker)
            return BrowserJobResult(
                ok=False,
                action=job.action,
                url=_safe_url(job.url),
                identity=label,
                blocker=safe_blocker,
                error=safe_blocker.reason,
            )
        blocker = self._mode_action_blocker(job.mode, job.action, url=job.url)
        if blocker is None and job.action not in VALID_ACTIONS:
            blocker = BrowserBlocker(
                kind="invalid_action", reason=f"unknown action: {job.action!r}", url=job.url
            )
        if blocker is not None:
            safe_blocker = self._sanitize_blocker(blocker)
            self._record_trace(
                identity=ctx.label,
                action=str(job.action),
                url=job.url,
                ok=False,
                status=403
                if blocker.kind in ("submit_denied", "scope_denied", "action_denied")
                else 0,
                blocker=safe_blocker,
            )
            return BrowserJobResult(
                ok=False,
                action=job.action,
                url=_safe_url(job.url, sensitive=self._sensitive_snapshot()),
                identity=ctx.label,
                blocker=safe_blocker,
                error=safe_blocker.reason,
            )
        if job.require_visual or job.require_chromium_parser:
            blocker = self._sanitize_blocker(
                BrowserBlocker(
                    kind="option_denied",
                    reason="visual/chromium-parser capture is not supported by redacted browser sessions",
                    url=job.url,
                )
            )
            return BrowserJobResult(
                ok=False,
                action=job.action,
                url=_safe_url(job.url),
                identity=ctx.label,
                blocker=blocker,
                error=blocker.reason,
            )
        if self._closed:
            blocker = self._sanitize_blocker(
                BrowserBlocker(
                    kind="session_closed",
                    reason="browser session manager is closed",
                    url=job.url,
                )
            )
            return BrowserJobResult(
                ok=False,
                action=job.action,
                url=_safe_url(job.url),
                identity=ctx.label,
                blocker=blocker,
                error=blocker.reason,
            )
        boot = await self._ensure_bootstrapped(ctx)
        if boot is not None and not boot.ok:
            blocker = boot.blocker or BrowserBlocker(
                kind="bootstrap_failed", reason="identity bootstrap failed", url=job.url
            )
            return BrowserJobResult(
                ok=False,
                action=job.action,
                url=_safe_url(job.url),
                identity=ctx.label,
                blocker=self._sanitize_blocker(blocker),
                error=boot.error or blocker.reason,
            )
        try:
            request = self._request_from_values(
                ctx,
                job.url,
                action=job.action,
                mode=job.mode,
                scope=job.scope if job.scope is not None else self.scope,
                directory_hosts=job.directory_hosts or self.directory_hosts,
                directory_paths=job.directory_paths or self.directory_paths,
                audit_path=job.audit_path if job.audit_path is not None else self.audit_path,
                timeout=job.timeout_seconds,
                evaluate_js=_action_eval_js(job),
                method="GET",
                allow_loopback_http=job.allow_loopback_http or self.allow_loopback_http,
                allowed_loopback_ports=job.allowed_loopback_ports or self.allowed_loopback_ports,
                proxy_url=job.proxy_url if job.proxy_url is not None else self.proxy_url,
                proxy_socket=job.proxy_socket if job.proxy_socket is not None else self.proxy_socket,
            )
        except Exception as exc:  # noqa: BLE001 - invalid job options fail closed
            blocker = self._sanitize_blocker(
                BrowserBlocker(kind="invalid_request", reason=str(exc), url=job.url)
            )
            return BrowserJobResult(
                ok=False,
                action=job.action,
                url=_safe_url(job.url),
                identity=ctx.label,
                blocker=blocker,
                error=blocker.reason,
            )
        page_result, engine_page = await self._engine_fetch(ctx, request)
        if not page_result.ok:
            blocker = page_result.blocker or BrowserBlocker(
                kind="engine_error",
                reason=page_result.error or "browser session job failed",
                url=job.url,
            )
            result = BrowserJobResult(
                ok=False,
                action=job.action,
                url=page_result.url,
                final_url=page_result.final_url,
                status=page_result.status,
                raw_text=page_result.raw_text,
                title=page_result.title,
                html_excerpt=page_result.html_excerpt,
                dom_summary=page_result.dom_summary,
                audit_events=page_result.audit_events,
                blocker=self._sanitize_blocker(blocker),
                engine_used=page_result.engine_used,
                error=page_result.error,
                identity=ctx.label,
            )
            return self._sanitize_job_result(result, ctx)
        mapped = _page_to_result(job, engine_page)
        mapped = replace(mapped, identity=ctx.label, audit_events=page_result.audit_events)
        return self._sanitize_job_result(mapped, ctx)

    def _sanitize_blocker(self, blocker: BrowserBlocker) -> BrowserBlocker:
        sensitive = self._sensitive_snapshot()
        return BrowserBlocker(
            kind=redact_session_text(blocker.kind, sensitive=sensitive)[:100],
            reason=redact_session_text(blocker.reason, sensitive=sensitive)[:1000],
            url=_safe_url(blocker.url, sensitive=sensitive),
            marker=redact_session_text(blocker.marker, sensitive=sensitive)[:200],
            details=sanitize_session_evidence(
                dict(blocker.details), sensitive=sensitive, max_items=self.max_items
            ),
        )

    def _sanitize_job_result(self, result: BrowserJobResult, ctx: IdentityContext) -> BrowserJobResult:
        sensitive = self._sensitive_snapshot()
        blocker = self._sanitize_blocker(result.blocker) if result.blocker is not None else None
        raw_text = redact_session_text(result.raw_text, sensitive=sensitive)[: self.max_text_chars]
        html_excerpt = redact_session_text(result.html_excerpt, sensitive=sensitive)[: self.max_html_chars]
        title = redact_session_text(result.title, sensitive=sensitive)[:MAX_TITLE_CHARS]
        endpoints = tuple(
            sanitize_session_evidence(e, sensitive=sensitive, max_str=500)
            for e in result.endpoints[:MAX_ENDPOINTS]
        )
        dom_summary = sanitize_session_evidence(
            result.dom_summary, sensitive=sensitive, max_items=self.max_items, max_str=MAX_STRUCT_STR
        )
        sink_findings = sanitize_session_evidence(
            result.sink_findings, sensitive=sensitive, max_items=self.max_items, max_str=MAX_STRUCT_STR
        )
        staged_draft = sanitize_session_evidence(
            result.staged_draft, sensitive=sensitive, max_items=self.max_items, max_str=MAX_STRUCT_STR
        )
        events = tuple(
            sanitize_session_evidence(
                dict(e), sensitive=sensitive, max_items=self.max_items, max_str=MAX_STRUCT_STR
            )
            for e in result.audit_events[:MAX_AUDIT_EVENTS]
        )
        error = redact_session_text(result.error, sensitive=sensitive)[:2000]
        return replace(
            result,
            url=_safe_url(result.url, sensitive=sensitive),
            final_url=_safe_url(result.final_url, sensitive=sensitive),
            raw_text=raw_text,
            title=title,
            html_excerpt=html_excerpt,
            endpoints=endpoints,
            dom_summary=dom_summary if isinstance(dom_summary, Mapping) else {},
            sink_findings=sink_findings if isinstance(sink_findings, Mapping) else {},
            staged_draft=staged_draft if isinstance(staged_draft, Mapping) else {},
            blocker=blocker,
            audit_events=events,
            screenshot_b64="",
            engine_used=redact_session_text(result.engine_used, sensitive=sensitive)[:200],
            error=error,
            identity=ctx.label,
        )

    # -- cross-identity comparison ---------------------------------------------

    def _semantic_summary(self, page: SessionPageResult) -> dict[str, Any]:
        sensitive = self._sensitive_snapshot()
        text = page.raw_text or ""
        tokens = set(re.findall(r"[A-Za-z0-9_]{2,}", text.lower()))
        normalized = " ".join(sorted(tokens)).encode("utf-8")
        dom_summary = page.dom_summary if isinstance(page.dom_summary, Mapping) else {}
        dom_digest = hashlib.sha256(
            json.dumps(dom_summary, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:16]
        heading_count = 0
        form_count = 0
        forms = dom_summary.get("forms")
        if isinstance(forms, (list, tuple)):
            form_count = len(forms)
        headings = dom_summary.get("headings")
        if isinstance(headings, (list, tuple)):
            heading_count = len(headings)
        summary = {
            "ok": page.ok,
            "status": page.status,
            "title": redact_session_text(page.title, sensitive=sensitive),
            "path": urlsplit(page.final_url or page.url).path or "/",
            "text_length": len(text),
            "text_digest": hashlib.sha256(normalized).hexdigest()[:16] if text else _EMPTY_HASH,
            "token_count": len(tokens),
            "html_length": len(page.html_excerpt or ""),
            "dom_keys": sorted(str(k) for k in dom_summary.keys())[:50],
            "dom_digest": dom_digest,
            "form_count": form_count,
            "heading_count": heading_count,
            "endpoint_count": len(page.endpoints),
            "set_cookie_names": list(page.set_cookie_names),
            "blocker_kind": page.blocker.kind if page.blocker else "",
        }
        return sanitize_session_evidence(summary, sensitive=sensitive, max_items=self.max_items)

    async def compare(
        self,
        identity_a: Any,
        identity_b: Any,
        url: Optional[str] = None,
        *,
        action: str = "inspect_dom",
        mode: Optional[str] = None,
        scope: Optional[Mapping[str, Any]] = None,
        timeout: Optional[float] = None,
        page_a: Optional[SessionPageResult] = None,
        page_b: Optional[SessionPageResult] = None,
    ) -> SessionComparison:
        label_a = (
            identity_a if isinstance(identity_a, str) else getattr(identity_a, "label", str(identity_a))
        )
        label_b = (
            identity_b if isinstance(identity_b, str) else getattr(identity_b, "label", str(identity_b))
        )
        ctx_a, err_a = self._resolve_identity(identity_a)
        ctx_b, err_b = self._resolve_identity(identity_b)
        if ctx_a is None or ctx_b is None:
            missing = err_a or err_b or "unknown identity"
            blocker = BrowserBlocker(kind="unknown_identity", reason=missing, url=url or "")
            return SessionComparison(
                identity_a=str(label_a),
                identity_b=str(label_b),
                url=_safe_url(url or ""),
                action=action,
                ok=False,
                different=False,
                blocker_a=blocker if ctx_a is None else None,
                blocker_b=blocker if ctx_b is None else None,
                error=missing,
            )
        if ctx_a.label == ctx_b.label:
            blocker = BrowserBlocker(
                kind="invalid_comparison",
                reason="compare requires two distinct identities",
                url=url or "",
            )
            return SessionComparison(
                identity_a=ctx_a.label,
                identity_b=ctx_b.label,
                url=_safe_url(url or ""),
                action=action,
                ok=False,
                blocker_a=blocker,
                error=blocker.reason,
            )
        if page_a is None or page_b is None:
            if not url:
                page_a = page_a or ctx_a.last_page
                page_b = page_b or ctx_b.last_page
                if page_a is None or page_b is None:
                    blocker = BrowserBlocker(
                        url="",
                        kind="invalid_comparison",
                        reason="compare requires a url or prior page results for both identities",
                    )
                    return SessionComparison(
                        identity_a=ctx_a.label,
                        identity_b=ctx_b.label,
                        url="",
                        action=action,
                        ok=False,
                        blocker_a=blocker,
                        error=blocker.reason,
                    )
            else:
                if page_a is None:
                    page_a = await self.visit(
                        ctx_a.label,
                        url,
                        action=action,
                        mode=mode,
                        scope=scope,
                        timeout=timeout,
                    )
                if page_b is None:
                    page_b = await self.visit(
                        ctx_b.label,
                        url,
                        action=action,
                        mode=mode,
                        scope=scope,
                        timeout=timeout,
                    )
        summary_a = self._semantic_summary(page_a)
        summary_b = self._semantic_summary(page_b)
        differences: list[str] = []
        for field_name in (
            "ok",
            "status",
            "title",
            "path",
            "text_digest",
            "dom_digest",
            "dom_keys",
            "form_count",
            "heading_count",
            "endpoint_count",
            "set_cookie_names",
            "blocker_kind",
        ):
            if summary_a.get(field_name) != summary_b.get(field_name):
                differences.append(field_name)
        tokens_a = set(re.findall(r"[A-Za-z0-9_]{2,}", (page_a.raw_text or "").lower()))
        tokens_b = set(re.findall(r"[A-Za-z0-9_]{2,}", (page_b.raw_text or "").lower()))
        union = tokens_a | tokens_b
        similarity = 1.0 if not union else round(len(tokens_a & tokens_b) / len(union), 4)
        combined_events = tuple(
            list(page_a.audit_events[: MAX_AUDIT_EVENTS // 2])
            + list(page_b.audit_events[: MAX_AUDIT_EVENTS // 2])
        )
        sensitive = self._sensitive_snapshot()
        comparison = SessionComparison(
            identity_a=ctx_a.label,
            identity_b=ctx_b.label,
            url=_safe_url(url or page_a.url or page_b.url, sensitive=sensitive),
            action=action,
            ok=bool(page_a.ok or page_b.ok),
            different=bool(differences),
            status_a=page_a.status,
            status_b=page_b.status,
            title_a=redact_session_text(page_a.title, sensitive=sensitive),
            title_b=redact_session_text(page_b.title, sensitive=sensitive),
            summary_a=summary_a,
            summary_b=summary_b,
            differences=tuple(differences),
            text_similarity=similarity,
            blocker_a=self._sanitize_blocker(page_a.blocker) if page_a.blocker else None,
            blocker_b=self._sanitize_blocker(page_b.blocker) if page_b.blocker else None,
            audit_events=tuple(
                sanitize_session_evidence(dict(e), sensitive=sensitive)
                for e in combined_events[:MAX_AUDIT_EVENTS]
            ),
        )
        self._record_trace(
            identity=ctx_a.label,
            action="compare",
            url=comparison.url,
            ok=comparison.ok,
            status=comparison.status_a,
            detail=f"vs {ctx_b.label}: {'different' if comparison.different else 'same'}",
        )
        return self._sanitize_comparison(comparison)

    compare_identities = compare

    def _sanitize_comparison(self, comparison: SessionComparison) -> SessionComparison:
        sensitive = self._sensitive_snapshot()
        return replace(
            comparison,
            url=_safe_url(comparison.url, sensitive=sensitive),
            title_a=redact_session_text(comparison.title_a, sensitive=sensitive)[:MAX_TITLE_CHARS],
            title_b=redact_session_text(comparison.title_b, sensitive=sensitive)[:MAX_TITLE_CHARS],
            summary_a=sanitize_session_evidence(
                dict(comparison.summary_a), sensitive=sensitive, max_items=self.max_items
            ),
            summary_b=sanitize_session_evidence(
                dict(comparison.summary_b), sensitive=sensitive, max_items=self.max_items
            ),
            error=redact_session_text(comparison.error, sensitive=sensitive)[:2000],
            audit_events=tuple(
                sanitize_session_evidence(dict(e), sensitive=sensitive)
                for e in comparison.audit_events[:MAX_AUDIT_EVENTS]
            ),
            blocker_a=self._sanitize_blocker(comparison.blocker_a) if comparison.blocker_a else None,
            blocker_b=self._sanitize_blocker(comparison.blocker_b) if comparison.blocker_b else None,
        )

    # -- cleanup ---------------------------------------------------------------

    async def cleanup(self) -> dict[str, Any]:
        """Clear every identity context and record a redacted cleanup result."""
        if self._closed and self.cleanup_result:
            return dict(self.cleanup_result)
        errors: list[str] = []
        cleared: list[str] = []
        adapter = self.adapter
        sensitive = self._sensitive_snapshot()
        was_owned = self._owned_engine
        for label, ctx in list(self.contexts.items()):
            try:
                if adapter is not None:
                    hook = getattr(adapter, "cleanup_context", None)
                    if callable(hook):
                        res = hook(ctx)
                        if hasattr(res, "__await__"):
                            await res
            except Exception as exc:  # noqa: BLE001
                errors.append(
                    redact_session_text(
                        f"{label}: {type(exc).__name__}: {exc}", sensitive=sensitive
                    )[:300]
                )
            ctx.clear_state()
            # Drop original raw identity material from the closed context too.
            try:
                ctx.identity = BrowserIdentity(
                    label=ctx.identity.label,
                    role=ctx.identity.role,
                    description=ctx.identity.description,
                )
            except Exception:
                pass
            ctx.cleanup = {"cleared": True, "ok": True}
            cleared.append(label)
        if adapter is not None:
            close = getattr(adapter, "close", None)
            if callable(close):
                try:
                    try:
                        res = close(stop_engine=was_owned)
                    except TypeError:
                        res = close()
                    if hasattr(res, "__await__"):
                        await res
                except Exception as exc:  # noqa: BLE001
                    errors.append(
                        redact_session_text(
                            f"engine close: {type(exc).__name__}: {exc}", sensitive=sensitive
                        )[:300]
                    )
        self._owned_engine = False
        self._closed = True
        self._secrets.clear()
        self.cleanup_result = sanitize_session_evidence(
            {
                "ok": not errors,
                "closed": True,
                "contexts_cleared": len(cleared),
                "identities_cleared": cleared,
                "raw_state_cleared": all(
                    not ctx._raw_cookies
                    and not ctx._raw_headers
                    and not ctx._raw_local_storage
                    and not ctx._raw_session_storage
                    for ctx in self.contexts.values()
                ),
                "engine_stopped": bool(was_owned),
                "errors": errors,
            }
        )
        return dict(self.cleanup_result)

    async def close(self) -> dict[str, Any]:
        if self._closed and self.cleanup_result:
            return dict(self.cleanup_result)
        return await self.cleanup()

    aclose = close

    # -- redacted manager evidence ---------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        sensitive = self._sensitive_snapshot()
        return sanitize_session_evidence(
            {
                "mode": self.mode,
                "submit_mode": self.mode in SESSION_BLOCKED_MODES,
                "session_manager": "stateful_multi_identity",
                "read_only": True,
                "closed": self._closed,
                "scope_bound": self.scope is not None,
                "proxy_configured": self.proxy_url is not None or self.proxy_socket is not None,
                "identities": {
                    label: ctx.to_dict(sensitive=sensitive)
                    for label, ctx in self.contexts.items()
                },
                "trace": list(self._trace),
                "cleanup_result": dict(self.cleanup_result),
                "limits": {
                    "max_identities": self.max_identities,
                    "max_steps": self.max_steps,
                    "max_pages_per_identity": self.max_pages_per_identity,
                    "max_timeout_seconds": self.max_timeout_seconds,
                    "max_text_chars": self.max_text_chars,
                    "max_html_chars": self.max_html_chars,
                    "max_eval_chars": self.max_eval_chars,
                },
            },
            sensitive=sensitive,
            max_items=max(self.max_items, MAX_TRACE_EVENTS),
            max_str=MAX_STRUCT_STR,
        )

    def __repr__(self) -> str:
        return (
            f"BrowserSessionManager(mode={self.mode!r}, identities={list(self.contexts)!r}, "
            f"closed={self._closed})"
        )


__all__ = [
    "BrowserIdentity",
    "BrowserSessionError",
    "BrowserSessionManager",
    "CDPSessionAdapter",
    "EngineSessionAdapter",
    "IdentityContext",
    "MAX_IDENTITIES",
    "MAX_PAGES_PER_IDENTITY",
    "MAX_STEPS",
    "MAX_TIMEOUT_SECONDS",
    "SESSION_ACTIONS",
    "SESSION_BLOCKED_ACTIONS",
    "SESSION_BLOCKED_MODES",
    "SESSION_MODES",
    "SessionComparison",
    "SessionEvidenceError",
    "SessionFlowResult",
    "SessionPageResult",
    "SessionStep",
    "SessionValidationError",
    "assert_no_raw_cookie_evidence",
    "contains_raw_cookie_evidence",
    "redact_cookie_evidence",
    "redact_session_text",
    "reject_raw_cookie_evidence",
    "sanitize_session_evidence",
]
