"""Safe, deterministic differential-authorization test harness.

Turns IDOR/BOLA, empty-account, analytics, cart, order and list-endpoint tips
into one bounded, read-only-by-default engine:

* fail-closed program/grant/scope validation before any request;
* owner, non-owner, anonymous and empty-account baselines using injected
  headers/cookies (only labels and redacted session references are reported);
* mechanically generated, bounded variants from the endpoint template/schema;
* semantic comparison (never status-code alone) with explicit public/shared/
  guest/capability-link/sample-record explanation checks;
* stop at the first proof of third-party data; no raw bodies, cookies, tokens
  or authorization headers are ever stored in the report.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Optional, Sequence

from bounty_hunter.core.models import ProgramDetail
from bounty_hunter.discovery.exposure_scanner import (
    _MandatoryProxyHandler,
    _NoRedirectHandler,
    _url_in_program_scope,
)
from bounty_hunter.discovery.protocol_scanner import _header_map, _merge_safe_headers
from bounty_hunter.discovery.response_semantics import (
    MAX_FIELDS,
    classify_response,
    size_bucket,
)
from bounty_hunter.discovery.stateful_scenarios import (
    MAX_SCOPE_AGE,
    StatefulScenarioEngine,
)
from bounty_hunter.intel._http import Fetcher
from bounty_hunter.security.scope_guard import (
    MAX_QUERY_LEN,
    MIN_INTERVAL,
    RateLimiter,
    safe_path,
)
from bounty_hunter.tools.sdk.base import ActiveGrantConfig, ToolSafetyError, redact_secrets

MAX_VARIANTS = 12
MAX_REQUESTS = 96
MAX_TIMEOUT = 30.0
MAX_BODY_BYTES = 65536
MAX_RESPONSE_BYTES = 131072
MAX_EXACT_BODY_BYTES = 65536
MAX_IDENTITY_HEADERS = 40
MAX_COOKIES_PER_ROLE = 50
MAX_VAR_VALUE_BYTES = 4096
MAX_EVIDENCE_SNIPPET = 160
MAX_ID_LEN = 128
MAX_CONSECUTIVE_PRESSURE = 3
MAX_THROTTLE = 5.0

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
ROLE_NAMES = ("owner", "non_owner", "empty_account", "anonymous")

_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_FIELD_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.-]{0,31})\}")
_COLON_ROOT_RE = re.compile(r"(?<=/):([A-Za-z_][A-Za-z0-9_.-]{0,31})(?=/|$)")
_URL_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_!#$%&'*+.^`|~-]{1,64}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_STATIC_NUMERIC_SEGMENT_RE = re.compile(r"^(?:\d{2,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{20,})$")
_CAPABILITY_QUERY_NAMES = frozenset(
    {"token", "sig", "signature", "share", "capability", "link_token", "share_token", "invite", "invite_token"}
)
_FORBIDDEN_HEADERS = frozenset(
    {
        "host",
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
_URL_SECRET_RE = re.compile(
    r"(?i)([?&;](?:code|authorization_code|token|access_token|refresh_token|id_token|state|"
    r"session|sid|key|secret|password|auth)=)([^&\"'\s<>]+)"
)
_KV_SECRET_RE = re.compile(
    r"(?i)((?<![A-Za-z0-9_])[\"']?(?:code|authorization_code|token|access_token|refresh_token|"
    r"id_token|state|session|sid|secret|password|api[_-]?key|authorization|auth)[\"']?\s*[:=]\s*[\"']?)"
    r"([^\"'\s,&;<>]{2,})"
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization|cookie|set-cookie|proxy-authorization|x-api-key)(\s*:\s*)([^\r\n]+)"
)


class DifferentialAuthError(ToolSafetyError):
    """Differential tip/options are malformed or exceed safety bounds."""


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise DifferentialAuthError(f"{label} must be an object")
    return {str(k): v for k, v in value.items()}


def _check_keys(obj: Mapping[str, Any], allowed: set[str], label: str) -> None:
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise DifferentialAuthError(f"{label} has unknown keys: {', '.join(unknown)}")


def _text(value: Any, label: str, *, max_len: int = 512, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise DifferentialAuthError(f"{label} must be a string")
    if not allow_empty and not value.strip():
        raise DifferentialAuthError(f"{label} must be nonempty")
    if len(value) > max_len:
        raise DifferentialAuthError(f"{label} exceeds {max_len} characters")
    if any(ch in value for ch in "\r\n\x00"):
        raise DifferentialAuthError(f"{label} contains control characters")
    return value


class _Scrubber:
    """Bounded secret scrubber (never returns raw cookies/tokens/headers)."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        items: list[str] = []
        for value in secrets:
            if not isinstance(value, str) or len(value) < 3 or len(value) > MAX_VAR_VALUE_BYTES:
                continue
            if value not in items:
                items.append(value)
            if len(items) >= 200:
                break
        self._secrets = sorted(items, key=len, reverse=True)

    def add(self, value: str) -> None:
        if not isinstance(value, str) or len(value) < 3 or len(value) > MAX_VAR_VALUE_BYTES:
            return
        if value not in self._secrets and len(self._secrets) < 200:
            self._secrets.append(value)
            self._secrets.sort(key=len, reverse=True)

    def scrub(self, value: Any, limit: int = MAX_EVIDENCE_SNIPPET) -> str:
        text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
        text = redact_secrets(text)
        text = _AUTH_HEADER_RE.sub(r"\1\2[REDACTED]", text)
        text = _URL_SECRET_RE.sub(r"\1[REDACTED]", text)
        text = _KV_SECRET_RE.sub(r"\1[REDACTED]", text)
        for secret in list(self._secrets):
            if secret and secret in text:
                text = text.replace(secret, "[REDACTED:SECRET]")
        return text[:limit]


def _parse_stamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise DifferentialAuthError(f"{label} must be an ISO-8601 timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError as exc:
        raise DifferentialAuthError(f"{label} is not ISO-8601: {value!r}") from exc
    if stamp.tzinfo is None:
        raise DifferentialAuthError(f"{label} must carry a timezone")
    return stamp


# ---------------------------------------------------------------------------
# Public data structures
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class DifferentialAuthOptions:
    """Bounded runtime options for the differential harness."""

    timeout: float = 10.0
    max_variants: int = 8
    max_requests: int = 48
    throttle: float = 0.0
    max_body_bytes: int = MAX_BODY_BYTES
    max_response_bytes: int = MAX_RESPONSE_BYTES
    max_fields: int = MAX_FIELDS


@dataclass(frozen=True)
class DifferentialIdentity:
    """Test identity session. Values are injected session secrets, never reported."""

    label: str
    headers: Mapping[str, str] = field(default_factory=dict)
    cookies: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class DifferentialAuthTip:
    """Endpoint tip for differential authorization testing."""

    endpoint: str
    method: str = "GET"
    program_key: str = ""
    scope_hash: str = ""
    owner_label: str = "owner"
    non_owner_label: str = "non_owner"
    empty_label: str = "empty_account"
    object_id: str = ""
    alternate_id: str = "bh-synthetic-alternate-id"
    id_fields: tuple[str, ...] = ("id",)
    schema_hints: Mapping[str, Any] = field(default_factory=dict)
    query_params: Mapping[str, str] = field(default_factory=dict)
    body_template: Optional[Mapping[str, Any]] = None
    headers: Mapping[str, str] = field(default_factory=dict)
    anonymous_allowed: bool = False
    read_only: bool = True
    expected_public: bool = False
    cleanup_action: str = "none"
    owner_markers: tuple[str, ...] = ()
    other_owner_markers: tuple[str, ...] = ()
    public_markers: tuple[str, ...] = ()
    sample_markers: tuple[str, ...] = ()
    shared_markers: tuple[str, ...] = ()
    guest_markers: tuple[str, ...] = ()
    expected_owner_label: Optional[str] = None
    expected_total: Optional[int] = None
    capability_link: bool = False
    duplicate_search: Any = None
    scope_asset: str = ""
    grant_reference: str = ""
    options: DifferentialAuthOptions = field(default_factory=DifferentialAuthOptions)


def _validate_options(raw: Any) -> dict[str, Any]:
    if isinstance(raw, DifferentialAuthOptions):
        mapping = {
            "timeout": raw.timeout,
            "max_variants": raw.max_variants,
            "max_requests": raw.max_requests,
            "throttle": raw.throttle,
            "max_body_bytes": raw.max_body_bytes,
            "max_response_bytes": raw.max_response_bytes,
            "max_fields": raw.max_fields,
        }
    elif raw is None:
        mapping = {}
    elif isinstance(raw, Mapping):
        mapping = dict(raw)
        allowed = {
            "timeout",
            "timeout_seconds",
            "max_variants",
            "max_requests",
            "throttle",
            "throttle_seconds",
            "max_body_bytes",
            "max_response_bytes",
            "max_fields",
        }
        _check_keys(mapping, allowed, "options")
        if "timeout_seconds" in mapping and "timeout" not in mapping:
            mapping["timeout"] = mapping.pop("timeout_seconds")
        if "throttle_seconds" in mapping and "throttle" not in mapping:
            mapping["throttle"] = mapping.pop("throttle_seconds")
    else:
        raise DifferentialAuthError("options must be an object or DifferentialAuthOptions")

    defaults = DifferentialAuthOptions()
    timeout = mapping.get("timeout", defaults.timeout)
    if not _is_number(timeout) or not (0.1 <= float(timeout) <= MAX_TIMEOUT):
        raise DifferentialAuthError(f"options.timeout must be in 0.1..{MAX_TIMEOUT}")
    max_variants = mapping.get("max_variants", defaults.max_variants)
    if not _is_int(max_variants) or not (1 <= max_variants <= MAX_VARIANTS):
        raise DifferentialAuthError(f"options.max_variants must be in 1..{MAX_VARIANTS}")
    max_requests = mapping.get("max_requests", defaults.max_requests)
    if not _is_int(max_requests) or not (1 <= max_requests <= MAX_REQUESTS):
        raise DifferentialAuthError(f"options.max_requests must be in 1..{MAX_REQUESTS}")
    throttle = mapping.get("throttle", defaults.throttle)
    if not _is_number(throttle) or not (0.0 <= float(throttle) <= MAX_THROTTLE):
        raise DifferentialAuthError(f"options.throttle must be in 0..{MAX_THROTTLE}")
    max_body = mapping.get("max_body_bytes", defaults.max_body_bytes)
    if not _is_int(max_body) or not (256 <= max_body <= MAX_BODY_BYTES):
        raise DifferentialAuthError(f"options.max_body_bytes must be in 256..{MAX_BODY_BYTES}")
    max_response = mapping.get("max_response_bytes", defaults.max_response_bytes)
    if not _is_int(max_response) or not (256 <= max_response <= MAX_RESPONSE_BYTES):
        raise DifferentialAuthError(
            f"options.max_response_bytes must be in 256..{MAX_RESPONSE_BYTES}"
        )
    max_fields = mapping.get("max_fields", defaults.max_fields)
    if not _is_int(max_fields) or not (1 <= max_fields <= MAX_FIELDS):
        raise DifferentialAuthError(f"options.max_fields must be in 1..{MAX_FIELDS}")
    return {
        "timeout": float(timeout),
        "max_variants": int(max_variants),
        "max_requests": int(max_requests),
        "throttle": float(throttle),
        "max_body_bytes": int(max_body),
        "max_response_bytes": int(max_response),
        "max_fields": int(max_fields),
    }


def _validate_headers(raw: Any, label: str, *, limit: int = MAX_IDENTITY_HEADERS) -> dict[str, str]:
    if raw is None:
        return {}
    mapping = _require_mapping(raw, label)
    if len(mapping) > limit:
        raise DifferentialAuthError(f"{label} exceeds {limit} headers")
    out: dict[str, str] = {}
    for name, value in mapping.items():
        if not isinstance(name, str) or not _HEADER_NAME_RE.fullmatch(name):
            raise DifferentialAuthError(f"{label} has invalid header name: {name!r}")
        if name.lower() in _FORBIDDEN_HEADERS:
            raise DifferentialAuthError(f"{label} header {name!r} is not permitted")
        if not isinstance(value, str):
            raise DifferentialAuthError(f"{label}.{name} must be a string")
        if len(value.encode("utf-8")) > MAX_VAR_VALUE_BYTES:
            raise DifferentialAuthError(f"{label}.{name} is too large")
        if any(ch in value for ch in "\r\n\x00"):
            raise DifferentialAuthError(f"{label}.{name} contains control characters")
        out[name] = value
    return out


def _validate_cookies(raw: Any, label: str) -> dict[str, str]:
    if raw is None:
        return {}
    mapping = _require_mapping(raw, label)
    if len(mapping) > MAX_COOKIES_PER_ROLE:
        raise DifferentialAuthError(f"{label} exceeds {MAX_COOKIES_PER_ROLE} entries")
    out: dict[str, str] = {}
    for name, value in mapping.items():
        if not isinstance(name, str) or not _COOKIE_NAME_RE.fullmatch(name):
            raise DifferentialAuthError(f"{label} has invalid cookie name: {name!r}")
        if not isinstance(value, str) or len(value.encode("utf-8")) > MAX_VAR_VALUE_BYTES:
            raise DifferentialAuthError(f"{label}.{name} is invalid or too large")
        if any(ch in value for ch in "\r\n;\x00"):
            raise DifferentialAuthError(f"{label}.{name} has forbidden characters")
        out[name] = value
    return out


def _markers(raw: Any, label: str, limit: int = 20) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)) or len(raw) > limit:
        raise DifferentialAuthError(f"{label} must be a list of at most {limit} strings")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip() or len(item) > 256:
            raise DifferentialAuthError(f"{label} entries must be nonempty strings")
        if item not in out:
            out.append(item)
    return tuple(out)


def _validate_id_fields(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)) or not raw or len(raw) > 8:
        raise DifferentialAuthError("id_fields must contain 1..8 field names")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not _FIELD_NAME_RE.fullmatch(item):
            raise DifferentialAuthError(f"invalid id field name: {item!r}")
        if item not in out:
            out.append(item)
    return tuple(out)


def _validate_body_template(raw: Any, label: str, depth: int = 0) -> Optional[dict[str, Any]]:
    if raw is None:
        return None
    if depth > 8:
        raise DifferentialAuthError(f"{label} exceeds JSON depth bound")
    if isinstance(raw, Mapping):
        if len(raw) > 50:
            raise DifferentialAuthError(f"{label} has too many keys")
        out: dict[str, Any] = {}
        for key, value in raw.items():
            if not isinstance(key, str) or len(key) > 64:
                raise DifferentialAuthError(f"{label} has invalid key")
            out[key] = _validate_body_template_value(value, f"{label}.{key}", depth + 1)
        return out
    raise DifferentialAuthError(f"{label} must be an object")


def _validate_body_template_value(value: Any, label: str, depth: int) -> Any:
    if depth > 8:
        raise DifferentialAuthError(f"{label} exceeds JSON depth bound")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            raise DifferentialAuthError(f"{label} must be finite")
        return value
    if isinstance(value, str):
        if len(value) > 512:
            raise DifferentialAuthError(f"{label} exceeds 512 characters")
        return value
    if isinstance(value, list):
        if len(value) > 20:
            raise DifferentialAuthError(f"{label} has too many items")
        return [_validate_body_template_value(item, f"{label}[]", depth + 1) for item in value]
    if isinstance(value, Mapping):
        if len(value) > 50:
            raise DifferentialAuthError(f"{label} has too many keys")
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or len(key) > 64:
                raise DifferentialAuthError(f"{label} has invalid key")
            out[key] = _validate_body_template_value(item, f"{label}.{key}", depth + 1)
        return out
    raise DifferentialAuthError(f"{label} contains unsupported value")


def parse_tip(raw: Any) -> dict[str, Any]:
    """Validate a tip mapping/dataclass and return a normalized plan."""
    if isinstance(raw, DifferentialAuthTip):
        raw = {
            "endpoint": raw.endpoint,
            "method": raw.method,
            "program_key": raw.program_key,
            "scope_hash": raw.scope_hash,
            "owner_label": raw.owner_label,
            "non_owner_label": raw.non_owner_label,
            "empty_label": raw.empty_label,
            "object_id": raw.object_id,
            "alternate_id": raw.alternate_id,
            "id_fields": list(raw.id_fields),
            "schema_hints": dict(raw.schema_hints),
            "query_params": dict(raw.query_params),
            "body_template": dict(raw.body_template) if raw.body_template is not None else None,
            "headers": dict(raw.headers),
            "anonymous_allowed": raw.anonymous_allowed,
            "read_only": raw.read_only,
            "expected_public": raw.expected_public,
            "cleanup_action": raw.cleanup_action,
            "owner_markers": list(raw.owner_markers),
            "other_owner_markers": list(raw.other_owner_markers),
            "public_markers": list(raw.public_markers),
            "sample_markers": list(raw.sample_markers),
            "shared_markers": list(raw.shared_markers),
            "guest_markers": list(raw.guest_markers),
            "expected_owner_label": raw.expected_owner_label,
            "expected_total": raw.expected_total,
            "capability_link": raw.capability_link,
            "duplicate_search": raw.duplicate_search,
            "scope_asset": raw.scope_asset,
            "grant_reference": raw.grant_reference,
            "options": raw.options,
        }
    spec = _require_mapping(raw, "tip")
    # Accept concise aliases used by evidence-packet tips.
    if "owner_account" in spec and "owner_label" not in spec:
        spec["owner_label"] = spec.pop("owner_account")
    if "non_owner_account" in spec and "non_owner_label" not in spec:
        spec["non_owner_label"] = spec.pop("non_owner_account")
    if "empty_account_label" in spec and "empty_label" not in spec:
        spec["empty_label"] = spec.pop("empty_account_label")
    if "id_field" in spec and "id_fields" not in spec:
        spec["id_fields"] = [spec.pop("id_field")]
    if "timeout_seconds" in spec and "options" not in spec:
        spec["options"] = {"timeout_seconds": spec.pop("timeout_seconds")}
    allowed = {
        "endpoint",
        "method",
        "program_key",
        "scope_hash",
        "owner_label",
        "non_owner_label",
        "empty_label",
        "object_id",
        "alternate_id",
        "id_fields",
        "schema_hints",
        "query_params",
        "body_template",
        "headers",
        "anonymous_allowed",
        "read_only",
        "expected_public",
        "cleanup_action",
        "owner_markers",
        "other_owner_markers",
        "public_markers",
        "sample_markers",
        "shared_markers",
        "guest_markers",
        "expected_owner_label",
        "expected_total",
        "capability_link",
        "duplicate_search",
        "scope_asset",
        "grant_reference",
        "options",
    }
    _check_keys(spec, allowed, "tip")
    endpoint = _text(spec.get("endpoint"), "tip.endpoint", max_len=2048)
    if not endpoint.startswith("https://"):
        raise DifferentialAuthError("tip.endpoint must be an absolute https URL template")
    _parse_endpoint_template(endpoint)
    method_raw = spec.get("method", "GET")
    if not isinstance(method_raw, str) or method_raw.strip().upper() not in SAFE_METHODS:
        raise DifferentialAuthError(f"tip.method is not permitted: {method_raw!r}")
    method = method_raw.strip().upper()
    owner_label = _text(spec.get("owner_label", "owner"), "tip.owner_label", max_len=64)
    non_owner_label = _text(
        spec.get("non_owner_label", "non_owner"), "tip.non_owner_label", max_len=64
    )
    empty_label = _text(spec.get("empty_label", "empty_account"), "tip.empty_label", max_len=64)
    for label, name in (
        (owner_label, "owner_label"),
        (non_owner_label, "non_owner_label"),
        (empty_label, "empty_label"),
    ):
        if not _NAME_RE.fullmatch(label):
            raise DifferentialAuthError(f"tip.{name} is not a valid identifier: {label!r}")
    if len({owner_label, non_owner_label, empty_label}) != 3:
        raise DifferentialAuthError("owner/non-owner/empty account labels must be distinct")

    object_id = _text(spec.get("object_id", "bh-synthetic-owner-id"), "tip.object_id", max_len=MAX_ID_LEN, allow_empty=True)
    if not object_id:
        object_id = "bh-synthetic-owner-id"
    if not _URL_SAFE_VALUE_RE.fullmatch(object_id):
        raise DifferentialAuthError("tip.object_id must be URL-safe synthetic identifier")
    alternate_id = _text(
        spec.get("alternate_id", "bh-synthetic-alternate-id"),
        "tip.alternate_id",
        max_len=MAX_ID_LEN,
    )
    if not _URL_SAFE_VALUE_RE.fullmatch(alternate_id):
        raise DifferentialAuthError("tip.alternate_id must be URL-safe synthetic identifier")
    if alternate_id == object_id:
        raise DifferentialAuthError("tip.alternate_id must differ from tip.object_id")

    for flag_name in ("anonymous_allowed", "read_only", "expected_public", "capability_link"):
        if flag_name in spec and not isinstance(spec[flag_name], bool):
            raise DifferentialAuthError(f"tip.{flag_name} must be a boolean")

    cleanup_action = _text(
        spec.get("cleanup_action", "none"), "tip.cleanup_action", max_len=120
    )
    headers = _validate_headers(spec.get("headers"), "tip.headers")
    query_raw = spec.get("query_params") or {}
    query_params = _require_mapping(query_raw, "tip.query_params")
    if len(query_params) > 30:
        raise DifferentialAuthError("tip.query_params has too many entries")
    query_clean: dict[str, str] = {}
    for key, value in query_params.items():
        if not isinstance(key, str) or not _FIELD_NAME_RE.fullmatch(key):
            raise DifferentialAuthError("tip.query_params has invalid key")
        if isinstance(value, bool) or not isinstance(value, (str, int, float)):
            raise DifferentialAuthError(f"tip.query_params.{key} must be scalar")
        query_clean[key] = str(value)
    schema_raw = spec.get("schema_hints") or {}
    schema_hints = _require_mapping(schema_raw, "tip.schema_hints")
    if len(schema_hints) > 30:
        raise DifferentialAuthError("tip.schema_hints has too many entries")
    # Bound and validate known schema hint fields.
    hints: dict[str, Any] = {}
    for key in ("filters", "filter_fields"):
        if key in schema_hints:
            hints["filters"] = list(_markers(schema_hints[key], f"tip.schema_hints.{key}"))
    for key in ("query_fields", "body_fields", "query_id_fields"):
        if key in schema_hints:
            hints[key] = list(_markers(schema_hints[key], f"tip.schema_hints.{key}"))
    if "default_filter" in schema_hints:
        val = schema_hints["default_filter"]
        if not isinstance(val, (str, int, float)) or isinstance(val, bool):
            raise DifferentialAuthError("tip.schema_hints.default_filter must be scalar")
        hints["default_filter"] = str(val)[:128]
    if "nested_id_path" in schema_hints:
        path = schema_hints["nested_id_path"]
        if isinstance(path, str):
            path = [path]
        if not isinstance(path, (list, tuple)) or not path or len(path) > 4:
            raise DifferentialAuthError("tip.schema_hints.nested_id_path is invalid")
        clean_path: list[str] = []
        for part in path:
            if not isinstance(part, str) or not _FIELD_NAME_RE.fullmatch(part):
                raise DifferentialAuthError("tip.schema_hints.nested_id_path has invalid segment")
            clean_path.append(part)
        hints["nested_id_path"] = clean_path
    for key in ("allow_get_body", "capability_link"):
        if key in schema_hints:
            if not isinstance(schema_hints[key], bool):
                raise DifferentialAuthError(f"tip.schema_hints.{key} must be boolean")
            hints[key] = schema_hints[key]
    if "placeholders" in schema_hints:
        raw_ph = schema_hints["placeholders"]
        if not isinstance(raw_ph, Mapping) or len(raw_ph) > 20:
            raise DifferentialAuthError("tip.schema_hints.placeholders must be a short object")
        ph: dict[str, str] = {}
        for key, value in raw_ph.items():
            if not isinstance(key, str) or not _PLACEHOLDER_RE.fullmatch("{" + key + "}"):
                raise DifferentialAuthError("tip.schema_hints.placeholders has invalid key")
            if isinstance(value, bool) or not isinstance(value, (str, int, float)):
                raise DifferentialAuthError("tip.schema_hints.placeholders values must be scalar")
            ph[key] = str(value)[:128]
        hints["placeholders"] = ph

    expected_total = spec.get("expected_total")
    if expected_total is not None and (not _is_int(expected_total) or expected_total < 0):
        raise DifferentialAuthError("tip.expected_total must be a non-negative integer")
    expected_owner_label = spec.get("expected_owner_label")
    if expected_owner_label is not None:
        expected_owner_label = _text(
            expected_owner_label, "tip.expected_owner_label", max_len=128
        )

    program_key = _text(spec.get("program_key", ""), "tip.program_key", max_len=128, allow_empty=True)
    scope_hash = _text(spec.get("scope_hash", ""), "tip.scope_hash", max_len=128, allow_empty=True)
    scope_asset = _text(spec.get("scope_asset", ""), "tip.scope_asset", max_len=256, allow_empty=True)
    grant_reference = _text(spec.get("grant_reference", ""), "tip.grant_reference", max_len=128, allow_empty=True)

    return {
        "endpoint": endpoint,
        "method": method,
        "program_key": program_key,
        "scope_hash": scope_hash,
        "owner_label": owner_label,
        "non_owner_label": non_owner_label,
        "empty_label": empty_label,
        "object_id": object_id,
        "alternate_id": alternate_id,
        "id_fields": _validate_id_fields(spec.get("id_fields", ["id"])),
        "schema_hints": hints,
        "query_params": query_clean,
        "body_template": _validate_body_template(spec.get("body_template"), "tip.body_template"),
        "headers": headers,
        "anonymous_allowed": bool(spec.get("anonymous_allowed", False)),
        "read_only": bool(spec.get("read_only", True)),
        "expected_public": bool(spec.get("expected_public", False)),
        "cleanup_action": cleanup_action,
        "owner_markers": _markers(spec.get("owner_markers"), "tip.owner_markers"),
        "other_owner_markers": _markers(
            spec.get("other_owner_markers"), "tip.other_owner_markers"
        ),
        "public_markers": _markers(spec.get("public_markers"), "tip.public_markers"),
        "sample_markers": _markers(spec.get("sample_markers"), "tip.sample_markers"),
        "shared_markers": _markers(spec.get("shared_markers"), "tip.shared_markers"),
        "guest_markers": _markers(spec.get("guest_markers"), "tip.guest_markers"),
        "expected_owner_label": expected_owner_label,
        "expected_total": expected_total,
        "capability_link": bool(spec.get("capability_link", False)),
        "duplicate_search": spec.get("duplicate_search"),
        "scope_asset": scope_asset,
        "grant_reference": grant_reference,
        "options": _validate_options(spec.get("options")),
    }


# ---------------------------------------------------------------------------
# Identities
# ---------------------------------------------------------------------------
def _normalize_identities(raw: Any, tip: Mapping[str, Any]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    mapping = _require_mapping(raw, "identities")
    allowed = set(ROLE_NAMES) | {
        tip["owner_label"],
        tip["non_owner_label"],
        tip["empty_label"],
    }
    _check_keys(mapping, allowed, "identities")
    secret_values: list[str] = []
    out: dict[str, dict[str, Any]] = {}
    label_for_role = {
        "owner": tip["owner_label"],
        "non_owner": tip["non_owner_label"],
        "empty_account": tip["empty_label"],
    }
    for role in ("owner", "non_owner", "empty_account"):
        entry_raw: Any = None
        if role in mapping:
            entry_raw = mapping[role]
        elif label_for_role[role] in mapping:
            entry_raw = mapping[label_for_role[role]]
        elif role == "empty_account":
            entry_raw = {}
        else:
            raise DifferentialAuthError(f"identities must provide a {role} session")
        if isinstance(entry_raw, DifferentialIdentity):
            label = entry_raw.label
            headers_raw: Any = dict(entry_raw.headers)
            cookies_raw: Any = dict(entry_raw.cookies)
        elif entry_raw is None:
            label = label_for_role[role]
            headers_raw = {}
            cookies_raw = {}
        else:
            entry = _require_mapping(entry_raw, f"identities.{role}")
            _check_keys(entry, {"label", "headers", "cookies"}, f"identities.{role}")
            label = entry.get("label", label_for_role[role])
            headers_raw = entry.get("headers")
            cookies_raw = entry.get("cookies")
        if not isinstance(label, str) or not _NAME_RE.fullmatch(label):
            raise DifferentialAuthError(f"identities.{role}.label is invalid: {label!r}")
        headers = _validate_headers(headers_raw, f"identities.{role}.headers")
        cookies = _validate_cookies(cookies_raw, f"identities.{role}.cookies")
        secret_values.extend(headers.values())
        secret_values.extend(cookies.values())
        session_material = json.dumps(
            {"headers": headers, "cookies": cookies},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        session_ref = "sha256:" + hashlib.sha256(session_material).hexdigest()[:12]
        out[role] = {
            "role": role,
            "label": label,
            "headers": headers,
            "cookies": cookies,
            "session_ref": session_ref,
            "headers_injected": sorted(headers),
            "cookies_injected": sorted(cookies),
            "has_credentials": bool(headers or cookies),
        }
    labels = [out[role]["label"] for role in ("owner", "non_owner", "empty_account")]
    if len(set(labels)) != 3:
        raise DifferentialAuthError("owner/non-owner/empty account labels must be distinct")
    if "anonymous" in mapping:
        anon = mapping["anonymous"]
        if isinstance(anon, DifferentialIdentity):
            anon_headers = _validate_headers(dict(anon.headers), "identities.anonymous.headers")
            anon_cookies = _validate_cookies(dict(anon.cookies), "identities.anonymous.cookies")
        elif anon is None:
            anon_headers, anon_cookies = {}, {}
        else:
            anon_map = _require_mapping(anon, "identities.anonymous")
            _check_keys(anon_map, {"label", "headers", "cookies"}, "identities.anonymous")
            anon_headers = _validate_headers(
                anon_map.get("headers"), "identities.anonymous.headers"
            )
            anon_cookies = _validate_cookies(
                anon_map.get("cookies"), "identities.anonymous.cookies"
            )
        if anon_headers or anon_cookies:
            raise DifferentialAuthError("anonymous identity must not carry credentials")
    out["anonymous"] = {
        "role": "anonymous",
        "label": "anonymous",
        "headers": {},
        "cookies": {},
        "session_ref": "anonymous",
        "headers_injected": [],
        "cookies_injected": [],
        "has_credentials": False,
    }
    return out, secret_values


# ---------------------------------------------------------------------------
# Endpoint templates and request generation
# ---------------------------------------------------------------------------
@dataclass
class _EndpointTemplate:
    origin: str
    host: str
    path_template: str
    query_template: list[tuple[str, str]]


def _parse_endpoint_template(endpoint: str) -> _EndpointTemplate:
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise DifferentialAuthError("endpoint template must be a nonempty string")
    raw = endpoint.strip()
    if len(raw) > 2048:
        raise DifferentialAuthError("endpoint template exceeds 2048 characters")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw):
        raise DifferentialAuthError("endpoint template contains whitespace, control or non-ASCII")
    try:
        parsed = urllib.parse.urlsplit(raw)
        port = parsed.port
    except ValueError as exc:
        raise DifferentialAuthError(f"endpoint template is malformed: {raw!r}") from exc
    if parsed.scheme.lower() != "https":
        raise DifferentialAuthError("endpoint template must use https")
    if not parsed.hostname:
        raise DifferentialAuthError("endpoint template must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise DifferentialAuthError("endpoint template credentials are not permitted")
    if port is not None:
        raise DifferentialAuthError("endpoint template must not specify a port")
    if parsed.fragment:
        raise DifferentialAuthError("endpoint template must not carry a fragment")
    if not parsed.path or not parsed.path.startswith("/"):
        raise DifferentialAuthError("endpoint template path must be absolute")
    if len(parsed.query) > MAX_QUERY_LEN:
        raise DifferentialAuthError(f"endpoint template query exceeds {MAX_QUERY_LEN} characters")
    if any(ch in parsed.path for ch in "\\;%") or "//" in parsed.path:
        raise DifferentialAuthError("endpoint template path contains forbidden characters")
    if any(seg in (".", "..") for seg in parsed.path.split("/")):
        raise DifferentialAuthError("endpoint template path contains dot segments")
    for segment in parsed.path.split("/"):
        if segment and _STATIC_NUMERIC_SEGMENT_RE.fullmatch(segment):
            raise DifferentialAuthError(
                "endpoint template must use a placeholder instead of a static numeric/UUID id"
            )
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    if len(pairs) > 30:
        raise DifferentialAuthError("endpoint template has too many query parameters")
    origin = f"https://{parsed.netloc.lower()}"
    host = parsed.hostname.lower()
    return _EndpointTemplate(
        origin=origin,
        host=host,
        path_template=parsed.path,
        query_template=[(str(k), str(v)) for k, v in pairs],
    )


def _id_names(id_fields: Sequence[str]) -> set[str]:
    return set(id_fields) | {"id", "object_id", "obj_id"}


def _filter_fields_for(
    schema_hints: Mapping[str, Any],
    template: _EndpointTemplate,
    id_names: set[str],
) -> list[str]:
    raw = schema_hints.get("filters") or schema_hints.get("filter_fields") or ()
    filters: list[str] = []
    if isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, str) and _FIELD_NAME_RE.fullmatch(item) and item not in filters:
                filters.append(item)
    if not filters:
        for key, _ in template.query_template:
            if key in id_names:
                continue
            if key.lower() in ("page", "limit", "offset", "sort", "order", "cursor", "per_page"):
                continue
            if _FIELD_NAME_RE.fullmatch(key) and key not in filters:
                filters.append(key)
    if not filters:
        for item in schema_hints.get("query_fields") or ():
            if isinstance(item, str) and _FIELD_NAME_RE.fullmatch(item) and item not in filters:
                filters.append(item)
    if not filters:
        filters = ["filter"]
    return filters[:8]


def _placeholder_values(
    *,
    id_value: str,
    filter_value: str,
    owner_label: str,
    id_names: set[str],
    filter_names: set[str],
    schema_hints: Mapping[str, Any],
) -> dict[str, str]:
    values: dict[str, str] = {}
    raw = schema_hints.get("placeholders")
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            values[str(key)] = str(value)
    for name in id_names:
        values[name] = id_value
    for name in filter_names:
        values.setdefault(name, filter_value)
    values["owner"] = owner_label
    values["owner_label"] = owner_label
    return values


def _resolve_value(text: str, values: Mapping[str, str], label: str) -> str:
    def repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in values:
            raise ToolSafetyError(f"{label} references undeclared placeholder {{{name}}}")
        return values[name]

    result = _PLACEHOLDER_RE.sub(repl, text)
    if _PLACEHOLDER_RE.search(result):
        raise ToolSafetyError(f"{label} contains an unresolved placeholder")
    return result


def _render_path(
    path_template: str,
    values: Mapping[str, str],
    *,
    remove_names: Sequence[str] = (),
    label: str = "path",
) -> str:
    remove = set(remove_names)

    def brace_repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in remove:
            return ""
        if name not in values:
            raise ToolSafetyError(f"{label} references undeclared placeholder {{{name}}}")
        return values[name]

    def colon_repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in remove:
            return ""
        if name not in values:
            raise ToolSafetyError(f"{label} references undeclared path placeholder :{name}")
        return values[name]

    path = _PLACEHOLDER_RE.sub(brace_repl, path_template)
    path = _COLON_ROOT_RE.sub(colon_repl, path)
    path = re.sub(r"/{2,}", "/", path)
    if not path.startswith("/"):
        path = "/" + path
    if len(path) > 1 and path.endswith("/") and not path_template.endswith("/"):
        path = path.rstrip("/") or "/"
    if "{" in path or "}" in path:
        raise ToolSafetyError(f"{label} has unresolved placeholders")
    return path


def _resolve_body_value(
    value: Any,
    values: Mapping[str, str],
    id_names: set[str],
    *,
    id_value: str,
    label: str,
    depth: int = 0,
) -> Any:
    if depth > 10:
        raise ToolSafetyError(f"{label} exceeds body nesting bound")
    if isinstance(value, str):
        return _resolve_value(value, values, label)
    if isinstance(value, list):
        return [
            _resolve_body_value(
                item,
                values,
                id_names,
                id_value=id_value,
                label=f"{label}[]",
                depth=depth + 1,
            )
            for item in value
        ]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            key_text = str(key)
            if key_text in id_names and not isinstance(item, (Mapping, list)):
                # ID fields always resolve to the current synthetic id.
                out[key_text] = id_value
                continue
            out[key_text] = _resolve_body_value(
                item,
                values,
                id_names,
                id_value=id_value,
                label=f"{label}.{key_text}",
                depth=depth + 1,
            )
        return out
    return value


def _build_request_spec(
    template: _EndpointTemplate,
    *,
    method: str,
    id_value: str,
    filter_value: str,
    owner_label: str,
    id_fields: Sequence[str],
    filter_fields: Sequence[str],
    schema_hints: Mapping[str, Any],
    query_params: Mapping[str, str],
    body_template: Optional[Mapping[str, Any]],
) -> dict[str, Any]:
    id_names = _id_names(id_fields)
    filter_names = set(filter_fields) | {"filter"}
    values = _placeholder_values(
        id_value=id_value,
        filter_value=filter_value,
        owner_label=owner_label,
        id_names=id_names,
        filter_names=filter_names,
        schema_hints=schema_hints,
    )
    path = _render_path(template.path_template, values, label="path")
    query: list[list[str]] = []
    for key_t, value_t in template.query_template:
        key = _resolve_value(key_t, values, "query key")
        if key in id_names:
            value = id_value
        elif key in filter_names and not _PLACEHOLDER_RE.search(value_t):
            value = value_t
        else:
            value = _resolve_value(value_t, values, f"query.{key}")
        query.append([key, value])
    for key, raw_value in query_params.items():
        if key in id_names:
            value = id_value
        else:
            value = _resolve_value(str(raw_value), values, f"query_params.{key}")
        query = [pair for pair in query if pair[0] != key]
        query.append([key, value])
    body: Any = None
    if body_template is not None:
        body = _resolve_body_value(
            body_template, values, id_names, id_value=id_value, label="body"
        )
    return {
        "method": method,
        "origin": template.origin,
        "host": template.host,
        "path": path,
        "query": query,
        "body": body,
    }


def _body_capable(method: str, body_template: Optional[Mapping[str, Any]], schema_hints: Mapping[str, Any]) -> bool:
    return (
        method not in ("GET", "HEAD")
        or body_template is not None
        or bool(schema_hints.get("allow_get_body"))
    )


def _path_has_id_placeholder(path_template: str, id_names: set[str]) -> bool:
    for match in _PLACEHOLDER_RE.finditer(path_template):
        if match.group(1) in id_names:
            return True
    for match in _COLON_ROOT_RE.finditer(path_template):
        if match.group(1) in id_names:
            return True
    return False


def _query_has_id_key(query: Sequence[Sequence[str]], id_names: set[str]) -> bool:
    return any(str(pair[0]) in id_names for pair in query if len(pair) == 2)


def _dict_has_id_key(value: Any, id_names: set[str]) -> bool:
    return isinstance(value, Mapping) and any(str(k) in id_names for k in value)


def _deep_set(mapping: dict[str, Any], path: Sequence[str], leaf: Any) -> None:
    current = mapping
    for segment in path[:-1]:
        child = current.get(segment)
        if not isinstance(child, dict):
            child = {}
            current[segment] = child
        current = child
    current[path[-1]] = leaf


def _clone_spec(spec: Mapping[str, Any]) -> dict[str, Any]:
    cloned = json.loads(json.dumps(spec))
    if not isinstance(cloned, dict):
        raise ToolSafetyError("failed to clone request spec")
    return cloned


def _render_url(spec: Mapping[str, Any]) -> str:
    url = f"{spec['origin']}{spec['path']}"
    query = spec.get("query") or []
    if query:
        url += "?" + urllib.parse.urlencode([(str(k), str(v)) for k, v in query])
    return url


def build_baseline_request(
    endpoint_template: str,
    *,
    method: str = "GET",
    id_value: str = "bh-synthetic-owner-id",
    alternate_id: str = "bh-synthetic-alternate-id",
    owner_label: str = "owner",
    id_fields: Iterable[str] = ("id",),
    schema_hints: Optional[Mapping[str, Any]] = None,
    query_params: Optional[Mapping[str, str]] = None,
    body_template: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Build the normalized owner baseline request from an endpoint template."""
    template = _parse_endpoint_template(endpoint_template)
    method_upper = str(method).strip().upper()
    if method_upper not in SAFE_METHODS:
        raise DifferentialAuthError(f"unsupported method: {method!r}")
    if not _URL_SAFE_VALUE_RE.fullmatch(str(id_value)):
        raise DifferentialAuthError("id_value must be URL-safe")
    if not _URL_SAFE_VALUE_RE.fullmatch(str(alternate_id)):
        raise DifferentialAuthError("alternate_id must be URL-safe")
    hints = dict(schema_hints or {})
    ids = _validate_id_fields(list(id_fields))
    filters = _filter_fields_for(hints, template, _id_names(ids))
    filter_value = str(hints.get("default_filter", ""))
    spec = _build_request_spec(
        template,
        method=method_upper,
        id_value=str(id_value),
        filter_value=filter_value,
        owner_label=str(owner_label),
        id_fields=ids,
        filter_fields=filters,
        schema_hints=hints,
        query_params={str(k): str(v) for k, v in (query_params or {}).items()},
        body_template=body_template,
    )
    spec["name"] = "baseline"
    spec["description"] = "owner baseline request"
    return spec


def generate_variants(
    endpoint_template: str,
    *,
    method: str = "GET",
    id_value: str = "bh-synthetic-owner-id",
    alternate_id: str = "bh-synthetic-alternate-id",
    owner_label: str = "owner",
    id_fields: Iterable[str] = ("id",),
    schema_hints: Optional[Mapping[str, Any]] = None,
    query_params: Optional[Mapping[str, str]] = None,
    body_template: Optional[Mapping[str, Any]] = None,
    max_variants: int = MAX_VARIANTS,
) -> list[dict[str, Any]]:
    """Deterministically generate bounded mutation variants from a template/schema.

    Variant order: id_swap, missing_id, empty_filter, malformed_id,
    duplicate_parameter, array_like, nested_json_id, path_vs_body_id.
    Variants that cannot apply to the method/body shape are skipped.
    """
    if not _is_int(max_variants) or not (1 <= max_variants <= MAX_VARIANTS):
        raise DifferentialAuthError(f"max_variants must be in 1..{MAX_VARIANTS}")
    template = _parse_endpoint_template(endpoint_template)
    method_upper = str(method).strip().upper()
    if method_upper not in SAFE_METHODS:
        raise DifferentialAuthError(f"unsupported method: {method!r}")
    if not _URL_SAFE_VALUE_RE.fullmatch(str(id_value)):
        raise DifferentialAuthError("id_value must be URL-safe")
    if not _URL_SAFE_VALUE_RE.fullmatch(str(alternate_id)):
        raise DifferentialAuthError("alternate_id must be URL-safe")
    hints = dict(schema_hints or {})
    ids = _validate_id_fields(list(id_fields))
    id_names = _id_names(ids)
    filters = _filter_fields_for(hints, template, id_names)
    filter_names = set(filters) | {"filter"}
    query_clean = {str(k): str(v) for k, v in (query_params or {}).items()}
    default_filter = str(hints.get("default_filter", ""))
    base = _build_request_spec(
        template,
        method=method_upper,
        id_value=str(id_value),
        filter_value=default_filter,
        owner_label=str(owner_label),
        id_fields=ids,
        filter_fields=filters,
        schema_hints=hints,
        query_params=query_clean,
        body_template=body_template,
    )
    body_capable = _body_capable(method_upper, body_template, hints)
    path_has_id = _path_has_id_placeholder(template.path_template, id_names)
    query_has_id = _query_has_id_key(base["query"], id_names)
    body_has_id = _dict_has_id_key(base.get("body"), id_names)
    id_location = path_has_id or query_has_id or body_has_id
    malformed_value = "not-an-id"
    variants: list[dict[str, Any]] = []

    def add(name: str, description: str, spec: dict[str, Any]) -> None:
        spec["name"] = name
        spec["description"] = description
        variants.append(spec)

    if id_location:
        swapped = _build_request_spec(
            template,
            method=method_upper,
            id_value=str(alternate_id),
            filter_value=default_filter,
            owner_label=str(owner_label),
            id_fields=ids,
            filter_fields=filters,
            schema_hints=hints,
            query_params=query_clean,
            body_template=body_template,
        )
        add("id_swap", "replace synthetic owner id with alternate synthetic id", swapped)

        values = _placeholder_values(
            id_value=str(id_value),
            filter_value=default_filter,
            owner_label=str(owner_label),
            id_names=id_names,
            filter_names=filter_names,
            schema_hints=hints,
        )
        missing = _clone_spec(base)
        missing["path"] = _render_path(
            template.path_template, values, remove_names=sorted(id_names), label="path"
        )
        missing["query"] = [
            pair for pair in missing["query"] if str(pair[0]) not in id_names
        ]
        if isinstance(missing.get("body"), dict):
            missing["body"] = {
                k: v for k, v in missing["body"].items() if str(k) not in id_names
            }
        add("missing_id", "remove id from path, query and top-level body", missing)

    # empty filter variant (built from template with empty filter value)
    empty = _build_request_spec(
        template,
        method=method_upper,
        id_value=str(id_value),
        filter_value="",
        owner_label=str(owner_label),
        id_fields=ids,
        filter_fields=filters,
        schema_hints=hints,
        query_params=query_clean,
        body_template=body_template,
    )
    touched_filter = False
    for pair in empty["query"]:
        if str(pair[0]) in filter_names:
            pair[1] = ""
            touched_filter = True
    for field in filters[:3]:
        if any(str(pair[0]) == field for pair in empty["query"]):
            continue
        if isinstance(empty.get("body"), dict) and field in empty["body"]:
            empty["body"][field] = ""
            touched_filter = True
            continue
        if field in empty.get("path", ""):
            touched_filter = True
            continue
        empty["query"].append([field, ""])
        touched_filter = True
    if not touched_filter:
        empty["query"].append([filters[0], ""])
    add("empty_filter", "set declared/query filter fields to empty values", empty)

    if id_location:
        malformed = _build_request_spec(
            template,
            method=method_upper,
            id_value=malformed_value,
            filter_value=default_filter,
            owner_label=str(owner_label),
            id_fields=ids,
            filter_fields=filters,
            schema_hints=hints,
            query_params=query_clean,
            body_template=body_template,
        )
        add("malformed_id", "replace id with a deterministic malformed identifier", malformed)

    # duplicate parameter variant
    duplicate = _clone_spec(base)
    if duplicate["query"]:
        dup_key = next(
            (str(pair[0]) for pair in duplicate["query"] if str(pair[0]) in id_names),
            str(duplicate["query"][0][0]),
        )
    else:
        dup_key = ids[0] if ids else filters[0]
        duplicate["query"].append([dup_key, str(id_value)])
    second_value = str(alternate_id) if dup_key in id_names else ""
    duplicate["query"].append([dup_key, second_value])
    add("duplicate_parameter", "send a duplicate/conflicting parameter value", duplicate)

    # array-like value variant
    array_like = _clone_spec(base)
    array_field = ids[0] if ids else "id"
    if body_capable and (isinstance(array_like.get("body"), dict) or method_upper in MUTATING_METHODS):
        body = array_like.get("body")
        if not isinstance(body, dict):
            body = {}
        body[array_field] = [str(id_value), str(alternate_id)]
        array_like["body"] = body
    else:
        array_like["query"].append([f"{array_field}[]", str(id_value)])
        array_like["query"].append([f"{array_field}[]", str(alternate_id)])
    add("array_like", "send the id as an array-like multi-value parameter", array_like)

    if body_capable:
        nested = _clone_spec(base)
        body = nested.get("body")
        if not isinstance(body, dict):
            body = {}
        for key in list(body):
            if str(key) in id_names:
                del body[key]
        nested_path_raw = hints.get("nested_id_path")
        if nested_path_raw is None:
            nested_path = ["filter", ids[0] if ids else "id"]
        elif isinstance(nested_path_raw, str):
            nested_path = [nested_path_raw]
        else:
            nested_path = [str(part) for part in nested_path_raw]
        _deep_set(body, nested_path, str(id_value))
        nested["body"] = body
        add("nested_json_id", "nest the id inside a filter/JSON object", nested)

    if path_has_id and body_capable:
        pvb = _clone_spec(base)
        alt_values = _placeholder_values(
            id_value=str(alternate_id),
            filter_value=default_filter,
            owner_label=str(owner_label),
            id_names=id_names,
            filter_names=filter_names,
            schema_hints=hints,
        )
        pvb["path"] = _render_path(template.path_template, alt_values, label="path")
        body = pvb.get("body")
        if not isinstance(body, dict):
            body = {}
        body[ids[0] if ids else "id"] = str(id_value)
        pvb["body"] = body
        add(
            "path_vs_body_id",
            "place alternate id in path and owner id in JSON body",
            pvb,
        )

    return variants[:max_variants]


# ---------------------------------------------------------------------------
# Semantic comparison, explanations, promotion
# ---------------------------------------------------------------------------
def compare_semantics(
    owner_summary: Mapping[str, Any],
    actor_summary: Mapping[str, Any],
    *,
    actor_label: str = "",
) -> dict[str, Any]:
    """Compare two response-semantics summaries (never status alone)."""
    owner = owner_summary or {}
    actor = actor_summary or {}
    owner_fields = {str(f) for f in (owner.get("fields") or [])}
    actor_fields = {str(f) for f in (actor.get("fields") or [])}
    owner_sensitive = {str(f) for f in (owner.get("sensitive_fields") or [])}
    actor_sensitive = {str(f) for f in (actor.get("sensitive_fields") or [])}
    owner_presence = owner.get("owner_presence") if isinstance(owner.get("owner_presence"), Mapping) else {}
    actor_presence = actor.get("owner_presence") if isinstance(actor.get("owner_presence"), Mapping) else {}
    owner_count = owner.get("record_count")
    actor_count = actor.get("record_count")
    owner_count = owner_count if _is_int(owner_count) else None
    actor_count = actor_count if _is_int(actor_count) else None
    count_delta = (
        actor_count - owner_count
        if owner_count is not None and actor_count is not None
        else None
    )
    owner_page = owner.get("pagination") if isinstance(owner.get("pagination"), Mapping) else {}
    actor_page = actor.get("pagination") if isinstance(actor.get("pagination"), Mapping) else {}
    owner_total = owner_page.get("total") if _is_int(owner_page.get("total")) else None
    actor_total = actor_page.get("total") if _is_int(actor_page.get("total")) else None
    owner_status = owner.get("status")
    actor_status = actor.get("status")
    owner_fp = owner.get("fingerprint") or ""
    actor_fp = actor.get("fingerprint") or ""
    semantic_equal = bool(owner_fp and actor_fp and owner_fp == actor_fp)
    if not owner_fp or not actor_fp:
        semantic_equal = bool(
            owner.get("kind") == actor.get("kind")
            and sorted(owner.get("semantics") or []) == sorted(actor.get("semantics") or [])
            and owner_fields == actor_fields
            and owner_count == actor_count
            and owner.get("error_class") == actor.get("error_class")
        )
    actor_other = int(actor_presence.get("other_owner_markers") or 0)
    actor_own = int(actor_presence.get("own_records") or 0)
    if actor_other > 0:
        marker_result = "other_owner_marker_received"
    elif actor_own > 0:
        marker_result = "owner_marker_received"
    elif actor.get("error_class") in ("authorization", "not_found", "validation", "parser"):
        marker_result = "denied_or_error"
    elif actor_fields or actor.get("data_present"):
        marker_result = "no_owner_marker"
    else:
        marker_result = "no_data"
    return {
        "actor": actor_label,
        "status": {
            "owner": owner_status,
            "actor": actor_status,
            "changed": owner_status != actor_status,
        },
        "record_count": {
            "owner": owner_count,
            "actor": actor_count,
            "delta": count_delta,
        },
        "fields_gained": sorted(actor_fields - owner_fields),
        "fields_lost": sorted(owner_fields - actor_fields),
        "fields_shared_count": len(owner_fields & actor_fields),
        "sensitive_fields_gained": sorted(actor_sensitive - owner_sensitive),
        "sensitive_fields_lost": sorted(owner_sensitive - actor_sensitive),
        "sensitive_fields_shared": sorted(actor_sensitive & owner_sensitive),
        "owner_marker": {
            "owner_own_records": int(owner_presence.get("own_records") or 0),
            "actor_own_records": actor_own,
            "actor_other_owner_markers": actor_other,
            "actor_public_records": int(actor_presence.get("public_records") or 0),
            "actor_sample_records": int(actor_presence.get("sample_records") or 0),
            "owner_marker_result": marker_result,
        },
        "error_class": {
            "owner": owner.get("error_class"),
            "actor": actor.get("error_class"),
        },
        "pagination": {
            "owner_total": owner_total,
            "actor_total": actor_total,
            "total_delta": (
                actor_total - owner_total
                if owner_total is not None and actor_total is not None
                else None
            ),
            "actor_total_mismatch": bool(actor_page.get("total_mismatch")),
        },
        "size_bucket": {
            "owner": owner.get("size_bucket") or size_bucket(int(owner.get("response_bytes") or 0)),
            "actor": actor.get("size_bucket") or size_bucket(int(actor.get("response_bytes") or 0)),
        },
        "semantic_equal": semantic_equal,
        "status_only_difference": bool(
            owner_status != actor_status and semantic_equal
        ),
    }


def _semantically_public_match(
    actor: Mapping[str, Any], anonymous: Optional[Mapping[str, Any]]
) -> bool:
    if not anonymous:
        return False
    actor_fields = {str(f) for f in (actor.get("fields") or [])}
    anon_fields = {str(f) for f in (anonymous.get("fields") or [])}
    actor_presence = actor.get("owner_presence") if isinstance(actor.get("owner_presence"), Mapping) else {}
    anon_presence = anonymous.get("owner_presence") if isinstance(anonymous.get("owner_presence"), Mapping) else {}
    actor_has_data = bool(actor_fields or actor.get("record_count") or actor.get("data_present"))
    anon_has_data = bool(anon_fields or anonymous.get("record_count") or anonymous.get("data_present"))
    if not (actor_has_data and anon_has_data):
        return False
    if not actor_fields <= anon_fields:
        return False
    actor_count = actor.get("record_count")
    anon_count = anonymous.get("record_count")
    if _is_int(actor_count) and _is_int(anon_count) and actor_count > anon_count:
        return False
    for key in ("own_records", "other_owner_markers", "shared_records", "guest_records"):
        a_val = int(actor_presence.get(key) or 0)
        b_val = int(anon_presence.get(key) or 0)
        if a_val > b_val:
            return False
    return True


def _detect_explanations(
    owner_summary: Mapping[str, Any],
    actor_summary: Mapping[str, Any],
    comparison: Mapping[str, Any],
    *,
    anonymous_summary: Optional[Mapping[str, Any]],
    tip: Mapping[str, Any],
    actor_role: str,
    query_keys: Sequence[str] = (),
    self_comparison: bool = False,
) -> dict[str, Any]:
    """Explicitly enumerate public/shared/guest/capability/sample explanations."""
    explanations: list[str] = []
    how: list[str] = []
    semantics = set(str(s) for s in (actor_summary.get("semantics") or []))
    presence = actor_summary.get("owner_presence") if isinstance(actor_summary.get("owner_presence"), Mapping) else {}
    owner_presence = owner_summary.get("owner_presence") if isinstance(owner_summary.get("owner_presence"), Mapping) else {}

    if tip.get("expected_public"):
        explanations.append("expected_public")
        how.append("expected_public=true (tip declares public by design)")
    else:
        how.append("expected_public=false")

    public_match = _semantically_public_match(actor_summary, anonymous_summary)
    if tip.get("anonymous_allowed") and actor_role == "anonymous":
        explanations.append("public_or_anonymous_allowed")
        how.append("anonymous_allowed=true (anonymous access is declared expected)")
    elif public_match and not self_comparison:
        explanations.append("public_or_anonymous_allowed")
        how.append("anonymous baseline matches actor semantics (data is publicly readable)")
    elif anonymous_summary:
        anon_has_data = bool(anonymous_summary.get("fields") or anonymous_summary.get("record_count"))
        how.append(
            "anonymous_baseline_exposes_owner_fields"
            if anon_has_data
            else "anonymous_baseline_lacks_owner_fields"
        )
    if self_comparison and actor_role == "anonymous":
        how.append("anonymous_baseline_self_comparison")

    if "public_records" in semantics or "public_record" in semantics or int(presence.get("public_records") or 0) > 0:
        explanations.append("public_records")
        how.append("public record markers present in response semantics")
    else:
        how.append("no_public_record_markers")

    if "sample_records" in semantics or "sample_record" in semantics or int(presence.get("sample_records") or 0) > 0:
        explanations.append("sample_records")
        how.append("sample/demo record markers present")
    else:
        how.append("no_sample_record_markers")

    if "shared_records" in semantics or int(presence.get("shared_records") or 0) > 0:
        explanations.append("shared")
        how.append("shared/team visibility record markers present")
    else:
        how.append("no_shared_record_markers")

    if "guest_records" in semantics or int(presence.get("guest_records") or 0) > 0:
        explanations.append("guest")
        how.append("guest/anonymous role record markers present")
    else:
        how.append("no_guest_record_markers")

    capability = bool(tip.get("capability_link")) or any(
        str(key).lower() in _CAPABILITY_QUERY_NAMES for key in query_keys
    )
    if capability:
        explanations.append("capability_link")
        how.append("capability/shared-link token semantics present")
    else:
        how.append("not_a_capability_link")

    actor_sensitive = set(actor_summary.get("sensitive_fields") or [])
    actor_markers = int(presence.get("own_records") or 0) + int(
        presence.get("other_owner_markers") or 0
    )
    if (
        actor_summary.get("kind") == "graphql"
        and "partial_data_with_errors" in semantics
        and not actor_sensitive
        and actor_markers == 0
    ):
        explanations.append("graphql_partial_public_fields")
        how.append("GraphQL partial data + errors with no owner markers/sensitive fields")
    else:
        how.append("no_graphql_public_partial_only_explanation")

    if owner_presence and int(owner_presence.get("own_records") or 0) > 0:
        how.append("owner_marker_configured")
    explanations = sorted(set(explanations))
    return {
        "explanations": explanations,
        "ruled_out": not explanations,
        "how": how[:20],
    }


_HARD_KILL_EXPLANATIONS = frozenset(
    {
        "expected_public",
        "public_records",
        "public_or_anonymous_allowed",
        "sample_records",
        "graphql_partial_public_fields",
    }
)
_DOWNGRADE_EXPLANATIONS = frozenset({"shared", "guest", "capability_link"})


def _assess_candidate(
    owner_summary: Mapping[str, Any],
    actor_summary: Mapping[str, Any],
    comparison: Mapping[str, Any],
    *,
    actor_role: str,
    anonymous_summary: Optional[Mapping[str, Any]],
) -> dict[str, Any]:
    owner_fields = {str(f) for f in (owner_summary.get("fields") or [])}
    actor_fields = {str(f) for f in (actor_summary.get("fields") or [])}
    owner_sensitive = {str(f) for f in (owner_summary.get("sensitive_fields") or [])}
    actor_sensitive = {str(f) for f in (actor_summary.get("sensitive_fields") or [])}
    anon_fields = {
        str(f) for f in ((anonymous_summary or {}).get("fields") or [])
    }
    anon_sensitive = {
        str(f) for f in ((anonymous_summary or {}).get("sensitive_fields") or [])
    }
    owner_only_fields = owner_fields - anon_fields
    owner_only_sensitive = owner_sensitive - anon_sensitive
    received_owner_only = sorted(actor_fields & owner_only_fields)
    received_owner_only_sensitive = sorted(
        (actor_sensitive & owner_only_sensitive) | (actor_fields & owner_sensitive & owner_only_fields)
    )
    presence = actor_summary.get("owner_presence") if isinstance(actor_summary.get("owner_presence"), Mapping) else {}
    own_records = int(presence.get("own_records") or 0)
    other_markers = int(presence.get("other_owner_markers") or 0)
    owner_markers_received = bool(own_records > 0 or other_markers > 0)
    actor_count = actor_summary.get("record_count")
    actor_records = actor_count if _is_int(actor_count) else 0
    data_overlap = bool(
        received_owner_only
        or owner_markers_received
        or (comparison.get("fields_shared_count") or 0) > 0
        or bool(actor_fields)
        or actor_records > 0
    )
    owner_has_data = bool(
        owner_summary.get("data_present")
        or owner_fields
        or (owner_summary.get("record_count") or 0)
        or (owner_summary.get("owner_presence") or {}).get("own_records")
    )
    if not owner_has_data:
        return {
            "candidate": False,
            "strength": "none",
            "reason": "owner_baseline_has_no_data",
            "owner_only_fields": [],
            "received_owner_only_fields": [],
            "received_owner_only_sensitive_fields": [],
            "owner_markers_received": False,
            "data_overlap": data_overlap,
        }
    error_class = actor_summary.get("error_class")
    if (
        error_class in ("authorization", "not_found", "validation", "parser")
        and not actor_fields
        and not owner_markers_received
    ):
        return {
            "candidate": False,
            "strength": "none",
            "reason": "actor_denied_or_error",
            "owner_only_fields": sorted(owner_only_fields),
            "received_owner_only_fields": [],
            "received_owner_only_sensitive_fields": [],
            "owner_markers_received": False,
            "data_overlap": data_overlap,
        }
    if actor_role in ("non_owner", "anonymous"):
        candidate = bool(received_owner_only or owner_markers_received or received_owner_only_sensitive)
        if not candidate:
            return {
                "candidate": False,
                "strength": "none",
                "reason": "no_owner_only_fields_received",
                "owner_only_fields": sorted(owner_only_fields),
                "received_owner_only_fields": [],
                "received_owner_only_sensitive_fields": [],
                "owner_markers_received": False,
                "data_overlap": data_overlap,
            }
        strong = bool(
            owner_markers_received
            or received_owner_only_sensitive
            or (actor_records > 0 and received_owner_only)
        )
        reason = (
            "owner_marker_received"
            if owner_markers_received
            else "owner_only_sensitive_fields_received"
            if received_owner_only_sensitive
            else "owner_only_fields_received"
        )
        return {
            "candidate": True,
            "strength": "strong" if strong else "weak",
            "reason": reason,
            "owner_only_fields": sorted(owner_only_fields),
            "received_owner_only_fields": received_owner_only,
            "received_owner_only_sensitive_fields": received_owner_only_sensitive,
            "owner_markers_received": owner_markers_received,
            "data_overlap": data_overlap,
        }
    # empty_account: receives records it cannot own
    empty_got_records = bool(
        actor_records > 0
        or (
            actor_summary.get("data_present")
            and actor_fields
            and actor_summary.get("kind") in ("graphql", "json_object")
        )
    )
    candidate = bool(
        empty_got_records
        and (owner_markers_received or received_owner_only or received_owner_only_sensitive)
    )
    if not candidate:
        return {
            "candidate": False,
            "strength": "none",
            "reason": "empty_account_no_unowned_records",
            "owner_only_fields": sorted(owner_only_fields),
            "received_owner_only_fields": received_owner_only,
            "received_owner_only_sensitive_fields": received_owner_only_sensitive,
            "owner_markers_received": owner_markers_received,
            "data_overlap": data_overlap,
        }
    strong = bool(owner_markers_received or received_owner_only_sensitive or actor_records > 0)
    return {
        "candidate": True,
        "strength": "strong" if strong else "weak",
        "reason": "empty_account_received_records_it_cannot_own",
        "owner_only_fields": sorted(owner_only_fields),
        "received_owner_only_fields": received_owner_only,
        "received_owner_only_sensitive_fields": received_owner_only_sensitive,
        "owner_markers_received": owner_markers_received,
        "data_overlap": data_overlap,
    }


def promote_finding(
    assessment: Mapping[str, Any],
    explanation: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Apply deterministic promotion rules to one actor comparison."""
    candidate = bool(assessment.get("candidate"))
    strength = str(assessment.get("strength") or "none")
    explanations = set(str(code) for code in ((explanation or {}).get("explanations") or []))
    hard_kill = sorted(explanations & _HARD_KILL_EXPLANATIONS)
    downgrade = sorted(explanations & _DOWNGRADE_EXPLANATIONS)
    if candidate:
        if hard_kill:
            return {
                "candidate": True,
                "decision": "killed_false_positive",
                "reason": f"explained_by:{hard_kill[0]}",
                "strength": strength,
            }
        if downgrade:
            return {
                "candidate": True,
                "decision": "downgraded",
                "reason": f"explained_by:{downgrade[0]}",
                "strength": strength,
            }
        if strength == "strong":
            return {
                "candidate": True,
                "decision": "reportable",
                "reason": str(assessment.get("reason") or "owner_only_data_received"),
                "strength": strength,
            }
        return {
            "candidate": True,
            "decision": "half-finding",
            "reason": str(assessment.get("reason") or "partial_owner_only_fields"),
            "strength": strength,
        }
    # No candidate; still record explicit false-positive/downgrade reasons when
    # the actor observed overlapping data.
    if assessment.get("data_overlap"):
        if hard_kill:
            return {
                "candidate": False,
                "decision": "killed_false_positive",
                "reason": f"explained_by:{hard_kill[0]}",
                "strength": "none",
            }
        if downgrade:
            return {
                "candidate": False,
                "decision": "downgraded",
                "reason": f"explained_by:{downgrade[0]}",
                "strength": "none",
            }
    return {
        "candidate": False,
        "decision": "note",
        "reason": str(assessment.get("reason") or "no_differential_exposure"),
        "strength": "none",
    }


# ---------------------------------------------------------------------------
# Transport, rate limiting, authorization
# ---------------------------------------------------------------------------
def _proxied_fetcher(proxy_url: str) -> Fetcher:
    try:
        parsed = urllib.parse.urlparse(proxy_url)
        parsed_port = parsed.port
    except ValueError as exc:
        raise ToolSafetyError(
            f"DifferentialAuthHarness proxy_url must be loopback with port, got {proxy_url!r}"
        ) from exc
    if (
        parsed.scheme not in ("http", "https")
        or (parsed.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1")
        or not parsed_port
    ):
        raise ToolSafetyError(
            f"DifferentialAuthHarness proxy_url must be loopback with port, got {proxy_url!r}"
        )
    handler = _MandatoryProxyHandler({"http": proxy_url, "https": proxy_url})
    opener = urllib.request.build_opener(handler, _NoRedirectHandler())

    def _fetch(
        url: str,
        *,
        method: str = "GET",
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[bytes | str] = None,
        timeout: float = 12,
    ) -> tuple[int, dict[str, str], str]:
        payload = body if isinstance(body, bytes) else (body.encode("utf-8") if body else None)
        req = urllib.request.Request(
            url, data=payload, headers=dict(headers or {}), method=method.upper()
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES)
                return int(resp.status), dict(resp.headers.items()), raw.decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read(MAX_RESPONSE_BYTES) or b""
            except OSError:
                raw = b""
            return int(exc.code), dict((exc.headers or {}).items()), raw.decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return 0, {}, ""

    return _fetch


def _safe_report_value(value: Any, scrubber: _Scrubber, depth: int = 0) -> Any:
    """Recursively bound and scrub report values before storage."""
    if depth > 8:
        return None
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return scrubber.scrub(value, 300)
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for index, (key, child) in enumerate(value.items()):
            if index >= 80:
                break
            key_text = scrubber.scrub(str(key), 64) or "?"
            out[key_text] = _safe_report_value(child, scrubber, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [
            _safe_report_value(item, scrubber, depth + 1)
            for item in list(value)[:80]
        ]
    return scrubber.scrub(str(value), 300)


def _looks_like_real_identifier(value: str) -> bool:
    if _STATIC_NUMERIC_SEGMENT_RE.fullmatch(value):
        return True
    if re.fullmatch(r"\d+", value):
        return True
    return False


class DifferentialAuthHarness:
    """Fail-closed differential-authorization engine (read-only by default)."""

    def __init__(
        self,
        *,
        http_fetcher: Optional[Fetcher] = None,
        proxy_url: str = "",
        safe_harbor_headers: Optional[Mapping[str, str]] = None,
        throttle_seconds: float = 0.0,
    ) -> None:
        self.proxy_url = proxy_url.strip()
        self.safe_harbor_headers = {
            str(k): str(v)
            for k, v in (safe_harbor_headers or {}).items()
            if str(k).strip() and str(v).strip()
        }
        if http_fetcher is not None:
            self.http_fetcher = http_fetcher
        else:
            if not self.proxy_url:
                raise ToolSafetyError(
                    "DifferentialAuthHarness refuses unproxied network access: "
                    "set loopback proxy_url or inject http_fetcher"
                )
            if not self.safe_harbor_headers:
                raise ToolSafetyError(
                    "DifferentialAuthHarness requires non-empty safe_harbor_headers "
                    "when using live proxy transport"
                )
            self.http_fetcher = _proxied_fetcher(self.proxy_url)
        self.throttle_seconds = max(0.0, float(throttle_seconds))
        if not math.isfinite(self.throttle_seconds):
            raise DifferentialAuthError("throttle_seconds must be finite")

    @staticmethod
    def _require_program_eligible(program: ProgramDetail, *, now: datetime) -> None:
        StatefulScenarioEngine._require_program_eligible(program, now=now)

    @staticmethod
    def _validate_grant_doc(
        raw: Mapping[str, Any],
        program: Optional[ProgramDetail],
        *,
        now: datetime,
        workspace: Any = ".",
    ) -> dict[str, Any]:
        return StatefulScenarioEngine._validate_grant_doc(
            raw, program, now=now, workspace=workspace
        )

    @staticmethod
    def _authorize_target(
        url: str,
        method: str,
        *,
        program: ProgramDetail,
        grant_doc: dict[str, Any],
        active_auth: Optional[ActiveGrantConfig],
        now: datetime,
    ) -> None:
        StatefulScenarioEngine._authorize_target(
            _AuthorizationShim(),
            url,
            method,
            program=program,
            grant_doc=grant_doc,
            active_auth=active_auth,
            now=now,
        )
        if grant_doc is not None:
            parsed = urllib.parse.urlsplit(url)
            path = safe_path(parsed)
            origin = f"https://{(parsed.hostname or '').lower()}"
            eligible = [
                asset
                for asset in grant_doc.get("assets") or ()
                if asset["origin"] == origin
                and asset.get("bounty_eligible") is True
                and any(path.startswith(prefix) for prefix in asset["paths"])
                and not any(
                    path.startswith(prefix) for prefix in asset.get("excluded_paths") or ()
                )
            ]
            if not eligible:
                raise ToolSafetyError(
                    "target does not match a bounty-eligible grant asset"
                )

    def _build_headers(
        self,
        identity: Mapping[str, Any],
        tip: Mapping[str, Any],
        *,
        has_body: bool,
        scrubber: _Scrubber,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        for name, value in (tip.get("headers") or {}).items():
            headers[str(name)] = str(value)
            scrubber.add(str(value))
        for name, value in identity["headers"].items():
            headers[name] = value
        if has_body and not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"
        jar: Mapping[str, str] = identity["cookies"]
        if jar:
            cookie_value = "; ".join(f"{k}={v}" for k, v in jar.items())
            existing_key = next((k for k in headers if k.lower() == "cookie"), None)
            if existing_key is not None:
                headers[existing_key] = f"{headers[existing_key]}; {cookie_value}"
            else:
                headers["Cookie"] = cookie_value
        merged = _merge_safe_headers(headers, self.safe_harbor_headers)
        for name, value in merged.items():
            if any(ch in str(value) for ch in "\r\n\x00"):
                raise ToolSafetyError(f"header {name!r} contains control characters")
        return {str(k): str(v) for k, v in merged.items()}

    def _fetch_once(
        self,
        *,
        url: str,
        method: str,
        headers: Mapping[str, str],
        body: Optional[str],
        options: Mapping[str, Any],
        limiter: Optional[RateLimiter],
    ) -> dict[str, Any]:
        if limiter is not None:
            limiter.wait(urllib.parse.urlsplit(url).hostname or "")
        try:
            raw = self.http_fetcher(
                url,
                method=method,
                headers=dict(headers),
                body=body,
                timeout=options["timeout"],
            )
            status_raw, resp_headers, text = raw
        except (OSError, TimeoutError, ValueError):
            return {"status": 0, "headers": {}, "body": "", "transport_error": "transport_error"}
        try:
            status = int(status_raw)
        except (TypeError, ValueError):
            status = 0
        if not isinstance(text, str):
            text = "" if text is None else str(text)
        text = text.encode("utf-8", "replace")[: options["max_response_bytes"]].decode(
            "utf-8", "replace"
        )
        return {
            "status": status,
            "headers": _header_map(resp_headers),
            "body": text,
            "transport_error": "" if status else "no_status",
        }

    def run(
        self,
        tip: Any,
        *,
        program: Optional[ProgramDetail] = None,
        grant: Optional[Mapping[str, Any]] = None,
        identities: Optional[Mapping[str, Any]] = None,
        authorization: Optional[ActiveGrantConfig] = None,
        now: Optional[datetime] = None,
        workspace: Any = ".",
    ) -> dict[str, Any]:
        """Execute a bounded differential-authorization plan and return a report."""
        return _run_harness(
            self,
            tip,
            program=program,
            grant=grant,
            identities=identities,
            authorization=authorization,
            now=now,
            workspace=workspace,
        )


class _AuthorizationShim:
    """Minimal object exposing StatefulScenarioEngine's authorization helpers."""

    _require_program_eligible = staticmethod(StatefulScenarioEngine._require_program_eligible)


# ---------------------------------------------------------------------------
# Harness execution and evidence-packet report
# ---------------------------------------------------------------------------
def _spec_body_text(spec: Mapping[str, Any]) -> Optional[str]:
    body = spec.get("body")
    if body is None:
        return None
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _spec_inputs(spec: Mapping[str, Any]) -> list[str]:
    values: list[str] = []
    for pair in spec.get("query") or []:
        if len(pair) == 2 and str(pair[1]):
            values.append(str(pair[1]))
    body = spec.get("body")
    if body is not None:
        values.extend(_scalar_values(body))
    out: list[str] = []
    for value in values:
        if len(value) >= 3 and value not in out:
            out.append(value)
    return out[:24]


def _scalar_values(value: Any, depth: int = 0, budget: Optional[list[int]] = None) -> list[str]:
    if budget is None:
        budget = [24]
    if budget[0] <= 0 or depth > 6:
        return []
    out: list[str] = []
    if isinstance(value, str):
        if value:
            out.append(value)
            budget[0] -= 1
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out.append(str(value))
        budget[0] -= 1
    elif isinstance(value, Mapping):
        for item in value.values():
            out.extend(_scalar_values(item, depth + 1, budget))
    elif isinstance(value, list):
        for item in value:
            out.extend(_scalar_values(item, depth + 1, budget))
    return out


def _compact_spec_info(spec: Mapping[str, Any], scrubber: _Scrubber) -> dict[str, Any]:
    path = str(spec.get("path") or "/")
    query_keys = sorted({str(pair[0]) for pair in (spec.get("query") or []) if len(pair) == 2})
    body = spec.get("body")
    return {
        "method": spec.get("method"),
        "path": scrubber.scrub(path, 160),
        "query_keys": query_keys[:30],
        "has_body": body is not None,
        "body_fields": sorted(str(k) for k in body)[:20] if isinstance(body, Mapping) else [],
    }


def _safe_summary_for_baseline(summary: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "kind": summary.get("kind"),
        "semantics": list(summary.get("semantics") or []),
        "status": summary.get("status"),
        "content_type": summary.get("content_type"),
        "truncated": bool(summary.get("truncated")),
        "response_bytes": summary.get("response_bytes"),
        "size_bucket": summary.get("size_bucket"),
        "record_count": summary.get("record_count"),
        "data_present": bool(summary.get("data_present")),
        "error_class": summary.get("error_class"),
        "error_paths": list(summary.get("error_paths") or []),
        "error_codes": list(summary.get("error_codes") or []),
        "fields": list(summary.get("fields") or []),
        "sensitive_fields": list(summary.get("sensitive_fields") or []),
        "null_fields": list(summary.get("null_fields") or []),
        "reflected_input": bool(summary.get("reflected_input")),
        "reflected_only": bool(summary.get("reflected_only")),
        "pagination": summary.get("pagination"),
        "owner_presence": summary.get("owner_presence"),
        "graphql": summary.get("graphql"),
        "redirect": summary.get("redirect"),
        "cors": summary.get("cors"),
        "fingerprint": summary.get("fingerprint"),
    }


_RANK = {"note": 0, "killed_false_positive": 1, "downgraded": 2, "half-finding": 3, "reportable": 4}


def _safe_duplicate_search(raw: Any, scrubber: _Scrubber) -> Any:
    if raw is None:
        return {
            "status": "placeholder",
            "queries": [],
            "sources": [],
            "results": "not_run",
        }
    return _safe_report_value(raw, scrubber, 0)


def _run_harness(
    harness: DifferentialAuthHarness,
    tip_raw: Any,
    *,
    program: Optional[ProgramDetail],
    grant: Optional[Mapping[str, Any]],
    identities: Optional[Mapping[str, Any]],
    authorization: Optional[ActiveGrantConfig],
    now: Optional[datetime],
    workspace: Any = ".",
) -> dict[str, Any]:
    tip = parse_tip(tip_raw)
    current = now or datetime.now(timezone.utc)
    if not isinstance(current, datetime) or current.tzinfo is None:
        raise ToolSafetyError("now must be a timezone-aware datetime")
    if not isinstance(program, ProgramDetail):
        raise ToolSafetyError("differential auth requires an eligible ProgramDetail scope reference")
    harness._require_program_eligible(program, now=current)
    if grant is None:
        raise ToolSafetyError("differential auth requires an owner-approved active-testing grant")
    if not isinstance(grant, Mapping):
        raise ToolSafetyError("grant must be an object")
    grant_doc = harness._validate_grant_doc(
        grant, program, now=current, workspace=workspace
    )
    if authorization is not None and not isinstance(authorization, ActiveGrantConfig):
        raise ToolSafetyError("authorization must be an ActiveGrantConfig")

    if tip["program_key"]:
        wanted_key = tip["program_key"].strip().lower()
        handle = program.program_key.split(":", 1)[-1].lower()
        if wanted_key not in (program.program_key.lower(), handle):
            raise ToolSafetyError("tip.program_key does not match the eligible program")
    if tip["scope_hash"]:
        if str(program.scope_hash or "").strip().lower() != tip["scope_hash"].strip().lower():
            raise ToolSafetyError("tip.scope_hash does not match the program scope hash")
    if tip["scope_asset"]:
        wanted_asset = tip["scope_asset"].strip().lower().rstrip("/")
        matched_asset = False
        for asset in program.assets:
            identifiers = {
                str(asset.identifier or "").strip().lower().rstrip("/"),
                str(asset.origin or "").strip().lower().rstrip("/"),
            }
            if wanted_asset in identifiers:
                if not asset.bounty_eligible:
                    raise ToolSafetyError("tip.scope_asset is not bounty eligible")
                matched_asset = True
                break
        if not matched_asset:
            raise ToolSafetyError("tip.scope_asset is not part of the program scope")

    method = tip["method"]
    mutating = method in MUTATING_METHODS
    cleanup_action = tip["cleanup_action"].strip()
    if mutating:
        if tip["read_only"] is not False:
            raise ToolSafetyError("mutating method requires read_only=false")
        if cleanup_action.lower() in ("", "none", "noop", "no-op"):
            raise ToolSafetyError("mutating method requires an explicit reversible cleanup_action")

    for field_name in ("object_id", "alternate_id"):
        if _looks_like_real_identifier(tip[field_name]):
            raise DifferentialAuthError(
                f"tip.{field_name} looks like a real/sequential identifier; use a synthetic id"
            )

    identities_norm, secret_values = _normalize_identities(identities, tip)
    for role, expected_label in (
        ("owner", tip["owner_label"]),
        ("non_owner", tip["non_owner_label"]),
        ("empty_account", tip["empty_label"]),
    ):
        if identities_norm[role]["label"] != expected_label:
            raise DifferentialAuthError(
                f"identity label for {role} must match tip label {expected_label!r}"
            )
    for value in (tip.get("headers") or {}).values():
        if isinstance(value, str):
            secret_values.append(value)
    scrubber = _Scrubber(secret_values)

    options = tip["options"]
    base_spec = build_baseline_request(
        tip["endpoint"],
        method=method,
        id_value=tip["object_id"],
        alternate_id=tip["alternate_id"],
        owner_label=tip["owner_label"],
        id_fields=tip["id_fields"],
        schema_hints=tip["schema_hints"],
        query_params=tip["query_params"],
        body_template=tip["body_template"],
    )
    variants = generate_variants(
        tip["endpoint"],
        method=method,
        id_value=tip["object_id"],
        alternate_id=tip["alternate_id"],
        owner_label=tip["owner_label"],
        id_fields=tip["id_fields"],
        schema_hints=tip["schema_hints"],
        query_params=tip["query_params"],
        body_template=tip["body_template"],
        max_variants=options["max_variants"],
    )

    operations: list[dict[str, Any]] = []
    for role in ("owner", "anonymous", "non_owner", "empty_account"):
        operations.append(
            {
                "spec": base_spec,
                "role": role,
                "variant": "baseline",
                "description": "owner baseline request",
            }
        )
    actor_roles = ("non_owner", "empty_account", "anonymous")
    for variant in variants:
        for role in actor_roles:
            operations.append(
                {
                    "spec": variant,
                    "role": role,
                    "variant": variant["name"],
                    "description": variant["description"],
                }
            )
    scheduled = operations[: options["max_requests"]]
    skipped_count = max(0, len(operations) - len(scheduled))

    # Fail closed: authorize every request that will be sent before any fetch.
    for op in scheduled:
        url = _render_url(op["spec"])
        harness._authorize_target(
            url,
            method,
            program=program,
            grant_doc=grant_doc,
            active_auth=authorization,
            now=current,
        )

    interval = max(harness.throttle_seconds, options["throttle"], grant_doc["min_interval"])
    limiter = RateLimiter(max(interval, MIN_INTERVAL)) if interval > 0 else None

    identity_sessions: dict[str, dict[str, Any]] = {}
    for role in ROLE_NAMES:
        ident = identities_norm[role]
        identity_sessions[role] = {
            "role": role,
            "label": ident["label"],
            "session_ref": ident["session_ref"],
            "headers_injected": list(ident["headers_injected"]),
            "cookies_injected": list(ident["cookies_injected"]),
            "has_credentials": bool(ident["has_credentials"]),
            "baseline_fingerprint": None,
            "baseline_status": None,
            "baseline_kind": None,
            "baseline_record_count": None,
            "baseline_error_class": None,
            "baseline_semantics": [],
        }

    baseline_summaries: dict[str, dict[str, Any]] = {}
    baseline_records: dict[str, dict[str, Any]] = {}
    request_records: list[dict[str, Any]] = []
    evaluations: list[dict[str, Any]] = []
    best_eval: Optional[dict[str, Any]] = None
    owner_summary: Optional[dict[str, Any]] = None
    anon_summary: Optional[dict[str, Any]] = None
    aborted = False
    abort_reason = ""
    stopped_at_first_proof = False
    stop_reason = ""
    third_party_encountered = False
    consecutive_pressure = 0

    for op in scheduled:
        if aborted or stopped_at_first_proof:
            break
        role = op["role"]
        identity = identities_norm[role]
        spec = op["spec"]
        url = _render_url(spec)
        body_text = _spec_body_text(spec)
        headers = harness._build_headers(
            identity, tip, has_body=body_text is not None, scrubber=scrubber
        )
        result = harness._fetch_once(
            url=url,
            method=method,
            headers=headers,
            body=body_text,
            options=options,
            limiter=limiter,
        )
        status = result["status"] if isinstance(result.get("status"), int) else 0
        body_text_resp = result.get("body") or ""
        resp_headers = result.get("headers") or {}
        safe_req_headers = {
            str(k): str(v)
            for k, v in headers.items()
            if str(k).lower()
            in (
                "origin",
                "access-control-request-method",
                "access-control-request-headers",
            )
        }
        query = spec.get("query") or []
        query_text = (
            urllib.parse.urlencode([(str(k), str(v)) for k, v in query]) if query else None
        )
        summary = classify_response(
            status,
            resp_headers,
            body_text_resp,
            url=url,
            method=method,
            request_headers=safe_req_headers or None,
            request_body=body_text,
            request_query=query_text,
            request_inputs=_spec_inputs(spec),
            owner_markers=tip["owner_markers"],
            other_owner_markers=tip["other_owner_markers"],
            public_markers=tip["public_markers"],
            sample_markers=tip["sample_markers"],
            shared_markers=tip["shared_markers"],
            guest_markers=tip["guest_markers"],
            expected_owner_label=tip["expected_owner_label"],
            expected_total=tip["expected_total"],
            authenticated=identity["has_credentials"],
            extra_secrets=secret_values,
            max_body_bytes=options["max_body_bytes"],
            max_fields=options["max_fields"],
        )
        spec_info = _compact_spec_info(spec, scrubber)
        summary_hash = hashlib.sha256(
            json.dumps(
                [
                    summary.get("kind"),
                    summary.get("semantics"),
                    summary.get("fields"),
                    summary.get("record_count"),
                    summary.get("error_class"),
                ],
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
            ).encode("utf-8")
        ).hexdigest()[:12]
        request_records.append(
            {
                "index": len(request_records),
                "identity": identity["label"],
                "role": role,
                "session_ref": identity["session_ref"],
                "variant": op["variant"],
                "method": method,
                "path": spec_info["path"],
                "query_keys": spec_info["query_keys"],
                "has_body": spec_info["has_body"],
                "status": summary.get("status"),
                "kind": summary.get("kind"),
                "semantics": list(summary.get("semantics") or []),
                "fingerprint": summary.get("fingerprint"),
                "summary_hash": summary_hash,
                "record_count": summary.get("record_count"),
                "data_present": bool(summary.get("data_present")),
                "error_class": summary.get("error_class"),
                "size_bucket": summary.get("size_bucket"),
                "truncated": bool(summary.get("truncated")),
                "transport_error": result.get("transport_error") or "",
            }
        )
        if status == 0 or result.get("transport_error"):
            consecutive_pressure += 1
        elif status == 429 or status >= 500:
            consecutive_pressure += 1
        else:
            consecutive_pressure = 0
        if consecutive_pressure >= MAX_CONSECUTIVE_PRESSURE:
            aborted = True
            abort_reason = "sustained_rate_limit_or_5xx_pressure"

        if op["variant"] == "baseline":
            baseline_summaries[role] = summary
            baseline_records[role] = {
                "label": identity["label"],
                "role": role,
                "session_ref": identity["session_ref"],
                "summary": _safe_summary_for_baseline(summary),
            }
            session_entry = identity_sessions[role]
            session_entry["baseline_fingerprint"] = summary.get("fingerprint")
            session_entry["baseline_status"] = summary.get("status")
            session_entry["baseline_kind"] = summary.get("kind")
            session_entry["baseline_record_count"] = summary.get("record_count")
            session_entry["baseline_error_class"] = summary.get("error_class")
            session_entry["baseline_semantics"] = list(summary.get("semantics") or [])
            if role == "owner":
                owner_summary = summary
            elif role == "anonymous":
                anon_summary = summary
            if role == "owner":
                continue

        if owner_summary is None:
            continue

        comparison = compare_semantics(
            owner_summary, summary, actor_label=identity["label"]
        )
        self_comparison = role == "anonymous" and op["variant"] == "baseline"
        candidate_anon = None if self_comparison else anon_summary
        explanation = _detect_explanations(
            owner_summary,
            summary,
            comparison,
            anonymous_summary=summary if self_comparison else anon_summary,
            tip=tip,
            actor_role=role,
            query_keys=spec_info["query_keys"],
            self_comparison=self_comparison,
        )
        assessment = _assess_candidate(
            owner_summary,
            summary,
            comparison,
            actor_role=role,
            anonymous_summary=candidate_anon,
        )
        promotion = promote_finding(assessment, explanation)
        evaluation = {
            "identity": identity["label"],
            "role": role,
            "variant": op["variant"],
            "decision": promotion["decision"],
            "reason": promotion["reason"],
            "strength": promotion["strength"],
            "candidate": bool(promotion.get("candidate")),
            "comparison": comparison,
            "assessment": {
                "reason": assessment.get("reason"),
                "strength": assessment.get("strength"),
                "owner_only_fields": list(assessment.get("owner_only_fields") or []),
                "received_owner_only_fields": list(
                    assessment.get("received_owner_only_fields") or []
                ),
                "received_owner_only_sensitive_fields": list(
                    assessment.get("received_owner_only_sensitive_fields") or []
                ),
                "owner_markers_received": bool(assessment.get("owner_markers_received")),
                "data_overlap": bool(assessment.get("data_overlap")),
            },
            "explanations": list(explanation["explanations"]),
            "explanations_how": list(explanation["how"]),
            "owner_marker_rule_out": explanation["ruled_out"],
        }
        evaluations.append(evaluation)
        if best_eval is None or _RANK.get(evaluation["decision"], -1) > _RANK.get(
            best_eval["decision"], -1
        ):
            best_eval = evaluation

        presence = (
            summary.get("owner_presence")
            if isinstance(summary.get("owner_presence"), Mapping)
            else {}
        )
        own_markers = int(presence.get("own_records") or 0)
        other_markers = int(presence.get("other_owner_markers") or 0)
        hard_killed = bool(
            set(explanation["explanations"]) & _HARD_KILL_EXPLANATIONS
        )
        if evaluation["decision"] in ("reportable", "half-finding"):
            third_party_encountered = True
            stopped_at_first_proof = True
            stop_reason = f"first_proof:{op['variant']}:{role}:{evaluation['decision']}"
        elif evaluation["decision"] == "downgraded":
            third_party_encountered = True
            stopped_at_first_proof = True
            stop_reason = f"first_proof:{op['variant']}:{role}:downgraded"
        elif not hard_killed and (own_markers > 0 or other_markers > 0):
            third_party_encountered = True
            stopped_at_first_proof = True
            stop_reason = f"first_third_party_marker:{op['variant']}:{role}"

    # ------------------------------------------------------------------
    # Report assembly (bounded, redacted, no raw bodies or secrets)
    # ------------------------------------------------------------------
    scope_asset = tip["scope_asset"]
    if not scope_asset:
        try:
            scope_asset = f"https://{urllib.parse.urlsplit(tip['endpoint']).hostname}"
        except ValueError:
            scope_asset = ""
    if tip["grant_reference"]:
        grant_reference = tip["grant_reference"]
    else:
        grant_material = json.dumps(
            _safe_report_value(dict(grant), scrubber, 0),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")
        grant_reference = "grant:sha256:" + hashlib.sha256(grant_material).hexdigest()[:12]

    authorization_basis = {
        "program": program.program_key,
        "program_handle": program.program_key.split(":", 1)[-1],
        "scope_asset": scope_asset,
        "scope_hash": str(program.scope_hash or ""),
        "active_grant_reference": grant_reference,
        "program_checked": True,
        "grant_checked": True,
        "owner_approved": True,
        "read_only": bool(tip["read_only"]),
        "test_account_labels": [
            tip["owner_label"],
            tip["non_owner_label"],
            "anonymous",
            tip["empty_label"],
        ],
    }
    identity_matrix = {
        "owner": tip["owner_label"],
        "non_owner": tip["non_owner_label"],
        "anonymous": "anonymous",
        "empty_account": tip["empty_label"],
        "roles": ["owner", "non-owner", "anonymous", "empty-account"],
    }

    if best_eval is not None:
        comparison = best_eval["comparison"]
        delta = comparison["record_count"]["delta"]
        total_delta = comparison["pagination"]["total_delta"]
        semantic_diff = {
            "actor": best_eval["identity"],
            "role": best_eval["role"],
            "variant": best_eval["variant"],
            "fields_gained": list(comparison.get("fields_gained") or []),
            "fields_lost": list(comparison.get("fields_lost") or []),
            "record_count_delta": int(delta) if delta is not None else 0,
            "owner_marker_result": comparison["owner_marker"]["owner_marker_result"],
            "error_class": comparison["error_class"]["actor"] or "none",
            "sensitive_fields_gained": list(
                comparison.get("sensitive_fields_gained") or []
            ),
            "sensitive_fields_lost": list(
                comparison.get("sensitive_fields_lost") or []
            ),
            "pagination_total_delta": int(total_delta) if total_delta is not None else 0,
            "size_bucket": comparison.get("size_bucket"),
            "status": comparison.get("status"),
            "semantic_equal": bool(comparison.get("semantic_equal")),
            "status_only_difference": bool(comparison.get("status_only_difference")),
            "details": comparison,
        }
        decision = best_eval["decision"]
        promotion_reason = best_eval["reason"]
        promotion_strength = best_eval["strength"]
        promotion_actor = best_eval["identity"]
        promotion_variant = best_eval["variant"]
        explanations = list(best_eval["explanations"])
        explanation_how = list(best_eval["explanations_how"])
    else:
        semantic_diff = {
            "actor": "",
            "role": "",
            "variant": "",
            "fields_gained": [],
            "fields_lost": [],
            "record_count_delta": 0,
            "owner_marker_result": "not_evaluated",
            "error_class": "none",
            "sensitive_fields_gained": [],
            "sensitive_fields_lost": [],
            "pagination_total_delta": 0,
            "size_bucket": None,
            "status": None,
            "semantic_equal": False,
            "status_only_difference": False,
            "details": None,
        }
        decision = "note"
        promotion_reason = abort_reason or "no_actor_evaluations"
        promotion_strength = "none"
        promotion_actor = ""
        promotion_variant = ""
        explanations = []
        explanation_how = []

    disqualifying = sorted(
        set(explanations) & (_HARD_KILL_EXPLANATIONS | _DOWNGRADE_EXPLANATIONS)
    )
    ruled_out = not bool(disqualifying)
    if ruled_out:
        how_summary = "; ".join(
            item
            for item in explanation_how
            if item in (
                "expected_public=false",
                "anonymous_baseline_lacks_owner_fields",
                "no_public_record_markers",
                "no_sample_record_markers",
                "no_shared_record_markers",
                "no_guest_record_markers",
                "not_a_capability_link",
                "owner_marker_configured",
                "anonymous_baseline_self_comparison",
            )
        )
        explanation_text = (
            "ruled_out=true"
            + (": " + how_summary if how_summary else "; no public/shared markers observed")
        )
    else:
        explanation_text = (
            "ruled_out=false; explanations="
            + ",".join(disqualifying)
            + (": " + "; ".join(explanation_how[:6]) if explanation_how else "")
        )
    explanation_text = scrubber.scrub(explanation_text, 900)
    public_shared_explanation = {
        "ruled_out": ruled_out,
        "explanations": explanations,
        "disqualifying": disqualifying,
        "how": explanation_how[:20],
        "actor": promotion_actor,
        "variant": promotion_variant,
        "summary": explanation_text,
    }

    state_change = {
        "kind": "mutation" if mutating else "none",
        "mutating_method": method if mutating else "",
        "read_only": bool(tip["read_only"]),
        "cleanup_action": cleanup_action if mutating else "",
        "cleanup_result": "planned" if mutating else "not_required",
        "reversible_cleanup_declared": bool(mutating and cleanup_action),
    }
    data_minimization = {
        "third_party_data_encountered": bool(third_party_encountered),
        "third_party_encountered": bool(third_party_encountered),
        "stopped_at_first_proof": bool(stopped_at_first_proof),
        "stop_reason": stop_reason,
        "redaction_method": "semantic field names and fingerprints only; secrets, cookies, tokens and auth headers redacted before storage",
        "raw_bodies_stored": False,
        "raw_headers_stored": False,
        "raw_cookies_stored": False,
        "requests_sent": len(request_records),
        "responses_summarized": len(request_records),
        "skipped_operations": int(skipped_count),
    }
    duplicate_search = _safe_duplicate_search(tip.get("duplicate_search"), scrubber)

    promotion = {
        "decision": decision,
        "reason": scrubber.scrub(promotion_reason, 300),
        "strength": promotion_strength,
        "actor": promotion_actor,
        "variant": promotion_variant,
        "candidate": bool(best_eval["candidate"]) if best_eval is not None else False,
        "explanations_ruled_out": ruled_out,
    }

    # Tip-evidence-compatible compact packet (bounded to 24 list entries).
    tip_semantic_diff = {
        "actor": semantic_diff["actor"],
        "fields_gained": semantic_diff["fields_gained"][:24],
        "fields_lost": semantic_diff["fields_lost"][:24],
        "record_count_delta": semantic_diff["record_count_delta"],
        "owner_marker_result": semantic_diff["owner_marker_result"],
        "error_class": semantic_diff["error_class"],
        "sensitive_fields_gained": semantic_diff["sensitive_fields_gained"][:24],
        "pagination_total_delta": semantic_diff["pagination_total_delta"],
        "size_bucket": semantic_diff["size_bucket"],
    }
    tip_evidence = {
        "authorization_basis": authorization_basis,
        "identity_matrix": identity_matrix,
        "semantic_diff": tip_semantic_diff,
        "public_or_shared_explanation_ruled_out": explanation_text,
        "state_change": state_change,
        "data_minimization": data_minimization,
        "duplicate_search": duplicate_search,
        "promotion_decision": decision,
    }

    report = {
        "ok": not aborted,
        "aborted": bool(aborted),
        "abort_reason": abort_reason,
        "stopped_at_first_proof": bool(stopped_at_first_proof),
        "stop_reason": stop_reason,
        "program_key": program.program_key,
        "scope_hash": str(program.scope_hash or ""),
        "endpoint_template": scrubber.scrub(tip["endpoint"], 300),
        "method": method,
        "authorization": {
            "program_checked": True,
            "grant_checked": True,
            "active_grant_checked": authorization is not None,
            "scope_asset": scope_asset,
            "active_grant_reference": grant_reference,
        },
        "authorization_basis": authorization_basis,
        "identity_matrix": identity_matrix,
        "identity_sessions": identity_sessions,
        "baselines": baseline_records,
        "semantic_diff": semantic_diff,
        "public_shared_explanation": public_shared_explanation,
        "public_or_shared_explanation_ruled_out": explanation_text,
        "state_change": state_change,
        "data_minimization": data_minimization,
        "duplicate_search": duplicate_search,
        "promotion_decision": decision,
        "promotion": promotion,
        "evaluations": evaluations[:64],
        "requests": request_records[:96],
        "variants_generated": [
            {
                "name": variant["name"],
                "description": variant["description"],
                **_compact_spec_info(variant, scrubber),
            }
            for variant in variants
        ],
        "limits": {
            "timeout": options["timeout"],
            "max_variants": options["max_variants"],
            "max_requests": options["max_requests"],
            "throttle": options["throttle"],
            "max_body_bytes": options["max_body_bytes"],
            "max_response_bytes": options["max_response_bytes"],
            "max_fields": options["max_fields"],
        },
        "tip_evidence": tip_evidence,
    }
    # Final scrub pass over every stored value to guarantee redaction.
    return _safe_report_value(report, scrubber, 0)


def run_differential_auth(
    tip: Any,
    *,
    program: Optional[ProgramDetail],
    grant: Optional[Mapping[str, Any]],
    identities: Optional[Mapping[str, Any]],
    authorization: Optional[ActiveGrantConfig] = None,
    now: Optional[datetime] = None,
    http_fetcher: Optional[Fetcher] = None,
    proxy_url: str = "",
    safe_harbor_headers: Optional[Mapping[str, str]] = None,
    throttle_seconds: float = 0.0,
    workspace: Any = ".",
) -> dict[str, Any]:
    """Convenience entry point that builds a harness and runs one differential plan."""
    harness = DifferentialAuthHarness(
        http_fetcher=http_fetcher,
        proxy_url=proxy_url,
        safe_harbor_headers=safe_harbor_headers,
        throttle_seconds=throttle_seconds,
    )
    return harness.run(
        tip,
        program=program,
        grant=grant,
        identities=identities,
        authorization=authorization,
        now=now,
        workspace=workspace,
    )


parse_differential_tip = parse_tip


__all__ = [
    "DifferentialAuthError",
    "DifferentialAuthHarness",
    "DifferentialAuthOptions",
    "DifferentialAuthTip",
    "DifferentialIdentity",
    "MAX_REQUESTS",
    "MAX_VARIANTS",
    "ROLE_NAMES",
    "build_baseline_request",
    "compare_semantics",
    "generate_variants",
    "parse_differential_tip",
    "promote_finding",
    "run_differential_auth",
]


