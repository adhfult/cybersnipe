"""Deterministic, fail-closed, scope-gated stateful web scenario engine.

For authorized bug-bounty testing: multi-step auth/session/OAuth chains,
multi-tenant differential checks, and bounded race/stateful workflows.
Only strict ``${name}`` substitution is supported; no expression evaluation.
Reports contain bounded, redacted evidence and never raw secret values.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional

from bounty_hunter.core.models import ProgramDetail, utc_now
from bounty_hunter.discovery.exposure_scanner import (
    _MandatoryProxyHandler,
    _NoRedirectHandler,
    _url_in_program_scope,
)
from bounty_hunter.discovery.protocol_scanner import (
    _header_map,
    _merge_safe_headers,
)
from bounty_hunter.intel._http import Fetcher
from bounty_hunter.security import active_grant
from bounty_hunter.security.scope_guard import (
    MAX_QUERY_LEN,
    MIN_INTERVAL,
    RateLimiter,
    safe_path,
)
from bounty_hunter.tools.sdk.base import ActiveGrantConfig, ToolSafetyError, redact_secrets

MAX_STEPS = 50
MAX_BODY_BYTES = 65536
MAX_RESPONSE_BYTES = 131072
MAX_PARALLEL_WORKERS = 8
MAX_PARALLEL_COUNT = 32
MAX_TIMEOUT = 30.0
MAX_EXTRACTS = 20
MAX_ASSERTIONS = 50
MAX_VARIABLES = 100
MAX_VAR_VALUE_BYTES = 4096
MAX_COOKIES_PER_ROLE = 50
MAX_IDENTITY_HEADERS = 40
MAX_REGEX_LEN = 256
MAX_JSON_DEPTH = 12
MAX_EVIDENCE_SNIPPET = 160
MAX_SCOPE_AGE = timedelta(hours=24)
MAX_GRANT_AGE = timedelta(hours=72)
MAX_SECRET_VALUES = 200

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]{0,63})\}")
_URL_SAFE_VALUE_RE = re.compile(r"^[A-Za-z0-9._~-]{1,256}$")
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_!#$%&'*+.^`|~-]{1,64}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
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
_REDACT_HEADER_RE = re.compile(
    r"(?i)\b(set-cookie|cookie|authorization|proxy-authorization)(\s*:\s*)([^\r\n]+)"
)
_REDACT_KV_RE = re.compile(
    r"(?i)((?:token|secret|password|passwd|session|csrf|state|code|auth|sid)"
    r"[\"']?\s*[:=]\s*[\"']?)([^\"'\s,&;]{3,})"
)
_DENY_STATUSES_DEFAULT = (401, 403, 404)
_HTML_PRESETS = {
    "csrf_meta": (
        r"""<meta[^>]+name=["'](?:csrf-token|csrf_token|_csrf)["'][^>]*"""
        r"""content=["']([^"']+)["']"""
    ),
    "csrf_input": (
        r"""<input[^>]+name=["'](?:csrf|_csrf|csrf_token|authenticity_token|__RequestVerificationToken)["']"""
        r"""[^>]*value=["']([^"']+)["']"""
    ),
    "oauth_state": r"""(?:name=["']state["'][^>]*value=["']|[?&]state=)([^"'&\s>]+)""",
    "oauth_code": r"""[?&]code=([^&"'\s>]+)""",
}
_TEXT_PRESETS = {
    "oauth_state": r"""[?&]state=([^&"'\s]+)""",
    "oauth_code": r"""[?&]code=([^&"'\s]+)""",
    "csrf_token": r"""(?i)(?:csrf[_-]?token|authenticity_token)["']?\s*[:=]\s*["']?([^"'\s&,;]+)""",
}


class ScenarioValidationError(ToolSafetyError):
    """Scenario definition is malformed, exceeds bounds, or references bad variables."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value == value and value not in (
        float("inf"),
        float("-inf"),
    )


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ScenarioValidationError(f"{label} must be an object")
    return {str(k): v for k, v in value.items()}


def _check_keys(obj: Mapping[str, Any], allowed: set[str], label: str) -> None:
    unknown = sorted(set(obj) - allowed)
    if unknown:
        raise ScenarioValidationError(f"{label} has unknown keys: {', '.join(unknown)}")


def _text(value: Any, label: str, *, max_len: int = 512, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise ScenarioValidationError(f"{label} must be a string")
    if not allow_empty and not value.strip():
        raise ScenarioValidationError(f"{label} must be nonempty")
    if len(value) > max_len:
        raise ScenarioValidationError(f"{label} exceeds {max_len} characters")
    return value


def _parse_stamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ScenarioValidationError(f"{label} must be an ISO-8601 timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ScenarioValidationError(f"{label} is not ISO-8601: {value!r}") from exc
    if stamp.tzinfo is None:
        raise ScenarioValidationError(f"{label} must carry a timezone")
    return stamp


class _SecretScrubber:
    """Bounded secret-value scrubber appended to generic secret redaction."""

    def __init__(self) -> None:
        self._secrets: list[str] = []
        self._lock = threading.Lock()

    def add(self, value: str) -> None:
        if not isinstance(value, str) or len(value) < 3:
            return
        with self._lock:
            if value in self._secrets:
                return
            if len(self._secrets) >= MAX_SECRET_VALUES:
                return
            self._secrets.append(value[:MAX_VAR_VALUE_BYTES])
            self._secrets.sort(key=len, reverse=True)

    def scrub(self, value: Any, limit: int = MAX_EVIDENCE_SNIPPET) -> str:
        text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
        text = redact_secrets(text)
        text = _REDACT_HEADER_RE.sub(r"\1\2[REDACTED]", text)
        text = _REDACT_KV_RE.sub(r"\1[REDACTED]", text)
        with self._lock:
            for secret in list(self._secrets):
                if secret and secret in text:
                    text = text.replace(secret, "[REDACTED:SECRET]")
        return text[:limit]


def _safe_url_display(url: str, scrubber: _SecretScrubber) -> str:
    raw = (url or "").strip()
    try:
        parsed = urllib.parse.urlsplit(raw)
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
    return scrubber.scrub(raw, MAX_EVIDENCE_SNIPPET)


# ---------------------------------------------------------------------------
# Validation / parsing
# ---------------------------------------------------------------------------
def _validate_headers(raw: Any, label: str, *, limit: int = MAX_IDENTITY_HEADERS) -> dict[str, str]:
    if raw is None:
        return {}
    mapping = _require_mapping(raw, label)
    if len(mapping) > limit:
        raise ScenarioValidationError(f"{label} exceeds {limit} headers")
    out: dict[str, str] = {}
    for name, value in mapping.items():
        if not isinstance(name, str) or not _HEADER_NAME_RE.fullmatch(name):
            raise ScenarioValidationError(f"{label} has invalid header name: {name!r}")
        if name.lower() in _FORBIDDEN_HEADERS:
            raise ScenarioValidationError(f"{label} header {name!r} is not permitted")
        val = _text(value, f"{label}.{name}", max_len=2048, allow_empty=True)
        if any(ch in val for ch in "\r\n\x00"):
            raise ScenarioValidationError(f"{label}.{name} contains control characters")
        out[name] = val
    return out


def _validate_variables(raw: Any, label: str) -> dict[str, str]:
    if raw is None:
        return {}
    mapping = _require_mapping(raw, label)
    if len(mapping) > MAX_VARIABLES:
        raise ScenarioValidationError(f"{label} exceeds {MAX_VARIABLES} variables")
    out: dict[str, str] = {}
    for key, value in mapping.items():
        if not isinstance(key, str) or not _VAR_NAME_RE.fullmatch(key):
            raise ScenarioValidationError(f"{label} has invalid variable name: {key!r}")
        if isinstance(value, bool):
            raise ScenarioValidationError(f"{label}.{key} must not be boolean")
        if isinstance(value, (int, float)):
            value = str(value)
        if not isinstance(value, str):
            raise ScenarioValidationError(f"{label}.{key} must be a scalar string/number")
        if len(value.encode("utf-8")) > MAX_VAR_VALUE_BYTES:
            raise ScenarioValidationError(f"{label}.{key} exceeds {MAX_VAR_VALUE_BYTES} bytes")
        out[key] = value
    return out


def _validate_identities(raw: Any) -> dict[str, dict[str, Any]]:
    if raw is None:
        return {"anonymous": {"headers": {}, "cookies": {}, "variables": {}}}
    mapping = _require_mapping(raw, "identities")
    if not mapping or len(mapping) > 32:
        raise ScenarioValidationError("identities must contain 1..32 entries")
    out: dict[str, dict[str, Any]] = {}
    for name, body in mapping.items():
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise ScenarioValidationError(f"invalid identity name: {name!r}")
        entry = _require_mapping(body, f"identities.{name}")
        _check_keys(entry, {"headers", "cookies", "variables"}, f"identities.{name}")
        cookies_raw = _require_mapping(entry.get("cookies") or {}, f"identities.{name}.cookies")
        if len(cookies_raw) > MAX_COOKIES_PER_ROLE:
            raise ScenarioValidationError(f"identities.{name}.cookies exceeds {MAX_COOKIES_PER_ROLE} entries")
        cookies: dict[str, str] = {}
        for cname, cval in cookies_raw.items():
            if not isinstance(cname, str) or not _COOKIE_NAME_RE.fullmatch(cname):
                raise ScenarioValidationError(f"identities.{name} has invalid cookie name: {cname!r}")
            if not isinstance(cval, str) or len(cval.encode("utf-8")) > MAX_VAR_VALUE_BYTES:
                raise ScenarioValidationError(f"identities.{name}.cookies.{cname} is invalid or too large")
            if any(ch in cval for ch in "\r\n;\x00"):
                raise ScenarioValidationError(f"identities.{name}.cookies.{cname} has forbidden characters")
            cookies[cname] = cval
        out[name] = {
            "headers": _validate_headers(entry.get("headers"), f"identities.{name}.headers"),
            "cookies": cookies,
            "variables": _validate_variables(entry.get("variables"), f"identities.{name}.variables"),
        }
    return out


def _check_json_template_refs(value: Any, label: str, depth: int) -> None:
    if depth > 20:
        raise ScenarioValidationError(f"{label} exceeds JSON depth bound")
    if isinstance(value, str):
        _check_strict_refs(value, label)
    elif isinstance(value, list):
        for item in value:
            _check_json_template_refs(item, label, depth + 1)
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str):
                _check_strict_refs(key, label)
            _check_json_template_refs(item, label, depth + 1)


def _validate_request(raw: Any, label: str, *, allowed_methods: set[str]) -> dict[str, Any]:
    req = _require_mapping(raw, label)
    _check_keys(req, {"method", "url", "path", "headers", "body", "json"}, label)
    method = req.get("method", "GET")
    if not isinstance(method, str) or method.strip().upper() not in SAFE_METHODS:
        raise ScenarioValidationError(f"{label}.method is not permitted: {method!r}")
    method = method.strip().upper()
    if method not in allowed_methods:
        raise ToolSafetyError(
            f"{label}: method {method} is not permitted by scenario allowed_methods "
            f"({', '.join(sorted(allowed_methods))})"
        )
    if "url" in req and "path" in req:
        raise ScenarioValidationError(f"{label} must specify only one of url or path")
    if "url" in req:
        target = _text(req["url"], f"{label}.url", max_len=2048)
        if not target.startswith("https://"):
            raise ScenarioValidationError(f"{label}.url must be an absolute https URL")
        target_key = "url"
    elif "path" in req:
        target = _text(req["path"], f"{label}.path", max_len=2048)
        if not target.startswith("/"):
            raise ScenarioValidationError(f"{label}.path must start with '/'")
        target_key = "path"
    else:
        raise ScenarioValidationError(f"{label} requires url or path")
    _check_strict_refs(target, f"{label}.{target_key}")
    headers = _validate_headers(req.get("headers"), f"{label}.headers")
    for header_name, header_value in headers.items():
        _check_strict_refs(header_value, f"{label}.headers.{header_name}")
    if "body" in req and "json" in req:
        raise ScenarioValidationError(f"{label} must specify only one of body or json")
    body: Optional[str] = None
    if "json" in req:
        body = json.dumps(req["json"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        body_kind = "json"
    elif "body" in req:
        body = _text(req["body"], f"{label}.body", max_len=MAX_BODY_BYTES * 4, allow_empty=True)
        body_kind = "raw"
    else:
        body_kind = "none"
    if body_kind == "raw" and body is not None:
        _check_strict_refs(body, f"{label}.body")
    if body_kind == "json":
        _check_json_template_refs(req["json"], f"{label}.json", 0)
    if body is not None and len(body.encode("utf-8")) > MAX_BODY_BYTES:
        raise ScenarioValidationError(f"{label} body exceeds {MAX_BODY_BYTES} bytes")
    return {
        "method": method,
        "target_key": target_key,
        "target": target,
        "headers": headers,
        "body": body,
        "body_kind": body_kind,
        "json": req.get("json") if body_kind == "json" else None,
    }


def _validate_extract(raw: Any, label: str) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_EXTRACTS:
        raise ScenarioValidationError(f"{label} must be a list of at most {MAX_EXTRACTS} items")
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw:
        spec = _require_mapping(item, f"{label}[]")
        _check_keys(
            spec,
            {
                "name",
                "source",
                "secret",
                "required",
                "path",
                "name",
                "header",
                "cookie",
                "pattern",
                "group",
                "preset",
                "max_len",
            },
            f"{label}[]",
        )
        name = spec.get("name")
        if not isinstance(name, str) or not _VAR_NAME_RE.fullmatch(name):
            raise ScenarioValidationError(f"{label}[].name is not a valid variable name: {name!r}")
        if name in seen:
            raise ScenarioValidationError(f"{label} has duplicate extraction name {name!r}")
        seen.add(name)
        source = spec.get("source")
        if not isinstance(source, str) or source not in {
            "status",
            "header",
            "cookie",
            "json",
            "regex",
            "html",
            "text",
        }:
            raise ScenarioValidationError(f"{label}.{name}.source is not supported: {source!r}")
        secret = spec.get("secret", True)
        required = spec.get("required", True)
        if not isinstance(secret, bool) or not isinstance(required, bool):
            raise ScenarioValidationError(f"{label}.{name} secret/required must be booleans")
        entry: dict[str, Any] = {"name": name, "source": source, "secret": secret, "required": required}
        if source == "json":
            entry["path"] = _text(spec.get("path"), f"{label}.{name}.path", max_len=256)
        elif source == "header":
            entry["header"] = _text(spec.get("header") or spec.get("name"), f"{label}.{name}.header", max_len=64)
            entry["header"] = entry["header"].lower()
        elif source == "cookie":
            cname = _text(spec.get("cookie") or spec.get("name"), f"{label}.{name}.cookie", max_len=64)
            if not _COOKIE_NAME_RE.fullmatch(cname):
                raise ScenarioValidationError(f"{label}.{name}.cookie is invalid: {cname!r}")
            entry["cookie"] = cname
        elif source in {"regex", "html", "text"}:
            preset = spec.get("preset")
            pattern = spec.get("pattern")
            if preset is not None:
                table = _HTML_PRESETS if source in {"html", "text"} else {}
                if source == "html" and preset in _HTML_PRESETS:
                    pattern = _HTML_PRESETS[preset]
                elif source in {"html", "text"} and preset in _TEXT_PRESETS:
                    pattern = _TEXT_PRESETS[preset]
                else:
                    raise ScenarioValidationError(f"{label}.{name}.preset is unknown: {preset!r}")
            if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_REGEX_LEN:
                raise ScenarioValidationError(f"{label}.{name}.pattern must be 1..{MAX_REGEX_LEN} chars")
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                raise ScenarioValidationError(f"{label}.{name}.pattern is invalid: {exc}") from exc
            group = spec.get("group", 1 if compiled.groups else 0)
            if not _is_int(group) or group < 0 or group > min(compiled.groups, 20):
                raise ScenarioValidationError(f"{label}.{name}.group is out of range")
            entry["pattern"] = pattern
            entry["group"] = group
        max_len = spec.get("max_len", MAX_VAR_VALUE_BYTES)
        if not _is_int(max_len) or max_len < 1 or max_len > MAX_VAR_VALUE_BYTES:
            raise ScenarioValidationError(f"{label}.{name}.max_len must be 1..{MAX_VAR_VALUE_BYTES}")
        entry["max_len"] = max_len
        out.append(entry)
    return out


def _validate_comparison(spec: Mapping[str, Any], label: str) -> dict[str, Any]:
    comparison_keys = {
        "equals",
        "not_equals",
        "in",
        "not_in",
        "contains",
        "not_contains",
        "matches",
        "lt",
        "lte",
        "gt",
        "gte",
        "exists",
    }
    ops = [key for key in comparison_keys if key in spec]
    if not ops:
        raise ScenarioValidationError(f"{label} needs at least one comparison operator")
    if "matches" in spec:
        pattern = spec["matches"]
        if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_REGEX_LEN:
            raise ScenarioValidationError(f"{label}.matches must be 1..{MAX_REGEX_LEN} chars")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise ScenarioValidationError(f"{label}.matches is invalid: {exc}") from exc
    for key in ("in", "not_in"):
        if key in spec and (not isinstance(spec[key], list) or len(spec[key]) > 50):
            raise ScenarioValidationError(f"{label}.{key} must be a list of at most 50 values")
    return dict(spec)


def _validate_assertions(raw: Any, label: str) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_ASSERTIONS:
        raise ScenarioValidationError(f"{label} must be a list of at most {MAX_ASSERTIONS} items")
    out: list[dict[str, Any]] = []
    for item in raw:
        spec = _require_mapping(item, f"{label}[]")
        kind = spec.get("type")
        if kind in {"status", "header", "json", "text"}:
            allowed = {
                "type",
                "header",
                "path",
                "equals",
                "not_equals",
                "in",
                "not_in",
                "contains",
                "not_contains",
                "matches",
                "lt",
                "lte",
                "gt",
                "gte",
                "exists",
            }
            _check_keys(spec, allowed, f"{label}[]")
            entry = _validate_comparison(spec, f"{label}[]")
            if kind == "header":
                entry["header"] = _text(spec.get("header"), f"{label}[].header", max_len=64).lower()
            if kind == "json":
                entry["path"] = _text(spec.get("path"), f"{label}[].path", max_len=256)
            out.append(entry)
        elif kind in {"auth_state", "tenant_boundary", "state_transition", "variable"}:
            out.append(_validate_oracle_assertion(spec, label, kind))
        else:
            raise ScenarioValidationError(f"{label}[].type is not supported: {kind!r}")
    return out


def _validate_oracle_assertion(spec: dict[str, Any], label: str, kind: str) -> dict[str, Any]:
    if kind == "auth_state":
        _check_keys(spec, {"type", "expect", "deny_statuses"}, label)
        expect = spec.get("expect", "authenticated")
        if expect not in {"authenticated", "anonymous", "allow", "deny"}:
            raise ScenarioValidationError(f"{label}[].expect is invalid: {expect!r}")
        statuses = spec.get("deny_statuses", list(_DENY_STATUSES_DEFAULT))
        if not isinstance(statuses, list) or not statuses or any(not _is_int(s) for s in statuses):
            raise ScenarioValidationError(f"{label}[].deny_statuses must be nonempty ints")
        return {"type": kind, "expect": expect, "deny_statuses": [int(s) for s in statuses[:20]]}
    if kind == "tenant_boundary":
        _check_keys(
            spec,
            {"type", "owner_identity", "actor_identity", "expect", "deny_statuses", "marker"},
            label,
        )
        owner = _text(spec.get("owner_identity"), f"{label}[].owner_identity", max_len=64)
        actor = spec.get("actor_identity")
        if actor is not None:
            actor = _text(actor, f"{label}[].actor_identity", max_len=64)
        expect = spec.get("expect", "deny")
        if expect not in {"deny", "allow"}:
            raise ScenarioValidationError(f"{label}[].expect must be deny or allow")
        statuses = spec.get("deny_statuses", list(_DENY_STATUSES_DEFAULT))
        if not isinstance(statuses, list) or not statuses or any(not _is_int(s) for s in statuses):
            raise ScenarioValidationError(f"{label}[].deny_statuses must be nonempty ints")
        marker = spec.get("marker")
        if marker is not None:
            marker = _text(marker, f"{label}[].marker", max_len=256)
        return {
            "type": kind,
            "owner_identity": owner,
            "actor_identity": actor,
            "expect": expect,
            "deny_statuses": [int(s) for s in statuses[:20]],
            "marker": marker,
        }
    if kind == "state_transition":
        _check_keys(spec, {"type", "variable", "from", "to", "equals"}, label)
        var = spec.get("variable")
        if not isinstance(var, str) or not _VAR_NAME_RE.fullmatch(var):
            raise ScenarioValidationError(f"{label}[].variable is not a valid variable name")
        entry = {"type": kind, "variable": var}
        for key in ("from", "to", "equals"):
            if key in spec:
                val = spec[key]
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    val = str(val)
                if not isinstance(val, str):
                    raise ScenarioValidationError(f"{label}[].{key} must be a string")
                entry[key] = val
        if "to" not in entry and "equals" not in entry:
            raise ScenarioValidationError(f"{label} needs to or equals")
        return entry
    # variable assertion
    _check_keys(
        spec,
        {"type", "name", "equals", "not_equals", "contains", "not_contains", "matches", "in", "not_in"},
        label,
    )
    name = spec.get("name")
    if not isinstance(name, str) or not _VAR_NAME_RE.fullmatch(name):
        raise ScenarioValidationError(f"{label}[].name is not a valid variable name")
    entry = _validate_comparison(spec, f"{label}[]")
    entry["name"] = name
    return entry


def _validate_race_assertions(raw: Any, label: str) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_ASSERTIONS:
        raise ScenarioValidationError(f"{label} must be a list of at most {MAX_ASSERTIONS} items")
    out: list[dict[str, Any]] = []
    metrics = {
        "success_count",
        "conflict_count",
        "error_count",
        "completed_count",
        "distinct_statuses",
        "duplicate_success_bodies",
    }
    ops = {"lte", "lt", "gte", "gt", "eq", "ne"}
    for item in raw:
        spec = _require_mapping(item, f"{label}[]")
        _check_keys(spec, {"type", "mode", "metric", "op", "value", "max", "min"}, f"{label}[]")
        kind = spec.get("type", "metric")
        if kind in {"single_success", "duplicate_success"}:
            limit = spec.get("max", spec.get("value", 1))
            if not _is_int(limit) or limit < 0 or limit > MAX_PARALLEL_COUNT:
                raise ScenarioValidationError(f"{label}[] {kind} max must be 0..{MAX_PARALLEL_COUNT}")
            metric = "success_count" if kind == "single_success" else "duplicate_success_bodies"
            out.append({"type": kind, "metric": metric, "op": "lte", "value": limit})
        else:
            metric = spec.get("metric")
            if metric not in metrics:
                raise ScenarioValidationError(f"{label}[].metric is not supported: {metric!r}")
            op = spec.get("op", "lte")
            if op not in ops:
                raise ScenarioValidationError(f"{label}[].op is not supported: {op!r}")
            value = spec.get("value")
            if not _is_int(value):
                raise ScenarioValidationError(f"{label}[].value must be an integer")
            out.append({"type": "metric", "metric": metric, "op": op, "value": value})
    return out


def _validate_parallel(raw: Any, label: str, allowed_methods: set[str], max_workers: int) -> dict[str, Any]:
    spec = _require_mapping(raw, label)
    _check_keys(
        spec,
        {
            "count",
            "requests",
            "request",
            "identity",
            "barrier",
            "max_workers",
            "extract",
            "assert",
            "race_assertions",
        },
        label,
    )
    barrier = spec.get("barrier", True)
    if not isinstance(barrier, bool):
        raise ScenarioValidationError(f"{label}.barrier must be a boolean")
    workers = spec.get("max_workers", min(MAX_PARALLEL_WORKERS, max_workers))
    if not _is_int(workers) or workers < 1 or workers > MAX_PARALLEL_WORKERS or workers > max_workers:
        raise ScenarioValidationError(f"{label}.max_workers must be 1..{min(MAX_PARALLEL_WORKERS, max_workers)}")
    if "requests" in spec:
        raw_list = spec["requests"]
        if not isinstance(raw_list, list) or not raw_list or len(raw_list) > MAX_PARALLEL_COUNT:
            raise ScenarioValidationError(f"{label}.requests must contain 1..{MAX_PARALLEL_COUNT} requests")
        requests = [
            _validate_request(item, f"{label}.requests[{i}]", allowed_methods=allowed_methods)
            for i, item in enumerate(raw_list)
        ]
        count = len(requests)
        if "count" in spec and (not _is_int(spec["count"]) or spec["count"] != count):
            raise ScenarioValidationError(f"{label}.count disagrees with requests length")
        if "request" in spec:
            raise ScenarioValidationError(f"{label} must not set both request and requests")
    else:
        if "request" not in spec:
            raise ScenarioValidationError(f"{label} requires request or requests")
        count = spec.get("count", 1)
        if not _is_int(count) or count < 1 or count > MAX_PARALLEL_COUNT:
            raise ScenarioValidationError(f"{label}.count must be 1..{MAX_PARALLEL_COUNT}")
        one = _validate_request(spec["request"], f"{label}.request", allowed_methods=allowed_methods)
        requests = [dict(one) for _ in range(count)]
    if barrier and count > workers:
        raise ScenarioValidationError(
            f"{label}.barrier requires count ({count}) <= max_workers ({workers}) to avoid deadlock"
        )
    identity = spec.get("identity")
    if identity is not None and (not isinstance(identity, str) or not _NAME_RE.fullmatch(identity)):
        raise ScenarioValidationError(f"{label}.identity is invalid: {identity!r}")
    return {
        "count": count,
        "requests": requests,
        "identity": identity,
        "barrier": barrier,
        "max_workers": workers,
        "extract": _validate_extract(spec.get("extract"), f"{label}.extract"),
        "assert": _validate_assertions(spec.get("assert"), f"{label}.assert"),
        "race_assertions": _validate_race_assertions(spec.get("race_assertions"), f"{label}.race_assertions"),
    }


def _validate_step(raw: Any, index: int, allowed_methods: set[str], max_workers: int) -> dict[str, Any]:
    label = f"steps[{index}]"
    step = _require_mapping(raw, label)
    parallel_keys = {"count", "requests", "barrier", "max_workers", "race_assertions"}
    if "parallel" in step:
        _check_keys(step, {"name", "parallel", "identity", "extract", "assert"}, label)
        name = _text(step.get("name", f"parallel_{index}"), f"{label}.name", max_len=64)
        if not _NAME_RE.fullmatch(name):
            raise ScenarioValidationError(f"{label}.name is not a valid identifier")
        # Identity/extract/assert can live on the parallel object or the step wrapper.
        parallel_raw = _require_mapping(step["parallel"], f"{label}.parallel")
        merged = dict(parallel_raw)
        for shared in ("identity", "extract", "assert"):
            if shared in step:
                if shared in merged:
                    raise ScenarioValidationError(f"{label} sets {shared} twice")
                merged[shared] = step[shared]
        return {
            "index": index,
            "name": name,
            "kind": "parallel",
            "identity": None,
            "parallel": _validate_parallel(merged, f"{label}.parallel", allowed_methods, max_workers),
        }
    if parallel_keys & set(step):
        raise ScenarioValidationError(f"{label} parallel options require a 'parallel' object")
    _check_keys(step, {"name", "identity", "request", "extract", "assert"}, label)
    name = _text(step.get("name", f"step_{index}"), f"{label}.name", max_len=64)
    if not _NAME_RE.fullmatch(name):
        raise ScenarioValidationError(f"{label}.name is not a valid identifier")
    identity = step.get("identity", "anonymous")
    if not isinstance(identity, str) or not _NAME_RE.fullmatch(identity):
        raise ScenarioValidationError(f"{label}.identity is invalid: {identity!r}")
    if "request" not in step:
        raise ScenarioValidationError(f"{label} requires request")
    return {
        "index": index,
        "name": name,
        "kind": "request",
        "identity": identity,
        "request": _validate_request(step["request"], f"{label}.request", allowed_methods=allowed_methods),
        "extract": _validate_extract(step.get("extract"), f"{label}.extract"),
        "assert": _validate_assertions(step.get("assert"), f"{label}.assert"),
    }


def parse_scenario(raw: Any) -> dict[str, Any]:
    """Strictly validate a scenario dict and return a normalized plan."""
    spec = _require_mapping(raw, "scenario")
    _check_keys(
        spec,
        {
            "name",
            "base_url",
            "identities",
            "variables",
            "allowed_methods",
            "max_steps",
            "max_body_bytes",
            "max_response_bytes",
            "max_parallel_workers",
            "timeout_seconds",
            "steps",
            "follow_redirects",
        },
        "scenario",
    )
    name = _text(spec.get("name", "scenario"), "scenario.name", max_len=64)
    if spec.get("follow_redirects") not in (None, False):
        raise ToolSafetyError("stateful scenario engine never follows redirects")
    base_url = spec.get("base_url")
    if base_url is not None:
        base_url = _text(base_url, "scenario.base_url", max_len=2048).rstrip("/")
    allowed_raw = spec.get("allowed_methods", ["GET"])
    if not isinstance(allowed_raw, list) or not allowed_raw or len(allowed_raw) > len(SAFE_METHODS):
        raise ScenarioValidationError("scenario.allowed_methods must be a short nonempty list")
    allowed_methods: set[str] = set()
    for method in allowed_raw:
        if not isinstance(method, str) or method.strip().upper() not in SAFE_METHODS:
            raise ScenarioValidationError(f"scenario.allowed_methods contains invalid method: {method!r}")
        allowed_methods.add(method.strip().upper())

    def bounded_int(key: str, default: int, lo: int, hi: int) -> int:
        value = spec.get(key, default)
        if not _is_int(value) or value < lo or value > hi:
            raise ScenarioValidationError(f"scenario.{key} must be an integer in {lo}..{hi}")
        return int(value)

    max_steps = bounded_int("max_steps", 25, 1, MAX_STEPS)
    max_body_bytes = bounded_int("max_body_bytes", 16384, 1, MAX_BODY_BYTES)
    max_response_bytes = bounded_int("max_response_bytes", 65536, 1, MAX_RESPONSE_BYTES)
    max_parallel_workers = bounded_int("max_parallel_workers", 4, 1, MAX_PARALLEL_WORKERS)
    timeout = spec.get("timeout_seconds", 10.0)
    if not _is_number(timeout) or not (0.1 <= float(timeout) <= MAX_TIMEOUT):
        raise ScenarioValidationError(f"scenario.timeout_seconds must be in 0.1..{MAX_TIMEOUT}")
    steps_raw = spec.get("steps")
    if not isinstance(steps_raw, list) or not steps_raw:
        raise ScenarioValidationError("scenario.steps must be a nonempty list")
    if len(steps_raw) > max_steps or len(steps_raw) > MAX_STEPS:
        raise ScenarioValidationError(
            f"scenario has {len(steps_raw)} steps (max_steps={max_steps}, hard max {MAX_STEPS})"
        )
    identities = _validate_identities(spec.get("identities"))
    variables = _validate_variables(spec.get("variables"), "scenario.variables")
    steps = [
        _validate_step(step, i, allowed_methods, max_parallel_workers)
        for i, step in enumerate(steps_raw)
    ]
    for step in steps:
        if step["kind"] == "request":
            if step["identity"] not in identities:
                raise ScenarioValidationError(f"step {step['name']!r} references unknown identity {step['identity']!r}")
        else:
            ident = step["parallel"]["identity"] or "anonymous"
            if ident not in identities:
                raise ScenarioValidationError(f"step {step['name']!r} references unknown identity {ident!r}")
    return {
        "name": name,
        "base_url": base_url,
        "identities": identities,
        "variables": variables,
        "allowed_methods": allowed_methods,
        "max_steps": max_steps,
        "max_body_bytes": max_body_bytes,
        "max_response_bytes": max_response_bytes,
        "max_parallel_workers": max_parallel_workers,
        "timeout_seconds": float(timeout),
        "steps": steps,
    }


# ---------------------------------------------------------------------------
# Substitution and extraction helpers
# ---------------------------------------------------------------------------
def _check_strict_refs(template: str, label: str) -> list[str]:
    if not isinstance(template, str):
        raise ScenarioValidationError(f"{label} must be a string")
    names: list[str] = []
    pos = 0
    while True:
        start = template.find("${", pos)
        if start < 0:
            break
        match = _VAR_REF_RE.match(template, start)
        if not match:
            raise ScenarioValidationError(f"{label} contains an invalid or expression-like variable reference")
        names.append(match.group(1))
        pos = match.end()
    return names


class _SubstitutionContext:
    def __init__(self, variables: dict[str, str], secret_names: set[str]) -> None:
        self.variables = variables
        self.secret_names = secret_names

    def _value(self, name: str, label: str) -> str:
        if name not in self.variables:
            raise ScenarioValidationError(f"{label} references unknown variable {name!r}")
        value = self.variables[name]
        if not isinstance(value, str):
            value = str(value)
        if len(value.encode("utf-8")) > MAX_VAR_VALUE_BYTES:
            raise ScenarioValidationError(f"variable {name!r} exceeds {MAX_VAR_VALUE_BYTES} bytes")
        return value

    def substitute(self, template: str, label: str, *, mode: str) -> str:
        _check_strict_refs(template, label)

        def repl(match: re.Match[str]) -> str:
            name = match.group(1)
            value = self._value(name, label)
            if mode == "json":
                return value
            if mode == "header":
                if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
                    raise ToolSafetyError(f"{label}: variable {name!r} contains control characters for header")
                return value
            if mode == "url":
                if not _URL_SAFE_VALUE_RE.fullmatch(value):
                    raise ToolSafetyError(
                        f"{label}: variable {name!r} contains characters unsafe for URL substitution"
                    )
                return value
            if mode == "body":
                if "\x00" in value:
                    raise ToolSafetyError(f"{label}: variable {name!r} contains NUL for body")
                return value
            raise ScenarioValidationError(f"{label}: unsupported substitution mode {mode!r}")

        result = _VAR_REF_RE.sub(repl, template)
        if len(result.encode("utf-8")) > MAX_BODY_BYTES * 4:
            raise ToolSafetyError(f"{label} exceeds substitution bound")
        return result

    def substitute_json(self, value: Any, label: str, depth: int = 0) -> Any:
        if depth > 20:
            raise ScenarioValidationError(f"{label} JSON nesting exceeds bound")
        if isinstance(value, str):
            return self.substitute(value, label, mode="json")
        if isinstance(value, list):
            return [self.substitute_json(item, label, depth + 1) for item in value]
        if isinstance(value, Mapping):
            return {str(k): self.substitute_json(v, label, depth + 1) for k, v in value.items()}
        return value


def _json_path_get(value: Any, path: str) -> tuple[bool, Any]:
    """Resolve a strict dotted/indexed JSON path without code execution."""
    tokens: list[Any] = []
    for part in path.split("."):
        if not part:
            return False, None
        pos = 0
        while pos < len(part):
            if part[pos] == "[":
                end = part.find("]", pos)
                if end < 0:
                    return False, None
                index_text = part[pos + 1 : end]
                if not index_text.isdigit() or len(index_text) > 4:
                    return False, None
                tokens.append(int(index_text))
                pos = end + 1
            else:
                end = part.find("[", pos)
                key = part[pos:] if end < 0 else part[pos:end]
                if not key or any(ch in key for ch in "\"'*$ /\\"):
                    return False, None
                tokens.append(key)
                pos = len(part) if end < 0 else end
    current = value
    for depth, token in enumerate(tokens):
        if depth > MAX_JSON_DEPTH:
            return False, None
        if isinstance(token, int):
            if not isinstance(current, list) or token >= len(current):
                return False, None
            current = current[token]
        else:
            if not isinstance(current, dict) or token not in current:
                return False, None
            current = current[token]
    return True, current


def _parse_set_cookies(headers: Mapping[str, list[str]]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for raw in headers.get("set-cookie", []):
        first = str(raw).split(";", 1)[0].strip()
        if "=" not in first:
            continue
        name, value = first.split("=", 1)
        name = name.strip()
        if not _COOKIE_NAME_RE.fullmatch(name):
            continue
        out.append((name, value.strip()))
    return out


def _extract_value(spec: Mapping[str, Any], result: Mapping[str, Any]) -> tuple[bool, Optional[str], str]:
    """Return (found, value, reason) for one extraction spec."""
    source = spec["source"]
    status = int(result.get("status") or 0)
    headers: Mapping[str, list[str]] = result.get("headers") or {}
    body: str = result.get("body") or ""
    if source == "status":
        return (status > 0, str(status) if status > 0 else None, "no_status")
    if source == "header":
        values = headers.get(spec["header"]) or []
        if not values:
            return False, None, "header_missing"
        return True, str(values[0]).strip(), "ok"
    if source == "cookie":
        for name, value in result.get("set_cookies") or []:
            if name == spec["cookie"]:
                return True, value, "ok"
        return False, None, "cookie_missing"
    if source == "json":
        try:
            doc = json.loads(body)
        except (ValueError, TypeError):
            return False, None, "json_invalid"
        found, value = _json_path_get(doc, spec["path"])
        if not found:
            return False, None, "json_path_missing"
        if isinstance(value, bool):
            return True, "true" if value else "false", "ok"
        if isinstance(value, (str, int, float)):
            return True, str(value), "ok"
        return False, None, "json_path_not_scalar"
    if source in {"regex", "html", "text"}:
        try:
            match = re.search(spec["pattern"], body)
        except re.error:
            return False, None, "regex_invalid"
        if not match:
            return False, None, "regex_no_match"
        group = spec.get("group", 0)
        try:
            value = match.group(group)
        except (IndexError, re.error):
            return False, None, "regex_group_missing"
        if value is None:
            return False, None, "regex_group_unmatched"
        return True, value, "ok"
    return False, None, "unsupported_source"


def _extract_all(
    specs: list[dict[str, Any]],
    result: Mapping[str, Any],
    *,
    required_ok: bool = True,
    copy_index: Optional[int] = None,
) -> tuple[list[dict[str, Any]], dict[str, str], bool]:
    """Run extraction specs, returning (report, values, required_ok_after)."""
    report: list[dict[str, Any]] = []
    values: dict[str, str] = {}
    for spec in specs:
        found, raw_value, reason = _extract_value(spec, result)
        name = spec["name"]
        if copy_index is not None:
            name = name.replace("{copy}", str(copy_index))
        safe_name = name[:64]
        if found and raw_value is not None:
            max_len = spec.get("max_len", MAX_VAR_VALUE_BYTES)
            value = raw_value[:max_len]
            if not value:
                found, reason = False, "empty_value"
            else:
                values[name] = value
                report.append(
                    {
                        "name": safe_name,
                        "secret": spec["secret"],
                        "required": spec.get("required", True),
                        "ok": True,
                        "source": spec["source"],
                    }
                )
                continue
        report.append(
            {
                "name": safe_name,
                "secret": spec["secret"],
                "required": spec.get("required", True),
                "ok": False,
                "source": spec["source"],
                "error": reason,
            }
        )
        if spec.get("required", True):
            required_ok = False
    return report, values, required_ok


# ---------------------------------------------------------------------------
# Assertions / oracles
# ---------------------------------------------------------------------------
def _compare_values(actual: Any, spec: Mapping[str, Any]) -> bool:
    passed = True
    if "equals" in spec:
        expected = spec["equals"]
        passed = passed and (actual == expected or (actual is not None and str(actual) == str(expected)))
    if "not_equals" in spec:
        expected = spec["not_equals"]
        passed = passed and not (actual == expected or (actual is not None and str(actual) == str(expected)))
    if "in" in spec:
        options = {str(v) for v in spec["in"]}
        passed = passed and (actual is not None and str(actual) in options)
    if "not_in" in spec:
        options = {str(v) for v in spec["not_in"]}
        passed = passed and (actual is None or str(actual) not in options)
    if "contains" in spec:
        passed = passed and (actual is not None and str(spec["contains"]) in str(actual))
    if "not_contains" in spec:
        passed = passed and (actual is None or str(spec["not_contains"]) not in str(actual))
    if "matches" in spec:
        passed = passed and (actual is not None and re.search(str(spec["matches"]), str(actual)) is not None)
    numeric = actual if _is_number(actual) else (int(actual) if isinstance(actual, str) and actual.lstrip("-").isdigit() else None)
    for key, cmp_fn in (
        ("lt", lambda a, b: a < b),
        ("lte", lambda a, b: a <= b),
        ("gt", lambda a, b: a > b),
        ("gte", lambda a, b: a >= b),
    ):
        if key in spec:
            bound = spec[key]
            passed = passed and numeric is not None and _is_number(bound) and cmp_fn(float(numeric), float(bound))
    if "exists" in spec:
        want = bool(spec["exists"])
        passed = passed and (actual is not None) == want
    return passed


def _eval_assertion(
    spec: Mapping[str, Any],
    result: Mapping[str, Any],
    *,
    identity: str,
    variables: Mapping[str, str],
    var_history: Mapping[str, list[str]],
    scrubber: _SecretScrubber,
) -> dict[str, Any]:
    kind = spec["type"]
    status = int(result.get("status") or 0)
    headers: Mapping[str, list[str]] = result.get("headers") or {}
    body: str = result.get("body") or ""
    passed = False
    detail = ""
    if kind == "status":
        passed = _compare_values(status, spec)
        detail = f"status={status}"
    elif kind == "header":
        values = headers.get(spec["header"]) or []
        actual = ", ".join(values) if values else None
        passed = _compare_values(actual, spec)
        detail = f"header {spec['header']} present={bool(values)}"
    elif kind == "json":
        try:
            doc = json.loads(body)
        except (ValueError, TypeError):
            doc = None
            found = False
        else:
            found, value = _json_path_get(doc, spec["path"])
            actual = value
        if not found:
            passed = bool(spec.get("exists") is False)
            detail = f"json path {spec['path']} missing"
        else:
            if isinstance(actual, (dict, list)):
                actual = json.dumps(actual, sort_keys=True, separators=(",", ":"))
            passed = _compare_values(actual, spec)
            detail = f"json path {spec['path']} matched={passed}"
    elif kind == "text":
        passed = _compare_values(body, spec)
        detail = f"text assertion matched={passed}"
    elif kind == "auth_state":
        expect = spec["expect"]
        deny = set(spec["deny_statuses"])
        if expect in {"authenticated", "allow"}:
            passed = 200 <= status < 300
        else:
            passed = status in deny
        detail = f"auth_state expect={expect} status={status} passed={passed}"
    elif kind == "tenant_boundary":
        expect = spec["expect"]
        marker_present = bool(spec.get("marker")) and spec["marker"] in body
        if expect == "allow":
            passed = 200 <= status < 300 and (spec.get("marker") is None or marker_present)
            detail = f"tenant allow owner={spec['owner_identity']} status={status} marker_present={marker_present}"
        else:
            passed = status in set(spec["deny_statuses"]) and not marker_present
            detail = (
                f"tenant deny owner={spec['owner_identity']} actor={identity} "
                f"status={status} marker_present={marker_present}"
            )
    elif kind == "state_transition":
        var = spec["variable"]
        current = variables.get(var)
        history = list(var_history.get(var) or [])
        previous = history[-2] if len(history) >= 2 else None
        passed = current is not None
        if "from" in spec:
            passed = passed and previous is not None and previous == spec["from"]
        target = spec.get("to", spec.get("equals"))
        if target is not None:
            passed = passed and current == target
        detail = f"state_transition variable={var} present={current is not None} passed={passed}"
    elif kind == "variable":
        name = spec["name"]
        current = variables.get(name)
        passed = _compare_values(current, spec)
        detail = f"variable {name} present={current is not None} passed={passed}"
    return {
        "type": kind,
        "passed": bool(passed),
        "detail": scrubber.scrub(detail),
    }


def _eval_race_assertions(
    specs: list[dict[str, Any]], observation: Mapping[str, Any]
) -> list[dict[str, Any]]:
    import operator

    ops = {
        "lte": operator.le,
        "lt": operator.lt,
        "gte": operator.ge,
        "gt": operator.gt,
        "eq": operator.eq,
        "ne": operator.ne,
    }
    out: list[dict[str, Any]] = []
    for spec in specs:
        metric = spec["metric"]
        actual = observation.get(metric, 0)
        passed = bool(ops[spec["op"]](actual, spec["value"]))
        out.append(
            {
                "type": spec.get("type", "metric"),
                "metric": metric,
                "op": spec["op"],
                "value": spec["value"],
                "actual": actual,
                "passed": passed,
            }
        )
    return out


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------
class _StatefulScenarioEngineBase:
    """Scope-gated deterministic stateful scenario executor."""

    def __init__(
        self,
        *,
        http_fetcher: Optional[Fetcher] = None,
        proxy_url: str = "",
        safe_harbor_headers: Optional[Mapping[str, str]] = None,
        throttle_seconds: float = 0.25,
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
                    "StatefulScenarioEngine refuses unproxied network access: "
                    "set loopback proxy_url or inject http_fetcher"
                )
            if not self.safe_harbor_headers:
                raise ToolSafetyError(
                    "StatefulScenarioEngine requires non-empty safe_harbor_headers "
                    "when using live proxy transport"
                )
            self.http_fetcher = self._proxied_fetcher(self.proxy_url)
        self.throttle_seconds = max(0.0, float(throttle_seconds))

    @staticmethod
    def _proxied_fetcher(proxy_url: str) -> Fetcher:
        try:
            parsed = urllib.parse.urlparse(proxy_url)
            parsed_port = parsed.port
        except ValueError as exc:
            raise ToolSafetyError(
                f"StatefulScenarioEngine proxy_url must be loopback with port, got {proxy_url!r}"
            ) from exc
        if (
            parsed.scheme not in ("http", "https")
            or (parsed.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1")
            or not parsed_port
        ):
            raise ToolSafetyError(
                f"StatefulScenarioEngine proxy_url must be loopback with port, got {proxy_url!r}"
            )
        handler = _MandatoryProxyHandler({"http": proxy_url, "https": proxy_url})
        opener = urllib.request.build_opener(handler, _NoRedirectHandler())

        def _fetch(
            url: str,
            *,
            method: str = "GET",
            headers: Optional[Mapping[str, str]] = None,
            body: Optional[bytes | str] = None,
            timeout: int = 12,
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

    @staticmethod
    def _require_program_eligible(program: ProgramDetail, *, now: Optional[datetime] = None) -> None:
        if not program.allow_active_testing:
            raise ToolSafetyError(f"program {program.program_key!r} does not allow active testing")
        if not (program.cash_paying and program.cash_bounty_verified):
            raise ToolSafetyError(f"program {program.program_key!r} is not verified cash-paying")
        if str(program.summary.submission_state).lower() not in ("open", "active"):
            raise ToolSafetyError(f"program {program.program_key!r} submission_state is not open/active")
        if not program.policy_evidence or not program.policy_evidence.strip():
            raise ToolSafetyError(f"program {program.program_key!r} is missing policy_evidence")
        if program.verified_at is None or program.verified_at.tzinfo is None:
            raise ToolSafetyError(f"program {program.program_key!r} missing timezone-aware verified_at")
        age = (now or utc_now()) - program.verified_at
        if age < timedelta(0) or age > MAX_SCOPE_AGE:
            raise ToolSafetyError(f"program {program.program_key!r} scope verification is stale ({age})")

    @staticmethod
    def _validate_grant_doc(
        raw: Mapping[str, Any],
        program: Optional[ProgramDetail],
        *,
        now: datetime,
        workspace: Any = ".",
    ) -> dict[str, Any]:
        grant = _require_mapping(raw, "grant")
        if grant.get("owner_approved") is not True:
            raise ToolSafetyError("grant must carry owner_approved: true")
        evidence = grant.get("policy_evidence")
        if not isinstance(evidence, str) or not evidence.strip():
            raise ToolSafetyError("grant must quote policy_evidence")
        granted_at = _parse_stamp(grant.get("granted_at"), "grant.granted_at")
        has_persistent_marker = (
            grant.get("persistent") is True
            or grant.get("approval_source") is not None
            or grant.get("blanket_approval") is not None
        )
        persistent = False
        if "expires_at" in grant:
            if has_persistent_marker:
                raise ToolSafetyError(
                    "grant cannot mix expires_at with persistent/blanket approval markers"
                )
            if active_grant.blanket_approval_present(workspace):
                raise ToolSafetyError(
                    "persistent blanket approval is active; expiring grant fallback is disabled"
                )
            expires_at = _parse_stamp(grant.get("expires_at"), "grant.expires_at")
            if expires_at <= granted_at:
                raise ToolSafetyError("grant expiry must be after granted_at")
            if expires_at - granted_at > MAX_GRANT_AGE:
                raise ToolSafetyError("grant lifetime exceeds 72h maximum")
            if now >= expires_at:
                raise ToolSafetyError("grant is expired")
            if (granted_at - now) > timedelta(minutes=5):
                raise ToolSafetyError("grant is dated in the future")
        else:
            persistent = True
            if grant.get("persistent") is not True:
                raise ToolSafetyError("persistent grant must carry persistent: true")
            if (
                grant.get("approval_source") != active_grant.BLANKET_APPROVAL_NAME
                and grant.get("blanket_approval") != active_grant.BLANKET_APPROVAL_NAME
            ):
                raise ToolSafetyError(
                    f"persistent grant must reference {active_grant.BLANKET_APPROVAL_NAME}"
                )
            if (granted_at - now) > timedelta(minutes=5):
                raise ToolSafetyError("grant is dated in the future")
        if program is not None:
            raw_key = grant.get("program_key")
            if raw_key is not None:
                if str(raw_key).strip().lower() != program.program_key.lower():
                    raise ToolSafetyError("grant program_key does not match program")
            raw_prog = grant.get("program")
            if isinstance(raw_prog, str) and raw_prog.strip():
                handle = program.program_key.split(":", 1)[-1].lower()
                if raw_prog.strip().lower() not in (handle, program.program_key.lower()):
                    raise ToolSafetyError("grant program does not match program")
        in_scope = grant.get("in_scope")
        if not isinstance(in_scope, list) or not in_scope:
            raise ToolSafetyError("grant.in_scope must name at least one host")
        hosts: list[str] = []
        for host in in_scope:
            if not isinstance(host, str) or not host.strip() or "://" in host or " " in host:
                raise ToolSafetyError(f"grant.in_scope has invalid host: {host!r}")
            hosts.append(host.strip().lower())
        assets_raw = grant.get("eligible_http_assets")
        if not isinstance(assets_raw, list) or not assets_raw:
            raise ToolSafetyError("grant.eligible_http_assets must name at least one asset")
        assets: list[dict[str, Any]] = []
        for item in assets_raw:
            if not isinstance(item, Mapping):
                raise ToolSafetyError("grant eligible asset must be an object")
            origin = item.get("origin")
            if not isinstance(origin, str) or not origin.startswith("https://"):
                raise ToolSafetyError(f"grant asset origin must be https://: {origin!r}")
            parsed = urllib.parse.urlsplit(origin)
            if (
                parsed.scheme != "https"
                or parsed.netloc != origin[len("https://") :]
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.port is not None
                or parsed.path
                or parsed.query
                or parsed.fragment
            ):
                raise ToolSafetyError(f"grant asset origin must be bare https origin: {origin!r}")
            paths = item.get("paths")
            if not isinstance(paths, list) or not paths:
                raise ToolSafetyError(f"grant asset {origin} needs path prefixes")
            for prefix in paths:
                if (
                    not isinstance(prefix, str)
                    or not prefix.startswith("/")
                    or not prefix.endswith("/")
                    or any(ch in prefix for ch in "\\?#%")
                    or ".." in prefix.split("/")
                    or "//" in prefix
                ):
                    raise ToolSafetyError(f"grant asset path prefix is invalid: {prefix!r}")
            excluded = item.get("excluded_paths") or []
            if not isinstance(excluded, list):
                raise ToolSafetyError("grant excluded_paths must be a list")
            for prefix in excluded:
                if not isinstance(prefix, str) or not prefix.startswith("/") or not prefix.endswith("/"):
                    raise ToolSafetyError(f"grant excluded path prefix is invalid: {prefix!r}")
            methods_raw = item.get("methods")
            if methods_raw is None:
                methods = ["GET", "HEAD"]
            elif isinstance(methods_raw, list) and methods_raw:
                methods = []
                for method in methods_raw:
                    if not isinstance(method, str) or method.strip().upper() not in SAFE_METHODS:
                        raise ToolSafetyError(f"grant asset method is invalid: {method!r}")
                    methods.append(method.strip().upper())
            else:
                raise ToolSafetyError("grant asset methods must be a nonempty list")
            assets.append(
                {
                    "origin": origin.rstrip("/").lower(),
                    "paths": list(paths),
                    "excluded_paths": list(excluded),
                    "bounty_eligible": item.get("bounty_eligible") is True,
                    "methods": methods,
                }
            )
        if not any(asset["bounty_eligible"] for asset in assets):
            raise ToolSafetyError("at least one grant asset must be bounty_eligible")
        rate_limits = grant.get("rate_limits")
        if persistent:
            try:
                checked = active_grant.validate_persistent_grant(
                    grant,
                    workspace=workspace,
                    program_key=program.program_key if program is not None else None,
                    now=now,
                    assets=assets,
                )
            except active_grant.GrantError as exc:
                raise ToolSafetyError(f"grant invalid: {exc}") from exc
            rate_limits = checked["rate_limits"]
        interval = 0.0
        if isinstance(rate_limits, Mapping):
            rps = rate_limits.get("requests_per_second")
            min_int = rate_limits.get("min_interval_seconds")
            if rps is not None:
                if not _is_number(rps) or rps <= 0:
                    raise ToolSafetyError("grant requests_per_second must be positive")
                interval = max(interval, 1.0 / float(rps))
            if min_int is not None:
                if not _is_number(min_int) or min_int <= 0:
                    raise ToolSafetyError("grant min_interval_seconds must be positive")
                interval = max(interval, float(min_int))
        return {"hosts": hosts, "assets": assets, "min_interval": interval}

    def _authorize_target(
        self,
        url: str,
        method: str,
        *,
        program: Optional[ProgramDetail],
        grant_doc: Optional[dict[str, Any]],
        active_auth: Optional[ActiveGrantConfig],
        now: datetime,
    ) -> None:
        if program is None and grant_doc is None and active_auth is None:
            raise ToolSafetyError("no authorization provided; refusing request")
        if not isinstance(url, str) or not url.strip():
            raise ToolSafetyError(f"invalid target URL {url!r}")
        raw = url.strip()
        if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw):
            raise ToolSafetyError("target URL contains whitespace, control or non-ASCII characters")
        try:
            parsed = urllib.parse.urlsplit(raw)
            parsed_port = parsed.port
        except ValueError as exc:
            raise ToolSafetyError(f"target URL is malformed: {raw!r}") from exc
        if parsed.scheme.lower() != "https":
            raise ToolSafetyError("target URL must use https")
        if not parsed.hostname:
            raise ToolSafetyError("target URL must include a hostname")
        if parsed.username is not None or parsed.password is not None:
            raise ToolSafetyError("target URL credentials are not permitted")
        if parsed_port is not None:
            raise ToolSafetyError("target URL must not specify an explicit port")
        if parsed.fragment:
            raise ToolSafetyError("target URL must not carry a fragment")
        if parsed.query and len(parsed.query) > MAX_QUERY_LEN:
            raise ToolSafetyError(f"target URL query exceeds {MAX_QUERY_LEN} characters")
        try:
            path = safe_path(parsed)
        except ValueError as exc:
            raise ToolSafetyError(f"target URL has an unsafe path: {exc}") from exc
        if method not in SAFE_METHODS:
            raise ToolSafetyError(f"HTTP method {method!r} is not permitted")
        if program is not None:
            self._require_program_eligible(program, now=now)
            if not _url_in_program_scope(raw, program):
                raise ToolSafetyError(f"URL {raw!r} is NOT in scope for {program.program_key!r}")
        if grant_doc is not None:
            host = (parsed.hostname or "").lower()
            if host not in grant_doc["hosts"]:
                raise ToolSafetyError(f"host {host!r} is not in grant.in_scope")
            origin = f"https://{host}"
            candidates = [
                asset
                for asset in grant_doc["assets"]
                if asset["origin"] == origin and any(path.startswith(p) for p in asset["paths"])
            ]
            if not candidates:
                raise ToolSafetyError("target URL is not an eligible grant asset")
            if any(path.startswith(p) for asset in candidates for p in asset["excluded_paths"]):
                raise ToolSafetyError("target URL is an excluded grant path")
            permitted: set[str] = set()
            for asset in candidates:
                permitted.update(asset["methods"])
            if method not in permitted:
                raise ToolSafetyError(
                    f"method {method} is not authorized by grant (permitted: {', '.join(sorted(permitted))})"
                )
        if active_auth is not None:
            active_auth.validate_target_url(raw)

    def _preflight_request(
        self,
        request: Mapping[str, Any],
        scenario: Mapping[str, Any],
        *,
        program: Optional[ProgramDetail],
        grant_doc: Optional[dict[str, Any]],
        active_auth: Optional[ActiveGrantConfig],
        now: datetime,
        label: str,
    ) -> None:
        method = request["method"]
        if request["target_key"] == "url":
            template = request["target"]
            if "${" in template:
                _check_strict_refs(template, label)
                if any(ch in template for ch in "\r\n\t \\#"):
                    raise ToolSafetyError(f"{label} contains unsafe characters")
                if not template.startswith("https://"):
                    raise ToolSafetyError(f"{label} must use https")
                return
            url = template
        else:
            base = scenario.get("base_url")
            if not base:
                raise ScenarioValidationError(f"{label} uses path but scenario.base_url is missing")
            template = request["target"]
            _check_strict_refs(template, label)
            url = f"{base}{template}"
            if "${" in url:
                if any(ch in template for ch in "\r\n\t \\#"):
                    raise ToolSafetyError(f"{label} contains unsafe path characters")
                return
        self._authorize_target(
            url, method, program=program, grant_doc=grant_doc, active_auth=active_auth, now=now
        )

    def _preflight(
        self,
        scenario: Mapping[str, Any],
        *,
        program: Optional[ProgramDetail],
        grant_doc: Optional[dict[str, Any]],
        active_auth: Optional[ActiveGrantConfig],
        now: datetime,
    ) -> None:
        for step in scenario["steps"]:
            if step["kind"] == "parallel":
                for i, request in enumerate(step["parallel"]["requests"]):
                    self._preflight_request(
                        request,
                        scenario,
                        program=program,
                        grant_doc=grant_doc,
                        active_auth=active_auth,
                        now=now,
                        label=f"step[{step['index']}].parallel.request[{i}]",
                    )
            else:
                self._preflight_request(
                    step["request"],
                    scenario,
                    program=program,
                    grant_doc=grant_doc,
                    active_auth=active_auth,
                    now=now,
                    label=f"step[{step['index']}].request",
                )

    def _build_url_and_body(
        self,
        request: Mapping[str, Any],
        scenario: Mapping[str, Any],
        ctx: _SubstitutionContext,
        label: str,
    ) -> tuple[str, Optional[str]]:
        headers_template = request["headers"]
        mode = "url"
        if request["target_key"] == "url":
            target = ctx.substitute(request["target"], label, mode=mode)
            url = target
        else:
            base = scenario.get("base_url")
            if not base:
                raise ScenarioValidationError(f"{label} uses path but scenario.base_url is missing")
            path = ctx.substitute(request["target"], label, mode=mode)
            url = f"{base}{path}"
        if request["body_kind"] == "json":
            substituted = ctx.substitute_json(request["json"], label)
            headers_template = dict(headers_template)
            if not any(k.lower() == "content-type" for k in headers_template):
                headers_template["Content-Type"] = "application/json"
            body = json.dumps(substituted, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        elif request["body_kind"] == "raw":
            body = ctx.substitute(request["body"] or "", label, mode="body")
        else:
            body = None
        del headers_template
        return url, body

    def _build_headers(
        self,
        request: Mapping[str, Any],
        identity_state: Mapping[str, Any],
        ctx: _SubstitutionContext,
        label: str,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        for name, value in identity_state["headers"].items():
            headers[name] = value
        if request["body_kind"] == "json" and not any(
            k.lower() == "content-type" for k in headers
        ) and not any(k.lower() == "content-type" for k in request["headers"]):
            headers["Content-Type"] = "application/json"
        for name, value in request["headers"].items():
            headers[name] = ctx.substitute(value, f"{label}.headers.{name}", mode="header")
        jar: Mapping[str, str] = identity_state["cookies"]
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
                raise ToolSafetyError(f"{label}: header {name!r} contains control characters")
        return {str(k): str(v) for k, v in merged.items()}

    def _fetch_once(
        self,
        *,
        url: str,
        method: str,
        headers: Mapping[str, str],
        body: Optional[str],
        scenario: Mapping[str, Any],
        limiter: Optional[RateLimiter],
        barrier: Optional[threading.Barrier] = None,
    ) -> dict[str, Any]:
        if barrier is not None:
            try:
                barrier.wait(timeout=max(10.0, scenario["timeout_seconds"] + 5.0))
            except threading.BrokenBarrierError:
                return {
                    "status": 0,
                    "headers": {},
                    "body": "",
                    "set_cookies": [],
                    "transport_error": "barrier_broken",
                }
        if limiter is not None:
            limiter.wait(urllib.parse.urlsplit(url).hostname or "")
        try:
            raw = self.http_fetcher(
                url,
                method=method,
                headers=dict(headers),
                body=body,
                timeout=scenario["timeout_seconds"],
            )
            status_raw, resp_headers, text = raw
        except (OSError, TimeoutError, ValueError):
            return {
                "status": 0,
                "headers": {},
                "body": "",
                "set_cookies": [],
                "transport_error": "transport_error",
            }
        try:
            status = int(status_raw)
        except (TypeError, ValueError):
            status = 0
        if not isinstance(text, str):
            text = "" if text is None else str(text)
        max_bytes = scenario["max_response_bytes"]
        text = text.encode("utf-8", "replace")[:max_bytes].decode("utf-8", "replace")
        hmap = _header_map(resp_headers)
        return {
            "status": status,
            "headers": hmap,
            "body": text,
            "set_cookies": _parse_set_cookies(hmap),
            "transport_error": "" if status else "no_status",
        }

    def _store_cookies(
        self,
        identity_state: dict[str, Any],
        result: Mapping[str, Any],
        scrubber: _SecretScrubber,
    ) -> None:
        jar: dict[str, str] = identity_state["cookies"]
        for name, value in result.get("set_cookies") or []:
            if not name:
                continue
            scrubber.add(value)
            if len(value.encode("utf-8")) > MAX_VAR_VALUE_BYTES:
                continue
            if name not in jar and len(jar) >= MAX_COOKIES_PER_ROLE:
                # Evict the oldest stored cookie deterministically.
                oldest = next(iter(jar))
                del jar[oldest]
            jar[name] = value[:MAX_VAR_VALUE_BYTES]

    def _store_extracted(
        self,
        values: Mapping[str, str],
        specs: list[dict[str, Any]],
        ctx: _SubstitutionContext,
        var_history: dict[str, list[str]],
        scrubber: _SecretScrubber,
    ) -> None:
        secret_by_name = {spec["name"]: spec["secret"] for spec in specs}
        for name, value in values.items():
            base_name = name.split("{copy}", 1)[0]
            secret = secret_by_name.get(name, secret_by_name.get(base_name, True))
            ctx.variables[name] = value
            del secret_by_name[name]
            history = var_history.setdefault(name, [])
            history.append(value)
            if len(history) > 20:
                del history[:-20]
            if secret:
                ctx.secret_names.add(name)
                scrubber.add(value)

    def _evidence_for(
        self, result: Mapping[str, Any], scrubber: _SecretScrubber
    ) -> dict[str, Any]:
        body_text = result.get("body") or ""
        headers: Mapping[str, list[str]] = result.get("headers") or {}
        header_names = sorted(headers)[:30]
        return {
            "status": int(result.get("status") or 0),
            "header_names": header_names,
            "body_snippet": scrubber.scrub(body_text, MAX_EVIDENCE_SNIPPET) if body_text else "",
            "response_bytes": len(body_text.encode("utf-8", "replace")),
        }

    def _run_single(
        self,
        *,
        request: Mapping[str, Any],
        identity: str,
        identity_state: dict[str, Any],
        scenario: Mapping[str, Any],
        variables: dict[str, str],
        secret_names: set[str],
        var_history: dict[str, list[str]],
        scrubber: _SecretScrubber,
        program: Optional[ProgramDetail],
        grant_doc: Optional[dict[str, Any]],
        active_auth: Optional[ActiveGrantConfig],
        now: datetime,
        limiter: Optional[RateLimiter],
        barrier: Optional[threading.Barrier],
        lock: threading.Lock,
        extract_specs: list[dict[str, Any]],
        assert_specs: list[dict[str, Any]],
        copy_index: Optional[int],
        label: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        with lock:
            ctx_vars = dict(variables)
            ctx_vars.update(identity_state["variables"])
            snapshot_secrets = set(secret_names)
        ctx = _SubstitutionContext(ctx_vars, snapshot_secrets)
        url, body = self._build_url_and_body(request, scenario, ctx, label)
        self._authorize_target(
            url,
            request["method"],
            program=program,
            grant_doc=grant_doc,
            active_auth=active_auth,
            now=now,
        )
        if body is not None and len(body.encode("utf-8")) > scenario["max_body_bytes"]:
            raise ToolSafetyError(
                f"{label} body exceeds max_body_bytes={scenario['max_body_bytes']}"
            )
        headers = self._build_headers(request, identity_state, ctx, label)
        result = self._fetch_once(
            url=url,
            method=request["method"],
            headers=headers,
            body=body,
            scenario=scenario,
            limiter=limiter,
            barrier=barrier,
        )
        abort = False
        if result["status"] > 0:
            with lock:
                self._store_cookies(identity_state, result, scrubber)
        extract_report, extracted_values, required_ok = _extract_all(
            extract_specs, result, copy_index=copy_index
        )
        with lock:
            self._store_extracted(extracted_values, extract_specs, ctx, var_history, scrubber)
            for name, value in extracted_values.items():
                variables[name] = value
        assertions = [
            _eval_assertion(
                spec,
                result,
                identity=identity,
                variables=ctx.variables,
                var_history=var_history,
                scrubber=scrubber,
            )
            for spec in assert_specs
        ]
        assertions_ok = all(item["passed"] for item in assertions)
        ok = bool(required_ok and assertions_ok and result["status"] > 0)
        if not required_ok:
            abort = True
            errors = [
                f"extraction {item['name']!r} failed: {item.get('error', 'missing')}"
                for item in extract_report
                if not item["ok"]
            ]
        else:
            errors = []
        if result["status"] == 0:
            errors.append(result.get("transport_error") or "transport_error")
        report = {
            "identity": identity,
            "method": request["method"],
            "url": _safe_url_display(url, scrubber),
            "status": int(result["status"]),
            "sent": True,
            "ok": ok,
            "extracted": extract_report,
            "assertions": assertions,
            "evidence": self._evidence_for(result, scrubber),
            "errors": [scrubber.scrub(e) for e in errors if e],
        }
        if copy_index is not None:
            report["copy"] = copy_index
        return report, result

    def _run_sequential_step(
        self,
        step: Mapping[str, Any],
        scenario: Mapping[str, Any],
        states: dict[str, dict[str, Any]],
        **common: Any,
    ) -> tuple[dict[str, Any], bool]:
        identity = step["identity"]
        report, _result = self._run_single(
            request=step["request"],
            identity=identity,
            identity_state=states[identity],
            scenario=scenario,
            extract_specs=step["extract"],
            assert_specs=step["assert"],
            copy_index=None,
            barrier=None,
            label=f"step[{step['index']}]",
            **common,
        )
        report = {"index": step["index"], "name": step["name"], "kind": "request", **report}
        abort = any(
            item.get("required", True) for item in report["extracted"] if not item["ok"]
        )
        return report, bool(abort)

    def _run_parallel_step(
        self,
        step: Mapping[str, Any],
        scenario: Mapping[str, Any],
        states: dict[str, dict[str, Any]],
        **common: Any,
    ) -> tuple[dict[str, Any], bool]:
        parallel = step["parallel"]
        identity = parallel["identity"] or "anonymous"
        count = parallel["count"]
        workers = min(parallel["max_workers"], count)
        barrier = threading.Barrier(count) if parallel["barrier"] else None
        shared_lock = common["lock"]

        def task(i: int) -> tuple[dict[str, Any], dict[str, Any]]:
            return self._run_single(
                request=parallel["requests"][i],
                identity=identity,
                identity_state=states[identity],
                scenario=scenario,
                extract_specs=parallel["extract"],
                assert_specs=parallel["assert"],
                copy_index=i,
                label=f"step[{step['index']}].parallel[{i}]",
                barrier=barrier,
                **{k: v for k, v in common.items() if k != "lock"},
                lock=shared_lock,
            )

        ordered: list[tuple[dict[str, Any], dict[str, Any]]] = []
        if workers == 1:
            ordered = [task(i) for i in range(count)]
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(task, i) for i in range(count)]
                ordered = [future.result() for future in futures]
        copy_reports = [item[0] for item in ordered]
        results = [item[1] for item in ordered]
        observation = _race_observation(results, copy_reports)
        race_assertions = _eval_race_assertions(parallel["race_assertions"], observation)
        copies_ok = all(item["ok"] for item in copy_reports)
        race_ok = all(item["passed"] for item in race_assertions)
        report = {
            "index": step["index"],
            "name": step["name"],
            "kind": "parallel",
            "identity": identity,
            "method": parallel["requests"][0]["method"],
            "url": _safe_url_display(
                str(
                    parallel["requests"][0]["target"]
                    if parallel["requests"][0]["target_key"] == "url"
                    else f"{scenario.get('base_url', '')}{parallel['requests'][0]['target']}"
                ),
                common["scrubber"],
            ),
            "count": count,
            "workers": workers,
            "barrier": parallel["barrier"],
            "ok": bool(copies_ok and race_ok),
            "results": copy_reports,
            "race": observation,
            "race_assertions": race_assertions,
        }
        abort = any(
            not item.get("ok") and item.get("required", True)
            for copy in copy_reports
            for item in copy["extracted"]
        )
        return report, bool(abort)


def _race_observation(
    results: list[Mapping[str, Any]], reports: list[Mapping[str, Any]]
) -> dict[str, Any]:
    status_counts: dict[str, int] = {}
    successful_digests: list[str] = []
    success_count = 0
    conflict_count = 0
    error_count = 0
    completed_count = 0
    for result in results:
        status = int(result.get("status") or 0)
        if status > 0:
            completed_count += 1
            key = str(status)
            status_counts[key] = status_counts.get(key, 0) + 1
        if 200 <= status < 300:
            success_count += 1
            digest = hashlib.sha256(str(result.get("body") or "").encode("utf-8")).hexdigest()[:16]
            successful_digests.append(digest)
        if status == 409:
            conflict_count += 1
        if status == 0 or status >= 500:
            error_count += 1
    duplicate_success_bodies = len(successful_digests) - len(set(successful_digests))
    return {
        "status_counts": {key: status_counts[key] for key in sorted(status_counts)},
        "success_count": success_count,
        "conflict_count": conflict_count,
        "error_count": error_count,
        "completed_count": completed_count,
        "distinct_statuses": len(status_counts),
        "duplicate_success_bodies": duplicate_success_bodies,
        "copies_ok": sum(1 for item in reports if item.get("ok")),
    }


class StatefulScenarioEngine(_StatefulScenarioEngineBase):
    """Public stateful scenario engine."""

    def run(
        self,
        scenario: Mapping[str, Any],
        *,
        program: Optional[ProgramDetail] = None,
        grant: Optional[Mapping[str, Any]] = None,
        authorization: Optional[ActiveGrantConfig] = None,
        now: Optional[datetime] = None,
        workspace: Any = ".",
    ) -> dict[str, Any]:
        """Execute a strictly validated scenario and return a deterministic report."""
        plan = parse_scenario(scenario)
        current = now or datetime.now(timezone.utc)
        if program is None and grant is None and authorization is None:
            raise ToolSafetyError(
                "stateful scenario requires an explicit program, grant, or ActiveGrantConfig authorization"
            )
        if program is not None:
            if not isinstance(program, ProgramDetail):
                raise ToolSafetyError("program must be a ProgramDetail")
            self._require_program_eligible(program, now=current)
        if authorization is not None and not isinstance(authorization, ActiveGrantConfig):
            raise ToolSafetyError("authorization must be an ActiveGrantConfig")
        grant_doc = (
            self._validate_grant_doc(
                grant, program, now=current, workspace=workspace
            )
            if grant is not None
            else None
        )
        self._preflight(
            plan,
            program=program,
            grant_doc=grant_doc,
            active_auth=authorization,
            now=current,
        )

        states: dict[str, dict[str, Any]] = {}
        for name, ident in plan["identities"].items():
            states[name] = {
                "headers": dict(ident["headers"]),
                "cookies": dict(ident["cookies"]),
                "variables": dict(ident["variables"]),
            }
        variables = dict(plan["variables"])
        secret_names: set[str] = set()
        var_history: dict[str, list[str]] = {}
        scrubber = _SecretScrubber()
        for value in list(variables.values()) + [
            v for ident in plan["identities"].values() for v in ident["cookies"].values()
        ]:
            scrubber.add(value)
        for step in plan["steps"]:
            assert_specs = (
                step["parallel"]["assert"] if step["kind"] == "parallel" else step["assert"]
            )
            for spec in assert_specs:
                if spec.get("type") == "tenant_boundary" and isinstance(spec.get("marker"), str):
                    scrubber.add(spec["marker"])
        lock = threading.Lock()
        interval = self.throttle_seconds
        if grant_doc is not None:
            interval = max(interval, grant_doc["min_interval"])
        limiter = RateLimiter(max(interval, MIN_INTERVAL)) if interval > 0 else None
        common = {
            "variables": variables,
            "secret_names": secret_names,
            "var_history": var_history,
            "scrubber": scrubber,
            "program": program,
            "grant_doc": grant_doc,
            "active_auth": authorization,
            "now": current,
            "limiter": limiter,
            "lock": lock,
        }
        step_reports: list[dict[str, Any]] = []
        aborted = False
        for step in plan["steps"]:
            if aborted:
                step_reports.append(
                    {
                        "index": step["index"],
                        "name": step["name"],
                        "kind": step["kind"],
                        "skipped": True,
                        "sent": False,
                        "ok": False,
                        "errors": ["skipped_after_required_failure"],
                    }
                )
                continue
            if step["kind"] == "parallel":
                step_report, step_abort = self._run_parallel_step(step, plan, states, **common)
            else:
                step_report, step_abort = self._run_sequential_step(step, plan, states, **common)
            step_reports.append(step_report)
            if step_abort:
                aborted = True

        assertion_items: list[dict[str, Any]] = []
        race_observations: list[dict[str, Any]] = []
        errors: list[str] = []
        for report in step_reports:
            errors.extend(report.get("errors") or [])
            if report["kind"] == "parallel" and not report.get("skipped"):
                assertion_items.extend(report.get("race_assertions") or [])
                race_observations.append(
                    {"step_index": report["index"], "step": report["name"], **report["race"]}
                )
                for copy in report.get("results") or []:
                    assertion_items.extend(copy.get("assertions") or [])
                    errors.extend(copy.get("errors") or [])
            else:
                assertion_items.extend(report.get("assertions") or [])
        assertions_passed = sum(1 for item in assertion_items if item.get("passed"))
        overall_ok = all(
            (not item.get("skipped", False)) and bool(item.get("ok")) for item in step_reports
        )
        return {
            "ok": bool(overall_ok),
            "name": plan["name"],
            "program_key": program.program_key if program is not None else None,
            "authorization": {
                "program_checked": program is not None,
                "grant_checked": grant_doc is not None,
                "active_grant_checked": authorization is not None,
            },
            "limits": {
                "max_steps": plan["max_steps"],
                "max_body_bytes": plan["max_body_bytes"],
                "max_response_bytes": plan["max_response_bytes"],
                "max_parallel_workers": plan["max_parallel_workers"],
                "timeout_seconds": plan["timeout_seconds"],
            },
            "steps": step_reports,
            "variables": [
                {"name": name, "secret": name in secret_names}
                for name in sorted(variables)
            ],
            "assertions": {
                "total": len(assertion_items),
                "passed": assertions_passed,
                "failed": len(assertion_items) - assertions_passed,
            },
            "race_observations": race_observations,
            "errors": errors,
        }


__all__ = [
    "MAX_BODY_BYTES",
    "MAX_PARALLEL_WORKERS",
    "MAX_RESPONSE_BYTES",
    "MAX_STEPS",
    "ScenarioValidationError",
    "StatefulScenarioEngine",
    "parse_scenario",
]
