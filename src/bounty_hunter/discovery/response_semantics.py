"""Deterministic, bounded response-semantics classifier.

Turns an HTTP response into a compact semantic summary (never a raw body by
default) so callers can avoid status-code-only reasoning.  Classes covered:

* GraphQL: data null/object/list, partial data with errors, errors only,
  field-level nulls and error paths.
* REST lists: empty/own/other-owner/public/sample/shared/guest records,
  record counts and pagination-total mismatches.
* Errors: validation, authorization, not found, parser, reflected input only.
* Auth flows: approved/external redirects, consent pages, error pages and
  code/token issuance (codes, tokens and state are redacted/never stored).
* CORS: preflight vs actual allowance, credentials, Vary and cacheability of
  authenticated responses.

All inputs are bounded and all textual fields pass through bounded redaction
before they enter the summary.  Summary fingerprints are stable hashes of the
semantic shape, suitable for baseline/variant comparison.
"""

from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Sequence

from bounty_hunter.tools.sdk.base import redact_secrets

MAX_BODY_BYTES = 65536
MAX_FIELDS = 80
MAX_NULL_FIELDS = 50
MAX_ERROR_PATHS = 30
MAX_ERRORS = 50
MAX_RECORDS_INSPECT = 100
MAX_RECORDS_SHAPE = 3
MAX_STRINGS = 60
MAX_DEPTH = 10
MAX_SHAPE_NODES = 600
MAX_TEXT_SNIPPET = 160
MAX_HEADER_VALUE = 256
MAX_REQUEST_INPUTS = 24
MAX_LIST_ITEMS = 100
MAX_SEMANTICS = 40

_LIST_ENVELOPE_KEYS: tuple[str, ...] = (
    "items",
    "results",
    "records",
    "rows",
    "entries",
    "content",
    "list",
    "nodes",
    "edges",
    "hits",
    "users",
    "orders",
    "carts",
    "products",
    "events",
    "logs",
    "messages",
    "notifications",
    "transactions",
    "accounts",
    "data",
)
_TOTAL_KEYS: tuple[str, ...] = (
    "total",
    "total_count",
    "totalCount",
    "total_items",
    "totalItems",
    "total_results",
    "totalResults",
    "totalElements",
    "total_elements",
    "totalRecords",
    "total_records",
    "recordsTotal",
)
_NEXT_KEYS: tuple[str, ...] = (
    "next",
    "next_page",
    "nextPage",
    "next_cursor",
    "nextCursor",
    "next_url",
    "nextUrl",
    "has_next",
    "hasNext",
    "has_more",
    "hasMore",
)
_PAGE_KEYS: tuple[str, ...] = ("page", "page_number", "pageNumber", "current_page", "currentPage")
_PAGE_SIZE_KEYS: tuple[str, ...] = ("per_page", "perPage", "limit", "page_size", "pageSize", "size")
_OFFSET_KEYS: tuple[str, ...] = ("offset", "skip")
_META_KEYS: tuple[str, ...] = ("meta", "pagination", "pageInfo", "page_info", "paging")

_OWNER_FIELD_RE = re.compile(
    r"(?i)(owner|user|account|tenant|created_by|createdby|username|customer|member|organization|org|workspace|team|email)"
)
_SENSITIVE_FIELD_RE = re.compile(
    r"(?i)(pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"session|cookie|authorization|ssn|social[_-]?security|credit[_-]?card|card[_-]?number|"
    r"cvv|cvc|iban|bank[_-]?account|phone|mobile|e-?mail|address|dob|date[_-]?of[_-]?birth|"
    r"tax[_-]?id|national[_-]?id|passport|driver|licen[cs]e|medical|health|salary|"
    r"pin\b|otp|mfa|private|confidential|internal[_-]?notes?)"
)

_CONSENT_FORM_RE = re.compile(r"(?is)<form\b.*?</form>")
_CONSENT_WORD_RE = re.compile(
    r"(?i)(consent|authorize|authorization|approve|allow access|grant access|"
    r"permission request|requesting access|scopes?|sign in to continue|continue as)"
)
_CONSENT_INPUT_RE = re.compile(
    r"(?i)<(?:input|button)[^>]+name=[\"']?(?:decision|consent|approve|authorize|allow|deny)[\"']?"
)
_ERROR_PAGE_RE = re.compile(
    r"(?i)(access[_ ]denied|unauthori[sz]ed|forbidden|unauthorized_client|"
    r"invalid_request|invalid_scope|server_error|temporarily_unavailable|"
    r"error page|something went wrong|an error occurred|request denied|"
    r"invalid_client|invalid_grant)"
)
_CODE_BODY_RE = re.compile(r"(?i)[?&;](?:code|authorization_code)=([^&\"'\s<>]{1,512})")
_CODE_JSON_RE = re.compile(
    r"(?i)[\"'](?:code|authorization_code)[\"']\s*:\s*[\"']([^\"']{1,512})[\"']"
)
_TOKEN_BODY_RE = re.compile(r"(?i)[?&;](?:access_token|id_token|refresh_token|token)=([^&\"'\s<>]{1,512})")
_TOKEN_JSON_RE = re.compile(
    r"(?i)[\"'](?:access_token|id_token|refresh_token|token)[\"']\s*:\s*[\"']([^\"']{1,512})[\"']"
)

_PARSER_ERROR_RE = re.compile(
    r"(?i)(parsererror|parse error|syntaxerror|syntax error|unexpected token|malformed json|"
    r"invalid json|json decode|unexpected end|cannot parse|deserializ|malformed request)"
)
_VALIDATION_ERROR_RE = re.compile(
    r"(?i)(validation|invalid (?:input|field|value|param|filter|id|argument)|"
    r"missing (?:required|field|param)|required (?:field|param|property)|unprocessable|"
    r"must be (?:a|an|at least|one of)|field .{0,40}(?:required|invalid)|bad request|"
    r"malformed filter|unsupported filter)"
)
_AUTH_ERROR_RE = re.compile(
    r"(?i)(unauthori[sz]ed|forbidden|access denied|permission denied|not authori[sz]ed|"
    r"authentication required|invalid token|expired token|login required|csrf|"
    r"insufficient scope|invalid credentials|api key|not allowed|token expired|unauthenticated)"
)
_NOT_FOUND_ERROR_RE = re.compile(
    r"(?i)(not found|does not exist|no such|cannot find|missing resource|unknown resource|resource not)"
)
_RATE_LIMIT_RE = re.compile(r"(?i)(rate limit|too many requests|retry-after|throttl)")
_SERVER_ERROR_RE = re.compile(
    r"(?i)(internal server error|server error|service unavailable|gateway timeout|"
    r"bad gateway|traceback|unhandled exception)"
)

_ERROR_SCAFFOLD_KEYS = frozenset(
    {
        "error",
        "errors",
        "message",
        "messages",
        "detail",
        "details",
        "status",
        "statuscode",
        "code",
        "errorcode",
        "path",
        "timestamp",
        "time",
        "type",
        "title",
        "instance",
        "traceid",
        "requestid",
        "meta",
        "reason",
        "ok",
        "success",
        "validationerrors",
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
_COOKIE_HEADER_RE = re.compile(r"(?i)\b(set-cookie|cookie)(\s*:\s*)([^\r\n]+)")


class _Scrubber:
    """Bounded local scrubber built on top of shared secret redaction."""

    def __init__(self, extra_secrets: Iterable[str] = ()) -> None:
        secrets: list[str] = []
        for value in extra_secrets:
            if not isinstance(value, str):
                continue
            if len(value) < 3 or len(value) > 4096:
                continue
            if value not in secrets:
                secrets.append(value)
            if len(secrets) >= 100:
                break
        self._secrets = sorted(secrets, key=len, reverse=True)

    def scrub(self, value: Any, limit: int = MAX_TEXT_SNIPPET) -> str:
        text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
        text = redact_secrets(text)
        text = _COOKIE_HEADER_RE.sub(r"\1\2[REDACTED]", text)
        text = _URL_SECRET_RE.sub(r"\1[REDACTED]", text)
        text = _KV_SECRET_RE.sub(r"\1[REDACTED]", text)
        for secret in self._secrets:
            if secret and secret in text:
                text = text.replace(secret, "[REDACTED:SECRET]")
        return text[:limit]


@dataclass
class _Prepared:
    status: int
    headers: dict[str, list[str]]
    body: str
    truncated: bool
    response_bytes: int
    content_type: str
    size_bucket: str
    scrubber: _Scrubber
    request_inputs: tuple[str, ...] = ()
    json_doc: Any = None
    json_ok: bool = False
    json_attempted: bool = False
    @property
    def json_like(self) -> bool:
        return self.json_attempted and not self.json_ok


# ---------------------------------------------------------------------------
# Primitive helpers
# ---------------------------------------------------------------------------
def size_bucket(num_bytes: int) -> str:
    """Deterministic bounded response-size bucket."""
    if num_bytes <= 0:
        return "0"
    if num_bytes <= 256:
        return "1-256"
    if num_bytes <= 1024:
        return "257-1024"
    if num_bytes <= 8192:
        return "1025-8192"
    if num_bytes <= 65536:
        return "8193-65536"
    return "65537+"


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _coerce_status(status: Any) -> int:
    try:
        value = int(status)
    except (TypeError, ValueError):
        return 0
    return value if 0 <= value <= 999 else 0


def _normalize_headers(headers: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    items: list[tuple[Any, Any]] = []
    if headers is None:
        return out
    if isinstance(headers, Mapping):
        for key, value in headers.items():
            if isinstance(value, (list, tuple)):
                for item in value:
                    items.append((key, item))
            else:
                items.append((key, value))
    elif isinstance(headers, str):
        for line in headers.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                items.append((key, value))
    else:
        try:
            iterable = list(headers)
        except TypeError:
            return out
        for entry in iterable:
            if isinstance(entry, str) and ":" in entry:
                key, value = entry.split(":", 1)
                items.append((key, value))
            elif isinstance(entry, (tuple, list)) and len(entry) == 2:
                items.append((entry[0], entry[1]))
    for key, value in items:
        name = str(key if key is not None else "").strip().lower()
        if not name or len(name) > 128:
            continue
        out.setdefault(name, []).append(str(value if value is not None else ""))
    return out


def _header_first(headers: Mapping[str, list[str]], name: str) -> str:
    values = headers.get(name.lower()) or []
    return str(values[0]).strip() if values else ""


def _header_joined(headers: Mapping[str, list[str]], name: str, sep: str = ", ") -> str:
    values = headers.get(name.lower()) or []
    return sep.join(str(v).strip() for v in values if str(v).strip())


def _coerce_body(body: Any, max_body_bytes: int) -> tuple[str, bool, int]:
    if body is None:
        return "", False, 0
    if isinstance(body, bytes):
        raw = body
    else:
        raw = str(body).encode("utf-8", "replace")
    total = len(raw)
    truncated = total > max_body_bytes
    if truncated:
        raw = raw[:max_body_bytes]
    return raw.decode("utf-8", "replace"), truncated, total


def _parse_json_body(content_type: str, body: str) -> tuple[bool, bool, Any]:
    """Return (attempted, ok, doc)."""
    stripped = body.lstrip()
    is_json_ct = "json" in (content_type or "").lower() or "+json" in (content_type or "").lower()
    looks_json = stripped.startswith("{") or stripped.startswith("[")
    if not body.strip() or (not is_json_ct and not looks_json):
        return False, False, None
    try:
        return True, True, json.loads(body)
    except (ValueError, TypeError):
        return True, False, None


_SALVAGE_FAILED = object()


def _closing_brackets(prefix: str) -> Optional[str]:
    stack: list[str] = []
    in_string = False
    escaped = False
    for ch in prefix:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            stack.append("}")
        elif ch == "[":
            stack.append("]")
        elif ch in "}]":
            if not stack or stack[-1] != ch:
                return None
            stack.pop()
    if in_string or escaped:
        return None
    return "".join(reversed(stack))


def _salvage_truncated_json(text: str) -> Any:
    """Best-effort bounded parse of a JSON document truncated at max bytes."""
    boundaries = [
        index
        for index, ch in enumerate(text)
        if ch in ",}]\n"
    ]
    if len(boundaries) > 120:
        boundaries = boundaries[-120:]
    for index in reversed(boundaries):
        prefix = text[: index + 1]
        if prefix.rstrip().endswith(","):
            prefix = prefix.rstrip()[:-1]
        closers = _closing_brackets(prefix)
        if closers is None:
            continue
        try:
            return json.loads(prefix + closers)
        except (ValueError, TypeError):
            continue
    return _SALVAGE_FAILED


def _safe_key(key: Any, scrubber: _Scrubber) -> str:
    text = scrubber.scrub(key, 120)
    return text or "?"


def _is_sensitive_name(name: str) -> bool:
    return bool(_SENSITIVE_FIELD_RE.search(name or ""))


def _collect_request_inputs(
    request_inputs: Iterable[Any] = (),
    request_body: Any = None,
    request_query: Any = None,
) -> tuple[str, ...]:
    candidates: list[str] = []
    for value in request_inputs or ():
        if isinstance(value, str):
            candidates.append(value)
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            candidates.append(str(value))
    if isinstance(request_query, str) and request_query:
        for _k, v in urllib.parse.parse_qsl(request_query, keep_blank_values=False)[:MAX_REQUEST_INPUTS]:
            candidates.append(v)
    elif isinstance(request_query, Mapping):
        for v in list(request_query.values())[:MAX_REQUEST_INPUTS]:
            if isinstance(v, (list, tuple)):
                candidates.extend(str(item) for item in v[:5])
            elif v is not None:
                candidates.append(str(v))
    if isinstance(request_body, str) and request_body:
        candidates.append(request_body)
        try:
            parsed = json.loads(request_body)
        except (ValueError, TypeError):
            parsed = None
        candidates.extend(_scalar_strings(parsed))
    elif isinstance(request_body, Mapping):
        candidates.extend(_scalar_strings(dict(request_body)))
    out: list[str] = []
    seen: set[str] = set()
    for value in candidates:
        text = str(value).strip()
        if len(text) < 3 or len(text) > 256 or text in seen:
            continue
        seen.add(text)
        out.append(text)
        if len(out) >= MAX_REQUEST_INPUTS:
            break
    return tuple(out)


def _scalar_strings(value: Any, depth: int = 0, budget: Optional[list[int]] = None) -> list[str]:
    if budget is None:
        budget = [MAX_REQUEST_INPUTS]
    if budget[0] <= 0 or depth > 4:
        return []
    out: list[str] = []
    if isinstance(value, str):
        if value.strip():
            out.append(value)
            budget[0] -= 1
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out.append(str(value))
        budget[0] -= 1
    elif isinstance(value, Mapping):
        for item in list(value.values())[:10]:
            out.extend(_scalar_strings(item, depth + 1, budget))
    elif isinstance(value, list):
        for item in value[:10]:
            out.extend(_scalar_strings(item, depth + 1, budget))
    return out


def _collect_shape(
    node: Any,
    *,
    prefix: str,
    scrubber: _Scrubber,
    max_fields: int = MAX_FIELDS,
    max_depth: int = MAX_DEPTH,
) -> tuple[list[str], list[str], list[str]]:
    """Return (field_paths, null_field_paths, sensitive_field_names)."""
    fields: set[str] = set()
    null_fields: set[str] = set()
    sensitive: set[str] = set()
    budget = [MAX_SHAPE_NODES]

    def walk(value: Any, path: str, depth: int) -> None:
        if budget[0] <= 0 or depth > max_depth:
            return
        budget[0] -= 1
        if value is None:
            if path:
                null_fields.add(scrubber.scrub(path, MAX_TEXT_SNIPPET))
            return
        if isinstance(value, Mapping):
            for index, (raw_key, child) in enumerate(value.items()):
                if index >= MAX_STRINGS:
                    break
                key = _safe_key(raw_key, scrubber)
                if _is_sensitive_name(str(raw_key)):
                    sensitive.add(_safe_key(raw_key, scrubber))
                child_path = f"{path}.{key}" if path else key
                if len(child_path) > 180:
                    child_path = child_path[:180]
                if len(fields) < max_fields:
                    fields.add(scrubber.scrub(child_path, MAX_TEXT_SNIPPET))
                if child is None and len(null_fields) < MAX_NULL_FIELDS:
                    null_fields.add(scrubber.scrub(child_path, MAX_TEXT_SNIPPET))
                else:
                    walk(child, child_path, depth + 1)
            return
        if isinstance(value, list):
            list_path = f"{path}[]" if path else "items[]"
            for index, item in enumerate(value[:MAX_RECORDS_SHAPE]):
                if index >= MAX_STRINGS:
                    break
                walk(item, list_path, depth + 1)
            return

    walk(node, prefix, 0)
    return sorted(fields)[:max_fields], sorted(null_fields)[:MAX_NULL_FIELDS], sorted(sensitive)


def _contains_marker(value: Any, markers: Sequence[str], budget: Optional[list[int]] = None) -> bool:
    lowered = [m.strip().lower() for m in markers if isinstance(m, str) and m.strip()]
    if not lowered:
        return False
    if budget is None:
        budget = [MAX_SHAPE_NODES]

    def walk(node: Any, depth: int) -> bool:
        if budget[0] <= 0 or depth > MAX_DEPTH:
            return False
        budget[0] -= 1
        if isinstance(node, str):
            low = node.lower()
            if len(low) > 4096:
                low = low[:4096]
            return any(marker in low for marker in lowered)
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            text = str(node)
            return any(marker == text for marker in lowered)
        if isinstance(node, Mapping):
            for index, (key, child) in enumerate(node.items()):
                if index >= MAX_STRINGS:
                    break
                if isinstance(key, str):
                    low = key.lower()
                    if any(marker == low for marker in lowered):
                        return True
                if walk(child, depth + 1):
                    return True
            return False
        if isinstance(node, list):
            for item in node[:MAX_LIST_ITEMS]:
                if walk(item, depth + 1):
                    return True
            return False
        return False

    return walk(value, 0)


def _contains_owner_label(record: Any, label: str) -> bool:
    wanted = (label or "").strip().lower()
    if len(wanted) < 2:
        return False
    budget = [120]

    def walk(node: Any, depth: int, under_owner_key: bool) -> bool:
        if budget[0] <= 0 or depth > MAX_DEPTH:
            return False
        budget[0] -= 1
        if isinstance(node, str):
            low = node.lower()
            if len(low) > 512:
                low = low[:512]
            if low == wanted:
                return True
            if under_owner_key and (wanted in low or low.startswith(wanted + "@")):
                return True
            return False
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            return under_owner_key and str(node) == wanted
        if isinstance(node, Mapping):
            for index, (key, child) in enumerate(node.items()):
                if index >= MAX_STRINGS:
                    break
                key_text = str(key)
                is_owner_key = bool(_OWNER_FIELD_RE.search(key_text))
                if walk(child, depth + 1, is_owner_key):
                    return True
            return False
        if isinstance(node, list):
            for item in node[:MAX_RECORDS_SHAPE]:
                if walk(item, depth + 1, under_owner_key):
                    return True
        return False

    return walk(record, 0, False)


def _record_bool_flag(record: Any, keys: Sequence[str], truthy: Sequence[Any] = (True,)) -> bool:
    if not isinstance(record, Mapping):
        return False
    for key in keys:
        if key in record and record[key] in truthy:
            return True
    return False


def _record_string_field(record: Any, keys: Sequence[str], values: Sequence[str]) -> bool:
    if not isinstance(record, Mapping):
        return False
    wanted = {v.lower() for v in values}
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value.strip().lower() in wanted:
            return True
    return False


def _detect_reflection(
    prep: _Prepared,
    *,
    json_doc: Any = None,
    json_ok: bool = False,
) -> tuple[bool, bool]:
    """Return (reflected_found, reflected_only)."""
    inputs = prep.request_inputs
    if not inputs:
        return False, False
    body = prep.body
    found = 0
    for value in inputs:
        if value and len(value) >= 3 and (value in body or urllib.parse.quote(value, safe="") in body):
            found += 1
    if not found:
        return False, False
    if json_ok:
        def value_reflects(value: Any) -> bool:
            if isinstance(value, str):
                if len(value.strip()) < 2:
                    return True
                return any(inp in value for inp in inputs)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return any(inp == str(value) for inp in inputs)
            if value is None:
                return True
            if isinstance(value, Mapping):
                return all(
                    _is_scaffold_key(str(k)) or value_reflects(child)
                    for k, child in value.items()
                )
            if isinstance(value, list):
                return all(value_reflects(item) for item in value[:50])
            return False

        if isinstance(json_doc, Mapping):
            non_scaffold = [
                (str(k), v)
                for k, v in json_doc.items()
                if not _is_scaffold_key(str(k))
            ]
            if not non_scaffold:
                return True, True
            return True, all(value_reflects(v) for _k, v in non_scaffold)
        if isinstance(json_doc, list):
            if not json_doc:
                return True, True
            return True, all(value_reflects(item) for item in json_doc[:50])
        if isinstance(json_doc, str):
            return True, any(inp in json_doc for inp in inputs)
        return True, True
    errorish = prep.status >= 400 or bool(
        _PARSER_ERROR_RE.search(body)
        or _VALIDATION_ERROR_RE.search(body)
        or _AUTH_ERROR_RE.search(body)
        or _NOT_FOUND_ERROR_RE.search(body)
    )
    return True, errorish


def _is_scaffold_key(key: str) -> bool:
    return key.lower() in _ERROR_SCAFFOLD_KEYS


# ---------------------------------------------------------------------------
# GraphQL
# ---------------------------------------------------------------------------
def _error_info(errors: Any, scrubber: _Scrubber, status: int) -> tuple[list[str], list[str], list[str], int]:
    paths: list[str] = []
    codes: list[str] = []
    classes: set[str] = set()
    if not isinstance(errors, list):
        return paths, codes, sorted(classes), 0
    count = min(len(errors), MAX_ERRORS)
    for item in errors[:MAX_ERRORS]:
        if isinstance(item, Mapping):
            path = item.get("path")
            if isinstance(path, list):
                clean = ".".join(str(part)[:64] for part in path[:8])
                if clean and len(paths) < MAX_ERROR_PATHS:
                    paths.append(scrubber.scrub(clean, 120))
            elif isinstance(path, str) and path and len(paths) < MAX_ERROR_PATHS:
                paths.append(scrubber.scrub(path, 120))
            message = item.get("message")
            extensions = item.get("extensions")
            code_text = ""
            if isinstance(extensions, Mapping):
                raw_code = extensions.get("code")
                if isinstance(raw_code, str) and raw_code:
                    code_text = raw_code[:64]
                    if len(codes) < MAX_ERROR_PATHS:
                        codes.append(scrubber.scrub(raw_code, 64))
            probe = f"{message or ''} {code_text}"
            for cls, pattern in (
                ("parser", _PARSER_ERROR_RE),
                ("validation", _VALIDATION_ERROR_RE),
                ("authorization", _AUTH_ERROR_RE),
                ("not_found", _NOT_FOUND_ERROR_RE),
                ("rate_limited", _RATE_LIMIT_RE),
                ("server_error", _SERVER_ERROR_RE),
            ):
                if pattern.search(probe):
                    classes.add(cls)
        elif isinstance(item, str):
            for cls, pattern in (
                ("parser", _PARSER_ERROR_RE),
                ("validation", _VALIDATION_ERROR_RE),
                ("authorization", _AUTH_ERROR_RE),
                ("not_found", _NOT_FOUND_ERROR_RE),
            ):
                if pattern.search(item):
                    classes.add(cls)
    if not classes:
        if status in (401, 403):
            classes.add("authorization")
        elif status in (404, 410):
            classes.add("not_found")
        elif status in (400, 422):
            classes.add("validation")
    return sorted(set(paths)), sorted(set(codes)), sorted(classes), count


def _graphql_record_count(data: Any) -> Optional[int]:
    if isinstance(data, list):
        return len(data)
    if isinstance(data, Mapping):
        for key in _LIST_ENVELOPE_KEYS:
            value = data.get(key)
            if isinstance(value, list):
                return len(value)
        for value in data.values():
            if isinstance(value, list):
                return len(value)
    return None


def _classify_graphql_prepared(
    prep: _Prepared,
    *,
    max_fields: int,
) -> dict[str, Any]:
    summary: dict[str, Any] = {"kind": "graphql"}
    semantics: list[str] = []
    if not prep.json_ok or not isinstance(prep.json_doc, Mapping):
        if prep.json_like:
            semantics.append("malformed_json")
        else:
            semantics.append("non_object_payload")
        summary.update(
            {
                "semantics": semantics,
                "data_present": False,
                "record_count": None,
                "fields": [],
                "null_fields": [],
                "sensitive_fields": [],
                "error_paths": [],
                "error_codes": [],
                "error_classes": [],
                "error_count": 0,
                "error_class": "parser" if prep.json_like else None,
                "graphql": {"malformed": prep.json_like},
            }
        )
        return summary

    doc = prep.json_doc
    data_present_in_doc = "data" in doc
    data = doc.get("data")
    errors = doc.get("errors")
    errors_key = "errors" in doc
    errors_list = errors if isinstance(errors, list) else []
    errors_present = bool(errors_list)
    error_paths, error_codes, error_classes, error_count = _error_info(
        errors, prep.scrubber, prep.status
    )

    fields: list[str] = []
    null_fields: list[str] = []
    sensitive: list[str] = []
    if data is not None:
        prefix = "items" if isinstance(data, list) else ""
        fields, null_fields, sensitive = _collect_shape(
            data, prefix=prefix, scrubber=prep.scrubber, max_fields=max_fields
        )

    if data is None:
        has_data_content = False
    elif isinstance(data, Mapping):
        has_data_content = any(
            value is not None and value != [] and value != {}
            for value in data.values()
        )
    elif isinstance(data, list):
        has_data_content = bool(data)
    else:
        has_data_content = True
    if data_present_in_doc and data is None:
        semantics.append("data_null")
    if isinstance(data, Mapping):
        semantics.append("data_object")
        if not data:
            semantics.append("data_empty_object")
        list_values = [value for value in data.values() if isinstance(value, list)]
        if list_values:
            semantics.append("data_list")
            if all(len(value) == 0 for value in list_values):
                semantics.append("data_empty_list")
    elif isinstance(data, list):
        semantics.append("data_list")
        if not data:
            semantics.append("data_empty_list")
    elif data_present_in_doc and data is not None:
        semantics.append("data_scalar")
    if null_fields:
        semantics.append("field_level_nulls")
    if errors_present:
        if has_data_content:
            semantics.append("partial_data_with_errors")
        else:
            semantics.append("errors_only")
    if errors_key and errors is not None and not isinstance(errors, list):
        semantics.append("malformed_errors")
    if errors_present and any(err.get("extensions", {}).get("code") == "FORBIDDEN" for err in errors_list if isinstance(err, Mapping) and isinstance(err.get("extensions"), Mapping)):
        if "authorization" not in error_classes:
            error_classes = sorted([*error_classes, "authorization"])
    if errors_present and any(err.get("extensions", {}).get("code") == "UNAUTHENTICATED" for err in errors_list if isinstance(err, Mapping) and isinstance(err.get("extensions"), Mapping)):
        if "authorization" not in error_classes:
            error_classes = sorted([*error_classes, "authorization"])

    record_count = _graphql_record_count(data)
    if record_count is not None and record_count == 0 and "data_empty_list" not in semantics:
        semantics.append("data_empty_list")

    summary.update(
        {
            "semantics": semantics,
            "data_present": has_data_content,
            "record_count": record_count,
            "fields": fields,
            "null_fields": null_fields,
            "sensitive_fields": sensitive,
            "error_paths": error_paths,
            "error_codes": error_codes,
            "error_classes": error_classes,
            "error_count": error_count,
            "error_class": error_classes[0] if error_classes else None,
            "graphql": {
                "malformed": False,
                "has_data_key": data_present_in_doc,
                "has_errors_key": errors_key,
                "data_type": (
                    "null"
                    if data is None
                    else "object"
                    if isinstance(data, Mapping)
                    else "list"
                    if isinstance(data, list)
                    else "scalar"
                ),
                "errors_present": errors_present,
                "partial": bool(errors_present and has_data_content),
            },
        }
    )
    return summary


def classify_graphql(
    status: int,
    headers: Any = None,
    body: Any = "",
    *,
    request_inputs: Iterable[Any] = (),
    request_body: Any = None,
    request_query: Any = None,
    extra_secrets: Iterable[str] = (),
    max_body_bytes: int = MAX_BODY_BYTES,
    max_fields: int = MAX_FIELDS,
) -> dict[str, Any]:
    """Classify a GraphQL response into a bounded semantic summary."""
    prep = _prepare(
        status,
        headers,
        body,
        request_inputs=request_inputs,
        request_body=request_body,
        request_query=request_query,
        extra_secrets=extra_secrets,
        max_body_bytes=max_body_bytes,
    )
    summary = _classify_graphql_prepared(prep, max_fields=max_fields)
    return _finalize(summary, prep)


# ---------------------------------------------------------------------------
# REST lists
# ---------------------------------------------------------------------------
def _find_list_records(doc: Any) -> tuple[bool, list[Any], list[Mapping[str, Any]], Optional[str]]:
    """Return (found, records, metadata_containers, list_key)."""
    if isinstance(doc, list):
        return True, doc, [], None
    if not isinstance(doc, Mapping):
        return False, [], [], None
    metadata: list[Mapping[str, Any]] = [doc]
    for key in _LIST_ENVELOPE_KEYS:
        value = doc.get(key)
        if isinstance(value, list):
            records = value
            if key == "edges":
                unwrapped: list[Any] = []
                for edge in value:
                    if isinstance(edge, Mapping) and "node" in edge:
                        unwrapped.append(edge.get("node"))
                    else:
                        unwrapped.append(edge)
                records = unwrapped
            return True, records, metadata, key
        if key == "data" and isinstance(value, Mapping):
            metadata.append(value)
            for inner in _LIST_ENVELOPE_KEYS:
                inner_val = value.get(inner)
                if isinstance(inner_val, list):
                    return True, inner_val, metadata, f"data.{inner}"
    return False, [], metadata, None


def _first_int(mapping: Mapping[str, Any], keys: Sequence[str]) -> Optional[int]:
    for key in keys:
        if key in mapping:
            value = mapping[key]
            if _is_int(value):
                return int(value)
    return None


def _first_value(mapping: Mapping[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


def _has_next_envelope(containers: Sequence[Mapping[str, Any]]) -> bool:
    for container in containers:
        for key in _NEXT_KEYS:
            if key not in container:
                continue
            value = container[key]
            if isinstance(value, bool):
                if value:
                    return True
            elif isinstance(value, str):
                if value.strip():
                    return True
            elif value is not None and value not in (0, [], {}):
                return True
    return False


def _extract_pagination(
    containers: Sequence[Mapping[str, Any]],
    count: int,
    expected_total: Optional[int],
) -> dict[str, Any]:
    total: Optional[int] = None
    page: Optional[int] = None
    page_size: Optional[int] = None
    offset: Optional[int] = None
    for container in containers:
        candidates = [container]
        for meta_key in _META_KEYS:
            meta = container.get(meta_key)
            if isinstance(meta, Mapping):
                candidates.append(meta)
        for candidate in candidates:
            if total is None:
                total = _first_int(candidate, _TOTAL_KEYS)
            if page is None:
                page = _first_int(candidate, _PAGE_KEYS)
            if page_size is None:
                page_size = _first_int(candidate, _PAGE_SIZE_KEYS)
            if offset is None:
                offset = _first_int(candidate, _OFFSET_KEYS)
    has_next = _has_next_envelope(containers)
    has_hint = has_next or page is not None or page_size is not None or offset is not None
    mismatch = False
    if total is not None:
        if total < count:
            mismatch = True
        elif total != count and not has_hint:
            mismatch = True
    if expected_total is not None:
        if total is not None:
            if total != expected_total:
                mismatch = True
        elif count != expected_total and not has_hint:
            mismatch = True
    return {
        "count": count,
        "total": total,
        "has_next": has_next,
        "page": page,
        "page_size": page_size,
        "offset": offset,
        "has_pagination_hint": has_hint,
        "total_mismatch": mismatch,
    }


def _presence_summary(
    records: Sequence[Any],
    *,
    owner_markers: Sequence[str],
    other_owner_markers: Sequence[str],
    public_markers: Sequence[str],
    sample_markers: Sequence[str],
    shared_markers: Sequence[str],
    guest_markers: Sequence[str],
    expected_owner_label: Optional[str],
) -> dict[str, Any]:
    own = other = public = sample = shared = guest = 0
    for record in records[:MAX_RECORDS_INSPECT]:
        is_own = _contains_marker(record, owner_markers) or (
            bool(expected_owner_label) and _contains_owner_label(record, expected_owner_label or "")
        )
        if is_own:
            own += 1
        if _contains_marker(record, other_owner_markers):
            other += 1
        is_public = (
            _contains_marker(record, public_markers)
            or _record_bool_flag(record, ("is_public", "public"))
            or _record_string_field(record, ("visibility", "privacy", "access"), ("public", "open", "everyone"))
        )
        if is_public:
            public += 1
        is_sample = (
            _contains_marker(record, sample_markers)
            or _record_bool_flag(record, ("is_sample", "sample", "is_demo", "demo", "is_example", "example"))
        )
        if is_sample:
            sample += 1
        is_shared = (
            _contains_marker(record, shared_markers)
            or _record_bool_flag(record, ("is_shared", "shared"))
            or _record_string_field(record, ("visibility", "access"), ("shared", "team", "organization", "workspace"))
        )
        if is_shared:
            shared += 1
        is_guest = (
            _contains_marker(record, guest_markers)
            or _record_bool_flag(record, ("is_guest", "guest"))
            or _record_string_field(record, ("role", "account_type", "type"), ("guest", "anonymous", "trial"))
        )
        if is_guest:
            guest += 1
    return {
        "inspected": min(len(records), MAX_RECORDS_INSPECT),
        "own_records": own,
        "other_owner_markers": other,
        "public_records": public,
        "sample_records": sample,
        "shared_records": shared,
        "guest_records": guest,
    }


def _classify_rest_list_prepared(
    prep: _Prepared,
    *,
    found: bool,
    records: list[Any],
    containers: list[Mapping[str, Any]],
    list_key: Optional[str],
    owner_markers: Sequence[str],
    other_owner_markers: Sequence[str],
    public_markers: Sequence[str],
    sample_markers: Sequence[str],
    shared_markers: Sequence[str],
    guest_markers: Sequence[str],
    expected_owner_label: Optional[str],
    expected_total: Optional[int],
    max_fields: int,
) -> dict[str, Any]:
    semantics: list[str] = []
    count = len(records) if found else 0
    if found and count == 0:
        semantics.append("empty_list")
    presence = _presence_summary(
        records if found else [],
        owner_markers=owner_markers,
        other_owner_markers=other_owner_markers,
        public_markers=public_markers,
        sample_markers=sample_markers,
        shared_markers=shared_markers,
        guest_markers=guest_markers,
        expected_owner_label=expected_owner_label,
    )
    if found and count > 0:
        semantics.append("non_empty_list")
        if presence["own_records"] > 0:
            semantics.append("own_records")
        if presence["other_owner_markers"] > 0:
            semantics.append("other_owner_markers")
        if presence["public_records"] > 0:
            semantics.append("public_records")
        if presence["sample_records"] > 0:
            semantics.append("sample_records")
        if presence["shared_records"] > 0:
            semantics.append("shared_records")
        if presence["guest_records"] > 0:
            semantics.append("guest_records")
    fields, null_fields, sensitive = _collect_shape(
        records[:MAX_RECORDS_SHAPE] if found else [],
        prefix="items",
        scrubber=prep.scrubber,
        max_fields=max_fields,
    )
    pagination = _extract_pagination(containers, count, expected_total)
    if pagination["total_mismatch"]:
        semantics.append("pagination_total_mismatch")
    if null_fields:
        semantics.append("field_level_nulls")
    return {
        "kind": "rest_list",
        "semantics": semantics,
        "record_count": count if found else None,
        "fields": fields,
        "null_fields": null_fields,
        "sensitive_fields": sensitive,
        "pagination": pagination,
        "owner_presence": presence,
        "list_key": list_key,
        "data_present": bool(found and count > 0),
        "error_class": None,
    }


def classify_rest_list(
    status: int,
    headers: Any = None,
    body: Any = "",
    *,
    owner_markers: Iterable[str] = (),
    other_owner_markers: Iterable[str] = (),
    public_markers: Iterable[str] = (),
    sample_markers: Iterable[str] = (),
    shared_markers: Iterable[str] = (),
    guest_markers: Iterable[str] = (),
    expected_owner_label: Optional[str] = None,
    expected_total: Optional[int] = None,
    request_inputs: Iterable[Any] = (),
    request_body: Any = None,
    request_query: Any = None,
    extra_secrets: Iterable[str] = (),
    max_body_bytes: int = MAX_BODY_BYTES,
    max_fields: int = MAX_FIELDS,
) -> dict[str, Any]:
    """Classify a REST list/envelope response without storing record bodies."""
    prep = _prepare(
        status,
        headers,
        body,
        request_inputs=request_inputs,
        request_body=request_body,
        request_query=request_query,
        extra_secrets=extra_secrets,
        max_body_bytes=max_body_bytes,
    )
    found = False
    records: list[Any] = []
    containers: list[Mapping[str, Any]] = []
    list_key: Optional[str] = None
    if prep.json_ok:
        found, records, containers, list_key = _find_list_records(prep.json_doc)
    if not found:
        summary: dict[str, Any] = {
            "kind": "rest_list",
            "semantics": ["not_a_list"],
            "record_count": None,
            "data_present": False,
            "fields": [],
            "null_fields": [],
            "sensitive_fields": [],
            "pagination": None,
            "owner_presence": None,
            "list_key": None,
            "error_class": "parser" if prep.json_like else None,
        }
        return _finalize(summary, prep)
    summary = _classify_rest_list_prepared(
        prep,
        found=found,
        records=records,
        containers=containers,
        list_key=list_key,
        owner_markers=tuple(owner_markers),
        other_owner_markers=tuple(other_owner_markers),
        public_markers=tuple(public_markers),
        sample_markers=tuple(sample_markers),
        shared_markers=tuple(shared_markers),
        guest_markers=tuple(guest_markers),
        expected_owner_label=expected_owner_label,
        expected_total=expected_total,
        max_fields=max_fields,
    )
    return _finalize(summary, prep)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
def _class_error_text(status: int, text: str, *, content_type: str = "") -> tuple[str, list[str]]:
    """Return (primary_error_class, all_classes) from status + bounded text."""
    classes: list[str] = []
    probe = text[:8192]
    if _PARSER_ERROR_RE.search(probe) or "json" in content_type.lower() and probe.lstrip().startswith(("{", "[")):
        if _PARSER_ERROR_RE.search(probe):
            classes.append("parser")
    if _VALIDATION_ERROR_RE.search(probe):
        classes.append("validation")
    if _AUTH_ERROR_RE.search(probe):
        classes.append("authorization")
    if _NOT_FOUND_ERROR_RE.search(probe):
        classes.append("not_found")
    if _RATE_LIMIT_RE.search(probe):
        classes.append("rate_limited")
    if _SERVER_ERROR_RE.search(probe):
        classes.append("server_error")

    status_class: Optional[str] = None
    if status in (401, 403):
        status_class = "authorization"
    elif status in (404, 410):
        status_class = "not_found"
    elif status in (400, 422):
        status_class = "parser" if "parser" in classes else "validation"
    elif status in (405, 406, 415):
        status_class = "validation"
    elif status == 429:
        status_class = "rate_limited"
    elif status >= 500:
        status_class = "server_error"

    if status_class is not None:
        if status_class not in classes:
            classes.insert(0, status_class)
        primary = status_class
    elif classes:
        primary = classes[0]
    else:
        primary = "unknown_error"
    return primary, classes


def _error_classes_from_json(doc: Any, status: int, content_type: str) -> tuple[str, list[str]]:
    parts: list[str] = []
    if isinstance(doc, Mapping):
        for key in ("error", "message", "detail", "reason", "title"):
            value = doc.get(key)
            if isinstance(value, str):
                parts.append(value[:512])
            elif isinstance(value, Mapping):
                parts.extend(str(v)[:256] for v in list(value.values())[:5] if isinstance(v, str))
        errors = doc.get("errors")
        if isinstance(errors, list):
            for item in errors[:10]:
                if isinstance(item, Mapping):
                    for key in ("message", "detail", "code"):
                        val = item.get(key)
                        if isinstance(val, str):
                            parts.append(val[:256])
                elif isinstance(item, str):
                    parts.append(item[:256])
    elif isinstance(doc, list):
        for item in doc[:5]:
            if isinstance(item, Mapping):
                for key in ("error", "message", "detail"):
                    val = item.get(key)
                    if isinstance(val, str):
                        parts.append(val[:256])
    return _class_error_text(status, " ".join(parts), content_type=content_type)


def _classify_error_prepared(prep: _Prepared) -> dict[str, Any]:
    if prep.json_ok:
        primary, classes = _error_classes_from_json(
            prep.json_doc, prep.status, prep.content_type
        )
    elif prep.json_like:
        primary, classes = "parser", ["parser"]
    else:
        primary, classes = _class_error_text(
            prep.status, prep.body, content_type=prep.content_type
        )
    if prep.status >= 400 and primary == "unknown_error":
        primary = "validation" if prep.status < 500 else "server_error"
        classes = [primary]
    semantics: list[str] = [f"{primary}_error"]
    for cls in classes:
        tag = f"{cls}_error"
        if tag not in semantics:
            semantics.append(tag)
    if prep.json_like:
        semantics.append("malformed_json")
    if prep.status >= 400 and "http_error" not in semantics:
        semantics.append("http_error")
    return {
        "kind": "error",
        "semantics": semantics,
        "error_class": primary,
        "error_classes": sorted(set(classes)),
        "record_count": 0 if primary not in ("none", "") else None,
        "data_present": False,
        "fields": [],
        "null_fields": [],
        "sensitive_fields": [],
    }


def classify_error(
    status: int,
    headers: Any = None,
    body: Any = "",
    *,
    request_inputs: Iterable[Any] = (),
    request_body: Any = None,
    request_query: Any = None,
    extra_secrets: Iterable[str] = (),
    max_body_bytes: int = MAX_BODY_BYTES,
) -> dict[str, Any]:
    """Classify error responses, including reflected-input-only responses."""
    prep = _prepare(
        status,
        headers,
        body,
        request_inputs=request_inputs,
        request_body=request_body,
        request_query=request_query,
        extra_secrets=extra_secrets,
        max_body_bytes=max_body_bytes,
    )
    summary = _classify_error_prepared(prep)
    return _finalize(summary, prep)


# ---------------------------------------------------------------------------
# Auth flows
# ---------------------------------------------------------------------------
def _normalize_hosts(hosts: Iterable[str], request_url: str = "") -> set[str]:
    out: set[str] = set()
    for raw in hosts or ():
        if not isinstance(raw, str) or not raw.strip():
            continue
        value = raw.strip()
        if "://" in value:
            try:
                host = urllib.parse.urlsplit(value).hostname or ""
            except ValueError:
                host = ""
        else:
            host = value.split("/", 1)[0].split(":", 1)[0]
        host = host.strip().lower()
        if host:
            out.add(host)
    if not out and request_url:
        try:
            host = (urllib.parse.urlsplit(request_url).hostname or "").lower()
        except ValueError:
            host = ""
        if host:
            out.add(host)
    return out


def _parse_redirect(location: str, request_url: str, approved_hosts: set[str]) -> dict[str, Any]:
    raw = (location or "").strip()[:2048]
    base = request_url or "https://approved.invalid/"
    try:
        parsed = urllib.parse.urlsplit(urllib.parse.urljoin(base, raw))
    except ValueError:
        return {
            "present": bool(raw),
            "approved_host": False,
            "external_host": bool(raw),
            "host": "",
            "path": "",
            "scheme": "",
            "has_code": False,
            "has_token": False,
            "has_state": False,
            "has_error": False,
            "query_redacted": True,
        }
    host = (parsed.hostname or "").lower()
    query_pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
    fragment_pairs = urllib.parse.parse_qsl(parsed.fragment, keep_blank_values=False)
    names = {k.lower() for k, v in query_pairs + fragment_pairs if k and v}
    has_code = bool(names & {"code", "authorization_code"})
    has_token = bool(names & {"access_token", "id_token", "refresh_token", "token"})
    has_state = "state" in names
    has_error = bool(names & {"error", "error_description", "error_uri"})
    approved = bool(host and host in approved_hosts)
    path = parsed.path or "/"
    if len(path) > 200:
        path = path[:200]
    return {
        "present": True,
        "approved_host": approved,
        "external_host": not approved,
        "host": host,
        "path": path,
        "scheme": parsed.scheme.lower(),
        "has_code": has_code,
        "has_token": has_token,
        "has_state": has_state,
        "has_error": has_error,
        "query_redacted": True,
    }


def _body_has_consent(body: str) -> bool:
    probe = body[:32768]
    form = _CONSENT_FORM_RE.search(probe)
    if form and _CONSENT_WORD_RE.search(form.group(0)):
        return True
    if _CONSENT_INPUT_RE.search(probe) and _CONSENT_WORD_RE.search(probe):
        return True
    if re.search(r"(?i)<title[^>]*>[^<]*(authorize|consent|approve)", probe):
        return True
    return False


def _auth_code_presence(body: str, prep: _Prepared) -> tuple[bool, bool]:
    has_code = False
    has_token = False
    if prep.json_ok and isinstance(prep.json_doc, Mapping):
        for key in ("code", "authorization_code"):
            value = prep.json_doc.get(key)
            if isinstance(value, str) and value.strip():
                has_code = True
        for key in ("access_token", "id_token", "refresh_token", "token"):
            value = prep.json_doc.get(key)
            if isinstance(value, str) and value.strip():
                has_token = True
    probe = prep.body[:32768]
    if _CODE_BODY_RE.search(probe) or _CODE_JSON_RE.search(probe):
        has_code = True
    if _TOKEN_BODY_RE.search(probe) or _TOKEN_JSON_RE.search(probe):
        has_token = True
    return has_code, has_token


def _classify_auth_flow_prepared(
    prep: _Prepared,
    *,
    request_url: str,
    approved_hosts: set[str],
) -> dict[str, Any]:
    semantics: list[str] = []
    location = _header_first(prep.headers, "location")
    redirect = _parse_redirect(location, request_url, approved_hosts) if location else None
    is_redirect = bool(redirect and redirect.get("present"))
    has_code, has_token = _auth_code_presence(prep.body, prep)
    if is_redirect and redirect is not None:
        if redirect.get("has_code"):
            has_code = True
        if redirect.get("has_token"):
            has_token = True
        if redirect.get("approved_host"):
            semantics.append("redirect_approved_host")
        else:
            semantics.append("redirect_external_host")
    consent = _body_has_consent(prep.body)
    if consent:
        semantics.append("consent_page")
    error_param = bool(redirect and redirect.get("has_error"))
    error_page = bool(
        error_param
        or _ERROR_PAGE_RE.search(prep.body[:16384] or "")
        or prep.status >= 400
    )
    if error_page:
        semantics.append("error_page")
    if has_code:
        semantics.append("code_issued")
    else:
        semantics.append("code_not_issued")
    if has_token:
        semantics.append("token_issued")
    if is_redirect:
        semantics.append("redirect")
    if not is_redirect and not consent and not error_page and prep.status < 400:
        if "auth_page" not in semantics:
            semantics.append("auth_page")
    error_class = None
    if error_page:
        error_class = "authorization"
    return {
        "kind": "auth_flow",
        "semantics": semantics,
        "redirect": redirect,
        "auth": {
            "redirect_present": is_redirect,
            "consent_page": consent,
            "error_page": error_page,
            "code_issued": has_code,
            "token_issued": has_token,
            "code_value_stored": False,
        },
        "record_count": None,
        "data_present": False,
        "fields": [],
        "null_fields": [],
        "sensitive_fields": [],
        "error_class": error_class,
    }


def classify_auth_flow(
    status: int,
    headers: Any = None,
    body: Any = "",
    *,
    request_url: str = "",
    approved_hosts: Iterable[str] = (),
    request_inputs: Iterable[Any] = (),
    request_body: Any = None,
    request_query: Any = None,
    extra_secrets: Iterable[str] = (),
    max_body_bytes: int = MAX_BODY_BYTES,
) -> dict[str, Any]:
    """Classify redirects, consent pages, OAuth errors and code issuance."""
    prep = _prepare(
        status,
        headers,
        body,
        request_inputs=request_inputs,
        request_body=request_body,
        request_query=request_query,
        extra_secrets=extra_secrets,
        max_body_bytes=max_body_bytes,
    )
    hosts = _normalize_hosts(approved_hosts, request_url)
    summary = _classify_auth_flow_prepared(prep, request_url=request_url, approved_hosts=hosts)
    return _finalize(summary, prep)


# ---------------------------------------------------------------------------
# CORS
# ---------------------------------------------------------------------------
def _parse_cache_control(value: str) -> dict[str, bool]:
    lowered = (value or "").lower()
    return {
        "no_store": "no-store" in lowered,
        "private": "private" in lowered,
        "public": "public" in lowered,
        "max_age": bool(re.search(r"(?:s-)?max-age\s*=\s*[1-9]\d*", lowered)),
    }


def _classify_cors_prepared(
    prep: _Prepared,
    *,
    method: str,
    request_origin: str,
    request_headers: Mapping[str, str],
    authenticated: bool,
) -> dict[str, Any]:
    headers = prep.headers
    acao = _header_first(headers, "access-control-allow-origin")
    acac = _header_first(headers, "access-control-allow-credentials").lower() == "true"
    acam = _header_joined(headers, "access-control-allow-methods")
    acah = _header_joined(headers, "access-control-allow-headers")
    vary = _header_joined(headers, "vary")
    cache_control = _header_joined(headers, "cache-control")
    expires = _header_first(headers, "expires")
    age = _header_first(headers, "age")
    x_cache = _header_first(headers, "x-cache")
    cf_cache = _header_first(headers, "cf-cache-status")

    req_headers_lower = {str(k).lower(): str(v) for k, v in (request_headers or {}).items()}
    origin = (request_origin or req_headers_lower.get("origin") or "").strip()
    lower_method = (method or "GET").strip().upper()
    req_method = req_headers_lower.get("access-control-request-method", "").strip().upper()
    req_headers_raw = req_headers_lower.get("access-control-request-headers", "")
    preflight = lower_method == "OPTIONS" or bool(req_method)
    requested_method = req_method or lower_method
    requested_headers = [
        item.strip().lower() for item in req_headers_raw.split(",") if item.strip()
    ][:40]

    wildcard = acao == "*"
    reflects = bool(origin and acao and acao.lower() == origin.lower())
    allowed_origin = bool(acao) and (wildcard or reflects or (origin == "null" and acao == "null"))
    methods_tokens = [m.strip().upper() for m in acam.split(",") if m.strip()]
    headers_tokens = [h.strip().lower() for h in acah.split(",") if h.strip()]
    method_ok = True
    if preflight and req_method:
        if methods_tokens:
            method_ok = req_method in methods_tokens or "*" in methods_tokens
        else:
            method_ok = False
    headers_ok = True
    if preflight and requested_headers and headers_tokens:
        headers_ok = "*" in headers_tokens or all(h in headers_tokens for h in requested_headers)

    preflight_allowed = bool(
        preflight and 200 <= prep.status < 300 and allowed_origin and method_ok and headers_ok
    )
    actual_allowed = bool(
        not preflight and 200 <= prep.status < 300 and allowed_origin
    )
    credentials_allowed = bool(acac and allowed_origin and reflects)
    credentials_wildcard_conflict = bool(acac and wildcard)
    vary_tokens = [token.strip().lower() for token in vary.split(",") if token.strip()]
    vary_present = bool(vary_tokens or vary)
    vary_origin = "origin" in vary_tokens

    cc = _parse_cache_control(cache_control)
    cacheable = not (cc["no_store"] or cc["private"]) and bool(
        cc["public"] or cc["max_age"] or expires or age
    )
    if not (cc["no_store"] or cc["private"]) and any(
        marker in (x_cache + " " + cf_cache).lower() for marker in ("hit", "cached")
    ):
        cacheable = True
    cacheable_authenticated = bool(authenticated and cacheable)

    semantics: list[str] = []
    if preflight:
        semantics.append("preflight_allowed" if preflight_allowed else "preflight_denied")
    else:
        semantics.append("actual_allowed" if actual_allowed else "actual_denied")
    if credentials_allowed:
        semantics.append("credentials_allowed")
    if credentials_wildcard_conflict:
        semantics.append("credentials_wildcard_conflict")
    if allowed_origin:
        semantics.append("cors_allowed_origin")
    if reflects:
        semantics.append("cors_reflected_origin")
    if wildcard:
        semantics.append("allow_origin_wildcard")
    if vary_present:
        semantics.append("vary_present")
    if vary_origin:
        semantics.append("vary_origin_present")
    if cacheable_authenticated:
        semantics.append("cacheable_authenticated_response")

    return {
        "kind": "cors",
        "semantics": semantics,
        "cors": {
            "preflight": preflight,
            "request_method": lower_method,
            "requested_method": requested_method,
            "origin_supplied": bool(origin),
            "allow_origin_present": bool(acao),
            "allow_origin_is_wildcard": wildcard,
            "allow_origin_matches_request": reflects,
            "preflight_allowed": preflight_allowed,
            "actual_allowed": actual_allowed,
            "credentials_allowed": credentials_allowed,
            "credentials_header": acac,
            "credentials_wildcard_conflict": credentials_wildcard_conflict,
            "allow_methods_count": len(methods_tokens),
            "allow_headers_count": len(headers_tokens),
            "vary_present": vary_present,
            "vary_origin_present": vary_origin,
            "cacheable": cacheable,
            "cacheable_authenticated_response": cacheable_authenticated,
            "allow_origin_preview": prep.scrubber.scrub(acao, MAX_HEADER_VALUE),
            "vary_preview": prep.scrubber.scrub(vary, MAX_HEADER_VALUE),
            "cache_control_preview": prep.scrubber.scrub(cache_control, MAX_HEADER_VALUE),
        },
        "record_count": None,
        "data_present": False,
        "fields": [],
        "null_fields": [],
        "sensitive_fields": [],
        "error_class": "authorization" if prep.status in (401, 403) else None,
    }


def classify_cors(
    status: int,
    headers: Any = None,
    body: Any = "",
    *,
    method: str = "GET",
    request_origin: str = "",
    request_headers: Optional[Mapping[str, str]] = None,
    authenticated: bool = False,
    extra_secrets: Iterable[str] = (),
    max_body_bytes: int = MAX_BODY_BYTES,
) -> dict[str, Any]:
    """Classify CORS preflight/actual response semantics."""
    prep = _prepare(
        status,
        headers,
        body,
        extra_secrets=extra_secrets,
        max_body_bytes=max_body_bytes,
    )
    summary = _classify_cors_prepared(
        prep,
        method=method,
        request_origin=request_origin,
        request_headers=dict(request_headers or {}),
        authenticated=authenticated,
    )
    return _finalize(summary, prep)


# ---------------------------------------------------------------------------
# Shared preparation + generic classifier
# ---------------------------------------------------------------------------
def _prepare(
    status: int,
    headers: Any,
    body: Any,
    *,
    request_inputs: Iterable[Any] = (),
    request_body: Any = None,
    request_query: Any = None,
    extra_secrets: Iterable[str] = (),
    max_body_bytes: int = MAX_BODY_BYTES,
) -> _Prepared:
    bounded_cap = MAX_BODY_BYTES
    try:
        cap = int(max_body_bytes)
    except (TypeError, ValueError):
        cap = bounded_cap
    cap = max(256, min(cap, MAX_BODY_BYTES))
    text, truncated, total = _coerce_body(body, cap)
    normalized_headers = _normalize_headers(headers)
    content_type = _header_first(normalized_headers, "content-type").lower()[:120]
    json_attempted, json_ok, doc = _parse_json_body(content_type, text)
    if json_attempted and not json_ok and truncated:
        salvaged = _salvage_truncated_json(text)
        if salvaged is not _SALVAGE_FAILED:
            doc = salvaged
            json_ok = True
    inputs = _collect_request_inputs(request_inputs, request_body, request_query)
    scrubber = _Scrubber([*extra_secrets, *inputs])
    return _Prepared(
        status=_coerce_status(status),
        headers=normalized_headers,
        body=text,
        truncated=truncated,
        response_bytes=total,
        content_type=content_type,
        size_bucket=size_bucket(total),
        scrubber=scrubber,
        request_inputs=inputs,
        json_doc=doc,
        json_ok=json_ok,
        json_attempted=json_attempted,
    )


def _looks_auth_context(url: str, request_query: Any = None) -> bool:
    try:
        parsed = urllib.parse.urlsplit(url or "")
        path = (parsed.path or "").lower()
        query_names = {k.lower() for k, _v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)}
    except ValueError:
        path = ""
        query_names = set()
    if isinstance(request_query, Mapping):
        query_names.update(str(k).lower() for k in request_query)
    auth_paths = ("/oauth", "/authorize", "/auth", "/login", "/sso", "/saml", "/consent", "/callback", "/token")
    if any(token in path for token in auth_paths):
        return True
    return bool(query_names & {"response_type", "redirect_uri", "client_id", "state", "scope"}) and (
        "code" in query_names or "authorize" in path or "oauth" in path
    )


def _looks_graphql_context(url: str, prep: _Prepared, content_type: str) -> bool:
    try:
        path = (urllib.parse.urlsplit(url or "").path or "").lower()
    except ValueError:
        path = ""
    if "graphql" in path or path.rstrip("/").endswith("/gql"):
        return True
    doc = prep.json_doc if prep.json_ok else None
    if isinstance(doc, Mapping):
        keys = {str(k) for k in doc}
        if keys <= {"data", "errors", "extensions"} and ("errors" in keys or "data" in keys):
            if "errors" in keys and isinstance(doc.get("errors"), list):
                return True
        if "graphql" in content_type:
            return True
    return False


def _response_has_cors_headers(headers: Mapping[str, list[str]]) -> bool:
    return any(name.startswith("access-control-") for name in headers)


def classify_response(
    status: int,
    headers: Any = None,
    body: Any = "",
    *,
    url: str = "",
    method: str = "GET",
    request_url: str = "",
    request_headers: Optional[Mapping[str, str]] = None,
    request_body: Any = None,
    request_query: Any = None,
    request_inputs: Iterable[Any] = (),
    content_type: str = "",
    approved_hosts: Iterable[str] = (),
    owner_markers: Iterable[str] = (),
    other_owner_markers: Iterable[str] = (),
    public_markers: Iterable[str] = (),
    sample_markers: Iterable[str] = (),
    shared_markers: Iterable[str] = (),
    guest_markers: Iterable[str] = (),
    expected_owner_label: Optional[str] = None,
    expected_total: Optional[int] = None,
    authenticated: bool = False,
    extra_secrets: Iterable[str] = (),
    max_body_bytes: int = MAX_BODY_BYTES,
    max_fields: int = MAX_FIELDS,
) -> dict[str, Any]:
    """Return a compact semantic summary for any HTTP response.

    The returned dict contains ``kind``, ``semantics`` and ``fingerprint`` plus
    class-specific details.  It never includes the raw response body.
    """
    prep = _prepare(
        status,
        headers,
        body,
        request_inputs=request_inputs,
        request_body=request_body,
        request_query=request_query,
        extra_secrets=extra_secrets,
        max_body_bytes=max_body_bytes,
    )
    if content_type and not prep.content_type:
        prep.content_type = content_type.strip().lower()[:120]
    target_url = url or request_url
    req_headers = dict(request_headers or {})
    req_origin = str(req_headers.get("Origin") or req_headers.get("origin") or "").strip()
    method_upper = (method or "GET").strip().upper()
    req_headers_lower = {str(k).lower(): str(v) for k, v in req_headers.items()}
    preflight = method_upper == "OPTIONS" or bool(req_headers_lower.get("access-control-request-method"))
    has_cors = _response_has_cors_headers(prep.headers)

    summary: dict[str, Any]
    if preflight or (has_cors and req_origin):
        summary = _classify_cors_prepared(
            prep,
            method=method_upper,
            request_origin=req_origin,
            request_headers=req_headers,
            authenticated=authenticated,
        )
    elif (
        (300 <= prep.status < 400 and _header_first(prep.headers, "location"))
        or (_looks_auth_context(target_url, request_query) and _auth_signal_present(prep, req_headers))
    ):
        hosts = _normalize_hosts(approved_hosts, target_url)
        summary = _classify_auth_flow_prepared(
            prep, request_url=target_url, approved_hosts=hosts
        )
    elif _looks_graphql_context(target_url, prep, prep.content_type):
        summary = _classify_graphql_prepared(prep, max_fields=max_fields)
    else:
        doc = prep.json_doc if prep.json_ok else None
        found_list = False
        records: list[Any] = []
        containers: list[Mapping[str, Any]] = []
        list_key: Optional[str] = None
        if prep.json_ok:
            found_list, records, containers, list_key = _find_list_records(doc)
        if prep.json_ok and isinstance(doc, Mapping) and _is_error_shaped_json(doc, prep.status):
            summary = _classify_error_prepared(prep)
        elif found_list:
            summary = _classify_rest_list_prepared(
                prep,
                found=found_list,
                records=records,
                containers=containers,
                list_key=list_key,
                owner_markers=tuple(owner_markers),
                other_owner_markers=tuple(other_owner_markers),
                public_markers=tuple(public_markers),
                sample_markers=tuple(sample_markers),
                shared_markers=tuple(shared_markers),
                guest_markers=tuple(guest_markers),
                expected_owner_label=expected_owner_label,
                expected_total=expected_total,
                max_fields=max_fields,
            )
        elif prep.json_like:
            summary = _classify_error_prepared(prep)
            if summary.get("error_class") == "unknown_error":
                summary["error_class"] = "parser"
                summary["semantics"] = [
                    tag if tag != "unknown_error_error" else "parser_error"
                    for tag in summary.get("semantics", [])
                ]
                if "malformed_json" not in summary["semantics"]:
                    summary["semantics"].append("malformed_json")
        elif prep.status >= 400 or _body_looks_like_error(prep.body):
            summary = _classify_error_prepared(prep)
        elif prep.json_ok:
            summary = _classify_json_object_prepared(
                prep,
                owner_markers=tuple(owner_markers),
                other_owner_markers=tuple(other_owner_markers),
                public_markers=tuple(public_markers),
                sample_markers=tuple(sample_markers),
                shared_markers=tuple(shared_markers),
                guest_markers=tuple(guest_markers),
                expected_owner_label=expected_owner_label,
                max_fields=max_fields,
            )
        else:
            summary = {
                "kind": "text",
                "semantics": ["non_json_text"] if prep.body.strip() else ["empty_body"],
                "record_count": None,
                "data_present": False,
                "fields": [],
                "null_fields": [],
                "sensitive_fields": [],
                "error_class": None,
            }
    if has_cors and summary.get("kind") != "cors":
        summary["cors"] = _classify_cors_prepared(
            prep,
            method=method_upper,
            request_origin=req_origin,
            request_headers=req_headers,
            authenticated=authenticated,
        )["cors"]
    return _finalize(summary, prep)


def _auth_signal_present(prep: _Prepared, req_headers: Mapping[str, str]) -> bool:
    if _header_first(prep.headers, "location"):
        return True
    if _body_has_consent(prep.body):
        return True
    if prep.json_ok and isinstance(prep.json_doc, Mapping):
        if any(key in prep.json_doc for key in ("access_token", "id_token", "code", "error_description")):
            return True
    has_code, has_token = _auth_code_presence(prep.body, prep)
    if has_code or has_token:
        return True
    if _ERROR_PAGE_RE.search(prep.body[:16384] or ""):
        return True
    return False


def _body_looks_like_error(body: str) -> bool:
    probe = body[:8192]
    return bool(
        _PARSER_ERROR_RE.search(probe)
        or _VALIDATION_ERROR_RE.search(probe)
        or _AUTH_ERROR_RE.search(probe)
        or _NOT_FOUND_ERROR_RE.search(probe)
        or _ERROR_PAGE_RE.search(probe)
    )


def _is_error_shaped_json(doc: Mapping[str, Any], status: int) -> bool:
    keys = {str(k).lower() for k in doc}
    if "data" in keys:
        return False
    if "errors" in keys and isinstance(doc.get("errors"), list) and doc.get("errors"):
        return True
    if "error" in keys:
        error_value = doc.get("error")
        if isinstance(error_value, (str, Mapping, list)) and error_value:
            return True
        if error_value is True:
            return True
    if keys and keys <= _ERROR_SCAFFOLD_KEYS and (
        "error" in keys or "errors" in keys or status >= 400
    ):
        return True
    return False


def _classify_json_object_prepared(
    prep: _Prepared,
    *,
    owner_markers: Sequence[str],
    other_owner_markers: Sequence[str],
    public_markers: Sequence[str],
    sample_markers: Sequence[str],
    shared_markers: Sequence[str],
    guest_markers: Sequence[str],
    expected_owner_label: Optional[str],
    max_fields: int,
) -> dict[str, Any]:
    doc = prep.json_doc
    fields, null_fields, sensitive = _collect_shape(
        doc, prefix="", scrubber=prep.scrubber, max_fields=max_fields
    )
    semantics: list[str] = ["json_object" if isinstance(doc, Mapping) else "json_scalar"]
    if null_fields:
        semantics.append("field_level_nulls")
    presence = {
        "own_records": 1 if (_contains_marker(doc, owner_markers) or (expected_owner_label and _contains_owner_label(doc, expected_owner_label))) else 0,
        "other_owner_markers": 1 if _contains_marker(doc, other_owner_markers) else 0,
        "public_records": 1 if (
            _contains_marker(doc, public_markers)
            or _record_bool_flag(doc, ("is_public", "public"))
            or _record_string_field(doc, ("visibility", "privacy", "access"), ("public", "open", "everyone"))
        ) else 0,
        "sample_records": 1 if (_contains_marker(doc, sample_markers) or _record_bool_flag(doc, ("is_sample", "sample", "is_demo", "demo"))) else 0,
        "shared_records": 1 if (_contains_marker(doc, shared_markers) or _record_bool_flag(doc, ("is_shared", "shared"))) else 0,
        "guest_records": 1 if (_contains_marker(doc, guest_markers) or _record_bool_flag(doc, ("is_guest", "guest"))) else 0,
    }
    if presence["own_records"]:
        semantics.append("own_record")
    if presence["other_owner_markers"]:
        semantics.append("other_owner_markers")
    if presence["public_records"]:
        semantics.append("public_record")
    if presence["sample_records"]:
        semantics.append("sample_record")
    return {
        "kind": "json_object" if isinstance(doc, Mapping) else "json_scalar",
        "semantics": semantics,
        "record_count": 1 if isinstance(doc, Mapping) else None,
        "data_present": True,
        "fields": fields,
        "null_fields": null_fields,
        "sensitive_fields": sensitive,
        "owner_presence": presence,
        "error_class": None,
    }


def _finalize(summary: dict[str, Any], prep: _Prepared) -> dict[str, Any]:
    json_ok = prep.json_ok and isinstance(prep.json_doc, (Mapping, list))
    reflected, reflected_only = _detect_reflection(
        prep, json_doc=prep.json_doc if json_ok else None, json_ok=json_ok
    )
    semantics = []
    for item in list(summary.get("semantics") or []):
        if isinstance(item, str) and item and item not in semantics:
            semantics.append(item)
    if reflected:
        if "reflected_input" not in semantics:
            semantics.append("reflected_input")
    if reflected_only:
        if "reflected_input_only" not in semantics:
            semantics.append("reflected_input_only")
    # Reflected input is not data.
    if reflected_only:
        summary["data_present"] = False
        summary["fields"] = []
        summary["sensitive_fields"] = []
        summary["record_count"] = 0
    summary["semantics"] = semantics[:MAX_SEMANTICS]
    summary["status"] = prep.status
    summary["content_type"] = prep.content_type
    summary["truncated"] = prep.truncated
    summary["response_bytes"] = prep.response_bytes
    summary["size_bucket"] = prep.size_bucket
    summary["data_present"] = bool(summary.get("data_present"))
    summary["reflected_input"] = bool(reflected)
    summary["reflected_only"] = bool(reflected_only)
    for key in ("fields", "sensitive_fields", "null_fields", "error_paths", "error_codes"):
        if key in summary and summary[key] is not None:
            summary[key] = sorted({x for x in summary[key] if isinstance(x, str)})[:MAX_FIELDS]
    # Ensure deterministic key presence.
    summary.setdefault("record_count", None)
    summary.setdefault("fields", [])
    summary.setdefault("sensitive_fields", [])
    summary.setdefault("null_fields", [])
    summary.setdefault("error_class", None)
    summary.setdefault("error_paths", [])
    summary.setdefault("error_codes", [])
    summary.setdefault("data_present", False)
    summary.pop("fingerprint", None)
    summary["fingerprint"] = semantic_fingerprint(summary)
    return summary


def semantic_fingerprint(summary: Mapping[str, Any]) -> str:
    """Deterministic hash of a summary's semantic shape (never raw bodies)."""
    pagination = summary.get("pagination")
    pagination_shape: Any = None
    if isinstance(pagination, Mapping):
        pagination_shape = {
            "count": pagination.get("count"),
            "total": pagination.get("total"),
            "has_next": bool(pagination.get("has_next")),
            "total_mismatch": bool(pagination.get("total_mismatch")),
        }
    presence = summary.get("owner_presence")
    presence_shape: Any = None
    if isinstance(presence, Mapping):
        presence_shape = {
            "own_records": presence.get("own_records"),
            "other_owner_markers": presence.get("other_owner_markers"),
            "public_records": presence.get("public_records"),
            "sample_records": presence.get("sample_records"),
            "shared_records": presence.get("shared_records"),
            "guest_records": presence.get("guest_records"),
        }
    payload = {
        "kind": summary.get("kind"),
        "semantics": sorted(str(s) for s in (summary.get("semantics") or [])),
        "record_count": summary.get("record_count"),
        "data_present": bool(summary.get("data_present")),
        "fields": sorted(str(f) for f in (summary.get("fields") or [])),
        "sensitive_fields": sorted(str(f) for f in (summary.get("sensitive_fields") or [])),
        "null_fields": sorted(str(f) for f in (summary.get("null_fields") or [])),
        "error_class": summary.get("error_class"),
        "error_paths": sorted(str(p) for p in (summary.get("error_paths") or [])),
        "reflected_only": bool(summary.get("reflected_only")),
        "pagination": pagination_shape,
        "owner_presence": presence_shape,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]


__all__ = [
    "MAX_BODY_BYTES",
    "MAX_FIELDS",
    "classify_auth_flow",
    "classify_cors",
    "classify_error",
    "classify_graphql",
    "classify_response",
    "classify_rest_list",
    "semantic_fingerprint",
    "size_bucket",
]
