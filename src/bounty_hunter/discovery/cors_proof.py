"""Deterministic CORS actual-response proof engine.

The scanner distinguishes a permissive *preflight* response (``OPTIONS``) from
what the browser is actually allowed to read (the real ``GET`` response).  A
candidate is only promoted when the proof contains both an actual response body
and a browser-enforceable credentialed read for an unapproved origin, or when a
cacheable response with proven sensitive fields is served without an adequate
``Vary`` key.

All output is compact and redacted: raw response bodies, cookie values and
authorization headers are never copied into a finding.  Only matched sensitive
field *names* and bounded boolean/summary proof fields are emitted.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
from typing import Any, Iterable, Mapping, Optional

from bounty_hunter.intel._http import Fetcher
from bounty_hunter.tools.sdk.base import ToolSafetyError, redact_secrets

EVIL_ORIGIN = "https://evil.example"
NULL_ORIGIN = "null"

MAX_BODY_SCAN_CHARS = 32768
MAX_SENSITIVE_FIELDS = 20
MAX_HEADER_VALUE_CHARS = 160
MAX_BODY_LENGTH = 131072

SENSITIVE_FIELD_NAMES = frozenset(
    {
        "password", "passwd", "pwd", "secret", "client_secret", "token",
        "access_token", "refresh_token", "id_token", "api_key", "apikey",
        "authorization", "auth", "session", "session_id", "cookie", "jwt",
        "bearer", "email", "phone", "phone_number", "ssn", "credit_card",
        "creditcard", "card_number", "cvv", "private_key", "otp", "mfa",
        "iban", "account_number", "balance", "pin",
    }
)
_SENSITIVE_SUBSTRINGS = (
    "password", "passwd", "secret", "token", "authorization", "session",
    "cookie", "jwt", "bearer", "email", "phone", "ssn", "credit_card",
    "creditcard", "card_number", "cvv", "private_key", "api_key", "apikey",
    "otp", "mfa", "iban", "account_number",
)


def _snippet(value: Any, limit: int = MAX_HEADER_VALUE_CHARS) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value if value is not None else ""))
    text = re.sub(r"\s+", " ", text).strip()
    text = redact_secrets(text)
    return text[:limit]


def _normalize_origin(origin: Any) -> str:
    """Normalize a serialized origin, rejecting paths/query/fragments/userinfo."""
    raw = str(origin or "").strip()
    if not raw:
        return ""
    if raw.lower() == "null":
        return "null"
    if "?" in raw or "#" in raw:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            return ""
        if parsed.username is not None or parsed.password is not None:
            return ""
        # ACAO/Origin values must be serialized origins with no path component.
        if parsed.path not in ("",):
            return ""
        host = parsed.hostname.lower()
        try:
            port = parsed.port
        except ValueError:
            return ""
        default = 443 if scheme == "https" else 80
        netloc = host if port in (None, default) else f"{host}:{port}"
        if ":" in host and not host.startswith("["):
            netloc = f"[{host}]" + ("" if port in (None, default) else f":{port}")
        return f"{scheme}://{netloc}"
    except ValueError:
        return ""


def _normalize_configured_origin(origin: Any) -> str:
    raw = str(origin or "").strip()
    if raw.endswith("/") and not raw.endswith("//"):
        raw = raw[:-1]
    return _normalize_origin(raw)


def _header_map(headers: Any) -> dict[str, list[str]]:
    """Normalize dict / list-of-tuples / raw header text to lower-case lists.

    Duplicate header names (including case variants and list values) are kept
    rather than collapsed so ambiguous CORS headers can be detected.
    """
    out: dict[str, list[str]] = {}
    if headers is None:
        return out
    items: list[tuple[Any, Any]] = []
    if isinstance(headers, Mapping):
        items.extend(headers.items())
    elif isinstance(headers, str):
        for line in headers.splitlines():
            if ":" in line:
                key, val = line.split(":", 1)
                items.append((key, val))
    else:
        try:
            iterable = list(headers)
        except TypeError:
            return out
        for entry in iterable:
            if isinstance(entry, str) and ":" in entry:
                key, val = entry.split(":", 1)
                items.append((key, val))
            elif isinstance(entry, (tuple, list)) and len(entry) == 2:
                items.append((entry[0], entry[1]))
    for key, val in items:
        lower_key = str(key).strip().lower()
        if not lower_key:
            continue
        vals = [str(v) for v in val] if isinstance(val, (list, tuple)) else [str(val)]
        out.setdefault(lower_key, []).extend(vals)
    return out


def _header_display(hmap: Mapping[str, list[str]], name: str) -> str:
    values = hmap.get(name.lower(), [])
    if not values:
        return ""
    return _snippet(", ".join(values))


def _split_header_values(values: Iterable[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        for part in str(value).split(","):
            part = part.strip()
            if part:
                out.append(part)
    return out


def _field_matches(name: str) -> bool:
    norm = re.sub(r"[^a-z0-9_]+", "_", str(name).strip().lower()).strip("_")
    if not norm:
        return False
    compact = norm.replace("_", "")
    if norm in SENSITIVE_FIELD_NAMES or compact in SENSITIVE_FIELD_NAMES:
        return True
    return any(token in norm or token in compact for token in _SENSITIVE_SUBSTRINGS)


def detect_sensitive_fields(body: Any, *, limit: int = MAX_SENSITIVE_FIELDS) -> list[str]:
    """Return bounded, sorted sensitive field *names* found in ``body``.

    Values are never returned and raw body text is never included in output.
    """
    if not isinstance(body, str) or not body.strip():
        return []
    text = body[:MAX_BODY_SCAN_CHARS]
    found: set[str] = set()

    def _visit(obj: Any, depth: int = 0) -> None:
        if depth > 4 or len(found) >= limit * 2:
            return
        if isinstance(obj, Mapping):
            for key, value in obj.items():
                name = _snippet(key, 64)
                if _field_matches(name):
                    found.add(name)
                if len(found) >= limit * 2:
                    return
                if isinstance(value, (Mapping, list, tuple)):
                    _visit(value, depth + 1)
        elif isinstance(obj, (list, tuple)):
            for item in obj[:200]:
                if isinstance(item, (Mapping, list, tuple)):
                    _visit(item, depth + 1)

    parsed: Any = None
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError):
        parsed = None
    if parsed is not None:
        _visit(parsed)

    if not found or parsed is None:
        for match in re.finditer(r"(?i)([A-Za-z_][A-Za-z0-9_.\-]{0,63})\s*[\"']?\s*[:=]", text):
            name = _snippet(match.group(1), 64)
            if _field_matches(name):
                found.add(name)
            if len(found) >= limit * 2:
                break

    return sorted(found)[:limit]


def _cacheable(hmap: Mapping[str, list[str]]) -> bool:
    cc = _header_display(hmap, "cache-control").lower()
    directives = {part.strip().split("=", 1)[0] for part in cc.split(",") if part.strip()}
    if "no-store" in directives or "private" in directives:
        return False
    if "public" in directives or "immutable" in directives:
        return True
    for key in ("s-maxage", "max-age"):
        m = re.search(rf"\b{key}=(\d+)", cc)
        if m and int(m.group(1)) > 0:
            return True
    x_cache = _header_display(hmap, "x-cache").lower()
    if "hit" in x_cache or hmap.get("age"):
        return True
    return False


def _summarize_probe(
    probe: Any,
    *,
    label: str,
    default_origin: Optional[str],
    default_method: str = "GET",
) -> Optional[dict[str, Any]]:
    if probe is None:
        return None
    status: Any = 0
    headers: Any = {}
    body: Any = ""
    origin: Optional[str] = default_origin
    method = default_method
    if isinstance(probe, (tuple, list)) and len(probe) >= 3:
        status, headers, body = probe[0], probe[1], probe[2]
    elif isinstance(probe, Mapping):
        status = probe.get("status", 0)
        headers = probe.get("headers", probe.get("response_headers", {}))
        body = probe.get("body", probe.get("text", ""))
        if "origin" in probe:
            origin = probe.get("origin")
        method = str(probe.get("method", default_method) or default_method).upper()
    else:
        return None
    try:
        status_int = int(status or 0)
    except (TypeError, ValueError):
        status_int = 0
    body_text = body if isinstance(body, str) else ("" if body is None else str(body))
    if not isinstance(headers, str) and not isinstance(headers, Mapping):
        try:
            headers = list(headers)
        except TypeError:
            headers = {}

    hmap = _header_map(headers)
    acao_values = _split_header_values(hmap.get("access-control-allow-origin", []))
    acao_display = ", ".join(_snippet(v, 120) for v in acao_values[:4])
    normalized_acao = [_normalize_origin(v) for v in acao_values]
    duplicate_acao = len(acao_values) > 1
    acac_values = [v.strip().lower() for v in _split_header_values(hmap.get("access-control-allow-credentials", []))]
    acac_display = ", ".join(_snippet(v, 40) for v in acac_values[:4])
    credentials_conflict = len(set(acac_values)) > 1
    acac_true = bool(acac_values) and all(v == "true" for v in acac_values) and not credentials_conflict
    duplicate_acac = len(acac_values) > 1

    vary_tokens = sorted(
        {tok.strip().lower() for tok in _split_header_values(hmap.get("vary", [])) if tok.strip()}
    )
    vary_missing = not vary_tokens
    vary_wildcard = "*" in vary_tokens
    vary_origin_keyed = "origin" in vary_tokens and not vary_wildcard

    normalized_origin = _normalize_origin(origin) if origin else ""
    single_acao = normalized_acao[0] if len(normalized_acao) == 1 else (normalized_acao[0] if normalized_acao else "")
    wildcard = bool(acao_values) and all(v.strip() == "*" for v in acao_values)
    echo_reflection = bool(normalized_origin) and normalized_origin != "null" and not duplicate_acao and single_acao == normalized_origin
    null_echo = normalized_origin == "null" and not duplicate_acao and single_acao == "null"
    origin_exposed = wildcard or echo_reflection or null_echo
    exact_credentialed = (
        echo_reflection
        and acac_true
        and not duplicate_acao
        and not duplicate_acac
        and status_int > 0
    )
    wildcard_with_credentials = wildcard and acac_true
    public_read = bool(status_int > 0 and not duplicate_acao and (wildcard or echo_reflection or null_echo))

    sensitive_fields = detect_sensitive_fields(body_text)
    vary_unsafe = vary_missing or vary_wildcard or not vary_origin_keyed
    return {
        "label": label,
        "method": method,
        "origin": _normalize_origin(origin) if origin else None,
        "status": status_int,
        "allow_origin": acao_display,
        "allow_origin_values": [_snippet(v, 120) for v in acao_values[:4]],
        "allow_credentials": acac_display,
        "credentials_true": acac_true,
        "credentials_conflict": credentials_conflict,
        "duplicate_allow_origin": duplicate_acao,
        "duplicate_allow_credentials": duplicate_acac,
        "vary": _header_display(hmap, "vary"),
        "vary_tokens": vary_tokens,
        "vary_missing": vary_missing,
        "vary_wildcard": vary_wildcard,
        "vary_origin_keyed": vary_origin_keyed,
        "vary_unsafe": vary_unsafe,
        "cache_control": _header_display(hmap, "cache-control"),
        "cacheable": _cacheable(hmap),
        "content_type": _header_display(hmap, "content-type"),
        "set_cookie_present": bool(hmap.get("set-cookie")),
        "sensitive_fields": sensitive_fields,
        "has_sensitive_fields": bool(sensitive_fields),
        "body_present": bool(body_text.strip()),
        "body_length": len(body_text),
        "wildcard": wildcard,
        "wildcard_with_credentials": wildcard_with_credentials,
        "echo_reflection": echo_reflection,
        "origin_exposed": origin_exposed,
        "credentialed_read": exact_credentialed,
        "public_read": public_read,
    }


def _site_origin(url: str) -> str:
    try:
        parsed = urllib.parse.urlsplit(str(url or "").strip())
        if parsed.scheme in ("http", "https") and parsed.hostname:
            return _normalize_origin(f"{parsed.scheme}://{parsed.netloc}")
    except ValueError:
        pass
    return ""


def _is_local_or_dev(url: str) -> bool:
    try:
        host = (urllib.parse.urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return False
    return host in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or host.endswith((".local", ".localhost", ".test"))


def evaluate_cors_proof(
    url: str = "",
    probes: Optional[Mapping[str, Any]] = None,
    *,
    preflight: Any = None,
    actual: Any = None,
    approved: Any = None,
    null_origin: Any = None,
    no_origin: Any = None,
    approved_origins: Iterable[str] = (),
    unapproved_origin: str = EVIL_ORIGIN,
    null_origin_relevant: bool = False,
    **extra_probes: Any,
) -> dict[str, Any]:
    """Evaluate CORS probe evidence and return a compact, redacted proof report.

    ``probes`` is an optional mapping of probe labels (``preflight``,
    ``actual``, ``approved``, ``null_origin``, ``no_origin``) to either a
    ``(status, headers, body)`` tuple or a mapping with those keys.  Explicit
    keyword probes override mapping entries.  Each probe's raw body is only
    inspected for sensitive field names and body presence and is discarded.
    """
    merged: dict[str, Any] = {}
    if isinstance(probes, Mapping):
        merged.update(probes)
    merged.update(extra_probes)
    if preflight is not None:
        merged["preflight"] = preflight
    if actual is not None:
        merged["actual"] = actual
    if approved is not None:
        merged["approved"] = approved
    if null_origin is not None:
        merged["null_origin"] = null_origin
    if no_origin is not None:
        merged["no_origin"] = no_origin

    def _pick(*names: str) -> Any:
        for name in names:
            if name in merged and merged[name] is not None:
                return merged[name]
        return None

    if isinstance(approved_origins, str):
        approved_origins = (approved_origins,)
    normalized_approved = []
    for item in approved_origins or ():
        norm = _normalize_configured_origin(item)
        if norm and norm not in normalized_approved:
            normalized_approved.append(norm)
    if not normalized_approved:
        site = _site_origin(url)
        if site:
            normalized_approved.append(site)
    unapproved = _normalize_configured_origin(unapproved_origin) or EVIL_ORIGIN
    approved_probe_origin = normalized_approved[0] if normalized_approved else None

    preflight_summary = _summarize_probe(
        _pick("preflight", "preflight_unapproved", "preflight_response", "options"),
        label="preflight_unapproved",
        default_origin=unapproved,
        default_method="OPTIONS",
    )
    actual_summary = _summarize_probe(
        _pick("actual", "actual_unapproved", "actual_response", "get"),
        label="actual_unapproved",
        default_origin=unapproved,
        default_method="GET",
    )
    approved_summary = _summarize_probe(
        _pick("approved", "approved_origin", "approved_probe"),
        label="approved_origin",
        default_origin=approved_probe_origin,
        default_method="GET",
    )
    null_summary = _summarize_probe(
        _pick("null_origin", "null", "null_origin_probe"),
        label="null_origin",
        default_origin=NULL_ORIGIN,
        default_method="GET",
    )
    no_origin_summary = _summarize_probe(
        _pick("no_origin", "none", "no_origin_probe"),
        label="no_origin",
        default_origin=None,
        default_method="GET",
    )

    actual_status = int(actual_summary.get("status", 0)) if actual_summary else 0
    body_present = bool(actual_summary.get("body_present")) if actual_summary else False
    sensitive_fields = list(actual_summary.get("sensitive_fields", [])) if actual_summary else []
    credentialed_read = bool(actual_summary and actual_summary.get("credentialed_read"))
    public_read = bool(actual_summary and actual_summary.get("public_read"))
    wildcard = bool(actual_summary and actual_summary.get("wildcard"))
    reflected = bool(actual_summary and actual_summary.get("echo_reflection"))
    duplicate_acao = bool(actual_summary and actual_summary.get("duplicate_allow_origin"))
    duplicate_acac = bool(actual_summary and actual_summary.get("duplicate_allow_credentials"))
    credentials_conflict = bool(actual_summary and actual_summary.get("credentials_conflict"))
    wildcard_with_credentials = bool(actual_summary and actual_summary.get("wildcard_with_credentials"))
    cacheable = bool(actual_summary and actual_summary.get("cacheable"))
    origin_exposed = bool(actual_summary and actual_summary.get("origin_exposed"))
    vary_unsafe = bool(actual_summary and actual_summary.get("vary_unsafe"))
    cache_leak = bool(
        actual_status > 0
        and 200 <= actual_status < 400
        and cacheable
        and bool(sensitive_fields)
        and body_present
        and origin_exposed
        and vary_unsafe
    )
    preflight_exposes_unapproved = bool(
        preflight_summary
        and preflight_summary.get("status", 0) > 0
        and (preflight_summary.get("public_read") or preflight_summary.get("wildcard"))
    )
    null_origin_allowed = bool(
        null_summary
        and null_summary.get("status", 0) > 0
        and null_summary.get("public_read")
    ) if null_origin_relevant or null_summary else False

    actual_acao = (actual_summary or {}).get("allow_origin", "")
    actual_acac = (actual_summary or {}).get("allow_credentials", "")
    actual_allow_origin_values = (actual_summary or {}).get("allow_origin_values", [])

    def _result(
        verdict: str,
        kind: str,
        reason: str,
        *,
        severity: str = "info",
        confidence: str = "medium",
        promoted: Optional[bool] = None,
    ) -> dict[str, Any]:
        promoted = verdict == "candidate" if promoted is None else promoted
        proof = {
            "preflight": preflight_summary,
            "actual": actual_summary,
            "approved": approved_summary,
            "null_origin": null_summary,
            "no_origin": no_origin_summary,
            "approved_origins": normalized_approved,
            "unapproved_origin": unapproved,
            "sensitive_fields": sensitive_fields,
            "has_sensitive_fields": bool(sensitive_fields),
            "body_present": body_present,
            "credentialed_read": credentialed_read,
            "public_read": public_read,
            "wildcard": wildcard,
            "reflected_origin": reflected,
            "duplicate_allow_origin": duplicate_acao,
            "duplicate_allow_credentials": duplicate_acac,
            "credentials_conflict": credentials_conflict,
            "cacheable": cacheable,
            "vary_unsafe": vary_unsafe,
            "cache_leak": cache_leak,
            "preflight_exposes_unapproved": preflight_exposes_unapproved,
            "null_origin_relevant": bool(null_origin_relevant),
            "null_origin_allowed": null_origin_allowed,
        }
        return {
            "kind": kind,
            "url": _snippet(url, 240),
            "status": actual_status,
            "allow_origin": _snippet(actual_acao, 120) if actual_acao else "",
            "allow_origin_values": [_snippet(v, 120) for v in actual_allow_origin_values[:4]],
            "allow_credentials": _snippet(actual_acac, 40) if actual_acac else "",
            "verdict": verdict,
            "promoted": promoted,
            "candidate": promoted,
            "severity": severity,
            "confidence": confidence,
            "reason": reason,
            "proof": proof,
            "evidence": {
                "sensitive_fields": sensitive_fields,
                "credentialed_read": credentialed_read,
                "public_read": public_read,
                "cacheable": cacheable,
                "cache_leak": cache_leak,
                "vary_unsafe": vary_unsafe,
                "preflight_status": (preflight_summary or {}).get("status", 0),
                "actual_status": actual_status,
                "null_origin_allowed": null_origin_allowed,
            },
        }

    if not actual_summary or actual_status == 0:
        if preflight_exposes_unapproved:
            return _result(
                "note",
                "cors-preflight-only",
                "preflight_only_no_actual_response",
                severity="low",
                confidence="low",
            )
        return _result(
            "killed_false_positive",
            "cors-none",
            "no_actual_response",
            severity="none",
            confidence="high",
        )

    if duplicate_acao:
        dup_values = {_normalize_origin(v) for v in actual_allow_origin_values if v}
        raw_dup_values = {str(v).strip() for v in actual_allow_origin_values if str(v).strip()}
        suspicious = (
            unapproved in dup_values
            or "*" in raw_dup_values
            or credentialed_read
            or public_read
            or bool(actual_summary and actual_summary.get("origin_exposed"))
        )
        if suspicious:
            return _result(
                "downgraded",
                "cors-reflection",
                "duplicate_allow_origin_header_ambiguous",
                severity="low",
                confidence="medium",
            )
        return _result(
            "killed_false_positive",
            "cors-none",
            "duplicate_allow_origin_header_ambiguous",
            severity="none",
            confidence="high",
        )

    if credentialed_read:
        if not body_present:
            return _result(
                "downgraded",
                "cors-credentials",
                "credentialed_headers_without_response_body",
                severity="low",
                confidence="low",
            )
        if credentials_conflict or duplicate_acac:
            return _result(
                "downgraded",
                "cors-credentials",
                "ambiguous_allow_credentials_header",
                severity="low",
                confidence="low",
            )
        reason = (
            "unapproved_origin_credentialed_read_with_sensitive_fields"
            if sensitive_fields
            else "unapproved_origin_credentialed_read"
        )
        return _result(
            "candidate",
            "cors-credentials",
            reason,
            severity="high" if sensitive_fields else "medium",
            confidence="high",
        )

    if cache_leak:
        return _result(
            "candidate",
            "cors-cache-leak",
            "cacheable_sensitive_response_without_safe_vary",
            severity="high",
            confidence="medium",
        )

    if credentials_conflict or duplicate_acac:
        if public_read or actual_summary.get("origin_exposed"):
            return _result(
                "downgraded",
                "cors-reflection",
                "ambiguous_allow_credentials_header",
                severity="low",
                confidence="low",
            )

    if wildcard_with_credentials:
        return _result(
            "downgraded",
            "cors-wildcard",
            "wildcard_with_credentials_ignored_by_browser",
            severity="low",
            confidence="high",
        )

    if public_read:
        if sensitive_fields and body_present and 200 <= actual_status < 400:
            return _result(
                "candidate",
                "cors-sensitive-read",
                "sensitive_fields_exposed_without_credentials",
                severity="medium",
                confidence="medium",
            )
        kind = "cors-wildcard" if wildcard else "cors-reflection"
        reason = (
            "wildcard_public_api"
            if wildcard
            else "reflected_origin_without_credentials"
        )
        return _result(
            "note",
            kind,
            reason,
            severity="info",
            confidence="medium",
        )

    if preflight_exposes_unapproved:
        return _result(
            "downgraded",
            "cors-preflight-only",
            "preflight_allows_actual_denies",
            severity="low",
            confidence="high",
        )

    if null_origin_allowed:
        return _result(
            "note",
            "cors-null-origin",
            "null_origin_allowed",
            severity="info",
            confidence="low",
        )

    actual_acao_set = {_normalize_origin(v) for v in actual_allow_origin_values if v}
    if actual_acao_set and actual_acao_set.issubset(set(normalized_approved)):
        return _result(
            "killed_false_positive",
            "cors-none",
            "static_approved_origin",
            severity="none",
            confidence="high",
        )
    if actual_acao_set and not public_read and not credentialed_read:
        return _result(
            "note",
            "cors-unverified-origin",
            "unapproved_allow_origin_without_credentials_or_sensitive_data",
            severity="info",
            confidence="low",
        )
    return _result(
        "killed_false_positive",
        "cors-none",
        "no_cors_allow_origin",
        severity="none",
        confidence="high",
    )


class CorsProofScanner:
    """Fixture-friendly CORS actual-response prober with an injected fetcher."""

    def __init__(
        self,
        http_fetcher: Optional[Fetcher] = None,
        *,
        fetcher: Optional[Fetcher] = None,
        safe_harbor_headers: Optional[Mapping[str, str]] = None,
        throttle_seconds: float = 0.0,
        timeout: int = 12,
    ) -> None:
        if http_fetcher is None:
            http_fetcher = fetcher
        if http_fetcher is None or not callable(http_fetcher):
            raise ToolSafetyError(
                "CorsProofScanner requires an injected http_fetcher (no ambient network access)"
            )
        self.http_fetcher = http_fetcher
        self.safe_harbor_headers = {
            str(k): str(v)
            for k, v in (safe_harbor_headers or {}).items()
            if str(k).strip() and str(v).strip()
        }
        self.throttle_seconds = max(0.0, float(throttle_seconds))
        self.timeout = int(timeout)

    def _fetch(
        self,
        url: str,
        *,
        method: str,
        origin: Optional[str],
        extra_headers: Optional[Mapping[str, str]] = None,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {"Accept": "*/*"}
        if origin is not None:
            headers["Origin"] = origin
        if extra_headers:
            headers.update({str(k): str(v) for k, v in extra_headers.items()})
        merged = {**self.safe_harbor_headers, **headers}
        try:
            result = self.http_fetcher(
                url,
                method=method,
                headers=merged,
                body=None,
                timeout=self.timeout,
            )
        except (OSError, TimeoutError, ValueError):
            return {"status": 0, "headers": {}, "body": ""}
        if self.throttle_seconds:
            time.sleep(self.throttle_seconds)
        if not isinstance(result, (tuple, list)) or len(result) < 3:
            return {"status": 0, "headers": {}, "body": ""}
        status, resp_headers, body = result[0], result[1], result[2]
        try:
            status_int = int(status or 0)
        except (TypeError, ValueError):
            status_int = 0
        body_text = body if isinstance(body, str) else ("" if body is None else str(body))
        return {
            "status": status_int,
            "headers": resp_headers if resp_headers is not None else {},
            "body": body_text[:MAX_BODY_LENGTH],
        }

    def check(
        self,
        url: str,
        *,
        approved_origins: Iterable[str] = (),
        unapproved_origin: str = EVIL_ORIGIN,
        probe_null_origin: Optional[bool] = None,
    ) -> dict[str, Any]:
        url = str(url or "").strip()
        unapproved = _normalize_configured_origin(unapproved_origin) or EVIL_ORIGIN
        if isinstance(approved_origins, str):
            approved_origins = (approved_origins,)
        approved = []
        for item in approved_origins or ():
            norm = _normalize_configured_origin(item)
            if norm and norm not in approved:
                approved.append(norm)
        if not approved:
            site = _site_origin(url)
            if site:
                approved.append(site)
        approved_origin = approved[0] if approved else None

        preflight = self._fetch(
            url,
            method="OPTIONS",
            origin=unapproved,
            extra_headers={
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization, content-type",
            },
        )
        actual = self._fetch(url, method="GET", origin=unapproved)
        approved_probe = (
            self._fetch(url, method="GET", origin=approved_origin)
            if approved_origin
            else None
        )
        null_relevant = (
            _is_local_or_dev(url) if probe_null_origin is None else bool(probe_null_origin)
        )
        null_probe = (
            self._fetch(url, method="GET", origin=NULL_ORIGIN)
            if null_relevant
            else None
        )
        no_origin_probe = self._fetch(url, method="GET", origin=None)
        return evaluate_cors_proof(
            url=url,
            probes={
                "preflight": preflight,
                "actual": actual,
                "approved": approved_probe,
                "null_origin": null_probe,
                "no_origin": no_origin_probe,
            },
            approved_origins=approved,
            unapproved_origin=unapproved,
            null_origin_relevant=null_relevant,
        )

    # Convenient alias used by callers that expect scan/check symmetry.
    scan = check

