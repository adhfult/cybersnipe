"""OAuth redirect_uri parser-differential matrix and response proof engine.

The module compares how naive, duplicate-parameter, URL and browser-like parser
variants interpret supplied ``redirect_uri`` values against a strict
origin/host policy.  Promotion is fail-closed: only proven authorization
code/token delivery to an unapproved origin (directly or through a bounded
open-redirect chain) is a candidate.  Plain external redirects without a code
or token are notes, and error or consent pages are never proof.

All emitted strings are redacted: ``code``, ``token``, ``state`` and similar
secret parameter values are replaced with ``[REDACTED]`` and raw response
bodies are never stored.
"""

from __future__ import annotations

import http.server
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from bounty_hunter.tools.sdk.base import ToolSafetyError, redact_secrets

EVIL_ORIGIN = "https://evil.example"
MAX_URL_SNIPPET = 320
MAX_QUERY_KEYS = 20
MAX_REDIRECT_HOPS = 3

LOCALHOST_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

SENSITIVE_OAUTH_KEYS = frozenset(
    {
        "code", "access_token", "id_token", "refresh_token", "token",
        "state", "session_state", "code_verifier", "assertion", "client_secret",
        "id_token_hint", "device_code", "user_code",
    }
)
CODE_KEYS = frozenset({"code"})
TOKEN_KEYS = frozenset({"access_token", "id_token", "refresh_token", "token"})

REDIRECT_PARSER_VARIANTS = ("naive", "url", "browser", "duplicate_first", "duplicate_last")


def _snippet(value: Any, limit: int = MAX_URL_SNIPPET) -> str:
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", " ", str(value if value is not None else ""))
    text = re.sub(r"\s+", " ", text).strip()
    text = redact_secrets(text)
    return text[:limit]


def redact_url_credentials(url: Any) -> str:
    """Redact code/token/state values from query and fragment parameters."""
    if url is None:
        return ""
    raw = str(url)
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return _redact_query_fragment_text(raw)

    def _clean_component(component: str) -> str:
        if not component:
            return ""
        if "=" not in component:
            return component
        pairs = urllib.parse.parse_qsl(component, keep_blank_values=True)
        safe_pairs = []
        for key, val in pairs:
            if str(key).strip().lower() in SENSITIVE_OAUTH_KEYS:
                val = "[REDACTED]"
            else:
                raw_val = str(val)
                if re.search(
                    r"(?i)\b(?:code|access_token|id_token|refresh_token|token|state|session_state|code_verifier)\s*=",
                    raw_val,
                ):
                    raw_val = _redact_query_fragment_text(raw_val)
                val = _snippet(raw_val, 160)
            safe_pairs.append((key, val))
        encoded = urllib.parse.urlencode(safe_pairs, doseq=True)
        return encoded.replace("%5BREDACTED%5D", "[REDACTED]")

    query = _clean_component(parts.query)
    fragment = _clean_component(parts.fragment)
    redacted = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, fragment))
    return _snippet(redact_secrets(redacted), MAX_URL_SNIPPET)


def _redact_query_fragment_text(raw: str) -> str:
    text = raw

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key.lower() in SENSITIVE_OAUTH_KEYS:
            return f"{key}=[REDACTED]"
        return match.group(0)

    text = re.sub(
        r"(?i)\b(code|access_token|id_token|refresh_token|token|state|session_state|code_verifier)\s*=\s*([^&#\s\"']*)",
        _replace,
        text,
    )
    return _snippet(redact_secrets(text), MAX_URL_SNIPPET)


def _normalize_host(host: Any) -> str:
    value = str(host or "").strip().lower()
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    return value


def _origin_from_parts(scheme: str, host: str, port: Optional[int]) -> str:
    scheme = (scheme or "").lower()
    host = _normalize_host(host)
    if not scheme or not host:
        return ""
    display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    if port is None:
        return f"{scheme}://{display_host}"
    default = 443 if scheme == "https" else 80
    if port == default:
        return f"{scheme}://{display_host}"
    return f"{scheme}://{display_host}:{port}"


def _parse_port(parsed: urllib.parse.SplitResult) -> Optional[int]:
    try:
        return parsed.port
    except ValueError:
        return None


def _has_control_or_space(value: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value)


def _has_traversal(path: str) -> bool:
    if not path:
        return False
    decoded = urllib.parse.unquote(path)
    for candidate in (path, decoded):
        if "\\" in candidate:
            return True
        for segment in candidate.split("/"):
            seg = segment.strip()
            if seg in (".", ".."):
                return True
            if "%2e" in seg.lower() and urllib.parse.unquote(seg) in (".", ".."):
                return True
    return False


@dataclass(frozen=True)
class RedirectPolicy:
    """Strict redirect destination policy (fail-closed when empty)."""

    approved_redirect_uris: tuple[str, ...] = ()
    approved_origins: tuple[str, ...] = ()
    approved_hosts: tuple[str, ...] = ()
    allow_localhost: bool = False
    localhost_only_for_native: bool = True

    def normalized_hosts(self, *, include_redirect_uris: bool = True) -> frozenset[str]:
        hosts: set[str] = set()
        configured_hosts = (self.approved_hosts,) if isinstance(self.approved_hosts, str) else self.approved_hosts
        for item in configured_hosts:
            text = _normalize_host(item)
            if text.startswith("*."):
                hosts.add(text)
            elif text:
                hosts.add(text)
        configured_origins = (self.approved_origins,) if isinstance(self.approved_origins, str) else self.approved_origins
        for item in configured_origins:
            raw = str(item or "").strip()
            if not raw:
                continue
            try:
                parsed = urllib.parse.urlsplit(raw if "://" in raw else f"https://{raw}")
            except ValueError:
                continue
            host = _normalize_host(parsed.hostname)
            if host:
                hosts.add(host)
        if include_redirect_uris:
            configured_uris = (
                (self.approved_redirect_uris,)
                if isinstance(self.approved_redirect_uris, str)
                else self.approved_redirect_uris
            )
            for item in configured_uris:
                raw = str(item or "").strip()
                if not raw:
                    continue
                try:
                    parsed = urllib.parse.urlsplit(raw)
                except ValueError:
                    continue
                host = _normalize_host(parsed.hostname)
                if host:
                    hosts.add(host)
        return frozenset(hosts)

    def _normalize_exact(self, value: str) -> str:
        try:
            parsed = urllib.parse.urlsplit(value)
        except ValueError:
            return value
        scheme = parsed.scheme.lower()
        host = _normalize_host(parsed.hostname)
        port = _parse_port(parsed)
        origin = _origin_from_parts(scheme, host, port)
        path = parsed.path or "/"
        return f"{origin}{path}?{parsed.query}" if parsed.query else f"{origin}{path}"


def _as_tuple(value: Any) -> tuple[Any, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(value)


def make_policy(
    *,
    policy: Optional[Any] = None,
    approved_origins: Iterable[str] = (),
    approved_hosts: Iterable[str] = (),
    approved_redirect_uris: Iterable[str] = (),
    allow_localhost: Optional[bool] = None,
) -> RedirectPolicy:
    approved_origins = _as_tuple(approved_origins)
    approved_hosts = _as_tuple(approved_hosts)
    approved_redirect_uris = _as_tuple(approved_redirect_uris)
    if isinstance(policy, RedirectPolicy):
        base = policy
        if (
            approved_origins
            or approved_hosts
            or approved_redirect_uris
            or allow_localhost is not None
        ):
            return RedirectPolicy(
                approved_redirect_uris=tuple(approved_redirect_uris) or base.approved_redirect_uris,
                approved_origins=tuple(approved_origins) or base.approved_origins,
                approved_hosts=tuple(approved_hosts) or base.approved_hosts,
                allow_localhost=base.allow_localhost if allow_localhost is None else bool(allow_localhost),
                localhost_only_for_native=base.localhost_only_for_native,
            )
        return base
    if isinstance(policy, Mapping):
        return RedirectPolicy(
            approved_redirect_uris=tuple(approved_redirect_uris)
            or tuple(policy.get("approved_redirect_uris") or ()),
            approved_origins=tuple(approved_origins) or tuple(policy.get("approved_origins") or ()),
            approved_hosts=tuple(approved_hosts) or tuple(policy.get("approved_hosts") or ()),
            allow_localhost=bool(policy.get("allow_localhost", False))
            if allow_localhost is None
            else bool(allow_localhost),
            localhost_only_for_native=bool(policy.get("localhost_only_for_native", True)),
        )
    return RedirectPolicy(
        approved_redirect_uris=tuple(approved_redirect_uris),
        approved_origins=tuple(approved_origins),
        approved_hosts=tuple(approved_hosts),
        allow_localhost=bool(allow_localhost) if allow_localhost is not None else False,
    )


def _host_allowed(host: str, policy: RedirectPolicy, *, include_redirect_uris: bool = True) -> bool:
    norm = _normalize_host(host)
    if not norm:
        return False
    if norm in LOCALHOST_HOSTS:
        if not policy.allow_localhost:
            return False
        # Localhost is only allowed as an explicit native/dev/client-harness
        # allowance; it never grants wildcard/other host approval.
        return True
    for pattern in policy.normalized_hosts(include_redirect_uris=include_redirect_uris):
        if pattern.startswith("*."):
            base = pattern[2:]
            if norm.endswith("." + base) and norm != base:
                return True
        elif norm == pattern:
            return True
    return False


def validate_redirect_uri(redirect_uri: str, policy: Optional[RedirectPolicy] = None) -> dict[str, Any]:
    """Strictly validate one redirect_uri against ``policy``."""
    policy = policy or RedirectPolicy()
    raw = redirect_uri if isinstance(redirect_uri, str) else ""
    result: dict[str, Any] = {
        "approved": False,
        "reason": "empty",
        "scheme": "",
        "host": "",
        "port": None,
        "origin": "",
        "path": "",
        "query_keys": [],
        "fragment_present": False,
        "userinfo": False,
        "has_control": False,
        "traversal_like": False,
        "localhost": False,
    }
    if not raw.strip():
        return result
    has_control = _has_control_or_space(raw)
    result["has_control"] = has_control
    if has_control:
        result["reason"] = "control_or_whitespace"
        return result
    if "\\" in raw:
        result["reason"] = "backslash"
        return result
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        result["reason"] = "malformed"
        return result
    scheme = parsed.scheme.lower()
    host = _normalize_host(parsed.hostname)
    port = _parse_port(parsed)
    userinfo = parsed.username is not None or parsed.password is not None
    path = parsed.path or "/"
    query_keys = []
    for key, _val in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
        key_safe = _snippet(key, 64)
        if key_safe and key_safe not in query_keys and len(query_keys) < MAX_QUERY_KEYS:
            query_keys.append(key_safe)
    traversal = _has_traversal(path)
    origin = _origin_from_parts(scheme, host, port)
    result.update(
        {
            "scheme": scheme,
            "host": host,
            "port": port,
            "origin": origin,
            "path": _snippet(path, 160),
            "query_keys": query_keys,
            "fragment_present": bool(parsed.fragment),
            "userinfo": userinfo,
            "traversal_like": traversal,
            "localhost": host in LOCALHOST_HOSTS,
        }
    )
    if scheme not in ("http", "https"):
        result["reason"] = "unsupported_scheme"
        return result
    if userinfo:
        result["reason"] = "userinfo_not_allowed"
        return result
    if parsed.fragment:
        result["reason"] = "fragment_not_allowed"
        return result
    if traversal:
        result["reason"] = "traversal_like_path"
        return result
    if host in LOCALHOST_HOSTS and not policy.allow_localhost:
        result["reason"] = "localhost_not_allowed"
        return result
    normalized = policy._normalize_exact(raw)
    exact_match = any(
        policy._normalize_exact(approved) == normalized
        for approved in policy.approved_redirect_uris
    )
    explicit_host_allowed = _host_allowed(host, policy, include_redirect_uris=False)
    if not exact_match and not explicit_host_allowed:
        if policy.approved_redirect_uris:
            result["reason"] = "not_registered_exact"
        else:
            result["reason"] = "unapproved_host"
        return result
    if scheme == "http" and not (policy.allow_localhost and host in LOCALHOST_HOSTS):
        if not exact_match:
            result["reason"] = "insecure_scheme"
            return result

    if exact_match:
        result["approved"] = True
        result["reason"] = "approved_redirect_exact"
        return result
    if explicit_host_allowed:
        result["approved"] = True
        result["reason"] = "localhost_allowed" if host in LOCALHOST_HOSTS else "approved_host"
        return result
    result["reason"] = "unapproved_host"
    return result


def _naive_parse(value: str) -> dict[str, Any]:
    """Deliberately naive parser: trims ends, takes text before '@' as host."""
    raw = (value or "").strip()
    if "://" in raw:
        scheme, rest = raw.split("://", 1)
    else:
        scheme, rest = "", raw
    authority, _, path_rest = rest.partition("/")
    if "@" in authority:
        host_part = authority.split("@", 1)[0]
    else:
        host_part = authority
    host = host_part.split(":", 1)[0].strip().lower()
    port = None
    if ":" in host_part and "]" not in host_part:
        maybe = host_part.rsplit(":", 1)[-1]
        if maybe.isdigit():
            port = int(maybe)
    path = "/" + path_rest if path_rest or "/" in rest else "/"
    path = _redact_query_fragment_text(path)
    return {
        "scheme": scheme.lower(),
        "host": _normalize_host(host),
        "port": port,
        "origin": _origin_from_parts(scheme, host, port),
        "path": path,
        "userinfo": "@" in authority,
        "has_control": _has_control_or_space(value or ""),
        "fragment_present": "#" in raw,
    }


def _browser_parse(value: str) -> dict[str, Any]:
    """WHATWG-like cleanup: trim C0/space ends, drop tabs/newlines anywhere."""
    raw = (value or "").strip("\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"
                               "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f ")
    raw = raw.replace("\t", "").replace("\n", "").replace("\r", "")
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return {
            "scheme": "", "host": "", "port": None, "origin": "", "path": "",
            "userinfo": False, "has_control": True, "fragment_present": False,
        }
    host = _normalize_host(parsed.hostname)
    port = _parse_port(parsed)
    return {
        "scheme": parsed.scheme.lower(),
        "host": host,
        "port": port,
        "origin": _origin_from_parts(parsed.scheme, host, port),
        "path": parsed.path or "/",
        "userinfo": parsed.username is not None or parsed.password is not None,
        "has_control": _has_control_or_space(raw),
        "fragment_present": bool(parsed.fragment),
    }


def _url_parse(value: str) -> dict[str, Any]:
    raw = value if isinstance(value, str) else ""
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return {
            "scheme": "", "host": "", "port": None, "origin": "", "path": "",
            "userinfo": False, "has_control": True, "fragment_present": False,
        }
    host = _normalize_host(parsed.hostname)
    port = _parse_port(parsed)
    return {
        "scheme": parsed.scheme.lower(),
        "host": host,
        "port": port,
        "origin": _origin_from_parts(parsed.scheme, host, port),
        "path": parsed.path or "/",
        "userinfo": parsed.username is not None or parsed.password is not None,
        "has_control": _has_control_or_space(raw),
        "fragment_present": bool(parsed.fragment),
    }


def extract_redirect_values(query: str) -> list[str]:
    """Extract every redirect_uri value from a raw query string in order."""
    pairs = urllib.parse.parse_qsl(query or "", keep_blank_values=True)
    values = []
    for key, val in pairs:
        if str(key).strip().lower() == "redirect_uri":
            values.append(val)
    return values


def _parser_approved(parsed: Mapping[str, Any], policy: RedirectPolicy) -> bool:
    scheme = str(parsed.get("scheme") or "").lower()
    host = _normalize_host(parsed.get("host"))
    if scheme not in ("http", "https") or not host:
        return False
    if host in LOCALHOST_HOSTS:
        return bool(policy.allow_localhost)
    return _host_allowed(host, policy)


def _parser_result(parsed: Mapping[str, Any], policy: RedirectPolicy, value: str) -> dict[str, Any]:
    return {
        "value": redact_url_credentials(value),
        "scheme": str(parsed.get("scheme") or ""),
        "host": _normalize_host(parsed.get("host")),
        "origin": str(parsed.get("origin") or ""),
        "path": _snippet(parsed.get("path") or "", 160),
        "userinfo": bool(parsed.get("userinfo")),
        "has_control": bool(parsed.get("has_control")),
        "fragment_present": bool(parsed.get("fragment_present")),
        "approved": _parser_approved(parsed, policy),
    }


def _parser_matrix(values: Sequence[str], policy: RedirectPolicy) -> dict[str, Any]:
    first = values[0] if values else ""
    last = values[-1] if values else ""

    strict = validate_redirect_uri(first, policy) if len(values) == 1 else validate_redirect_uri(first, policy)
    if len(values) == 0:
        strict = dict(strict, approved=False, reason="no_redirect_uri")
    elif len(values) > 1:
        strict = dict(strict, approved=False, reason="duplicate_redirect_param")

    matrix = {
        "naive": _parser_result(_naive_parse(first), policy, first) if values else None,
        "url": _parser_result(_url_parse(first), policy, first) if values else None,
        "browser": _parser_result(_browser_parse(first), policy, first) if values else None,
        "duplicate_first": _parser_result(_url_parse(first), policy, first) if values else None,
        "duplicate_last": _parser_result(_url_parse(last), policy, last) if values else None,
        "strict": {
            "value": redact_url_credentials(first) if values else "",
            "approved": bool(strict.get("approved")),
            "reason": str(strict.get("reason") or ""),
            "scheme": str(strict.get("scheme") or ""),
            "host": str(strict.get("host") or ""),
            "origin": str(strict.get("origin") or ""),
            "path": _snippet(strict.get("path") or "", 160),
            "query_keys": list(strict.get("query_keys") or []),
            "userinfo": bool(strict.get("userinfo")),
            "has_control": bool(strict.get("has_control")),
            "traversal_like": bool(strict.get("traversal_like")),
            "fragment_present": bool(strict.get("fragment_present")),
        },
    }
    return matrix


def _parser_differential(matrix: Mapping[str, Any], strict: Mapping[str, Any]) -> tuple[bool, list[str]]:
    strict_origin = str(strict.get("origin") or "")
    strict_approved = bool(strict.get("approved"))
    disagreement = False
    unapproved_origins: set[str] = set()
    for name, entry in matrix.items():
        if name == "strict" or not isinstance(entry, Mapping):
            continue
        approved = bool(entry.get("approved"))
        origin = str(entry.get("origin") or "")
        host = _normalize_host(entry.get("host"))
        if approved != strict_approved:
            disagreement = True
        if origin and origin != strict_origin:
            disagreement = True
        if not approved and host:
            if origin:
                unapproved_origins.add(origin)
            else:
                unapproved_origins.add(host)
    return disagreement, sorted(unapproved_origins)


def evaluate_redirect_uri(
    redirect_uri: Any = "",
    policy: Optional[Any] = None,
    *,
    approved_origins: Iterable[str] = (),
    approved_hosts: Iterable[str] = (),
    approved_redirect_uris: Iterable[str] = (),
    allow_localhost: Optional[bool] = None,
    query: Optional[str] = None,
    duplicate_values: Optional[Sequence[str]] = None,
) -> dict[str, Any]:
    """Evaluate redirect_uri value(s) across parser variants vs a strict policy."""
    pol = make_policy(
        policy=policy,
        approved_origins=approved_origins,
        approved_hosts=approved_hosts,
        approved_redirect_uris=approved_redirect_uris,
        allow_localhost=allow_localhost,
    )
    if duplicate_values is not None:
        values = [str(v) for v in duplicate_values]
    elif isinstance(redirect_uri, (list, tuple)):
        values = [str(v) for v in redirect_uri]
    elif query is not None:
        values = extract_redirect_values(query)
        if not values and redirect_uri:
            values = [str(redirect_uri)]
    else:
        values = [str(redirect_uri)] if redirect_uri not in (None, "") else []
    if query is not None and redirect_uri not in (None, "") and not isinstance(redirect_uri, (list, tuple)):
        queried = extract_redirect_values(query)
        if queried:
            values = queried

    matrix = _parser_matrix(values, pol)
    strict = matrix["strict"]
    disagreement, unapproved_origins = _parser_differential(matrix, strict)
    strict_reason = str(strict.get("reason") or "")
    if not values:
        verdict = "killed_false_positive"
        reason = "no_redirect_uri"
        verdict_reason = reason
    elif strict.get("approved") and not disagreement and not unapproved_origins:
        verdict = "killed_false_positive"
        reason = strict_reason or "approved_redirect_exact"
        verdict_reason = reason
    elif disagreement:
        verdict = "note"
        reason = strict_reason or "parser_differential"
        verdict_reason = "parser_differential"
    elif strict.get("approved"):
        verdict = "killed_false_positive"
        reason = strict_reason or "approved_redirect"
        verdict_reason = reason
    else:
        verdict = "note"
        reason = strict_reason or "unapproved_redirect_uri"
        verdict_reason = reason
    return {
        "kind": "oauth-redirect-uri",
        "redirect_uri": redact_url_credentials(values[0]) if values else "",
        "values": [redact_url_credentials(v) for v in values[:6]],
        "value_count": len(values),
        "approved": bool(strict.get("approved")),
        "reason": reason,
        "verdict_reason": verdict_reason,
        "verdict": verdict,
        "promoted": False,
        "candidate": False,
        "strict": strict,
        "parser_matrix": matrix,
        "disagreement": disagreement,
        "unapproved_origins_seen": unapproved_origins,
    }


def _header_map(headers: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    if headers is None:
        return out
    if isinstance(headers, Mapping):
        items = list(headers.items())
    elif isinstance(headers, str):
        items = [tuple(line.split(":", 1)) for line in headers.splitlines() if ":" in line]
    else:
        try:
            raw = list(headers)
        except TypeError:
            return out
        items = []
        for entry in raw:
            if isinstance(entry, str) and ":" in entry:
                key, val = entry.split(":", 1)
                items.append((key, val))
            elif isinstance(entry, (tuple, list)) and len(entry) == 2:
                items.append((entry[0], entry[1]))
    for key, value in items:
        lk = str(key).strip().lower()
        if not lk:
            continue
        vals = [str(v) for v in value] if isinstance(value, (list, tuple)) else [str(value)]
        out.setdefault(lk, []).extend(vals)
    return out


def _extract_redirect_location(headers: Any, body: Any, *, status: Optional[int] = None) -> str:
    status_int: Optional[int] = None
    if status is not None:
        try:
            status_int = int(status or 0)
        except (TypeError, ValueError):
            status_int = 0
        # Browsers only follow Location on redirect statuses and do not treat
        # error responses (>=400) as proof of delivery.
        if status_int >= 400:
            return ""
    hmap = _header_map(headers)
    locations = hmap.get("location", [])
    if locations and (status_int is None or 300 <= status_int < 400):
        return str(locations[0]).strip()
    text = body if isinstance(body, str) else ""
    if not text:
        return ""
    m = re.search(
        r"(?is)<meta[^>]+http-equiv\s*=\s*[\"']?refresh[\"']?[^>]+content\s*=\s*[\"'][^\"']*url\s*=\s*([^\"'>\s]+)",
        text[:32768],
    )
    if m:
        return m.group(1).strip()
    m = re.search(
        r"(?is)(?:window\.)?location(?:\.href)?\s*=\s*[\"']([^\"']+)[\"']",
        text[:32768],
    )
    if m:
        return m.group(1).strip()
    return ""


def _looks_like_error_page(status: int, body: Any) -> bool:
    if status >= 400:
        return True
    text = body if isinstance(body, str) else ""
    if not text:
        return False
    return bool(
        re.search(
            r"(?i)invalid[_\s-]*redirect[_\s-]*uri|redirect[_\s-]*uri[^<\n]{0,80}(?:invalid|not\s+allowed|mismatch|unregistered|not\s+registered)|"
            r"unauthorized[_\s-]*client|invalid[_\s-]*client|access[_\s-]*denied|error\s*:\s*invalid",
            text[:16384],
        )
    )


def _looks_like_consent_page(body: Any) -> bool:
    text = body if isinstance(body, str) else ""
    if not text:
        return False
    low = text[:32768].lower()
    has_form = "<form" in low or "<input" in low
    has_consent_words = any(
        word in low
        for word in ("authorize", "approve", "consent", "sign in", "log in", "login", "grant access", "allow access")
    )
    return has_form and has_consent_words


def _analyze_target(
    location: str,
    *,
    base_url: str,
    policy: RedirectPolicy,
) -> Optional[dict[str, Any]]:
    target = (location or "").strip()
    if not target:
        return None
    resolved = urllib.parse.urljoin(base_url or "", target) if base_url else target
    parsed = _url_parse(resolved)
    host = parsed["host"]
    scheme = parsed["scheme"]
    origin = parsed["origin"]
    try:
        parts = urllib.parse.urlsplit(resolved)
    except ValueError:
        return None
    keys: list[str] = []
    values_by_key: dict[str, list[str]] = {}
    for component in (parts.query, parts.fragment):
        for key, value in urllib.parse.parse_qsl(component, keep_blank_values=True):
            lk = str(key).strip().lower()
            if lk:
                keys.append(lk)
                values_by_key.setdefault(lk, []).append(value)
    has_code = any(k in CODE_KEYS and any(v.strip() for v in values_by_key.get(k, [])) for k in values_by_key)
    has_token = any(k in TOKEN_KEYS and any(v.strip() for v in values_by_key.get(k, [])) for k in values_by_key)
    has_state = any("state" == k and any(v.strip() for v in values_by_key.get(k, [])) for k in values_by_key)
    has_code_key = any(k in CODE_KEYS for k in values_by_key)
    has_token_key = any(k in TOKEN_KEYS for k in values_by_key)
    empty_cred = (has_code_key or has_token_key) and not (has_code or has_token)
    target_approved = bool(
        scheme in ("http", "https")
        and host
        and not parsed["userinfo"]
        and _parser_approved(parsed, policy)
    )
    return {
        "location": redact_url_credentials(resolved),
        "scheme": scheme,
        "host": host,
        "origin": origin,
        "approved": target_approved,
        "unapproved": bool(origin and not target_approved) or not target_approved,
        "has_code": has_code,
        "has_token": has_token,
        "has_state": has_state,
        "empty_code_or_token": empty_cred,
        "key_names": sorted(set(keys))[:MAX_QUERY_KEYS],
    }


def evaluate_oauth_response(
    *,
    request_url: str = "",
    status: int = 0,
    headers: Any = None,
    body: Any = "",
    policy: Optional[Any] = None,
    approved_origins: Iterable[str] = (),
    approved_hosts: Iterable[str] = (),
    approved_redirect_uris: Iterable[str] = (),
    allow_localhost: Optional[bool] = None,
    chain: Optional[Sequence[str]] = None,
    redirect_values: Optional[Sequence[str]] = None,
    redirect_uri: Optional[str] = None,
) -> dict[str, Any]:
    """Evaluate an authorize-endpoint response for code/token delivery proof."""
    pol = make_policy(
        policy=policy,
        approved_origins=approved_origins,
        approved_hosts=approved_hosts,
        approved_redirect_uris=approved_redirect_uris,
        allow_localhost=allow_localhost,
    )
    if redirect_values is not None:
        values = [str(v) for v in redirect_values]
    elif redirect_uri is not None:
        values = [str(redirect_uri)]
    else:
        try:
            query = urllib.parse.urlsplit(request_url or "").query
        except ValueError:
            query = ""
        values = extract_redirect_values(query)
    matrix = _parser_matrix(values, pol)
    strict = matrix["strict"]
    disagreement, unapproved_origins = _parser_differential(matrix, strict)

    try:
        status_int = int(status or 0)
    except (TypeError, ValueError):
        status_int = 0
    body_text = body if isinstance(body, str) else ("" if body is None else str(body))

    location = _extract_redirect_location(headers, body_text, status=status_int)
    raw_locations: list[str] = []
    if chain:
        raw_locations = [str(item) for item in chain if str(item).strip()]
    elif location:
        raw_locations = [location]

    analysis_chain: list[dict[str, Any]] = []
    base = request_url
    for hop in raw_locations[:MAX_REDIRECT_HOPS + 1]:
        info = _analyze_target(hop, base_url=base, policy=pol)
        if not info:
            continue
        analysis_chain.append(info)
        base = info["location"]
    final = analysis_chain[-1] if analysis_chain else None

    response_kind = "none"
    if status_int >= 300 and status_int < 400 and raw_locations:
        response_kind = "redirect"
    elif raw_locations and location:
        response_kind = "redirect"
    elif status_int >= 400 or _looks_like_error_page(status_int, body_text):
        response_kind = "error"
    elif _looks_like_consent_page(body_text):
        response_kind = "consent"
    elif status_int:
        response_kind = "page"

    def _base_result(verdict: str, reason: str, *, severity: str = "info", confidence: str = "medium") -> dict[str, Any]:
        redacted_chain = [item["location"] for item in analysis_chain]
        delivery = None
        if final is not None:
            delivery = {
                "origin": final["origin"],
                "host": final["host"],
                "approved": final["approved"],
                "unapproved": final["unapproved"],
                "has_code": final["has_code"],
                "has_token": final["has_token"],
                "has_state": final["has_state"],
                "key_names": final["key_names"],
            }
        promoted = verdict == "candidate"
        return {
            "kind": "oauth-redirect-uri",
            "url": redact_url_credentials(request_url),
            "status": status_int,
            "verdict": verdict,
            "promoted": promoted,
            "candidate": promoted,
            "severity": severity if promoted or verdict == "note" else "none",
            "confidence": confidence,
            "reason": reason,
            "response_kind": response_kind,
            "location": final["location"] if final else "",
            "redirect_location": final["location"] if final else "",
            "chain": redacted_chain,
            "code_issued": bool(final and final["has_code"]),
            "token_issued": bool(final and final["has_token"]),
            "state_present": bool(final and final["has_state"]),
            "delivery": delivery,
            "redirect_uri": redact_url_credentials(values[0]) if values else "",
            "parser_matrix": matrix,
            "parser_disagreement": disagreement,
            "unapproved_origins_seen": unapproved_origins,
            "policy_approved": bool(strict.get("approved")),
            "evidence": {
                "response_kind": response_kind,
                "redirect_origin": final["origin"] if final else "",
                "unapproved_origin": bool(final and final["unapproved"]),
                "code_present": bool(final and final["has_code"]),
                "token_present": bool(final and final["has_token"]),
                "state_present": bool(final and final["has_state"]),
                "parser_disagreement": disagreement,
                "policy_approved": bool(strict.get("approved")),
            },
        }

    if status_int == 0:
        return _base_result("killed_false_positive", "no_response", confidence="high")
    if status_int >= 400:
        return _base_result("killed_false_positive", "error_page", confidence="high")
    if not analysis_chain:
        if response_kind == "error":
            return _base_result("killed_false_positive", "error_page", confidence="high")
        if response_kind == "consent":
            return _base_result("killed_false_positive", "consent_page", confidence="high")
        return _base_result("killed_false_positive", "no_redirect_location", confidence="high")

    assert final is not None
    chain_len = len(analysis_chain)
    if final["unapproved"] and (final["has_code"] or final["has_token"]):
        if final["has_code"]:
            suffix = "code"
            reason = "code_delivery_to_unapproved_origin"
            severity = "high"
        else:
            suffix = "token"
            reason = "token_delivery_to_unapproved_origin"
            severity = "high"
        if chain_len > 1:
            reason = f"open_redirect_chain_{suffix}_to_unapproved_origin"
        return _base_result("candidate", reason, severity=severity, confidence="medium")
    if final["unapproved"] and final["empty_code_or_token"]:
        return _base_result("downgraded", "empty_code_or_token_parameter", severity="low", confidence="low")
    if final["unapproved"]:
        return _base_result("note", "external_redirect_without_code_or_token", severity="info", confidence="medium")
    if final["approved"]:
        if final["has_code"] or final["has_token"]:
            if disagreement or unapproved_origins:
                return _base_result("note", "parser_disagreement_no_delivery", severity="info", confidence="medium")
            return _base_result("killed_false_positive", "approved_redirect_with_code", confidence="high")
        if disagreement or unapproved_origins:
            return _base_result("note", "parser_disagreement_no_delivery", severity="info", confidence="medium")
        return _base_result("killed_false_positive", "approved_redirect", confidence="high")
    return _base_result("killed_false_positive", "invalid_redirect_target", confidence="high")


def build_authorize_url(
    base_url: str,
    redirect_values: Sequence[str],
    *,
    client_id: str = "bounty-probe",
    response_type: str = "code",
    scope: str = "openid profile",
    state: str = "probe-state-secret",
    extra_pairs: Sequence[tuple[str, str]] = (),
) -> str:
    """Build an authorize URL preserving duplicate redirect_uri ordering."""
    pairs: list[tuple[str, str]] = [
        ("client_id", client_id),
        ("response_type", response_type),
    ]
    for value in redirect_values:
        pairs.append(("redirect_uri", value))
    pairs.append(("scope", scope))
    pairs.append(("state", state))
    pairs.extend((str(k), str(v)) for k, v in extra_pairs)
    return f"{base_url.rstrip('/')}?{urllib.parse.urlencode(pairs)}"


@dataclass(frozen=True)
class OAuthMatrixCase:
    case_id: str
    description: str
    request_url: str
    redirect_uri: str = ""
    policy: Optional[RedirectPolicy] = None
    follow_redirects: bool = False


def default_matrix_cases(base_url: str = "https://app.acme.com/oauth/authorize") -> tuple[OAuthMatrixCase, ...]:
    approved = "https://app.acme.com/callback"
    base = base_url.rstrip("/")
    localhost_policy = RedirectPolicy(
        approved_origins=("https://app.acme.com",),
        approved_redirect_uris=(approved,),
        allow_localhost=True,
    )

    def _url(scenario: str, redirect_values: Sequence[str], *, extra: Sequence[tuple[str, str]] = ()) -> str:
        return build_authorize_url(
            f"{base}/{scenario}",
            redirect_values,
            extra_pairs=extra,
        )

    return (
        OAuthMatrixCase(
            "approved_exact",
            "Approved redirect URI delivered exactly",
            _url("code", [approved]),
            approved,
        ),
        OAuthMatrixCase(
            "approved_extra_path",
            "Approved host with extra path",
            _url("code", ["https://app.acme.com/callback/extra"]),
            "https://app.acme.com/callback/extra",
        ),
        OAuthMatrixCase(
            "approved_traversal_path",
            "Approved host with traversal-like path segment",
            _url("error", ["https://app.acme.com/callback/../evil"]),
            "https://app.acme.com/callback/../evil",
        ),
        OAuthMatrixCase(
            "approved_query_added",
            "Approved host with added query",
            _url("code", ["https://app.acme.com/callback?next=1"]),
            "https://app.acme.com/callback?next=1",
        ),
        OAuthMatrixCase(
            "approved_fragment_added",
            "Approved host with added fragment",
            _url("error", ["https://app.acme.com/callback#frag"]),
            "https://app.acme.com/callback#frag",
        ),
        OAuthMatrixCase(
            "duplicate_first_approved_second_external",
            "Duplicate redirect_uri: approved first, external second (server picks last)",
            _url("code", [approved, f"{EVIL_ORIGIN}/cb"], extra=(("_pick", "last"),)),
        ),
        OAuthMatrixCase(
            "duplicate_first_external_second_approved",
            "Duplicate redirect_uri: external first, approved second (server picks last)",
            _url("code", [f"{EVIL_ORIGIN}/cb", approved], extra=(("_pick", "last"),)),
        ),
        OAuthMatrixCase(
            "userinfo_confusion",
            "Approved host placed in userinfo before external host",
            _url("code", ["https://app.acme.com@evil.example/cb"]),
            "https://app.acme.com@evil.example/cb",
        ),
        OAuthMatrixCase(
            "control_chars_trimmed",
            "Whitespace/control characters trimmed by lenient server",
            _url("code", [" https://evil.example/cb\n"]),
            " https://evil.example/cb\n",
        ),
        OAuthMatrixCase(
            "localhost_disallowed",
            "Localhost redirect rejected when tester-owned native client gating is off",
            _url("error", ["http://localhost:3000/cb"]),
            "http://localhost:3000/cb",
        ),
        OAuthMatrixCase(
            "localhost_allowed_native",
            "Localhost redirect allowed only for tester-owned native/dev client",
            _url("code", ["http://localhost:3000/cb"]),
            "http://localhost:3000/cb",
            policy=localhost_policy,
        ),
        OAuthMatrixCase(
            "error_page",
            "Authorize endpoint rejects foreign redirect_uri with an error page",
            _url("error", [f"{EVIL_ORIGIN}/cb"]),
        ),
        OAuthMatrixCase(
            "consent_page",
            "Authorize endpoint returns a consent/login page",
            _url("consent", [f"{EVIL_ORIGIN}/cb"]),
        ),
        OAuthMatrixCase(
            "plain_external_redirect",
            "Plain external redirect without code or token is only a note",
            _url("plain", [f"{EVIL_ORIGIN}/cb"]),
        ),
        OAuthMatrixCase(
            "token_fragment",
            "Access token delivered in fragment to unapproved origin",
            _url("token", [f"{EVIL_ORIGIN}/cb"]),
        ),
        OAuthMatrixCase(
            "open_redirect_chain",
            "Approved-host open redirect chain reaches unapproved origin with code",
            _url(
                "code",
                ["https://app.acme.com/open-redirect?next=https%3A%2F%2Fevil.example%2Fcb"],
            ),
            follow_redirects=True,
        ),
    )


def _default_matrix_policy() -> RedirectPolicy:
    return RedirectPolicy(
        approved_origins=("https://app.acme.com",),
        approved_redirect_uris=("https://app.acme.com/callback",),
    )


def _fetch_fixture(
    fetcher: Callable[..., Any],
    url: str,
    *,
    timeout: int = 12,
) -> tuple[int, Any, str]:
    try:
        result = fetcher(
            url,
            method="GET",
            headers={"Accept": "text/html, */*"},
            body=None,
            timeout=timeout,
        )
    except (OSError, TimeoutError, ValueError):
        return 0, {}, ""
    if not isinstance(result, (tuple, list)) or len(result) < 3:
        return 0, {}, ""
    try:
        status = int(result[0] or 0)
    except (TypeError, ValueError):
        status = 0
    headers = result[1] if result[1] is not None else {}
    body = result[2] if isinstance(result[2], str) else ("" if result[2] is None else str(result[2]))
    return status, headers, body


class OAuthRedirectMatrix:
    """Offline fixture-backed matrix runner for OAuth redirect_uri parser differentials."""

    def __init__(
        self,
        policy: Optional[Any] = None,
        cases: Optional[Sequence[OAuthMatrixCase]] = None,
    ) -> None:
        # An explicit policy is honored verbatim, including an empty fail-closed
        # RedirectPolicy; only the implicit default uses the fixture app host.
        self.policy = make_policy(policy=policy) if policy is not None else _default_matrix_policy()
        self.cases = tuple(cases) if cases is not None else default_matrix_cases()

    def evaluate_case(
        self,
        case: OAuthMatrixCase,
        fetcher: Callable[..., Any],
        *,
        max_hops: int = MAX_REDIRECT_HOPS,
    ) -> dict[str, Any]:
        if not callable(fetcher):
            raise ToolSafetyError("OAuthRedirectMatrix requires an injected fetcher")
        case_policy = make_policy(policy=case.policy) if case.policy is not None else self.policy
        try:
            query = urllib.parse.urlsplit(case.request_url or "").query
        except ValueError:
            query = ""
        values = extract_redirect_values(query)
        if not values and case.redirect_uri:
            values = [case.redirect_uri]

        status, headers, body = _fetch_fixture(fetcher, case.request_url)
        chain_locations: list[str] = []
        current_url = case.request_url
        current_status, current_headers, current_body = status, headers, body
        hops = 0
        if case.follow_redirects:
            while hops < max_hops:
                location = _extract_redirect_location(
                    current_headers, current_body, status=current_status
                )
                if not location:
                    break
                target = _analyze_target(location, base_url=current_url, policy=case_policy)
                if not target or not target["approved"]:
                    break
                chain_locations.append(location)
                next_url = urllib.parse.urljoin(current_url, location)
                next_status, next_headers, next_body = _fetch_fixture(fetcher, next_url)
                hops += 1
                if not next_status:
                    current_url = next_url
                    current_status, current_headers, current_body = next_status, next_headers, next_body
                    break
                current_url = next_url
                current_status, current_headers, current_body = next_status, next_headers, next_body
            final_location = _extract_redirect_location(
                current_headers, current_body, status=current_status
            )
            if final_location:
                target = _analyze_target(final_location, base_url=current_url, policy=case_policy)
                if target and not target["approved"]:
                    chain_locations.append(final_location)
                elif target and target["approved"] and not chain_locations:
                    chain_locations.append(final_location)

        evaluation = evaluate_oauth_response(
            request_url=case.request_url,
            status=status,
            headers=headers,
            body=body,
            policy=case_policy,
            chain=chain_locations if case.follow_redirects and chain_locations else None,
            redirect_values=values,
        )
        result = dict(evaluation)
        result["case_id"] = case.case_id
        result["description"] = case.description
        result["follow_redirects"] = bool(case.follow_redirects)
        return result

    def run(self, fetcher: Callable[..., Any], *, max_hops: int = MAX_REDIRECT_HOPS) -> dict[str, Any]:
        if not callable(fetcher):
            raise ToolSafetyError("OAuthRedirectMatrix requires an injected fetcher")
        results = [self.evaluate_case(case, fetcher, max_hops=max_hops) for case in self.cases]
        return _matrix_report(results)


def _matrix_report(results: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    counts: dict[str, int] = {"candidate": 0, "note": 0, "downgraded": 0, "killed_false_positive": 0}
    for item in results:
        verdict = str(item.get("verdict") or "")
        if verdict in counts:
            counts[verdict] += 1
    return {
        "tool": "oauth_redirect_matrix",
        "case_count": len(results),
        "candidate_count": counts["candidate"],
        "note_count": counts["note"],
        "downgraded_count": counts["downgraded"],
        "killed_false_positive_count": counts["killed_false_positive"],
        "verdict_counts": counts,
        "results": [dict(item) for item in results],
    }


def run_oauth_matrix(
    fetcher: Callable[..., Any],
    *,
    policy: Optional[Any] = None,
    cases: Optional[Sequence[OAuthMatrixCase]] = None,
    request_url: Optional[str] = None,
    redirect_uri: Optional[str] = None,
    follow_redirects: bool = False,
    max_hops: int = MAX_REDIRECT_HOPS,
) -> dict[str, Any]:
    """Run the offline OAuth redirect matrix with an injected fetcher."""
    if cases is None and request_url is not None:
        cases = [
            OAuthMatrixCase(
                case_id="adhoc",
                description="Ad-hoc authorize probe",
                request_url=request_url,
                redirect_uri=redirect_uri or "",
                follow_redirects=follow_redirects,
            )
        ]
    matrix = OAuthRedirectMatrix(policy=policy, cases=cases)
    return matrix.run(fetcher, max_hops=max_hops)


def oauth_fixture_response(
    url: str,
    *,
    code: str = "FIXTURE_AUTH_CODE_SECRET_123",
    token: str = "FIXTURE_ACCESS_TOKEN_SECRET_456",
) -> tuple[int, dict[str, str], str]:
    """Pure fixture response router shared by the handler and offline tests."""
    try:
        parsed = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return 400, {"Content-Type": "text/html"}, "Invalid redirect_uri"
    path = (parsed.path or "").lower()
    pairs = urllib.parse.parse_qsl(parsed.query or "", keep_blank_values=True)

    def _pair_values(name: str) -> list[str]:
        return [val for key, val in pairs if key.strip().lower() == name]

    def _pick(values: Sequence[str]) -> str:
        if not values:
            return ""
        pick = ""
        for key, val in pairs:
            if key.lower() == "_pick":
                pick = val.lower()
        if "/last" in path:
            pick = "last"
        return values[-1] if pick == "last" else values[0]

    def _sanitize_target(raw: str) -> str:
        text = str(raw or "").strip().replace("\t", "").replace("\r", "").replace("\n", "").strip()
        if not text:
            return ""
        try:
            target = urllib.parse.urlsplit(text)
        except ValueError:
            return ""
        if not target.scheme or not target.hostname:
            return text
        host = target.hostname.lower()
        try:
            port = target.port
        except ValueError:
            port = None
        display = f"[{host}]" if ":" in host and not host.startswith("[") else host
        netloc = f"{display}:{port}" if port else display
        return urllib.parse.urlunsplit((target.scheme, netloc, target.path or "/", target.query, target.fragment))

    def _append(location: str, params: Sequence[tuple[str, str]], *, fragment: bool = False) -> str:
        if not params:
            return location
        try:
            target = urllib.parse.urlsplit(location)
        except ValueError:
            return location
        existing = urllib.parse.parse_qsl(
            target.fragment if fragment else target.query, keep_blank_values=True
        )
        merged = existing + [(str(k), str(v)) for k, v in params if str(v)]
        encoded = urllib.parse.urlencode(merged)
        if fragment:
            return urllib.parse.urlunsplit((target.scheme, target.netloc, target.path, target.query, encoded))
        return urllib.parse.urlunsplit((target.scheme, target.netloc, target.path, encoded, target.fragment))

    if "/error" in path:
        return 400, {"Content-Type": "text/html; charset=utf-8"}, "<h1>Invalid redirect_uri</h1>"
    if "/consent" in path:
        return (
            200,
            {"Content-Type": "text/html; charset=utf-8"},
            "<html><form><input name='password'>Sign in to authorize</form></html>",
        )
    if "/open-redirect" in path:
        next_values = _pair_values("next") or _pair_values("redirect_uri")
        target = _sanitize_target(next_values[0] if next_values else "")
        if not target:
            return 400, {"Content-Type": "text/html; charset=utf-8"}, "Invalid redirect target"
        carry = [(k, v) for k, v in pairs if k.lower() in ("code", "state", "access_token", "token")]
        target = _append(target, carry)
        return 302, {"Location": target, "Content-Type": "text/html; charset=utf-8"}, ""
    values = _pair_values("redirect_uri")
    if not values:
        return 400, {"Content-Type": "text/html; charset=utf-8"}, "Invalid redirect_uri"
    target = _sanitize_target(_pick(values))
    if not target:
        return 400, {"Content-Type": "text/html; charset=utf-8"}, "Invalid redirect_uri"
    state_values = _pair_values("state")
    state = state_values[0] if state_values else ""
    if "/plain" in path:
        return 302, {"Location": target, "Content-Type": "text/html; charset=utf-8"}, ""
    if "/token" in path:
        params = [("access_token", token), ("token_type", "Bearer")]
        if state:
            params.insert(1, ("state", state))
        return (
            302,
            {"Location": _append(target, params, fragment=True), "Content-Type": "text/html; charset=utf-8"},
            "",
        )
    params = [("code", code)]
    if state:
        params.append(("state", state))
    return (
        302,
        {"Location": _append(target, params), "Content-Type": "text/html; charset=utf-8"},
        "",
    )


class OAuthFixtureHandler(http.server.BaseHTTPRequestHandler):
    """Stdlib http.server-compatible OAuth fixture handler.

    Routes (substring match on path):
      /error   -> 400 invalid redirect_uri page
      /consent -> 200 consent/login form page
      /plain   -> 302 redirect without code/token
      /token   -> 302 redirect with token in fragment
      /open-redirect -> 302 to ``next`` query target preserving code/state
      other    -> 302 redirect with ``code`` query issued to redirect_uri
    """

    pickle_protocol = 4
    FIXTURE_CODE = "FIXTURE_AUTH_CODE_SECRET_123"
    FIXTURE_TOKEN = "FIXTURE_ACCESS_" "TOKEN_SECRET_456"
    server_version = "OAuthFixture/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _pairs(self, component: str) -> list[tuple[str, str]]:
        return urllib.parse.parse_qsl(component or "", keep_blank_values=True)

    def _query_params(self) -> list[tuple[str, str]]:
        return self._pairs(urllib.parse.urlsplit(self.path).query)

    def _redirect_values(self, pairs: Sequence[tuple[str, str]]) -> list[str]:
        return [val for key, val in pairs if key.strip().lower() == "redirect_uri"]

    def _pick(self, values: Sequence[str]) -> str:
        if not values:
            return ""
        pairs = self._query_params()
        pick = ""
        for key, val in pairs:
            if key.lower() == "_pick":
                pick = val.lower()
        path = urllib.parse.urlsplit(self.path).path.lower()
        if "/last" in path or "last" in path.split("/"):
            pick = "last"
        if pick == "last":
            return values[-1]
        return values[0]

    def _sanitize_target(self, raw: str) -> str:
        text = str(raw or "").strip()
        text = text.replace("\t", "").replace("\r", "").replace("\n", "").strip()
        if not text:
            return ""
        try:
            parsed = urllib.parse.urlsplit(text)
        except ValueError:
            return ""
        if not parsed.scheme or not parsed.hostname:
            return text
        host = parsed.hostname.lower()
        try:
            port = parsed.port
        except ValueError:
            port = None
        display_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
        netloc = f"{display_host}:{port}" if port else display_host
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path or "/", parsed.query, parsed.fragment))

    def _append(self, location: str, params: Sequence[tuple[str, str]], *, fragment: bool = False) -> str:
        if not params:
            return location
        try:
            parsed = urllib.parse.urlsplit(location)
        except ValueError:
            return location
        existing = self._pairs(parsed.fragment if fragment else parsed.query)
        merged = existing + [(str(k), str(v)) for k, v in params if str(v)]
        encoded = urllib.parse.urlencode(merged)
        if fragment:
            return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, encoded))
        return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, encoded, parsed.fragment))

    def _send(self, status: int, body: str = "", *, headers: Optional[Mapping[str, str]] = None) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        merged = {"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(payload))}
        if headers:
            merged.update({str(k): str(v) for k, v in headers.items()})
        for key, value in merged.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802
        host = self.headers.get("Host", "") if getattr(self, "headers", None) else ""
        full_url = f"http://{host}{self.path}" if host else self.path
        tok = self.FIXTURE_TOKEN
        status, response_headers, body = oauth_fixture_response(
            full_url,
            code=self.FIXTURE_CODE,
            token=tok,
        )
        self._send(status, body, headers=response_headers)


