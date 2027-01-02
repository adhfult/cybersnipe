"""Scope-gated deterministic protocol-depth exposure scanner.

All probes are fail-closed: program eligibility and URL scope are enforced before
any request and again before every candidate path. Findings contain only
summarized evidence (never raw response bodies, cookie values, authorization
headers, or contact addresses).

Severity policy:
- ``openapi-spec-exposure``: medium when the spec declares paths, else low.
- ``graphql-introspection``: medium consistently.
- ``security-txt``: info, medium when the advertised ``Expires`` is in the past.
- ``oidc-configuration``: low.
- ``security-headers``: low, medium when at least three issues are present.
- ``cookie-security``: low.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional

from bounty_hunter.core.models import ProgramDetail, utc_now
from bounty_hunter.discovery.exposure_scanner import (
    _MandatoryProxyHandler,
    _NoRedirectHandler,
    _url_in_program_scope,
)
from bounty_hunter.intel._http import Fetcher
from bounty_hunter.security.scope_guard import MAX_QUERY_LEN, safe_path
from bounty_hunter.tools.sdk.base import ToolSafetyError, redact_secrets

try:  # optional dependency
    import yaml as _yaml
except Exception:  # pragma: no cover - exercised only when PyYAML is absent
    _yaml = None

MAX_PROTOCOL_RESPONSE_BYTES = 131072
MAX_SCOPE_AGE = timedelta(hours=24)
MAX_EVIDENCE_SNIPPET = 120
MAX_TITLE_SNIPPET = 80
MAX_TYPE_NAMES = 20
MAX_COOKIE_NAMES = 20

OPENAPI_PATHS: tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/v3/api-docs",
    "/swagger/v1/swagger.json",
    "/api/openapi.json",
    "/openapi.yaml",
    "/swagger.yaml",
)
GRAPHQL_PATHS: tuple[str, ...] = ("/graphql", "/api/graphql", "/graphql/")
SECURITY_TXT_PATHS: tuple[str, ...] = ("/.well-known/security.txt", "/security.txt")
OIDC_PATHS: tuple[str, ...] = (
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
)
GRAPHQL_SCHEMA_QUERY = (
    "{__schema{queryType{name} mutationType{name} subscriptionType{name} types{name kind}}}"
)
OIDC_ENDPOINT_KEYS: tuple[str, ...] = (
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "userinfo_endpoint",
)

_OPENAPI_YAML_VERSION_RE = re.compile(
    r"(?m)^[ \t]*(openapi|swagger)[ \t]*:[ \t]*['\"]?([A-Za-z0-9][A-Za-z0-9._\-]*)"
)
_OPENAPI_YAML_PATHS_RE = re.compile(r"(?m)^[ \t]*paths[ \t]*:[ \t]*(?:\{|$)")
_OPENAPI_YAML_TITLE_RE = re.compile(r"(?m)^[ \t]*title[ \t]*:[ \t]*['\"]?([^\n#'\"]+)")
_OPENAPI_YAML_PATH_LINE_RE = re.compile(r"(?m)^\s{2,}['\"]?/[^\s:'\"]+['\"]?\s*:")
_COOKIE_SPLIT_RE = re.compile(r",(?=\s*[A-Za-z0-9_\-]+=)")
_COOKIE_HEADER_RE = re.compile(r"(?i)\b(set-cookie|cookie)(\s*:\s*)([^;\r\n]+)")


def _snippet(value: Any, limit: int = MAX_EVIDENCE_SNIPPET) -> str:
    """Return a single-line, control-character-free, redacted, bounded string."""
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    text = redact_secrets(text)
    text = _COOKIE_HEADER_RE.sub(r"\1\2[REDACTED:COOKIE]", text)
    return text[:limit]


def _safe_url_snippet(value: Any, limit: int = MAX_EVIDENCE_SNIPPET) -> str:
    """Truncate a URL-ish string while dropping userinfo, query, and fragment."""
    raw = _snippet(value, limit * 2)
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
    except ValueError:
        pass
    return _snippet(raw, limit)


def _parse_iso_datetime(value: str) -> Optional[datetime]:
    text = (value or "").strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _is_http_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = urllib.parse.urlsplit(value.strip())
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)


def _is_2xx(status: int) -> bool:
    return 200 <= status < 300


def _merge_safe_headers(
    extra: Optional[Mapping[str, str]],
    safe: Mapping[str, str],
) -> dict[str, str]:
    """Merge probe headers with safe-harbor headers winning case-insensitively."""
    merged = {str(k): str(v) for k, v in dict(extra or {}).items()}
    for safe_key, safe_val in safe.items():
        lower = safe_key.lower()
        for existing in [k for k in merged if k.lower() == lower]:
            del merged[existing]
        merged[safe_key] = safe_val
    return merged


def _header_map(headers: Any) -> dict[str, list[str]]:
    """Normalize dict or list-like response headers to lower-case lists."""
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
        if isinstance(val, (list, tuple)):
            vals = [str(v) for v in val]
        else:
            vals = [str(val)]
        out.setdefault(lower_key, []).extend(vals)
    return out


def _joined_header(hmap: dict[str, list[str]], name: str) -> str:
    return ", ".join(hmap.get(name.lower(), [])).strip()


def _finding(
    kind: str,
    url: str,
    status: int,
    severity: str,
    confidence: str,
    title: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    return {
        "kind": kind,
        "url": url,
        "status": int(status),
        "severity": severity,
        "confidence": confidence,
        "title": title,
        "evidence": evidence,
        "dedup_key": f"{kind}:{url}",
    }


def _openapi_from_document(doc: Mapping[str, Any]) -> Optional[dict[str, Any]]:
    openapi = doc.get("openapi")
    swagger = doc.get("swagger")
    if not (openapi or swagger):
        return None
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return None
    info = doc.get("info")
    title = _snippet(info.get("title", ""), MAX_TITLE_SNIPPET) if isinstance(info, Mapping) else ""
    servers = doc.get("servers")
    server_count = len(servers) if isinstance(servers, list) else 0
    components = doc.get("components")
    has_security_schemes = bool(
        isinstance(components, Mapping) and components.get("securitySchemes")
    ) or bool(doc.get("securityDefinitions"))
    return {
        "spec_version": _snippet(openapi if openapi else swagger, 32),
        "title": title,
        "path_count": len(paths),
        "server_count": server_count,
        "has_security_schemes": has_security_schemes,
    }


def _openapi_yaml_fallback(text: str) -> Optional[dict[str, Any]]:
    version_match = _OPENAPI_YAML_VERSION_RE.search(text)
    if not version_match or not _OPENAPI_YAML_PATHS_RE.search(text):
        return None
    title_match = _OPENAPI_YAML_TITLE_RE.search(text)
    title = _snippet(title_match.group(1), MAX_TITLE_SNIPPET) if title_match else ""
    path_count = len(_OPENAPI_YAML_PATH_LINE_RE.findall(text))
    return {
        "spec_version": _snippet(version_match.group(2), 32),
        "title": title,
        "path_count": path_count,
        "server_count": 0,
        "has_security_schemes": False,
    }


def _parse_openapi_document(text: str) -> Optional[dict[str, Any]]:
    stripped = (text or "").strip()
    if not stripped:
        return None

    doc: Optional[dict[str, Any]] = None
    try:
        loaded = json.loads(stripped)
    except (ValueError, TypeError):
        loaded = None
        json_failed = True
    else:
        json_failed = False
        if not isinstance(loaded, dict):
            return None
        doc = loaded

    if json_failed:
        if _yaml is not None:
            try:
                loaded = _yaml.safe_load(stripped[:MAX_PROTOCOL_RESPONSE_BYTES])
            except Exception:
                return _openapi_yaml_fallback(stripped)
            if not isinstance(loaded, dict):
                return None
            doc = loaded
        else:
            return _openapi_yaml_fallback(stripped)

    if not isinstance(doc, dict):
        return None
    return _openapi_from_document(doc)


def _parse_graphql_schema(text: str) -> Optional[dict[str, Any]]:
    try:
        loaded = json.loads((text or "").strip())
    except (ValueError, TypeError):
        return None
    if not isinstance(loaded, dict):
        return None
    payload = loaded.get("data")
    if not isinstance(payload, dict):
        return None
    schema = payload.get("__schema")
    if not isinstance(schema, dict):
        return None
    types = schema.get("types")
    if not isinstance(types, list):
        return None

    type_names: list[str] = []
    for entry in types:
        if isinstance(entry, dict):
            name = entry.get("name")
            if isinstance(name, str) and name.strip():
                type_names.append(_snippet(name, MAX_TITLE_SNIPPET))
        if len(type_names) >= MAX_TYPE_NAMES:
            break

    def _root_type(field: str) -> Optional[str]:
        value = schema.get(field)
        if isinstance(value, dict):
            name = value.get("name")
            if isinstance(name, str) and name.strip():
                return _snippet(name, MAX_TITLE_SNIPPET)
        return None

    return {
        "method": "GET",
        "query_type": _root_type("queryType"),
        "mutation_type": _root_type("mutationType"),
        "subscription_type": _root_type("subscriptionType"),
        "type_count": len(types),
        "type_names": type_names,
    }


def _parse_security_txt(text: str) -> Optional[dict[str, Any]]:
    fields: dict[str, list[str]] = {}
    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        name, value = line.split(":", 1)
        key = name.strip().lower()
        val = value.strip()
        if not key or not val:
            continue
        fields.setdefault(key, []).append(val)

    contacts = fields.get("contact", [])
    if not contacts:
        return None

    schemes: set[str] = set()
    for contact in contacts:
        parsed = urllib.parse.urlsplit(contact.strip())
        scheme = parsed.scheme.lower()
        if scheme:
            schemes.add(_snippet(scheme, 16))
        else:
            schemes.add("other")

    expires_raw = fields.get("expires", [""])[0]
    expires: Optional[str] = _snippet(expires_raw, 64) if expires_raw else None
    expired = False
    if expires_raw:
        parsed_dt = _parse_iso_datetime(expires_raw)
        if parsed_dt is not None:
            expired = parsed_dt < utc_now()

    languages: list[str] = []
    for chunk in ",".join(fields.get("preferred-languages", [])).split(","):
        tag = _snippet(chunk, 24)
        if tag and tag not in languages:
            languages.append(tag)
        if len(languages) >= 10:
            break

    return {
        "contact_count": len(contacts),
        "contact_schemes": sorted(schemes),
        "expires": expires,
        "expired": expired,
        "has_canonical": bool(fields.get("canonical")),
        "has_policy": bool(fields.get("policy")),
        "preferred_languages": languages,
        "has_hiring": bool(fields.get("hiring")),
    }


class ProtocolScanner:
    """Fail-closed, proxy-enforced, scope-gated deterministic protocol probes."""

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
                    "ProtocolScanner refuses unproxied network access: set loopback proxy_url or inject http_fetcher"
                )
            if not self.safe_harbor_headers:
                raise ToolSafetyError(
                    "ProtocolScanner requires non-empty safe_harbor_headers when using live proxy transport"
                )
            self.http_fetcher = self._proxied_fetcher(self.proxy_url)

        self.throttle_seconds = max(0.0, float(throttle_seconds))
        self._get_cache: dict[tuple[str, str], tuple[int, Any, str]] = {}

    @staticmethod
    def _proxied_fetcher(proxy_url: str) -> Fetcher:
        try:
            parsed = urllib.parse.urlparse(proxy_url)
            parsed_port = parsed.port
        except ValueError as exc:
            raise ToolSafetyError(
                f"ProtocolScanner proxy_url must be loopback with port, got {proxy_url!r}"
            ) from exc
        if (
            parsed.scheme not in ("http", "https")
            or (parsed.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1")
            or not parsed_port
        ):
            raise ToolSafetyError(
                f"ProtocolScanner proxy_url must be loopback with port, got {proxy_url!r}"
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
                url,
                data=payload,
                headers=dict(headers or {}),
                method=method.upper(),
            )
            try:
                with opener.open(req, timeout=timeout) as resp:
                    raw = resp.read(MAX_PROTOCOL_RESPONSE_BYTES)
                    return int(resp.status), dict(resp.headers.items()), raw.decode("utf-8", "replace")
            except urllib.error.HTTPError as exc:
                try:
                    raw = (exc.read(MAX_PROTOCOL_RESPONSE_BYTES) or b"")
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

    def _validate_url_shape(self, url: str) -> None:
        if not isinstance(url, str) or not url.strip():
            raise ToolSafetyError(f"URL {url!r} is not a valid in-scope URL")
        raw = url.strip()
        if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in raw):
            raise ToolSafetyError(f"URL {raw!r} contains invalid characters")
        try:
            parsed = urllib.parse.urlsplit(raw)
            parsed_port = parsed.port
        except ValueError as exc:
            raise ToolSafetyError(f"URL {raw!r} is malformed") from exc
        if parsed.scheme.lower() != "https":
            raise ToolSafetyError("URL must use https")
        if not parsed.hostname:
            raise ToolSafetyError("URL must include a hostname")
        if parsed.username is not None or parsed.password is not None:
            raise ToolSafetyError("URL credentials are not permitted")
        if parsed_port is not None:
            raise ToolSafetyError("URL must not specify an explicit port")
        if parsed.fragment:
            raise ToolSafetyError("URL must not carry a fragment")
        if parsed.query and len(parsed.query) > MAX_QUERY_LEN:
            raise ToolSafetyError(f"URL query string is too long ({len(parsed.query)} > {MAX_QUERY_LEN})")
        try:
            safe_path(parsed)
        except ValueError as exc:
            raise ToolSafetyError(f"URL {raw!r} has an unsafe path: {exc}") from exc

    def _require_url_in_scope(
        self,
        url: str,
        program: ProgramDetail,
        *,
        now: Optional[datetime] = None,
    ) -> None:
        self._require_program_eligible(program, now=now)
        self._validate_url_shape(url)
        raw = url.strip()
        if not _url_in_program_scope(raw, program):
            raise ToolSafetyError(f"URL {url!r} is NOT in scope for {program.program_key!r}")

    def _candidate_allowed(self, url: str, program: ProgramDetail) -> bool:
        self._validate_url_shape(url)
        return _url_in_program_scope(url.strip(), program)

    @staticmethod
    def _normalize_base(url: str) -> str:
        raw = (url or "").strip()
        if not raw:
            return ""
        parsed = urllib.parse.urlsplit(raw)
        if not parsed.scheme or not parsed.netloc:
            return raw.rstrip("/")
        path = parsed.path.rstrip("/")
        return f"{parsed.scheme}://{parsed.netloc}{path}"

    @staticmethod
    def _origin(base: str) -> str:
        parsed = urllib.parse.urlsplit(base)
        return f"{parsed.scheme}://{parsed.netloc}"

    def _req(
        self,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        method: str = "GET",
        body: Optional[str] = None,
    ) -> tuple[int, Any, str]:
        method_upper = method.upper()
        extra = {str(k): str(v) for k, v in (headers or {}).items()}
        if body is not None and not any(k.lower() == "content-type" for k in extra):
            extra["Content-Type"] = "application/json"
        merged = _merge_safe_headers(extra, self.safe_harbor_headers)
        try:
            result = self.http_fetcher(
                url,
                method=method_upper,
                headers=merged,
                body=body,
                timeout=12,
            )
        except (OSError, TimeoutError, ValueError):
            return 0, {}, ""
        status, resp_headers, text = result
        try:
            status_int = int(status)
        except (TypeError, ValueError):
            status_int = 0
        if not isinstance(text, str):
            text = "" if text is None else str(text)
        text = text[:MAX_PROTOCOL_RESPONSE_BYTES]
        return status_int, (resp_headers if resp_headers is not None else {}), text

    def _get(
        self,
        url: str,
        headers: Optional[Mapping[str, str]] = None,
    ) -> tuple[int, Any, str]:
        key = ("GET", url)
        if key in self._get_cache:
            return self._get_cache[key]
        result = self._req(url, headers=headers, method="GET", body=None)
        if self.throttle_seconds:
            time.sleep(self.throttle_seconds)
        self._get_cache[key] = result
        return result

    def _post(
        self,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[str] = None,
    ) -> tuple[int, Any, str]:
        result = self._req(url, headers=headers, method="POST", body=body)
        if self.throttle_seconds:
            time.sleep(self.throttle_seconds)
        return result

    # ------------------------------------------------------------------
    # Individual protocol checks
    # ------------------------------------------------------------------
    def check_openapi_exposure(self, base_url: str, *, program: ProgramDetail) -> list[dict[str, Any]]:
        base = self._normalize_base(base_url)
        self._require_url_in_scope(base, program)
        findings: list[dict[str, Any]] = []
        for path in OPENAPI_PATHS:
            target = f"{base}{path}"
            if not self._candidate_allowed(target, program):
                continue
            status, _headers, body = self._get(
                target, {"Accept": "application/json, application/yaml, text/yaml, */*"}
            )
            if not _is_2xx(status):
                continue
            evidence = _parse_openapi_document(body)
            if not evidence:
                continue
            severity = "medium" if evidence["path_count"] > 0 else "low"
            findings.append(
                _finding(
                    "openapi-spec-exposure",
                    target,
                    status,
                    severity,
                    "high",
                    "Exposed OpenAPI/Swagger specification",
                    evidence,
                )
            )
        return findings

    def check_graphql_introspection(
        self,
        base_url: str,
        *,
        program: ProgramDetail,
        allow_post: bool = False,
    ) -> list[dict[str, Any]]:
        base = self._normalize_base(base_url)
        self._require_url_in_scope(base, program)
        encoded_query = urllib.parse.urlencode({"query": GRAPHQL_SCHEMA_QUERY})
        findings: list[dict[str, Any]] = []

        for path in GRAPHQL_PATHS:
            candidate = f"{base}{path}"
            request_url = f"{candidate}?{encoded_query}"
            if not self._candidate_allowed(request_url, program):
                continue
            status, _headers, body = self._get(
                request_url, {"Accept": "application/json"}
            )
            if not _is_2xx(status):
                continue
            evidence = _parse_graphql_schema(body)
            if not evidence:
                continue
            findings.append(
                _finding(
                    "graphql-introspection",
                    candidate,
                    status,
                    "medium",
                    "high",
                    "GraphQL introspection enabled",
                    evidence,
                )
            )

        if findings or not allow_post:
            return findings

        payload = json.dumps({"query": GRAPHQL_SCHEMA_QUERY})
        for path in GRAPHQL_PATHS:
            candidate = f"{base}{path}"
            if not self._candidate_allowed(candidate, program):
                continue
            status, _headers, body = self._post(
                candidate,
                headers={"Accept": "application/json", "Content-Type": "application/json"},
                body=payload,
            )
            if not _is_2xx(status):
                continue
            evidence = _parse_graphql_schema(body)
            if not evidence:
                continue
            evidence["method"] = "POST"
            findings.append(
                _finding(
                    "graphql-introspection",
                    candidate,
                    status,
                    "medium",
                    "high",
                    "GraphQL introspection enabled",
                    evidence,
                )
            )
        return findings

    def check_security_txt(self, base_url: str, *, program: ProgramDetail) -> Optional[dict[str, Any]]:
        base = self._normalize_base(base_url)
        self._require_url_in_scope(base, program)
        origin = self._origin(base)
        for path in SECURITY_TXT_PATHS:
            target = f"{origin}{path}"
            if not self._candidate_allowed(target, program):
                continue
            status, _headers, body = self._get(target, {"Accept": "text/plain, */*"})
            if not _is_2xx(status) or not body.strip():
                continue
            evidence = _parse_security_txt(body)
            if not evidence:
                continue
            severity = "medium" if evidence["expired"] else "info"
            title = "Expired security.txt policy exposed" if evidence["expired"] else "security.txt policy exposed"
            return _finding("security-txt", target, status, severity, "high", title, evidence)
        return None

    def check_oidc_configuration(
        self, base_url: str, *, program: ProgramDetail
    ) -> list[dict[str, Any]]:
        base = self._normalize_base(base_url)
        self._require_url_in_scope(base, program)
        origin = self._origin(base)
        findings: list[dict[str, Any]] = []
        for path in OIDC_PATHS:
            target = f"{origin}{path}"
            if not self._candidate_allowed(target, program):
                continue
            status, _headers, body = self._get(target, {"Accept": "application/json"})
            if not _is_2xx(status):
                continue
            try:
                doc = json.loads((body or "").strip())
            except (ValueError, TypeError):
                continue
            if not isinstance(doc, dict):
                continue
            issuer = doc.get("issuer")
            if not isinstance(issuer, str) or not issuer.strip():
                continue
            endpoints_present = sorted(
                key for key in OIDC_ENDPOINT_KEYS if _is_http_url(doc.get(key))
            )
            if not endpoints_present:
                continue
            scopes = doc.get("scopes_supported")
            scopes_count = len(scopes) if isinstance(scopes, list) else 0
            pkce_methods = doc.get("code_challenge_methods_supported")
            supports_pkce = isinstance(pkce_methods, list) and any(
                isinstance(method, str) and method.upper() == "S256" for method in pkce_methods
            )
            registration = doc.get("registration_endpoint")
            has_dynamic_registration = isinstance(registration, str) and bool(registration.strip())
            revocation = doc.get("revocation_endpoint")
            has_revocation = isinstance(revocation, str) and bool(revocation.strip())
            evidence = {
                "issuer": _safe_url_snippet(issuer),
                "endpoints_present": endpoints_present,
                "scopes_count": scopes_count,
                "supports_pkce": supports_pkce,
                "has_dynamic_registration": has_dynamic_registration,
                "has_revocation": has_revocation,
            }
            findings.append(
                _finding(
                    "oidc-configuration",
                    target,
                    status,
                    "low",
                    "high",
                    "OIDC/OAuth authorization server metadata exposed",
                    evidence,
                )
            )
        return findings

    def check_security_headers(
        self, base_url: str, *, program: ProgramDetail
    ) -> Optional[dict[str, Any]]:
        base = self._normalize_base(base_url)
        self._require_url_in_scope(base, program)
        status, headers, _body = self._get(base, {"Accept": "text/html, */*"})
        if not status:
            return None

        hmap = _header_map(headers)
        missing: set[str] = set()
        weak: set[str] = set()

        is_https = urllib.parse.urlsplit(base).scheme.lower() == "https"
        if is_https and not _joined_header(hmap, "strict-transport-security"):
            missing.add("strict-transport-security")

        csp = _joined_header(hmap, "content-security-policy")
        if not csp:
            missing.add("content-security-policy")
        xcto = _joined_header(hmap, "x-content-type-options")
        if not xcto:
            missing.add("x-content-type-options")
        elif xcto.lower() != "nosniff":
            weak.add("x-content-type-options")

        if not _joined_header(hmap, "referrer-policy"):
            missing.add("referrer-policy")
        if not _joined_header(hmap, "permissions-policy"):
            missing.add("permissions-policy")

        xfo = _joined_header(hmap, "x-frame-options")
        csp_lower = csp.lower()
        csp_has_frame_ancestors = "frame-ancestors" in csp_lower
        if not xfo and not csp_has_frame_ancestors:
            missing.add("frame-protection")

        if not _joined_header(hmap, "cross-origin-opener-policy"):
            missing.add("cross-origin-opener-policy")

        if csp_lower:
            if "unsafe-inline" in csp_lower:
                weak.add("content-security-policy")
                weak.add("csp-unsafe-inline")
            if "unsafe-eval" in csp_lower:
                weak.add("content-security-policy")
                weak.add("csp-unsafe-eval")

        server = _joined_header(hmap, "server")
        server_disclosure = bool(re.search(r"\d", server))
        powered_by = bool(_joined_header(hmap, "x-powered-by"))

        issue_count = len(missing) + len(weak) + int(server_disclosure) + int(powered_by)
        if issue_count == 0:
            return None

        evidence = {
            "missing": sorted(missing),
            "weak": sorted(weak),
            "server_disclosure": server_disclosure,
            "powered_by": powered_by,
            "csp_has_frame_ancestors": csp_has_frame_ancestors,
        }
        severity = "medium" if issue_count >= 3 else "low"
        return _finding(
            "security-headers",
            base,
            status,
            severity,
            "high",
            "Missing or weak security headers",
            evidence,
        )

    def check_cookie_security(
        self, base_url: str, *, program: ProgramDetail
    ) -> Optional[dict[str, Any]]:
        base = self._normalize_base(base_url)
        self._require_url_in_scope(base, program)
        status, headers, _body = self._get(base)
        if not status:
            return None

        hmap = _header_map(headers)
        raw_cookies: list[str] = []
        for value in hmap.get("set-cookie", []):
            for part in _COOKIE_SPLIT_RE.split(value):
                cookie = part.strip()
                if cookie:
                    raw_cookies.append(cookie)
        if not raw_cookies:
            return None

        issues_by_name: dict[str, set[str]] = {}
        cookie_count = 0
        for cookie in raw_cookies:
            segments = cookie.split(";")
            name_value = segments[0].strip()
            if "=" not in name_value:
                continue
            name = name_value.split("=", 1)[0].strip()
            if not name:
                continue
            cookie_count += 1
            safe_name = _snippet(name, 120)

            flags: set[str] = set()
            samesite: Optional[str] = None
            for attr in segments[1:]:
                item = attr.strip()
                if not item:
                    continue
                if "=" in item:
                    key, val = item.split("=", 1)
                    key = key.strip().lower()
                    val = val.strip().strip('"').strip("'")
                    if key == "samesite":
                        samesite = val.lower()
                    elif key == "secure":
                        flags.add("secure")
                    elif key == "httponly":
                        flags.add("httponly")
                else:
                    key = item.lower()
                    if key == "secure":
                        flags.add("secure")
                    elif key == "httponly":
                        flags.add("httponly")

            cookie_issues: list[str] = []
            if "httponly" not in flags:
                cookie_issues.append("missing_httponly")
            if "secure" not in flags:
                cookie_issues.append("missing_secure")
            if not samesite:
                cookie_issues.append("missing_samesite")
            if samesite == "none" and "secure" not in flags:
                cookie_issues.append("samesite_none_no_secure")
            if cookie_issues:
                issues_by_name.setdefault(safe_name, set()).update(cookie_issues)

        if not issues_by_name or cookie_count == 0:
            return None

        issue_names = sorted(issues_by_name)[:MAX_COOKIE_NAMES]
        issues = {name: sorted(issues_by_name[name]) for name in issue_names}
        evidence = {
            "cookie_count": cookie_count,
            "issue_names": issue_names,
            "issues": issues,
        }
        return _finding(
            "cookie-security",
            base,
            status,
            "low",
            "high",
            "Insecure cookie attributes",
            evidence,
        )

    # ------------------------------------------------------------------
    # Orchestration
    # ------------------------------------------------------------------
    def scan(
        self,
        url: str,
        *,
        program: ProgramDetail,
        allow_post: bool = False,
    ) -> list[dict[str, Any]]:
        self._require_url_in_scope(url.strip(), program)
        base = self._normalize_base(url)
        self._get_cache = {}

        candidates: list[dict[str, Any]] = []
        candidates.extend(self.check_openapi_exposure(base, program=program))
        candidates.extend(
            self.check_graphql_introspection(base, program=program, allow_post=allow_post)
        )
        security_txt = self.check_security_txt(base, program=program)
        if security_txt:
            candidates.append(security_txt)
        candidates.extend(self.check_oidc_configuration(base, program=program))
        headers_finding = self.check_security_headers(base, program=program)
        if headers_finding:
            candidates.append(headers_finding)
        cookie_finding = self.check_cookie_security(base, program=program)
        if cookie_finding:
            candidates.append(cookie_finding)

        findings: list[dict[str, Any]] = []
        seen: set[str] = set()
        for finding in candidates:
            key = str(finding.get("dedup_key") or f"{finding.get('kind')}:{finding.get('url')}")
            if key in seen:
                continue
            seen.add(key)
            findings.append(finding)
        return findings

    def scan_origin(
        self,
        origin: str,
        *,
        program: ProgramDetail,
        allow_post: bool = False,
    ) -> list[dict[str, Any]]:
        raw = (origin or "").strip()
        if "://" not in raw:
            raw = f"https://{raw.lstrip('/')}"
        parsed = urllib.parse.urlparse(raw)
        base = f"{parsed.scheme or 'https'}://{parsed.netloc}"
        return self.scan(base, program=program, allow_post=allow_post)

    def scan_host(
        self,
        host: str,
        *,
        program: ProgramDetail,
        allow_post: bool = False,
    ) -> list[dict[str, Any]]:
        return self.scan_origin(f"https://{host.strip()}", program=program, allow_post=allow_post)
