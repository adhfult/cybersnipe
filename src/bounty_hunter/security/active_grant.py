"""Owner-granted active HTTP testing with canonical ``platform:handle`` keying.

Enforces two-tier authorization:
1. Standing owner ``AUTHORIZATION.json`` ceiling (expiry, max grant hours, max RPS, allowed programs, default methods).
2. Expiring per-program grants stored at ``state/active-testing/<platform>__<handle>.json``
   (with legacy ``<handle>.json`` fallback ONLY for ``hackerone``).

Active testing grants may only narrow methods and explicitly disallow ``CONNECT``.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

GRANT_DIR = Path("state") / "active-testing"
AUTHORIZATION_NAME = "AUTHORIZATION.json"
MAX_GRANT_AGE = timedelta(hours=72)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})

_PLATFORM_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")


class GrantError(Exception):
    """The grant is unusable. Callers must fail closed to source-only."""


def _require(condition: Any, message: str) -> None:
    if not condition:
        raise GrantError(message)


def parse_program_key(program_or_key: str, *, platform: str | None = None) -> tuple[str, str]:
    """Resolve ``(platform, handle)`` from ``'platform:handle'`` or legacy bare ``handle``.

    Legacy bare handles without ``platform`` default to ``'hackerone'`` only when
    ``platform`` is omitted.
    """
    _require(isinstance(program_or_key, str) and program_or_key.strip(), "a program or key is required")
    raw = program_or_key.strip()
    if ":" in raw:
        plat, handle = raw.split(":", 1)
        plat = plat.strip().lower()
        handle = handle.strip().lower()
        _require(bool(_PLATFORM_RE.fullmatch(plat)), f"invalid platform slug in key: {plat!r}")
        _require(bool(_HANDLE_RE.fullmatch(handle)), f"invalid handle in key: {handle!r}")
        if platform is not None:
            _require(
                platform.strip().lower() == plat,
                f"program key platform {plat!r} disagrees with {platform!r}",
            )
        return plat, handle
    resolved_plat = platform.strip().lower() if platform is not None else "hackerone"
    _require(bool(_PLATFORM_RE.fullmatch(resolved_plat)), f"invalid platform slug: {resolved_plat!r}")
    handle = raw.lower()
    _require(bool(_HANDLE_RE.fullmatch(handle)), f"invalid program handle: {handle!r}")
    return resolved_plat, handle


def grant_path_for(
    program_or_key: str,
    *,
    workspace: Path | str = ".",
    platform: str | None = None,
) -> Path:
    """Canonical grant file path: ``state/active-testing/<platform>__<handle>.json``."""
    plat, handle = parse_program_key(program_or_key, platform=platform)
    return Path(workspace) / GRANT_DIR / f"{plat}__{handle}.json"


def _legacy_hackerone_path(handle: str, workspace: Path | str) -> Path:
    return Path(workspace) / GRANT_DIR / f"{handle}.json"


def _parse_stamp(value: Any, field: str) -> datetime:
    _require(isinstance(value, str) and value.strip(), f"grant.{field} must be an ISO-8601 timestamp")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError:
        raise GrantError(f"grant.{field} is not ISO-8601: {value!r}") from None
    _require(stamp.tzinfo is not None, f"grant.{field} must carry a timezone")
    return stamp


def _validate_origin(origin: Any) -> str:
    _require(
        isinstance(origin, str) and origin.startswith("https://"),
        f"eligible asset origin must be an https:// string: {origin!r}",
    )
    parts = urlsplit(origin)
    _require(
        parts.scheme == "https"
        and parts.netloc == origin[len("https://") :]
        and bool(parts.hostname)
        and parts.username is None
        and parts.password is None
        and parts.port is None
        and not parts.path
        and not parts.query
        and not parts.fragment,
        f"eligible asset origin must be a bare HTTPS origin without port or path: {origin!r}",
    )
    _require(
        "*" not in (parts.hostname or ""),
        f"eligible asset origin must be an exact host, not a pattern: {origin!r}",
    )
    return origin


def _validate_path_prefix(value: Any) -> str:
    _require(
        isinstance(value, str) and value.startswith("/") and value.endswith("/"),
        f'asset path prefix must start and end with "/": {value!r}',
    )
    _require(not any(ch in value for ch in "\\?#%"), f"path prefix has reserved characters: {value!r}")
    _require(
        ".." not in value.split("/") and "//" not in value,
        f"path prefix must not contain dot or empty segments: {value!r}",
    )
    return value


def _validate_methods(value: Any) -> list[str]:
    """Validate allowed HTTP methods; CONNECT is explicitly disallowed."""
    if value is None:
        return ["GET", "HEAD"]
    _require(isinstance(value, list) and value, "asset.methods must be a nonempty list")
    allowed: list[str] = []
    for method in value:
        _require(
            isinstance(method, str) and method.strip(),
            f"asset.methods entries must be strings: {method!r}",
        )
        upper = method.strip().upper()
        _require(
            upper != "CONNECT",
            "CONNECT is explicitly disallowed in active testing grants",
        )
        _require(
            upper in SAFE_METHODS,
            f"method {upper!r} is not permitted for active testing "
            f"(allowed: {', '.join(sorted(SAFE_METHODS))})",
        )
        if upper not in allowed:
            allowed.append(upper)
    return allowed


def _validate_safe_harbor_headers(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    _require(isinstance(value, dict), "grant safe harbor headers must be an object")
    clean: dict[str, str] = {}
    for name, raw_value in value.items():
        _require(
            isinstance(name, str) and isinstance(raw_value, str),
            "grant safe harbor headers must map string to string",
        )
        _require(
            bool(name) and not any(ch in name for ch in ":\r\n ") and len(name) <= 64,
            f"invalid safe harbor header name: {name!r}",
        )
        _require(
            not any(ch in raw_value for ch in "\r\n") and len(raw_value) <= 256,
            f"invalid safe harbor header value for {name!r}",
        )
        clean[name] = raw_value
    return clean


def load_grant(
    program_or_key: str,
    *,
    workspace: Path | str = ".",
    platform: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Load and validate the active-testing grant for ``program_or_key``, or raise GrantError."""
    plat, handle = parse_program_key(program_or_key, platform=platform)
    expected_key = f"{plat}:{handle}"
    now = now or datetime.now(timezone.utc)

    canonical_path = Path(workspace) / GRANT_DIR / f"{plat}__{handle}.json"
    path = canonical_path
    used_legacy = False
    if not path.is_file():
        if plat == "hackerone":
            legacy_path = _legacy_hackerone_path(handle, workspace)
            if legacy_path.is_file():
                path = legacy_path
                used_legacy = True
    _require(path.is_file(), f"no active-testing grant for {expected_key!r}")

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GrantError(f"grant unreadable: {exc}") from None
    _require(isinstance(raw, dict), "grant must be a JSON object")

    raw_plat = raw.get("platform")
    if raw_plat is not None:
        _require(
            isinstance(raw_plat, str) and raw_plat.strip().lower() == plat,
            f"grant platform {raw_plat!r} does not match {plat!r}",
        )
    elif not used_legacy and plat != "hackerone":
        raise GrantError(f"non-hackerone grant must declare platform={plat!r}")

    raw_key = raw.get("program_key")
    if raw_key is not None:
        _require(
            isinstance(raw_key, str) and raw_key.strip().lower() == expected_key,
            f"grant program_key {raw_key!r} does not match {expected_key!r}",
        )

    granted_program = raw.get("program")
    _require(
        isinstance(granted_program, str) and granted_program.strip(),
        "grant.program must name the program it authorizes",
    )
    granted_clean = granted_program.strip().lower()
    _require(
        granted_clean in (handle, expected_key),
        f"grant is for {granted_program!r}, not {expected_key!r}",
    )

    _require(raw.get("owner_approved") is True, "grant must carry owner_approved: true")
    evidence = raw.get("policy_evidence")
    _require(
        isinstance(evidence, str) and evidence.strip(),
        "grant must quote the policy sentence that authorizes testing",
    )

    granted_at = _parse_stamp(raw.get("granted_at"), "granted_at")
    expires_at = _parse_stamp(raw.get("expires_at"), "expires_at")
    _require(expires_at > granted_at, "grant expiry must be after it was granted")
    _require(
        expires_at - granted_at <= MAX_GRANT_AGE,
        f"grant lifetime exceeds the {int(MAX_GRANT_AGE.total_seconds() // 3600)}h maximum",
    )
    _require(now < expires_at, f"grant expired at {expires_at.isoformat()}")
    _require(
        (granted_at - now) <= timedelta(minutes=5),
        f"grant is dated in the future: {granted_at.isoformat()}",
    )

    in_scope = raw.get("in_scope")
    _require(isinstance(in_scope, list) and in_scope, "grant.in_scope must name at least one host")
    for host in in_scope:
        _require(
            isinstance(host, str) and host.strip() and " " not in host,
            f"grant.in_scope entries must be bare hostnames: {host!r}",
        )
        _require("://" not in host, f"in_scope takes hostnames, not URLs: {host!r}")

    assets_raw = raw.get("eligible_http_assets")
    _require(
        isinstance(assets_raw, list) and assets_raw,
        "grant.eligible_http_assets must name at least one exact asset",
    )
    assets: list[dict[str, Any]] = []
    for item in assets_raw:
        _require(isinstance(item, dict), "each eligible asset must be an object")
        origin = _validate_origin(item.get("origin"))
        paths = item.get("paths")
        _require(isinstance(paths, list) and paths, f"asset {origin} must name at least one path prefix")
        paths = [_validate_path_prefix(p) for p in paths]
        excluded = item.get("excluded_paths") or []
        _require(isinstance(excluded, list), f"asset {origin} excluded_paths must be a list")
        excluded = [_validate_path_prefix(p) for p in excluded]
        assets.append(
            {
                "origin": origin,
                "paths": paths,
                "excluded_paths": excluded,
                "bounty_eligible": item.get("bounty_eligible") is True,
                "methods": _validate_methods(item.get("methods")),
            }
        )
    _require(
        any(a["bounty_eligible"] for a in assets),
        "at least one eligible asset must be marked bounty_eligible",
    )

    headers_raw = (
        raw.get("safe_harbor_headers")
        if raw.get("safe_harbor_headers") is not None
        else raw.get("headers") if raw.get("headers") is not None else raw.get("required_headers")
    )
    headers = _validate_safe_harbor_headers(headers_raw)
    result = {
        "platform": plat,
        "program_key": expected_key,
        "program": granted_program.strip(),
        "owner_approved": True,
        "policy_evidence": evidence.strip(),
        "granted_at": granted_at.isoformat(),
        "expires_at": expires_at.isoformat(),
        "in_scope": [h.strip().lower() for h in in_scope],
        "eligible_http_assets": assets,
        "rate_limits": raw.get("rate_limits") if isinstance(raw.get("rate_limits"), dict) else {},
        "notes": raw.get("notes") if isinstance(raw.get("notes"), str) else "",
    }
    if headers:
        result["safe_harbor_headers"] = headers
    return result


def has_grant(
    program_or_key: str,
    *,
    workspace: Path | str = ".",
    platform: str | None = None,
    now: datetime | None = None,
) -> bool:
    """True only when a fully valid grant exists. Never raises."""
    try:
        load_grant(program_or_key, workspace=workspace, platform=platform, now=now)
        return True
    except GrantError:
        return False


def load_authorization(
    *,
    workspace: Path | str = ".",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Load the owner's standing ``AUTHORIZATION.json`` ceiling, or raise GrantError."""
    now = now or datetime.now(timezone.utc)
    path = Path(workspace) / GRANT_DIR / AUTHORIZATION_NAME
    _require(
        path.is_file(),
        "no standing authorization: active testing requires an owner authorization file",
    )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GrantError(f"authorization unreadable: {exc}") from None
    _require(isinstance(raw, dict), "authorization must be a JSON object")
    _require(raw.get("owner_approved") is True, "authorization must carry owner_approved: true")

    created = _parse_stamp(raw.get("created_at"), "authorization.created_at")
    expires = _parse_stamp(raw.get("expires_at"), "authorization.expires_at")
    _require(expires > created, "authorization expiry must be after it was created")
    _require(now < expires, f"authorization expired at {expires.isoformat()}")
    _require(
        (created - now) <= timedelta(minutes=5),
        f"authorization is dated in the future: {created.isoformat()}",
    )

    max_hours = raw.get("max_grant_hours", 4)
    _require(
        not isinstance(max_hours, bool) and isinstance(max_hours, (int, float)) and 0 < float(max_hours) <= 72,
        "authorization.max_grant_hours must be > 0 and <= 72",
    )

    rps = raw.get("max_requests_per_second", 0.2)
    _require(
        not isinstance(rps, bool) and isinstance(rps, (int, float)) and 0 < float(rps) <= 1.0,
        "authorization.max_requests_per_second must be > 0 and <= 1",
    )

    allowed = raw.get("allowed_programs")
    _require(
        allowed is None or (isinstance(allowed, list) and bool(allowed)),
        "authorization.allowed_programs must be a nonempty list or omitted",
    )

    methods = _validate_methods(raw.get("default_methods"))
    return {
        "owner_approved": True,
        "created_at": created.isoformat(),
        "expires_at": expires.isoformat(),
        "max_grant_hours": float(max_hours),
        "max_requests_per_second": float(rps),
        "allowed_programs": [str(p).strip().lower() for p in allowed] if allowed else None,
        "default_methods": methods,
        "require_policy_evidence": raw.get("require_policy_evidence", True) is not False,
        "notes": raw.get("notes") if isinstance(raw.get("notes"), str) else "",
    }


def _assets_from_handoff(selected: dict[str, Any], authorization: dict[str, Any]) -> list[dict[str, Any]]:
    raw_assets = selected.get("in_scope_assets")
    _require(
        isinstance(raw_assets, list) and raw_assets,
        "selected.in_scope_assets must name at least one exact asset for active testing",
    )
    assets: list[dict[str, Any]] = []
    for item in raw_assets:
        _require(isinstance(item, dict), "each in_scope_asset must be an object")
        origin = _validate_origin(item.get("origin"))
        paths = item.get("paths")
        _require(isinstance(paths, list) and paths, f"in_scope_asset {origin} must name at least one path prefix")
        paths = [_validate_path_prefix(p) for p in paths]
        excluded = [_validate_path_prefix(p) for p in (item.get("excluded_paths") or [])]
        requested = item.get("methods")
        methods = _validate_methods(requested) if requested is not None else list(authorization["default_methods"])
        for method in methods:
            _require(
                method in authorization["default_methods"],
                f"{origin} requests method {method}, which the authorization does not allow",
            )
        assets.append(
            {
                "origin": origin,
                "paths": paths,
                "excluded_paths": excluded,
                "bounty_eligible": item.get("bounty_eligible") is not False,
                "methods": methods,
            }
        )
    return assets


def _selected_identity(selected: dict[str, Any]) -> tuple[str, str, str]:
    raw_key = selected.get("program_key")
    raw_plat = selected.get("platform")
    raw_prog = selected.get("program")
    inferred_plat = raw_plat.strip() if isinstance(raw_plat, str) and raw_plat.strip() else None
    if inferred_plat is None and not (isinstance(raw_key, str) and ":" in raw_key):
        url = selected.get("url")
        if isinstance(url, str) and url.strip():
            u = urlsplit(url.strip())
            if u.scheme == "https" and (u.hostname or "").lower() in ("hackerone.com", "www.hackerone.com"):
                inferred_plat = "hackerone"
            else:
                raise GrantError(
                    f"selected.platform is required for non-hackerone URL {url!r}"
                )
    if isinstance(raw_key, str) and ":" in raw_key:
        plat, handle = parse_program_key(raw_key, platform=inferred_plat)
        if isinstance(raw_prog, str) and raw_prog.strip():
            _require(
                raw_prog.strip().lower() in (handle, f"{plat}:{handle}"),
                f"selected.program {raw_prog!r} disagrees with program_key {raw_key!r}",
            )
        return plat, handle, f"{plat}:{handle}"
    _require(isinstance(raw_prog, str) and raw_prog.strip(), "selected.program must be a name")
    plat, handle = parse_program_key(raw_prog.strip(), platform=inferred_plat)
    return plat, handle, f"{plat}:{handle}"


def grant_from_handoff(
    handoff: dict[str, Any],
    authorization: dict[str, Any],
    *,
    now: datetime | None = None,
    lifetime: timedelta | None = None,
) -> dict[str, Any]:
    """Derive a per-program grant from a Scout handoff, bounded by ``authorization``."""
    now = now or datetime.now(timezone.utc)
    _require(isinstance(handoff, dict), "handoff must be an object")
    selected = handoff.get("selected")
    _require(isinstance(selected, dict), "handoff has no selection; nothing to authorize")
    _require(selected.get("cash_paying") is True, "refusing to authorize a program that does not pay cash")
    _require(selected.get("bounty_eligible") is True, "refusing to authorize a non-bounty-eligible program")

    plat, handle, pkey = _selected_identity(selected)

    allowed = authorization.get("allowed_programs")
    if allowed is not None:
        permitted = (pkey in allowed) or (plat == "hackerone" and handle in allowed)
        _require(permitted, f"{pkey!r} is not in the authorization allowlist")

    evidence = selected.get("active_testing_evidence") or selected.get("cash_evidence")
    if authorization.get("require_policy_evidence", True):
        _require(
            isinstance(evidence, str) and evidence.strip(),
            "handoff must quote the policy sentence that authorizes testing",
        )

    assets = _assets_from_handoff(selected, authorization)

    lifetime = lifetime or timedelta(hours=authorization["max_grant_hours"])
    cap = timedelta(hours=authorization["max_grant_hours"])
    _require(lifetime <= cap, f"grant lifetime exceeds the authorized {authorization['max_grant_hours']}h")

    return {
        "platform": plat,
        "program_key": pkey,
        "program": handle,
        "owner_approved": True,
        "policy_evidence": (evidence or "").strip() or "authorized by standing owner authorization",
        "granted_at": now.isoformat(),
        "expires_at": (now + lifetime).isoformat(),
        "in_scope": [urlsplit(a["origin"]).hostname for a in assets],
        "eligible_http_assets": assets,
        "rate_limits": {"requests_per_second": authorization["max_requests_per_second"]},
        "notes": (
            "Derived from a Scout handoff under the owner standing authorization in "
            f"{AUTHORIZATION_NAME}. Active testing only; sending a report still requires a "
            "separate per-report owner approval."
        ),
    }


def ensure_grant_for(
    program_or_key: str,
    handoff: dict[str, Any],
    *,
    workspace: Path | str = ".",
    platform: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Return a valid grant for ``program_or_key``, deriving and persisting if authorized.

    Fail closed: returns ``None`` on any error so callers remain source-only. Never raises.
    """
    now = now or datetime.now(timezone.utc)
    try:
        return load_grant(program_or_key, workspace=workspace, platform=platform, now=now)
    except GrantError:
        pass
    try:
        plat, handle = parse_program_key(program_or_key, platform=platform)
        expected_key = f"{plat}:{handle}"
        authorization = load_authorization(workspace=workspace, now=now)
        grant = grant_from_handoff(handoff, authorization, now=now)
        _require(
            grant["program_key"] == expected_key,
            f"derived grant {grant['program_key']!r} does not match requested {expected_key!r}",
        )
        directory = Path(workspace) / GRANT_DIR
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / f"{plat}__{handle}.json"
        target.write_text(json.dumps(grant, indent=2) + "\n", encoding="utf-8")
        return load_grant(expected_key, workspace=workspace, now=now)
    except Exception:  # noqa: BLE001 - fail closed to source-only
        return None
