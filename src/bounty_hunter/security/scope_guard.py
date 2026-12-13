"""Fail-closed authorization check for one HTTP destination; never makes requests.

Supports ``scope.json`` v2 with multi-platform ``platform``, ``platform_program_id``,
canonical ``program_key`` (``platform:handle``), optional ``ends_at`` contest expiry,
exact origin/path prefix matching, ``required_headers`` validation, and ``RateLimiter``.
Pure Python stdlib; zero external or Hermes dependencies.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import re
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

HOST = re.compile(
    r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z"
)
PLATFORM_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
HACKERONE_HOSTS = frozenset({"hackerone.com", "www.hackerone.com"})

REQUIRED = {
    "status",
    "allow_active_testing",
    "program_name",
    "program_url",
    "policy_url",
    "verified_at",
    "in_scope",
    "out_of_scope",
    "rate_limits",
    "notes",
    "source_assets",
}

# A scope verification older than this is stale: the program may have paused,
# changed its payout, or narrowed scope since. The owner may tighten this, never
# loosen it.
MAX_SCOPE_AGE = timedelta(hours=24)

# Bounds query length without forbidding parameters where web findings live.
MAX_QUERY_LEN = 2048
MAX_REDIRECTS = 10
DEFAULT_INTERVAL = 1.0
# Hard floor regardless of what a scope asks for (20 req/s max).
MIN_INTERVAL = 0.05
RATE_KEYS = frozenset({"requests_per_second", "min_interval_seconds"})
ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})


def infer_platform(scope: dict[str, Any]) -> str:
    """Resolve ``platform`` from ``scope``, failing closed for non-HackerOne URLs.

    If ``platform`` is absent (legacy v1 ``scope.json``), infer ``"hackerone"``
    ONLY when ``program_url`` is a valid HTTPS URL whose host is ``hackerone.com``
    or ``www.hackerone.com``. Any other host without an explicit ``platform`` fails closed.
    """
    if not isinstance(scope, dict):
        raise ValueError("scope must be an object")
    raw_platform = scope.get("platform")
    if raw_platform is not None:
        if not isinstance(raw_platform, str) or not PLATFORM_RE.fullmatch(raw_platform):
            raise ValueError(f"scope.platform must be a lowercase slug, got {raw_platform!r}")
        return raw_platform

    program_url = scope.get("program_url")
    if not isinstance(program_url, str) or not program_url.strip():
        raise ValueError("scope.platform is required when program_url is absent")
    u = urlsplit(program_url.strip())
    host = (u.hostname or "").lower()
    if (
        u.scheme == "https"
        and u.username is None
        and u.password is None
        and host in HACKERONE_HOSTS
    ):
        return "hackerone"
    raise ValueError(
        f"scope.platform is required when program_url host is not hackerone.com: {program_url!r}"
    )


def _slugify_handle(raw: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", raw.strip().lower()).strip(".-_")
    if not slug or not HANDLE_RE.fullmatch(slug):
        raise ValueError(f"cannot derive valid program handle from {raw!r}")
    return slug


def program_key(scope: dict[str, Any]) -> str:
    """Return canonical ``platform:handle`` key for ``scope``, validating consistency."""
    platform = infer_platform(scope)
    raw_key = scope.get("program_key")
    raw_handle = scope.get("handle") if scope.get("handle") is not None else scope.get("program_handle")

    parsed_handle: str | None = None
    if raw_key is not None:
        if not isinstance(raw_key, str) or ":" not in raw_key:
            raise ValueError(f"scope.program_key must be '<platform>:<handle>', got {raw_key!r}")
        key_platform, key_handle = raw_key.split(":", 1)
        if key_platform != platform:
            raise ValueError(
                f"scope.program_key platform {key_platform!r} does not match platform {platform!r}"
            )
        if not HANDLE_RE.fullmatch(key_handle):
            raise ValueError(f"invalid handle in scope.program_key: {key_handle!r}")
        parsed_handle = key_handle

    if raw_handle is not None:
        if not isinstance(raw_handle, str) or not HANDLE_RE.fullmatch(raw_handle.strip()):
            raise ValueError(f"scope.handle must be a safe identifier, got {raw_handle!r}")
        clean_handle = raw_handle.strip()
        if parsed_handle is not None and parsed_handle != clean_handle:
            raise ValueError(
                f"scope.program_key ({parsed_handle!r}) disagrees with scope.handle ({clean_handle!r})"
            )
        parsed_handle = clean_handle

    if parsed_handle is None:
        program_url = scope.get("program_url") or ""
        u = urlsplit(program_url)
        segments = [seg for seg in (u.path or "").split("/") if seg]
        if segments:
            candidate = segments[-1] if len(segments) > 1 and segments[0] in ("programs", "bounty", "engagements") else segments[0]
            if HANDLE_RE.fullmatch(candidate):
                parsed_handle = candidate
        if parsed_handle is None:
            parsed_handle = _slugify_handle(str(scope.get("program_name") or ""))

    return f"{platform}:{parsed_handle}"


def host_pattern(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.lower() or value.endswith("."):
        raise ValueError("scope entries must be lowercase hostname strings")
    base = value[2:] if value.startswith("*.") else value
    if not HOST.fullmatch(base) or "." not in base:
        raise ValueError(f"invalid hostname scope entry: {value!r}")
    try:
        ipaddress.ip_address(base)
    except ValueError:
        return value
    raise ValueError("IP addresses are not supported in hostname scope entries")


def matches(host: str, pattern: str) -> bool:
    return (
        host.endswith("." + pattern[2:]) and host != pattern[2:]
        if pattern.startswith("*.")
        else host == pattern
    )


def asset_prefix(value: str) -> str:
    """A path prefix that must stay inside one segment: '/api/' matches '/api/x' but never '/apix'."""
    if not isinstance(value, str) or not value.startswith("/") or not value.endswith("/"):
        raise ValueError(f'asset path prefix must be an absolute path ending in "/": {value!r}')
    if any(ch in value for ch in "\\?#%") or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
        raise ValueError(f"asset path prefix must be plain printable ASCII without escapes: {value!r}")
    if any(seg in (".", "..") for seg in value.split("/")) or "//" in value:
        raise ValueError(f"asset path prefix must not contain dot or empty segments: {value!r}")
    return value


def cash_eligible(scope: dict[str, Any]) -> None:
    """Only a verified cash-paying program with recorded policy evidence may be tested."""
    if not isinstance(scope, dict):
        raise ValueError("scope must be an object")
    if scope.get("cash_paying") is not True:
        raise ValueError("program is not verified as cash-paying")
    if not isinstance(scope.get("policy_evidence"), str) or not scope["policy_evidence"].strip():
        raise ValueError("program policy evidence is required")
    if "cash_bounty_verified" in scope and scope["cash_bounty_verified"] is not True:
        raise ValueError("cash bounty eligibility is not verified")
    if "eligible_http_assets" not in scope:
        raise ValueError(
            "exact eligible_http_assets are required; hostname scope alone does not authorize HTTP"
        )


def _validate_asset_methods(raw_methods: Any, origin: str) -> list[str] | None:
    if raw_methods is None:
        return None
    if not isinstance(raw_methods, list) or not raw_methods:
        raise ValueError(f"eligible asset {origin} methods must be a nonempty list")
    cleaned: list[str] = []
    for method in raw_methods:
        if not isinstance(method, str) or not method.strip():
            raise ValueError(f"eligible asset {origin} methods entries must be strings")
        upper = method.strip().upper()
        if upper not in ALLOWED_HTTP_METHODS:
            raise ValueError(f"eligible asset {origin} method {upper!r} is not permitted")
        if upper not in cleaned:
            cleaned.append(upper)
    return cleaned


def eligible_assets(scope: dict[str, Any]) -> list[dict[str, Any]]:
    """Validated list of exact (origin, path-prefix) assets; empty means no HTTP testing."""
    assets = scope.get("eligible_http_assets")
    if not isinstance(assets, list) or not assets:
        raise ValueError("eligible_http_assets must be a nonempty list of exact assets")
    checked: list[dict[str, Any]] = []
    for item in assets:
        if not isinstance(item, dict):
            raise ValueError("each eligible asset must be an object")
        origin = item.get("origin")
        if not isinstance(origin, str) or not origin.startswith("https://"):
            raise ValueError(f"eligible asset origin must be an https:// string: {origin!r}")
        o = urlsplit(origin)
        if (
            o.scheme != "https"
            or o.netloc != origin[len("https://") :]
            or not o.hostname
            or o.username is not None
            or o.password is not None
            or o.port is not None
            or o.path
            or o.query
            or o.fragment
        ):
            raise ValueError(
                f"eligible asset origin must be a bare HTTPS origin without port or path: {origin!r}"
            )
        host_pattern(o.hostname)
        paths = item.get("paths")
        if not isinstance(paths, list) or not paths:
            raise ValueError(f"eligible asset {origin} needs at least one path prefix")
        paths = [asset_prefix(p) for p in paths]
        excluded = item.get("excluded_paths", [])
        if not isinstance(excluded, list):
            raise ValueError(f"eligible asset {origin} excluded_paths must be a list")
        excluded = [asset_prefix(p) for p in excluded]
        if item.get("bounty_eligible") is not True:
            raise ValueError(f"eligible asset {origin} is not explicitly bounty-eligible")
        entry: dict[str, Any] = {
            "origin": origin,
            "host": o.hostname,
            "paths": paths,
            "excluded_paths": excluded,
        }
        methods = _validate_asset_methods(item.get("methods"), origin)
        if methods is not None:
            entry["methods"] = methods
        checked.append(entry)
    return checked


def safe_path(u) -> str:
    """Reject any path a server could interpret differently from this check."""
    path = u.path or "/"
    if not path.startswith("/"):
        raise ValueError("destination path must be absolute")
    for ch in path:
        if ord(ch) < 0x21 or ord(ch) > 0x7E:
            raise ValueError(f"destination path contains a control, space or non-ASCII character: {ch!r}")
    if "\\" in path or "%" in path or "//" in path or ";" in path:
        raise ValueError(
            "destination path must not contain backslashes, percent-escapes, semicolon parameters or empty segments"
        )
    if any(seg in (".", "..") for seg in path.split("/")):
        raise ValueError("destination path must not contain dot segments")
    if unquote(path) != path:
        raise ValueError("destination path must not be percent-encoded")
    return path


def source_hosts(scope: dict[str, Any]) -> list[str]:
    """Hosts a researcher may read: pinned source assets plus the program's pages.

    Supports GitHub, GitLab, Codeberg, and Bitbucket pinned repositories.
    """
    hosts: list[str] = []
    for asset in scope.get("source_assets") or []:
        if not isinstance(asset, dict):
            continue
        url = asset.get("url")
        if not isinstance(url, str):
            continue
        host = urlsplit(url).hostname
        if host and host not in hosts:
            hosts.append(host)
    for key in ("program_url", "policy_url"):
        url = scope.get(key)
        if isinstance(url, str):
            host = urlsplit(url).hostname
            if host and host not in hosts:
                hosts.append(host)

    forge_hosts = {"github.com", "gitlab.com", "codeberg.org", "bitbucket.org"}
    if "github.com" in hosts:
        for extra in ("api.github.com", "raw.githubusercontent.com"):
            if extra not in hosts:
                hosts.append(extra)
    if "bitbucket.org" in hosts and "api.bitbucket.org" not in hosts:
        hosts.append("api.bitbucket.org")
    if any(h in hosts for h in forge_hosts) and "proxy.golang.org" not in hosts:
        hosts.append("proxy.golang.org")
    return hosts


def validate_scope(scope: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(scope, dict) or not REQUIRED.issubset(scope):
        raise ValueError("scope must be an object with all required fields")
    if scope["status"] not in ("active", "inactive") or type(scope["allow_active_testing"]) is not bool:
        raise ValueError("invalid status or allow_active_testing")
    for key in ("program_name", "program_url", "policy_url", "verified_at", "notes"):
        if not isinstance(scope[key], str) or not scope[key].strip():
            raise ValueError(f"{key} must be a nonempty string")
    parse_time(scope["verified_at"], "scope.verified_at")
    if scope.get("ends_at") is not None:
        parse_time(scope["ends_at"], "scope.ends_at")
    for key in ("program_url", "policy_url"):
        u = urlsplit(scope[key])
        if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None:
            raise ValueError(f"{key} must be an HTTPS URL without credentials")
    infer_platform(scope)
    pid = scope.get("platform_program_id")
    if pid is not None:
        if isinstance(pid, bool) or not isinstance(pid, str) or not pid.strip():
            raise ValueError("scope.platform_program_id must be a nonempty string")
    if (
        scope.get("program_key") is not None
        or scope.get("handle") is not None
        or scope.get("program_handle") is not None
    ):
        program_key(scope)
    for key in ("in_scope", "out_of_scope"):
        if not isinstance(scope[key], list):
            raise ValueError(f"{key} must be a list of hostnames")
        for item in scope[key]:
            host_pattern(item)
    if not isinstance(scope["source_assets"], list):
        raise ValueError("source_assets must be a list")
    for item in scope["source_assets"]:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("url"), str)
            or not isinstance(item.get("ref"), str)
        ):
            raise ValueError("source assets must have string url and ref fields")
        u = urlsplit(item["url"])
        if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None:
            raise ValueError("source asset URL must be HTTPS without credentials")
    if not isinstance(scope["rate_limits"], (dict, str)) or isinstance(scope["rate_limits"], bool):
        raise ValueError("rate_limits must be a string or object")
    required_headers = scope.get("required_headers")
    if required_headers is not None:
        if not isinstance(required_headers, dict):
            raise ValueError("required_headers must be an object")
        for name, value in required_headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise ValueError("required_headers must map string to string")
            if not name or any(ch in name for ch in ":\r\n ") or len(name) > 64:
                raise ValueError(f"required_headers name is not a valid header name: {name!r}")
            if any(ch in value for ch in "\r\n") or len(value) > 256:
                raise ValueError(f"required_headers value for {name!r} is not a valid header value")
    if scope["allow_active_testing"] and not scope["in_scope"]:
        raise ValueError("active HTTP testing requires an in-scope hostname")
    return scope


def parse_time(value: Any, label: str) -> datetime:
    """Parse a timezone-aware ISO-8601 timestamp, or raise ValueError."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a nonempty ISO-8601 timestamp")
    text = value.strip()
    try:
        stamp = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError as exc:
        raise ValueError(f"{label} is not an ISO-8601 timestamp") from exc
    if stamp.tzinfo is None:
        raise ValueError(f"{label} must carry a timezone")
    return stamp


def check_fresh(
    scope: dict[str, Any],
    now: datetime | None = None,
    max_age: timedelta = MAX_SCOPE_AGE,
) -> datetime:
    """Refuse a scope whose verification is stale, in the future, or past ``ends_at``."""
    verified = parse_time(
        scope.get("verified_at") if isinstance(scope, dict) else None,
        "scope.verified_at",
    )
    current = now or datetime.now(timezone.utc)
    age = current - verified
    if age < timedelta(0):
        raise ValueError(f"scope verification is in the future (age {age}); refusing")
    if age > max_age:
        raise ValueError(
            f"scope verification is stale (age {age} > {max_age}); re-verify before testing"
        )
    if isinstance(scope, dict) and scope.get("ends_at") is not None:
        ends_at = parse_time(scope["ends_at"], "scope.ends_at")
        if current >= ends_at:
            raise ValueError(f"scope engagement ended at {ends_at.isoformat()}; refusing")
    return verified


def authorize(
    scope: dict[str, Any],
    url: str,
    now: datetime | None = None,
    max_age: timedelta = MAX_SCOPE_AGE,
    method: str = "GET",
) -> str:
    validate_scope(scope)
    if scope["status"] != "active" or not scope["allow_active_testing"]:
        raise ValueError("active HTTP testing is not authorized")
    check_fresh(scope, now=now, max_age=max_age)
    min_interval(scope, now=now, max_age=max_age)
    cash_eligible(scope)
    assets = eligible_assets(scope)
    if not isinstance(url, str):
        raise ValueError("destination must be a string URL")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in url):
        raise ValueError("destination contains whitespace, control or non-ASCII characters")
    try:
        u = urlsplit(url)
        if u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None:
            raise ValueError("destination must be an HTTPS URL without credentials")
        if u.port is not None:
            raise ValueError("destination must not specify a port")
        if u.fragment:
            raise ValueError("destination must not carry a fragment")
        if u.query and len(u.query) > MAX_QUERY_LEN:
            raise ValueError(f"query string is too long ({len(u.query)} > {MAX_QUERY_LEN})")
        host = u.hostname
        host_pattern(host)
        path = safe_path(u)
    except (ValueError, UnicodeError) as exc:
        raise ValueError(f"invalid destination: {exc}") from exc
    origin = f"https://{host}"
    if any(matches(host, entry) for entry in scope["out_of_scope"]):
        raise ValueError(f"excluded destination: {host}")
    if not any(matches(host, entry) for entry in scope["in_scope"]):
        raise ValueError(f"destination not in scope: {host}")
    candidates = [
        a for a in assets if a["origin"] == origin and any(path.startswith(p) for p in a["paths"])
    ]
    if not candidates:
        raise ValueError(f"destination is not an eligible asset: {origin}{path}")
    if any(path.startswith(p) for a in candidates for p in a["excluded_paths"]):
        raise ValueError(f"destination is an excluded path: {origin}{path}")
    if not isinstance(method, str) or not method.strip():
        raise ValueError("HTTP method must be a nonempty string")
    wanted = method.strip().upper()
    permitted: set[str] = set()
    for asset in candidates:
        allowed = asset.get("methods")
        permitted.update(allowed if isinstance(allowed, list) and allowed else ("GET", "HEAD"))
    if wanted not in permitted:
        raise ValueError(
            f"method {wanted} is not authorized for {origin}{path} "
            f"(permitted: {', '.join(sorted(permitted))})"
        )
    return host


def authorize_chain(
    scope: dict[str, Any],
    urls: list[str] | tuple[str, ...],
    now: datetime | None = None,
    max_age: timedelta = MAX_SCOPE_AGE,
) -> list[str]:
    """Authorize an initial URL and every redirect hop; any single denial denies the chain."""
    if isinstance(urls, (str, bytes)) or not isinstance(urls, (list, tuple)) or not urls:
        raise ValueError("destination chain must be a nonempty list of URLs")
    if len(urls) > MAX_REDIRECTS + 1:
        raise ValueError(f"too many redirects (limit {MAX_REDIRECTS})")
    return [authorize(scope, url, now=now, max_age=max_age) for url in urls]


def min_interval(
    scope: dict[str, Any],
    now: datetime | None = None,
    max_age: timedelta = MAX_SCOPE_AGE,
) -> float:
    """Seconds between requests to one host."""
    validate_scope(scope)
    check_fresh(scope, now=now, max_age=max_age)
    limits = scope["rate_limits"]
    if limits in ("", {}):
        return DEFAULT_INTERVAL
    if not isinstance(limits, dict) or not limits or not set(limits) <= RATE_KEYS:
        raise ValueError("rate_limits must be empty or use only requests_per_second / min_interval_seconds")
    intervals = []
    for key, value in limits.items():
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or not value > 0
        ):
            raise ValueError(f"rate limit {key} must be a positive finite number")
        intervals.append(1.0 / value if key == "requests_per_second" else float(value))
    if not intervals:
        return DEFAULT_INTERVAL
    return max(max(intervals), MIN_INTERVAL)


def scope_hash(scope: dict[str, Any]) -> str:
    """Stable SHA-256 digest of ``scope`` for binding per-report owner approvals."""
    payload = json.dumps(scope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class RateLimiter:
    """Per-host pacing with no bursts: each request waits until the host's slot is free."""

    def __init__(self, interval: float, clock=time.monotonic, sleep=time.sleep) -> None:
        if isinstance(interval, bool) or not isinstance(interval, (int, float)) or not math.isfinite(interval):
            raise ValueError("interval must be a finite number")
        if not interval >= MIN_INTERVAL:
            raise ValueError(f"interval must be at least {MIN_INTERVAL} seconds")
        self.interval, self._clock, self._sleep = interval, clock, sleep
        self._next: dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> float:
        with self._lock:
            now = self._clock()
            start = max(now, self._next.get(host, now))
            self._next[host] = start + self.interval
        if start > now:
            self._sleep(start - now)
        return start - now


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope", type=Path)
    parser.add_argument("urls", nargs="+", help="all destinations, including each redirect")
    parser.add_argument("--now", help="ISO-8601 clock override for offline tests")
    args = parser.parse_args(argv)
    try:
        now = parse_time(args.now, "--now") if args.now else None
        scope = json.loads(args.scope.read_text(encoding="utf-8"))
        hosts = authorize_chain(scope, args.urls, now=now)
        for host in hosts:
            print("authorized:", host)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"DENIED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
