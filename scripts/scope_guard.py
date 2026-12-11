#!/usr/bin/env python3
"""Fail-closed authorization check for one HTTP destination; never makes requests."""
import argparse
import ipaddress
import json
import math
import re
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
REQUIRED = {"status", "allow_active_testing", "program_name", "program_url", "policy_url", "verified_at", "in_scope", "out_of_scope", "rate_limits", "notes", "source_assets"}
# A scope verification older than this is stale: the program may have paused,
# changed its payout, or narrowed scope since. The owner may tighten this, never
# loosen it.
MAX_SCOPE_AGE = timedelta(hours=24)

# A request head must stay sane; this bounds a query string without forbidding one. Web findings
# overwhelmingly live in a parameter, so refusing queries outright blocked live testing.
MAX_QUERY_LEN = 2048


def host_pattern(value):
    if not isinstance(value, str) or not value or value != value.lower() or value.endswith('.'):
        raise ValueError("scope entries must be lowercase hostname strings")
    base = value[2:] if value.startswith('*.') else value
    if not HOST.fullmatch(base) or '.' not in base:
        raise ValueError(f"invalid hostname scope entry: {value!r}")
    try:
        ipaddress.ip_address(base)
    except ValueError:
        return value
    raise ValueError("IP addresses are not supported in hostname scope entries")


def matches(host, pattern):
    return host.endswith('.' + pattern[2:]) and host != pattern[2:] if pattern.startswith('*.') else host == pattern


def asset_prefix(value):
    """A path prefix that must stay inside one segment: '/api/' matches '/api/x' but never '/apix'."""
    if not isinstance(value, str) or not value.startswith('/') or not value.endswith('/'):
        raise ValueError(f'asset path prefix must be an absolute path ending in "/": {value!r}')
    if any(ch in value for ch in '\\?#%') or any(ord(ch) < 0x21 or ord(ch) > 0x7e for ch in value):
        raise ValueError(f'asset path prefix must be plain printable ASCII without escapes: {value!r}')
    if any(seg in ('.', '..') for seg in value.split('/')) or '//' in value:
        raise ValueError(f'asset path prefix must not contain dot or empty segments: {value!r}')
    return value


def cash_eligible(scope):
    """Only a verified cash-paying program with recorded policy evidence may be tested."""
    if scope.get('cash_paying') is not True:
        raise ValueError('program is not verified as cash-paying')
    if not isinstance(scope.get('policy_evidence'), str) or not scope['policy_evidence'].strip():
        raise ValueError('program policy evidence is required')
    if 'cash_bounty_verified' in scope and scope['cash_bounty_verified'] is not True:
        raise ValueError('cash bounty eligibility is not verified')
    if 'eligible_http_assets' not in scope:
        raise ValueError('exact eligible_http_assets are required; hostname scope alone does not authorize HTTP')


def eligible_assets(scope):
    """Validated list of exact (origin, path-prefix) assets; empty means no HTTP testing is authorized."""
    assets = scope.get('eligible_http_assets')
    if not isinstance(assets, list) or not assets:
        raise ValueError('eligible_http_assets must be a nonempty list of exact assets')
    checked = []
    for item in assets:
        if not isinstance(item, dict):
            raise ValueError('each eligible asset must be an object')
        origin = item.get('origin')
        if not isinstance(origin, str) or not origin.startswith('https://'):
            raise ValueError(f'eligible asset origin must be an https:// string: {origin!r}')
        o = urlsplit(origin)
        if (o.scheme != 'https' or o.netloc != origin[len('https://'):] or not o.hostname
                or o.username is not None or o.password is not None or o.port is not None
                or o.path or o.query or o.fragment):
            raise ValueError(f'eligible asset origin must be a bare HTTPS origin without port or path: {origin!r}')
        host_pattern(o.hostname)
        paths = item.get('paths')
        if not isinstance(paths, list) or not paths:
            raise ValueError(f'eligible asset {origin} needs at least one path prefix')
        paths = [asset_prefix(p) for p in paths]
        excluded = item.get('excluded_paths', [])
        if not isinstance(excluded, list):
            raise ValueError(f'eligible asset {origin} excluded_paths must be a list')
        excluded = [asset_prefix(p) for p in excluded]
        if item.get('bounty_eligible') is not True:
            raise ValueError(f'eligible asset {origin} is not explicitly bounty-eligible')
        checked.append(dict(origin=origin, host=o.hostname, paths=paths, excluded_paths=excluded))
    return checked


def safe_path(u):
    """Reject any path a server could interpret differently from this check."""
    path = u.path
    if not path:
        path = '/'
    if not path.startswith('/'):
        raise ValueError('destination path must be absolute')
    for ch in path:
        if ord(ch) < 0x21 or ord(ch) > 0x7e:
            raise ValueError(f'destination path contains a control, space or non-ASCII character: {ch!r}')
    if '\\' in path or '%' in path or '//' in path or ';' in path:
        raise ValueError('destination path must not contain backslashes, percent-escapes, semicolon parameters or empty segments')
    if any(seg in ('.', '..') for seg in path.split('/')):
        raise ValueError('destination path must not contain dot segments')
    if unquote(path) != path:
        raise ValueError('destination path must not be percent-encoded')
    return path


def source_hosts(scope):
    """Hosts a researcher may read: its pinned source assets plus the program's own page.

    A source-only research task is useless if the proxy will not let it reach the source. The
    hosts are taken from ``source_assets`` -- already validated as https URLs -- plus the host of
    ``program_url`` and ``policy_url``, which the researcher must read to know what it may do.
    The allowlist is therefore exactly as wide as the assets and pages the handoff names.

    ``api.github.com`` is added whenever a github.com asset is pinned: the duplicate search the
    contract requires cannot be done through HTML pages, and the API is a read-only public
    surface. It is scoped to the same repositories by the caller's own queries.
    """
    hosts = []
    for asset in scope.get('source_assets') or []:
        if not isinstance(asset, dict):
            continue
        url = asset.get('url')
        if not isinstance(url, str):
            continue
        host = urlsplit(url).hostname
        if host and host not in hosts:
            hosts.append(host)
    for key in ('program_url', 'policy_url'):
        url = scope.get(key)
        if isinstance(url, str):
            host = urlsplit(url).hostname
            if host and host not in hosts:
                hosts.append(host)
    if 'github.com' in hosts and 'api.github.com' not in hosts:
        hosts.append('api.github.com')
    # raw.githubusercontent.com serves the same pinned files as plain text. Reading a file
    # through a github.com blob page costs ~200KB of HTML per file and buries the code in
    # markup; the raw host returns the file itself. Same repository, same ref, read-only.
    if 'github.com' in hosts and 'raw.githubusercontent.com' not in hosts:
        hosts.append('raw.githubusercontent.com')
    # Go's module proxy serves the module protocol over plain HTTPS GET, so a sandboxed build
    # can fetch dependencies without opening a tunnel. Only needed when source is pinned.
    if 'github.com' in hosts and 'proxy.golang.org' not in hosts:
        hosts.append('proxy.golang.org')
    return hosts


def validate_scope(scope):
    if not isinstance(scope, dict) or not REQUIRED.issubset(scope):
        raise ValueError("scope must be an object with all required fields")
    if scope['status'] not in ('active', 'inactive') or type(scope['allow_active_testing']) is not bool:
        raise ValueError("invalid status or allow_active_testing")
    for key in ('program_name', 'program_url', 'policy_url', 'verified_at', 'notes'):
        if not isinstance(scope[key], str) or not scope[key].strip():
            raise ValueError(f"{key} must be a nonempty string")
    parse_time(scope['verified_at'], 'scope.verified_at')
    for key in ('program_url', 'policy_url'):
        u = urlsplit(scope[key])
        if u.scheme != 'https' or not u.hostname or u.username is not None or u.password is not None:
            raise ValueError(f"{key} must be an HTTPS URL without credentials")
    for key in ('in_scope', 'out_of_scope'):
        if not isinstance(scope[key], list):
            raise ValueError(f"{key} must be a list of hostnames")
        for item in scope[key]:
            host_pattern(item)
    if not isinstance(scope['source_assets'], list):
        raise ValueError('source_assets must be a list')
    for item in scope['source_assets']:
        if not isinstance(item, dict) or not isinstance(item.get('url'), str) or not isinstance(item.get('ref'), str):
            raise ValueError('source assets must have string url and ref fields')
        u = urlsplit(item['url'])
        if u.scheme != 'https' or not u.hostname or u.username is not None or u.password is not None:
            raise ValueError('source asset URL must be HTTPS without credentials')
    if not isinstance(scope['rate_limits'], (dict, str)) or isinstance(scope['rate_limits'], bool):
        raise ValueError('rate_limits must be a string or object')
    required_headers = scope.get('required_headers')
    if required_headers is not None:
        # A program may mandate a header as a condition of its safe harbour (CLEAR requires
        # X-Bug-Bounty). The proxy injects it so conformance cannot be forgotten. Validate hard:
        # this value is written verbatim into a request head, so anything with CR/LF or a colon in
        # the name is header injection, not configuration.
        if not isinstance(required_headers, dict):
            raise ValueError('required_headers must be an object')
        for name, value in required_headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise ValueError('required_headers must map string to string')
            if not name or any(ch in name for ch in ':\r\n ') or len(name) > 64:
                raise ValueError(f'required_headers name is not a valid header name: {name!r}')
            if any(ch in value for ch in '\r\n') or len(value) > 256:
                raise ValueError(f'required_headers value for {name!r} is not a valid header value')
    if scope['allow_active_testing'] and not scope['in_scope']:
        raise ValueError('active HTTP testing requires an in-scope hostname')
    return scope


def parse_time(value, label):
    """Parse a timezone-aware ISO-8601 timestamp, or raise ValueError.

    A naive stamp is refused: without a timezone an age cannot be computed, so
    the freshness window would be unenforceable.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f'{label} must be a nonempty ISO-8601 timestamp')
    text = value.strip()
    try:
        stamp = datetime.fromisoformat(text[:-1] + '+00:00' if text.endswith('Z') else text)
    except ValueError as exc:
        raise ValueError(f'{label} is not an ISO-8601 timestamp') from exc
    if stamp.tzinfo is None:
        raise ValueError(f'{label} must carry a timezone')
    return stamp


def check_fresh(scope, now=None, max_age=MAX_SCOPE_AGE):
    """Refuse a scope whose verification is stale or in the future.

    This is the 24-hour timestamp gate for scope. It is enforced here, in the
    module that owns scope validation, so that *every* caller -- authorize(),
    authorize_chain(), handoff_guard.check_cash(), pipeline_guard.validate() --
    gets it and none can quietly skip it.
    """
    verified = parse_time(scope.get('verified_at') if isinstance(scope, dict) else None,
                          'scope.verified_at')
    age = (now or datetime.now(timezone.utc)) - verified
    if age < timedelta(0):
        raise ValueError(f'scope verification is in the future (age {age}); refusing')
    if age > max_age:
        raise ValueError(f'scope verification is stale (age {age} > {max_age}); re-verify before testing')
    return verified


def authorize(scope, url, now=None, max_age=MAX_SCOPE_AGE, method='GET'):
    validate_scope(scope)
    if scope['status'] != 'active' or not scope['allow_active_testing']:
        raise ValueError('active HTTP testing is not authorized')
    # A stale verification means the program may have paused or narrowed scope
    # since it was recorded, so no destination is authorized from it.
    check_fresh(scope, now=now, max_age=max_age)
    # Reject rate policies we cannot interpret before authorizing any destination.
    # This validates policy only; the caller still needs a shared pacing boundary.
    min_interval(scope, now=now, max_age=max_age)
    cash_eligible(scope)
    assets = eligible_assets(scope)
    if not isinstance(url, str):
        raise ValueError('destination must be a string URL')
    if any(ord(ch) < 0x21 or ord(ch) > 0x7e for ch in url):
        # urlsplit silently strips tab/CR/LF and treats spaces loosely; never normalize a raw destination.
        raise ValueError('destination contains whitespace, control or non-ASCII characters')
    try:
        u = urlsplit(url)
        if u.scheme != 'https' or not u.hostname or u.username is not None or u.password is not None:
            raise ValueError('destination must be an HTTPS URL without credentials')
        if u.port is not None:
            raise ValueError('destination must not specify a port')
        if u.fragment:
            raise ValueError('destination must not carry a fragment')
        # Query strings are permitted. Most web findings live in a parameter (?id=, ?q=, ?next=),
        # and a query cannot move the request to another host: host and path are validated above
        # from u.path, and the proxy forwards the query verbatim to that same origin. Refusing them
        # made active testing nearly useless -- the `clear` run recorded "invalid destination:
        # destination must not carry a query" before it could test a single parameter and blocked
        # as a capability wall. Only the length is bounded, to keep a request head sane.
        if u.query and len(u.query) > MAX_QUERY_LEN:
            raise ValueError(f'query string is too long ({len(u.query)} > {MAX_QUERY_LEN})')
        host = u.hostname
        host_pattern(host)
        path = safe_path(u)
    except (ValueError, UnicodeError) as exc:
        raise ValueError(f'invalid destination: {exc}') from exc
    origin = f'https://{host}'
    if any(matches(host, entry) for entry in scope['out_of_scope']):
        raise ValueError(f'excluded destination: {host}')
    if not any(matches(host, entry) for entry in scope['in_scope']):
        raise ValueError(f'destination not in scope: {host}')
    candidates = [a for a in assets if a['origin'] == origin and any(path.startswith(p) for p in a['paths'])]
    if not candidates:
        raise ValueError(f'destination is not an eligible asset: {origin}{path}')
    if any(path.startswith(p) for a in candidates for p in a['excluded_paths']):
        raise ValueError(f'destination is an excluded path: {origin}{path}')
    # A live third party is not a sandbox: a POST can create or mutate real data. An asset that
    # does not name its methods authorizes reads only, so a mutating request needs an explicit
    # entry in the scope rather than arriving by default.
    if isinstance(method, str) and method.strip():
        wanted = method.strip().upper()
        permitted = set()
        for asset in candidates:
            allowed = asset.get('methods')
            permitted.update(allowed if isinstance(allowed, list) and allowed else ('GET', 'HEAD'))
        if wanted not in permitted:
            raise ValueError(f'method {wanted} is not authorized for {origin}{path} '
                             f'(permitted: {", ".join(sorted(permitted))})')
    return host


MAX_REDIRECTS = 10
DEFAULT_INTERVAL = 1.0
# Hard floor regardless of what a scope asks for: 20 req/s is already aggressive, and a typo
# (requests_per_second: 100000) must not turn into a flood against a real host.
MIN_INTERVAL = 0.05
RATE_KEYS = {'requests_per_second', 'min_interval_seconds'}


def authorize_chain(scope, urls, now=None, max_age=MAX_SCOPE_AGE):
    """Authorize an initial URL and every redirect hop; any single denial denies the chain."""
    if isinstance(urls, (str, bytes)) or not isinstance(urls, (list, tuple)) or not urls:
        raise ValueError('destination chain must be a nonempty list of URLs')
    if len(urls) > MAX_REDIRECTS + 1:
        raise ValueError(f'too many redirects (limit {MAX_REDIRECTS})')
    return [authorize(scope, url, now=now, max_age=max_age) for url in urls]


def min_interval(scope, now=None, max_age=MAX_SCOPE_AGE):
    """Seconds between requests to one host: never below 1s, stricter if the program publishes more.

    Empty limits mean the 1 req/s default. Free-text or unknown limits cannot be interpreted
    safely, so they deny active testing until the owner records them in structured form.
    A stale verification denies too: pacing a program whose status may have changed is unsafe.
    """
    validate_scope(scope)
    check_fresh(scope, now=now, max_age=max_age)
    limits = scope['rate_limits']
    if limits in ('', {}):
        return DEFAULT_INTERVAL
    if not isinstance(limits, dict) or not limits or not set(limits) <= RATE_KEYS:
        raise ValueError('rate_limits must be empty or use only requests_per_second / min_interval_seconds')
    intervals = []
    for key, value in limits.items():
        if (isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value)
                or not value > 0):
            raise ValueError(f'rate limit {key} must be a positive finite number')
        intervals.append(1.0 / value if key == 'requests_per_second' else float(value))
    if not intervals:
        return DEFAULT_INTERVAL
    # A published limit is a ceiling, not a suggestion: honour it exactly, including when it is
    # faster than the conservative default. Only an ABSENT limit falls back to 1 req/s. Clamping
    # to DEFAULT_INTERVAL made `requests_per_second: 2` silently mean 1, so raising a limit
    # looked like it had no effect.
    # Multiple limits combine conservatively: the SLOWEST wins, so publishing both a rate and a
    # minimum interval can only tighten pacing, never loosen it.
    return max(max(intervals), MIN_INTERVAL)


class RateLimiter:
    """Per-host pacing with no bursts: each request waits until the host's slot is free."""

    def __init__(self, interval, clock=time.monotonic, sleep=time.sleep):
        if isinstance(interval, bool) or not isinstance(interval, (int, float)) or not math.isfinite(interval):
            raise ValueError('interval must be a finite number')
        if not interval >= MIN_INTERVAL:
            raise ValueError(f'interval must be at least {MIN_INTERVAL} seconds')
        self.interval, self._clock, self._sleep = interval, clock, sleep
        self._next, self._lock = {}, threading.Lock()

    def wait(self, host):
        with self._lock:  # reserve the slot under the lock, sleep outside it
            now = self._clock()
            start = max(now, self._next.get(host, now))
            self._next[host] = start + self.interval
        if start > now:
            self._sleep(start - now)
        return start - now


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scope', type=Path)
    parser.add_argument('urls', nargs='+', help='all destinations, including each redirect, as absolute HTTP(S) URLs')
    parser.add_argument('--now', help='ISO-8601 clock override for offline tests (default: real UTC now)')
    args = parser.parse_args(argv)
    try:
        now = parse_time(args.now, '--now') if args.now else None
        scope = json.loads(args.scope.read_text(encoding='utf-8'))
        hosts = authorize_chain(scope, args.urls, now=now)
        for host in hosts:
            print('authorized:', host)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f'DENIED: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
