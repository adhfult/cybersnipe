"""Owner-granted active HTTP testing for one named program.

Why this exists
---------------
Every research run so far has been source-only: ``researcher_scope`` hardcodes
``allow_active_testing: false`` with no parameter to change it, so the researcher could read code
but never send a request. Source-only on well-audited open-source projects keeps producing honest
negatives -- real sinks that turn out to be unreachable -- because the behaviour that decides
exploitability is in the live service, not in the source.

Active testing is therefore allowed, but ONLY through an explicit, per-program, time-bounded
owner grant recorded on disk. This module reads that grant. It never invents one.

Design rules, in order of importance
------------------------------------
1. **Fail closed.** No grant file, a malformed grant, an expired grant, or a grant naming a
   different program all yield *no* active testing. The caller keeps the source-only default.
2. **A grant is per program and per asset.** It names exact ``https://`` origins and path
   prefixes. There is no wildcard host and no "any path".
3. **A grant expires.** The researcher scope already refuses a stale verification; a grant is
   tighter still, so an old permission cannot be replayed against a changed program.
4. **A grant carries policy evidence.** It must quote the sentence that authorizes testing, so a
   reviewer can check the permission against the program's own words.
5. **A grant is not a submission approval.** It authorizes sending requests for research. Sending
   a report still requires a separate per-report owner approval, unchanged.

The grant file lives at ``<workspace>/state/active-testing/<program>.json``.
"""
from __future__ import annotations

import json
import math
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

GRANT_DIR = Path('state') / 'active-testing'
BLANKET_APPROVAL_NAME = 'BLANKET_APPROVAL.json'

# A grant may not outlive this, regardless of what the file says. Active testing is a live
# contact with a third party; permission for it should be renewed deliberately.
# Persistent grants derived from BLANKET_APPROVAL.json are the explicit exception.
MAX_GRANT_AGE = timedelta(hours=72)

# Methods a grant may authorize. Mutating methods are deliberately included but must be named
# explicitly per asset; the default (see _validate_methods) is read-only. CONNECT is excluded:
# it would tunnel, and the per-request scope check would stop applying.
SAFE_METHODS = frozenset({'GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'})


class GrantError(Exception):
    """The grant is unusable. The caller must fall back to source-only."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise GrantError(message)


def _parse_stamp(value: Any, field: str) -> datetime:
    _require(isinstance(value, str) and value.strip(), f'grant.{field} must be an ISO-8601 timestamp')
    text = value.strip().replace('Z', '+00:00')
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError:
        raise GrantError(f'grant.{field} is not ISO-8601: {value!r}') from None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp


def _validate_origin(origin: Any) -> str:
    _require(isinstance(origin, str) and origin.startswith('https://'),
             f'eligible asset origin must be an https:// string: {origin!r}')
    parts = urlsplit(origin)
    _require(parts.scheme == 'https'
             and parts.netloc == origin[len('https://'):]
             and bool(parts.hostname)
             and parts.username is None and parts.password is None
             and parts.port is None
             and not parts.path and not parts.query and not parts.fragment,
             f'eligible asset origin must be a bare HTTPS origin without port or path: {origin!r}')
    _require('*' not in (parts.hostname or ''),
             f'eligible asset origin must be an exact host, not a pattern: {origin!r}')
    return origin


def _validate_path_prefix(value: Any) -> str:
    _require(isinstance(value, str) and value.startswith('/') and value.endswith('/'),
             f'asset path prefix must start and end with "/": {value!r}')
    _require(not any(ch in value for ch in '\\?#%'), f'path prefix has reserved characters: {value!r}')
    _require('..' not in value.split('/') and '//' not in value,
             f'path prefix must not contain dot or empty segments: {value!r}')
    return value


def _validate_methods(value: Any) -> list[str]:
    """HTTP methods this asset authorizes. Read-only unless the grant names more.

    A live third-party service is not a sandbox: a POST can create or mutate real data. So the
    default is the read methods only, and anything mutating has to be written into the grant
    deliberately. CONNECT is never allowed -- the proxy would tunnel and the scope check would
    stop applying to the tunnelled requests.
    """
    if value is None:
        return ['GET', 'HEAD']
    _require(isinstance(value, list) and value, 'asset.methods must be a nonempty list')
    allowed = []
    for method in value:
        _require(isinstance(method, str) and method.strip(),
                 f'asset.methods entries must be strings: {method!r}')
        upper = method.strip().upper()
        _require(upper in SAFE_METHODS,
                 f'method {upper!r} is not permitted for active testing '
                 f'(allowed: {", ".join(sorted(SAFE_METHODS))})')
        allowed.append(upper)
    return allowed


def _validate_safe_harbor_headers(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    _require(isinstance(value, dict), 'grant safe harbor headers must be an object')
    clean: dict[str, str] = {}
    for name, raw_value in value.items():
        _require(isinstance(name, str) and isinstance(raw_value, str),
                 'grant safe harbor headers must map string to string')
        _require(bool(name) and not any(ch in name for ch in ':\r\n ') and len(name) <= 64,
                 f'invalid safe harbor header name: {name!r}')
        _require(not any(ch in raw_value for ch in '\r\n') and len(raw_value) <= 256,
                 f'invalid safe harbor header value for {name!r}')
        clean[name] = raw_value
    return clean


def blanket_approval_path(workspace: Path | str = '.') -> Path:
    return Path(workspace) / GRANT_DIR / BLANKET_APPROVAL_NAME


def blanket_approval_present(workspace: Path | str = '.') -> bool:
    return os.path.lexists(blanket_approval_path(workspace))


def _read_strict_json(path: Path, label: str) -> Any:
    try:
        if os.path.islink(path.parent):
            raise GrantError(f'{label} directory must not be a symlink')
        info = os.lstat(path)
    except FileNotFoundError:
        raise GrantError(f'no {label} found') from None
    except OSError as exc:
        raise GrantError(f'{label} unreadable: {exc}') from None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise GrantError(f'{label} must be a regular file')
    if info.st_size > 1024 * 1024:
        raise GrantError(f'{label} is too large')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise GrantError(f'{label} unreadable: {exc}') from None
    try:
        with os.fdopen(fd, 'r', encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise GrantError(f'{label} unreadable: {exc}') from None


def load_blanket_approval(*, workspace: Path | str = '.', now: datetime | None = None) -> dict[str, Any]:
    """Load the owner's persistent blanket approval, or raise GrantError.

    The blanket approval has no expiry. Delete the file, set owner_approved: false, or set
    revoked: true / revoked_at to revoke it immediately.
    """
    now = now or datetime.now(timezone.utc)
    path = blanket_approval_path(workspace)
    raw = _read_strict_json(path, f'blanket approval ({BLANKET_APPROVAL_NAME})')
    _require(isinstance(raw, dict), 'blanket approval must be a JSON object')
    _require(raw.get('owner_approved') is True,
             'blanket approval must carry owner_approved: true')
    revoked = raw.get('revoked')
    if revoked is not None:
        _require(revoked is False, 'blanket approval is revoked (revoked: true)')
    if raw.get('revoked_at') is not None:
        raise GrantError('blanket approval is revoked (revoked_at is set)')
    _require(raw.get('persistent') is True,
             'blanket approval must carry persistent: true')
    _require('expires_at' not in raw,
             'persistent blanket approval must not carry expires_at')
    approver = raw.get('approved_at') if raw.get('approved_at') is not None else raw.get('granted_at')
    approved_at = _parse_stamp(approver, 'approved_at')
    _require((approved_at - now) <= timedelta(minutes=5),
             f'blanket approval is dated in the future: {approved_at.isoformat()}')
    allowed = raw.get('allowed_programs')
    _require(allowed is None or (isinstance(allowed, list) and bool(allowed)),
             'blanket approval allowed_programs must be a nonempty list or omitted')
    if allowed is not None:
        for item in allowed:
            _require(isinstance(item, str) and bool(item.strip()),
                     'blanket approval allowed_programs entries must be nonempty strings')
    rps = raw.get('max_requests_per_second', 0.2)
    _require(not isinstance(rps, bool) and isinstance(rps, (int, float))
             and math.isfinite(float(rps)) and 0 < float(rps) <= 1.0,
             'blanket approval max_requests_per_second must be > 0 and <= 1')
    methods = _validate_methods(raw.get('default_methods'))
    return {
        'owner_approved': True,
        'persistent': True,
        'approval_source': BLANKET_APPROVAL_NAME,
        'blanket_approval': BLANKET_APPROVAL_NAME,
        'approved_at': approved_at.isoformat(),
        'max_requests_per_second': float(rps),
        'allowed_programs': ([str(item).strip().lower() for item in allowed] if allowed else None),
        'default_methods': methods,
        'require_policy_evidence': raw.get('require_policy_evidence', True) is not False,
        'notes': raw.get('notes') if isinstance(raw.get('notes'), str) else '',
    }


def _has_persistent_marker(raw: Mapping[str, Any]) -> bool:
    return (raw.get('persistent') is True
            or raw.get('approval_source') is not None
            or raw.get('blanket_approval') is not None)


def _persistent_marker_fields(raw: Mapping[str, Any]) -> None:
    _require(raw.get('persistent') is True, 'persistent grant must carry persistent: true')
    _require('expires_at' not in raw, 'persistent grant must not carry expires_at')
    refs = []
    for field in ('approval_source', 'blanket_approval'):
        if field in raw and raw.get(field) is not None:
            value = raw.get(field)
            _require(isinstance(value, str) and value.strip() == BLANKET_APPROVAL_NAME,
                     f'grant.{field} must reference {BLANKET_APPROVAL_NAME}')
            refs.append(value.strip())
    _require(bool(refs),
             f'persistent grant must reference {BLANKET_APPROVAL_NAME} via approval_source or blanket_approval')


def _check_blanket_allows_program(blanket: Mapping[str, Any], *, program: str,
                                  program_key: str, platform: str = 'hackerone') -> None:
    allowed = blanket.get('allowed_programs')
    if allowed is not None:
        permitted = program_key in allowed or (platform == 'hackerone' and program in allowed)
        _require(permitted, f'{program!r} is not in the blanket approval allowlist')


def _grant_program_identity(program: str | None, raw: Mapping[str, Any]) -> tuple[str, str]:
    """Resolve (platform, handle) for a script-side grant, defaulting to hackerone.

    Script-created handoffs only carry a bare program handle, but older/persistent grants
    may also declare ``platform`` and ``program_key`` (e.g. ``bugcrowd:acme``). Use the
    explicit fields when present so the blanket allowlist is checked with the real key.
    """
    platform = 'hackerone'
    handle = None
    raw_platform = raw.get('platform')
    if isinstance(raw_platform, str) and raw_platform.strip():
        platform = raw_platform.strip().lower()
    raw_key = raw.get('program_key')
    if isinstance(raw_key, str) and ':' in raw_key:
        key_platform, key_handle = raw_key.split(':', 1)
        if key_platform.strip():
            platform = key_platform.strip().lower()
        handle = key_handle.strip().lower()
    if handle is None:
        candidate = program if isinstance(program, str) and program.strip() else raw.get('program')
        _require(isinstance(candidate, str) and candidate.strip(),
                 'grant.program must name the program it authorizes')
        candidate = candidate.strip().lower()
        if ':' in candidate:
            key_platform, key_handle = candidate.split(':', 1)
            if key_platform.strip():
                platform = key_platform.strip().lower()
            handle = key_handle.strip().lower()
        else:
            handle = candidate
    _require(bool(handle), 'grant.program must name the program it authorizes')
    return platform, handle


def _normalize_persistent_rate_limits(raw: Any, blanket: Mapping[str, Any]) -> dict[str, Any]:
    _require(raw is None or isinstance(raw, Mapping), 'grant.rate_limits must be an object')
    limits = dict(raw) if isinstance(raw, Mapping) else {}
    max_rps = float(blanket['max_requests_per_second'])
    rps = limits.get('requests_per_second')
    min_interval = limits.get('min_interval_seconds')
    for name, value in (('requests_per_second', rps), ('min_interval_seconds', min_interval)):
        if value is not None:
            _require(not isinstance(value, bool) and isinstance(value, (int, float))
                     and math.isfinite(float(value)) and float(value) > 0,
                     f'grant rate limit {name} must be positive and finite')
    if rps is not None:
        _require(float(rps) <= max_rps + 1e-12,
                 f'grant requests_per_second exceeds blanket approval ceiling {max_rps}')
    if min_interval is not None:
        _require(1.0 / float(min_interval) <= max_rps + 1e-12,
                 f'grant min_interval_seconds exceeds blanket approval ceiling {max_rps} RPS')
    if rps is None and min_interval is None:
        limits['requests_per_second'] = max_rps
    return limits


def _check_blanket_allows_methods(assets: list[dict[str, Any]], blanket: Mapping[str, Any]) -> None:
    allowed = set(blanket['default_methods'])
    for asset in assets:
        for method in asset.get('methods') or ['GET', 'HEAD']:
            _require(str(method).upper() in allowed,
                     f'method {method!r} exceeds blanket approval default_methods')


def validate_persistent_grant(raw: Mapping[str, Any], *, workspace: Path | str = '.',
                              program: str | None = None, now: datetime | None = None,
                              assets: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    _require(isinstance(raw, Mapping), 'persistent grant must be an object')
    _persistent_marker_fields(raw)
    granted_at = _parse_stamp(raw.get('granted_at'), 'granted_at')
    _require((granted_at - now) <= timedelta(minutes=5),
             f'grant is dated in the future: {granted_at.isoformat()}')
    # Always re-read the live blanket approval from disk so deletion/revocation takes effect
    # immediately; never validate against a stale in-memory copy.
    live_blanket = load_blanket_approval(workspace=workspace, now=now)
    raw_prog = raw.get('program')
    if raw_prog is not None:
        _require(isinstance(raw_prog, str) and raw_prog.strip(),
                 'grant.program must name the program it authorizes')
    raw_platform = raw.get('platform')
    if raw_platform is not None:
        _require(isinstance(raw_platform, str) and bool(raw_platform.strip()),
                 'grant.platform must be a nonempty string')
        raw_platform = raw_platform.strip().lower()
    raw_key = raw.get('program_key')
    key_platform = key_handle = None
    if raw_key is not None:
        _require(isinstance(raw_key, str) and raw_key.strip().count(':') == 1,
                 'grant.program_key must be <platform>:<handle>')
        key_platform, key_handle = (part.strip().lower() for part in raw_key.strip().split(':', 1))
        _require(bool(key_platform) and bool(key_handle),
                 'grant.program_key must be <platform>:<handle>')
    if program is None:
        if raw_key is not None:
            platform, handle = key_platform, key_handle
        else:
            _require(raw_prog is not None and bool(raw_prog.strip()),
                     'grant.program must name the program it authorizes')
            candidate = raw_prog.strip().lower()
            if ':' in candidate:
                _require(candidate.count(':') == 1,
                         'grant.program must be a handle or <platform>:<handle>')
                platform, handle = (part.strip() for part in candidate.split(':', 1))
            else:
                platform = raw_platform or 'hackerone'
                handle = candidate
    else:
        _require(isinstance(program, str) and bool(program.strip()),
                 'a program name is required')
        expected = program.strip().lower()
        if ':' in expected:
            _require(expected.count(':') == 1,
                     'program must be a handle or <platform>:<handle>')
            platform, handle = (part.strip() for part in expected.split(':', 1))
        else:
            handle = expected
            platform = raw_platform or key_platform or 'hackerone'
    _require(bool(platform) and bool(handle),
             'grant.program must name the program it authorizes')
    expected_program = handle
    expected_key = f'{platform}:{expected_program}'
    if raw_platform is not None:
        _require(raw_platform == platform,
                 f'grant platform {raw_platform!r} does not match {platform!r}')
    if raw_key is not None:
        _require(raw_key.strip().lower() == expected_key,
                 f'grant program_key {raw_key!r} does not match {expected_key!r}')
    if raw_prog is not None:
        raw_clean = raw_prog.strip().lower()
        _require(raw_clean in (expected_program, expected_key),
                 f'grant is for {raw_prog!r}, not {expected_key!r}')
    _check_blanket_allows_program(live_blanket, program=expected_program,
                                  program_key=expected_key,
                                  platform=platform)
    checked_assets = assets
    if checked_assets is None:
        raw_assets = raw.get('eligible_http_assets')
        _require(isinstance(raw_assets, list) and raw_assets,
                 'grant.eligible_http_assets must name at least one exact asset')
        checked_assets = []
        for item in raw_assets:
            _require(isinstance(item, Mapping), 'each eligible asset must be an object')
            checked_assets.append({'methods': _validate_methods(item.get('methods'))})
    _check_blanket_allows_methods(checked_assets, live_blanket)
    rate_limits = _normalize_persistent_rate_limits(raw.get('rate_limits'), live_blanket)
    return {
        'blanket_approval': live_blanket,
        'program': expected_program,
        'platform': platform,
        'program_key': f'{platform}:{expected_program}',
        'rate_limits': rate_limits,
        'granted_at': granted_at,
    }


def load_grant(program: str, *, workspace: Path | str = '.', now: datetime | None = None) -> dict[str, Any]:
    """The validated grant for ``program``, or raise :class:`GrantError`.

    Never returns a partial or guessed grant: any problem raises, and the caller keeps the
    source-only default.
    """
    _require(isinstance(program, str) and program.strip(), 'a program name is required')
    now = now or datetime.now(timezone.utc)

    path = Path(workspace) / GRANT_DIR / f'{program.strip().lower()}.json'
    _require(path.is_file(), f'no active-testing grant for {program!r}')

    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise GrantError(f'grant unreadable: {exc}') from None
    _require(isinstance(raw, dict), 'grant must be a JSON object')

    granted_program = raw.get('program')
    _require(isinstance(granted_program, str) and granted_program.strip(),
             'grant.program must name the program it authorizes')
    # A grant for one program must never authorize another, even by case or path accident.
    _require(granted_program.strip().lower() == program.strip().lower(),
             f'grant is for {granted_program!r}, not {program!r}')

    _require(raw.get('owner_approved') is True,
             'grant must carry owner_approved: true')

    evidence = raw.get('policy_evidence')
    _require(isinstance(evidence, str) and evidence.strip(),
             'grant must quote the policy sentence that authorizes testing')

    expires_at = None
    persistent = False
    rate_limits_for_result = None
    persistent_identity = None
    if 'expires_at' in raw:
        _require(not _has_persistent_marker(raw),
                 'grant cannot mix expires_at with persistent/blanket approval markers')
        _require(not blanket_approval_present(workspace),
                 'BLANKET_APPROVAL.json is active; expiring grant fallback is disabled')
        granted_at = _parse_stamp(raw.get('granted_at'), 'granted_at')
        expires_at = _parse_stamp(raw.get('expires_at'), 'expires_at')
        _require(expires_at > granted_at, 'grant expiry must be after it was granted')
        _require(expires_at - granted_at <= MAX_GRANT_AGE,
                 f'grant lifetime exceeds the {int(MAX_GRANT_AGE.total_seconds() // 3600)}h maximum')
        _require(now < expires_at, f'grant expired at {expires_at.isoformat()}')
        _require((granted_at - now) <= timedelta(minutes=5),
                 f'grant is dated in the future: {granted_at.isoformat()}')
    else:
        persistent = True
        _persistent_marker_fields(raw)
        granted_at = _parse_stamp(raw.get('granted_at'), 'granted_at')

    in_scope = raw.get('in_scope')
    _require(isinstance(in_scope, list) and in_scope, 'grant.in_scope must name at least one host')
    for host in in_scope:
        _require(isinstance(host, str) and host.strip() and ' ' not in host,
                 f'grant.in_scope entries must be bare hostnames: {host!r}')
        _require('://' not in host, f'in_scope takes hostnames, not URLs: {host!r}')

    assets_raw = raw.get('eligible_http_assets')
    _require(isinstance(assets_raw, list) and assets_raw,
             'grant.eligible_http_assets must name at least one exact asset')
    assets = []
    for item in assets_raw:
        _require(isinstance(item, dict), 'each eligible asset must be an object')
        origin = _validate_origin(item.get('origin'))
        paths = item.get('paths')
        _require(isinstance(paths, list) and paths, f'asset {origin} must name at least one path prefix')
        paths = [_validate_path_prefix(p) for p in paths]
        excluded = item.get('excluded_paths') or []
        _require(isinstance(excluded, list), f'asset {origin} excluded_paths must be a list')
        excluded = [_validate_path_prefix(p) for p in excluded]
        assets.append({
            'origin': origin,
            'paths': paths,
            'excluded_paths': excluded,
            'bounty_eligible': item.get('bounty_eligible') is True,
            'methods': _validate_methods(item.get('methods')),
        })
    _require(any(a['bounty_eligible'] for a in assets),
             'at least one eligible asset must be marked bounty_eligible')

    if persistent:
        checked = validate_persistent_grant(raw, workspace=workspace, program=program,
                                            now=now, assets=assets)
        rate_limits_for_result = checked['rate_limits']
        persistent_identity = (checked['platform'], checked['program_key'])

    headers_raw = (
        raw.get('safe_harbor_headers')
        if raw.get('safe_harbor_headers') is not None
        else raw.get('headers') if raw.get('headers') is not None else raw.get('required_headers')
    )
    headers = _validate_safe_harbor_headers(headers_raw)
    result = {
        'program': granted_program.strip(),
        'owner_approved': True,
        'policy_evidence': evidence.strip(),
        'granted_at': granted_at.isoformat(),
        'in_scope': [h.strip().lower() for h in in_scope],
        'eligible_http_assets': assets,
        'rate_limits': (rate_limits_for_result if rate_limits_for_result is not None
                        else raw.get('rate_limits') if isinstance(raw.get('rate_limits'), dict) else {}),
        'notes': raw.get('notes') if isinstance(raw.get('notes'), str) else '',
    }
    if persistent:
        result.update({
            'persistent': True,
            'platform': persistent_identity[0],
            'program_key': persistent_identity[1],
            'approval_source': BLANKET_APPROVAL_NAME,
            'blanket_approval': BLANKET_APPROVAL_NAME,
        })
    else:
        result['expires_at'] = expires_at.isoformat()
    if headers:
        result['safe_harbor_headers'] = headers
    return result


def has_grant(program: str, *, workspace: Path | str = '.', now: datetime | None = None) -> bool:
    """True only when a fully valid grant exists. Never raises."""
    try:
        load_grant(program, workspace=workspace, now=now)
        return True
    except GrantError:
        return False


# --- Standing authorization ---------------------------------------------------------------
#
# The owner authorizes the pipeline ONCE to grant active testing to programs the Scout selects,
# instead of naming each program by hand. The authorization sets the ceiling; each derived grant
# is still bounded by it. Without this file nothing is ever granted, so the default stays
# source-only.

AUTHORIZATION_NAME = 'AUTHORIZATION.json'


def load_authorization(*, workspace: Path | str = '.', now: datetime | None = None) -> dict[str, Any]:
    """The owner's standing authorization, or raise :class:`GrantError`. Never partial."""
    now = now or datetime.now(timezone.utc)
    path = Path(workspace) / GRANT_DIR / AUTHORIZATION_NAME
    _require(path.is_file(),
             'no standing authorization: active testing requires an owner authorization file')
    try:
        raw = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise GrantError(f'authorization unreadable: {exc}') from None
    _require(isinstance(raw, dict), 'authorization must be a JSON object')
    _require(raw.get('owner_approved') is True,
             'authorization must carry owner_approved: true')

    created = _parse_stamp(raw.get('created_at'), 'authorization.created_at')
    expires = _parse_stamp(raw.get('expires_at'), 'authorization.expires_at')
    _require(expires > created, 'authorization expiry must be after it was created')
    _require(now < expires, f'authorization expired at {expires.isoformat()}')
    _require((created - now) <= timedelta(minutes=5),
             f'authorization is dated in the future: {created.isoformat()}')

    max_hours = raw.get('max_grant_hours', 4)
    _require(isinstance(max_hours, (int, float)) and 0 < float(max_hours) <= 72,
             'authorization.max_grant_hours must be > 0 and <= 72')

    rps = raw.get('max_requests_per_second', 0.2)
    _require(isinstance(rps, (int, float)) and 0 < float(rps) <= 1.0,
             'authorization.max_requests_per_second must be > 0 and <= 1')

    allowed = raw.get('allowed_programs')
    _require(allowed is None or (isinstance(allowed, list) and allowed),
             'authorization.allowed_programs must be a nonempty list or omitted for any program')

    methods = _validate_methods(raw.get('default_methods'))
    for method in methods:
        _require(method in SAFE_METHODS, f'authorization method {method!r} is not permitted')

    return {
        'owner_approved': True,
        'created_at': created.isoformat(),
        'expires_at': expires.isoformat(),
        'max_grant_hours': float(max_hours),
        'max_requests_per_second': float(rps),
        'allowed_programs': [str(p).strip().lower() for p in allowed] if allowed else None,
        'default_methods': methods,
        'require_policy_evidence': raw.get('require_policy_evidence', True) is not False,
        'notes': raw.get('notes') if isinstance(raw.get('notes'), str) else '',
    }


def _assets_from_handoff(selected: dict[str, Any], authorization: dict[str, Any]) -> list[dict[str, Any]]:
    """Exact in-scope assets the Scout reported, validated. Anything malformed raises.

    The Scout is the only component that reads the live policy, so it is the only place the
    in-scope origins can come from. We validate rather than trust: bare https origins, no
    wildcard, no port, path prefixes only.
    """
    raw_assets = selected.get('in_scope_assets')
    _require(isinstance(raw_assets, list) and raw_assets,
             'selected.in_scope_assets must name at least one exact asset for active testing')
    assets = []
    for item in raw_assets:
        _require(isinstance(item, dict), 'each in_scope_asset must be an object')
        origin = _validate_origin(item.get('origin'))
        paths = item.get('paths')
        _require(isinstance(paths, list) and paths,
                 f'in_scope_asset {origin} must name at least one path prefix')
        paths = [_validate_path_prefix(p) for p in paths]
        excluded = [_validate_path_prefix(p) for p in (item.get('excluded_paths') or [])]
        # The Scout may only narrow the owner's method ceiling, never widen it.
        requested = item.get('methods')
        methods = _validate_methods(requested) if requested is not None else list(authorization['default_methods'])
        for method in methods:
            _require(method in authorization['default_methods'],
                     f'{origin} requests method {method}, which the authorization does not allow')
        assets.append({
            'origin': origin,
            'paths': paths,
            'excluded_paths': excluded,
            'bounty_eligible': item.get('bounty_eligible') is not False,
            'methods': methods,
        })
    return assets


def grant_from_handoff(handoff: dict[str, Any], authorization: dict[str, Any],
                       *, now: datetime | None = None,
                       lifetime: timedelta | None = None) -> dict[str, Any]:
    """Build a validated per-program grant from a Scout handoff, under the standing authorization.

    Raises :class:`GrantError` when the handoff does not carry enough verified evidence to
    authorize contact: no selection, not cash-paying, no policy quote, or no exact assets.
    """
    now = now or datetime.now(timezone.utc)
    _require(isinstance(handoff, dict), 'handoff must be an object')
    selected = handoff.get('selected')
    _require(isinstance(selected, dict), 'handoff has no selection; nothing to authorize')
    _require(selected.get('cash_paying') is True, 'refusing to authorize a program that does not pay cash')
    _require(selected.get('bounty_eligible') is True, 'refusing to authorize a non-bounty-eligible program')

    program = selected.get('program')
    _require(isinstance(program, str) and program.strip(), 'selected.program must be a name')
    program = program.strip()
    program_platform, program_handle = _grant_program_identity(program, selected)

    allowed = authorization.get('allowed_programs')
    if allowed is not None:
        _require(
            program.lower() in allowed
            or f'{program_platform}:{program_handle}' in allowed,
            f'{program!r} is not in the authorization allowlist',
        )

    evidence = selected.get('active_testing_evidence') or selected.get('cash_evidence')
    if authorization.get('require_policy_evidence', True):
        _require(isinstance(evidence, str) and evidence.strip(),
                 'handoff must quote the policy sentence that authorizes testing')

    assets = _assets_from_handoff(selected, authorization)

    if authorization.get('persistent') is True:
        _check_blanket_allows_program(
            authorization,
            program=program_handle,
            program_key=f'{program_platform}:{program_handle}',
            platform=program_platform,
        )
        _check_blanket_allows_methods(assets, authorization)
        return {
            'program': program,
            'platform': program_platform,
            'program_key': f'{program_platform}:{program_handle}',
            'owner_approved': True,
            'persistent': True,
            'approval_source': BLANKET_APPROVAL_NAME,
            'blanket_approval': BLANKET_APPROVAL_NAME,
            'policy_evidence': (evidence or '').strip() or 'authorized by persistent standing owner blanket approval',
            'granted_at': now.isoformat(),
            'in_scope': [urlsplit(a['origin']).hostname for a in assets],
            'eligible_http_assets': assets,
            'rate_limits': {'requests_per_second': authorization['max_requests_per_second']},
            'notes': ("Derived from a Scout handoff under the owner's persistent blanket approval in "
                      f'{BLANKET_APPROVAL_NAME} (no expiry; revocable immediately). Active testing '
                      'only; sending a report still requires a separate per-report owner approval.'),
        }

    lifetime = lifetime or timedelta(hours=authorization['max_grant_hours'])
    cap = timedelta(hours=authorization['max_grant_hours'])
    _require(lifetime <= cap, f'grant lifetime exceeds the authorized {authorization["max_grant_hours"]}h')

    return {
        'program': program,
        'owner_approved': True,
        'policy_evidence': (evidence or '').strip() or 'authorized by standing owner authorization',
        'granted_at': now.isoformat(),
        'expires_at': (now + lifetime).isoformat(),
        'in_scope': [urlsplit(a['origin']).hostname for a in assets],
        'eligible_http_assets': assets,
        'rate_limits': {'requests_per_second': authorization['max_requests_per_second']},
        'notes': ('Derived from a Scout handoff under the owner standing authorization in '
                  f'{AUTHORIZATION_NAME}. Active testing only; sending a report still requires a '
                  'separate per-report owner approval.'),
    }


def grant_from_blanket(handoff: dict[str, Any], blanket: dict[str, Any], *,
                       now: datetime | None = None) -> dict[str, Any]:
    _require(blanket.get('persistent') is True, 'blanket approval must be persistent')
    return grant_from_handoff(handoff, blanket, now=now)


def ensure_grant_for(program: str, handoff: dict[str, Any], *, workspace: Path | str = '.',
                     now: datetime | None = None) -> dict[str, Any] | None:
    """Return a valid grant for ``program``, deriving and recording one if authorized.

    Order: an existing valid grant wins; otherwise a grant is derived from the handoff under the
    standing authorization and written to disk. Any problem returns ``None`` so the caller stays
    source-only. Never raises.
    """
    now = now or datetime.now(timezone.utc)
    blanket_mode = blanket_approval_present(workspace)
    try:
        if blanket_mode:
            blanket = load_blanket_approval(workspace=workspace, now=now)
        else:
            blanket = None
        try:
            existing = load_grant(program, workspace=workspace, now=now)
            if blanket_mode and existing.get('persistent') is not True:
                # A blanket file is authoritative; do not fall back to an old expiring grant.
                raise GrantError('blanket approval active; persistent grant required')
            return existing
        except GrantError:
            pass
        if blanket is not None:
            selected = handoff.get('selected') if isinstance(handoff, dict) else None
            platform, handle = _grant_program_identity(program, selected if isinstance(selected, Mapping) else {})
            _check_blanket_allows_program(
                blanket,
                program=handle,
                program_key=f'{platform}:{handle}',
                platform=platform,
            )
            grant = grant_from_blanket(handoff, blanket, now=now)
        else:
            authorization = load_authorization(workspace=workspace, now=now)
            grant = grant_from_handoff(handoff, authorization, now=now)
        directory = Path(workspace) / GRANT_DIR
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / f'{program.strip().lower()}.json'
        target.write_text(json.dumps(grant, indent=2) + '\n', encoding='utf-8')
        return load_grant(program, workspace=workspace, now=now)
    except Exception:  # noqa: BLE001 - any doubt means source-only
        return None


def blanket_allows_program(program: str, *, workspace: Path | str = '.',
                           now: datetime | None = None) -> bool:
    """True only when a live, valid BLANKET_APPROVAL.json permits ``program``.

    This is not authority to contact a target by itself (exact assets still come from a
    handoff/scope); it lets callers treat a blanket-approved program as not "grantless"
    before its per-program persistent grant is derived. Never raises.
    """
    try:
        _require(isinstance(program, str) and bool(program.strip()), 'program is required')
        blanket = load_blanket_approval(workspace=workspace, now=now)
        platform, handle = _grant_program_identity(program, {})
        _check_blanket_allows_program(
            blanket,
            program=handle,
            program_key=f'{platform}:{handle}',
            platform=platform,
        )
        return True
    except Exception:  # noqa: BLE001 - fail closed
        return False
