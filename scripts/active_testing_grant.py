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
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

GRANT_DIR = Path('state') / 'active-testing'

# A grant may not outlive this, regardless of what the file says. Active testing is a live
# contact with a third party; permission for it should be renewed deliberately.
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

    granted_at = _parse_stamp(raw.get('granted_at'), 'granted_at')
    expires_at = _parse_stamp(raw.get('expires_at'), 'expires_at')
    _require(expires_at > granted_at, 'grant expiry must be after it was granted')
    _require(expires_at - granted_at <= MAX_GRANT_AGE,
             f'grant lifetime exceeds the {int(MAX_GRANT_AGE.total_seconds() // 3600)}h maximum')
    _require(now < expires_at, f'grant expired at {expires_at.isoformat()}')
    _require((granted_at - now) <= timedelta(minutes=5),
             f'grant is dated in the future: {granted_at.isoformat()}')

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
        'expires_at': expires_at.isoformat(),
        'in_scope': [h.strip().lower() for h in in_scope],
        'eligible_http_assets': assets,
        'rate_limits': raw.get('rate_limits') if isinstance(raw.get('rate_limits'), dict) else {},
        'notes': raw.get('notes') if isinstance(raw.get('notes'), str) else '',
    }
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

    allowed = authorization.get('allowed_programs')
    if allowed is not None:
        _require(program.lower() in allowed,
                 f'{program!r} is not in the authorization allowlist')

    evidence = selected.get('active_testing_evidence') or selected.get('cash_evidence')
    if authorization.get('require_policy_evidence', True):
        _require(isinstance(evidence, str) and evidence.strip(),
                 'handoff must quote the policy sentence that authorizes testing')

    assets = _assets_from_handoff(selected, authorization)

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


def ensure_grant_for(program: str, handoff: dict[str, Any], *, workspace: Path | str = '.',
                     now: datetime | None = None) -> dict[str, Any] | None:
    """Return a valid grant for ``program``, deriving and recording one if authorized.

    Order: an existing valid grant wins; otherwise a grant is derived from the handoff under the
    standing authorization and written to disk. Any problem returns ``None`` so the caller stays
    source-only. Never raises.
    """
    now = now or datetime.now(timezone.utc)
    try:
        return load_grant(program, workspace=workspace, now=now)
    except GrantError:
        pass
    try:
        authorization = load_authorization(workspace=workspace, now=now)
        grant = grant_from_handoff(handoff, authorization, now=now)
        directory = Path(workspace) / GRANT_DIR
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / f'{program.strip().lower()}.json'
        target.write_text(json.dumps(grant, indent=2) + '\n', encoding='utf-8')
        return load_grant(program, workspace=workspace, now=now)
    except Exception:  # noqa: BLE001 - any doubt means source-only
        return None
