#!/usr/bin/env python3
"""Publish a scope for every live research case, every couple of minutes.

Why this exists
---------------
The gateway's own dispatcher promotes a ready card the moment it appears, which is *before* the
hourly tick has published that case's ``researcher-scope.json``. The worker then falls back to the
global proxy, which carries whichever program was published last, so it is denied the source it was
sent to read and reports "zero findings" from nothing. Two runs in a row had to be rescued by hand
because of this, and both were mid-flight before anyone noticed.

``dispatch_with_scopes.py`` cannot help: it runs at dispatch time, and by then the card has already
started. The reliable fix is to make scope publication *continuous* rather than a step in a chain
someone else can overtake. This runs on its own short schedule, publishes for anything running,
starts its per-case proxy, and reaps proxies for cases that have finished.

It never dispatches, never approves a submission and never decides scope: it only makes sure the
proxy a live worker needs is listening. Running it often is harmless -- every step is idempotent.
"""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
BOARD = 'bug-bounty'

sys.path.insert(0, str(WORKSPACE))
sys.path.insert(0, str(WORKSPACE / 'scripts'))


def kanban_json(argv, timeout=90):
    try:
        done = subprocess.run(['hermes', 'kanban', '--board', BOARD, *argv],
                              capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    try:
        return json.loads(done.stdout or 'null')
    except ValueError:
        return None


def rows_for(status):
    payload = kanban_json(['list', '--status', status, '--json'])
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        return payload.get('tasks') or []
    return []


def research_cases(status):
    names = []
    for row in rows_for(status):
        if not isinstance(row, dict):
            continue
        path = row.get('workspace_path')
        if isinstance(path, str) and Path(path).parent == WORKSPACE / 'cases':
            if Path(path).name.startswith('research-'):
                names.append(Path(path).name)
    return names


def _grant_needs_refresh(scope_path: Path, workspace: Path | None = None) -> bool:
    """True when the case's scope is missing, unreadable, or its grant must be revalidated.

    The old check was ``if not scope.exists()``, so a scope written once was never revisited and its
    active-testing grant silently aged out. Two runs then started with a dead grant -- krisp 1h35m
    late, CLEAR 29m late -- and both agents correctly refused to send a single request, which looks
    exactly like "zero findings" unless you read their block reason. A grant is a short-lived
    credential; it has to be re-derived on the way in to every run, not once per case.

    Persistent grants have no expiry, so they are revalidated against the live
    ``BLANKET_APPROVAL.json`` instead: missing, revoked, or invalid blanket approval triggers a
    republish (which fails closed to a source-only scope).
    """
    if not scope_path.exists():
        return True
    try:
        data = json.loads(scope_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return True
    if not isinstance(data, dict):
        return True
    expiry = data.get('grant_expires_at')
    persistent = bool(
        data.get('grant_persistent') is True
        or data.get('approval_source') == 'BLANKET_APPROVAL.json'
        or data.get('blanket_approval') == 'BLANKET_APPROVAL.json'
    )
    if persistent:
        try:
            import active_testing_grant
            root = workspace if workspace is not None else scope_path.parent.parent.parent
            # Revalidate the full persistent scope grant against the live blanket approval:
            # deletion/revocation, allowlist changes, method widening and rate-ceiling
            # changes all force a republish (which fails closed to source-only if invalid).
            candidate = {
                'program': data.get('program_name'),
                'platform': data.get('grant_platform'),
                'program_key': data.get('grant_program_key'),
                'owner_approved': True,
                'persistent': True,
                'approval_source': data.get('approval_source'),
                'blanket_approval': data.get('blanket_approval'),
                'granted_at': data.get('grant_granted_at'),
                'eligible_http_assets': data.get('eligible_http_assets'),
                'rate_limits': data.get('rate_limits'),
            }
            active_testing_grant.validate_persistent_grant(
                candidate,
                workspace=root,
                program=str(data.get('program_name') or ''),
            )
            return False
        except Exception:  # noqa: BLE001 - missing/invalid blanket fails closed to refresh
            return True
    if expiry:
        try:
            stamp = datetime.fromisoformat(str(expiry).replace('Z', '+00:00'))
        except ValueError:
            return True
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        # Refresh slightly early: a grant that expires while the worker is mid-request is worse
        # than one refreshed a minute sooner.
        return datetime.now(timezone.utc) >= stamp - timedelta(minutes=5)
    # An active scope without an expiry or persistent marker is malformed: refresh (fail closed).
    if data.get('allow_active_testing') is True:
        return True
    return False  # a source-only scope has no grant to refresh


def publish_case_scope(case_dir: Path, workspace: Path = WORKSPACE) -> tuple[bool, str]:
    """Publish researcher-scope.json for a case, falling back to a synthetic script handoff."""
    import bounty_scout_tick as tick
    ok, message = tick.publish_researcher_scope(case_dir, workspace)
    if not ok and 'no handoff' in str(message):
        import dispatch_with_scopes as dws
        import researcher_scope
        handoff = dws.script_handoff(case_dir.name, workspace)
        if handoff:
            try:
                researcher_scope.write_researcher_scope(
                    case_dir, handoff, workspace=workspace)
                return True, 'scope derived from a synthetic handoff'
            except Exception as exc:  # noqa: BLE001
                return False, f'{message}; synthetic scope failed: {exc}'
    return ok, message


def main() -> int:
    import researcher_proxies

    # Cover ready cards as well as running ones. A ready card can be promoted by the gateway at any
    # moment, and publishing only after it starts means the worker is blind for however long the
    # gap lasts -- the apm-server run spent its whole budget able to search GitHub but 403 on the
    # repository it was sent to read. Publishing before promotion closes that window entirely.
    live = research_cases('running')
    ready = [n for n in research_cases('ready') if n not in live]
    if not live and not ready:
        return 0

    published = 0
    for name in live + ready:
        case_dir = WORKSPACE / 'cases' / name
        scope = case_dir / 'researcher-scope.json'
        if _grant_needs_refresh(scope, WORKSPACE):
            ok, message = publish_case_scope(case_dir, WORKSPACE)
            if not ok:
                print(f'  scope FAIL {name}: {message}', file=sys.stderr)
                continue
            published += 1
        started, message = researcher_proxies.ensure_proxy(case_dir)
        if not started:
            print(f'  proxy FAIL {name}: {message}', file=sys.stderr)

    researcher_proxies.reap_orphans(set(live), workspace=WORKSPACE)
    if published:
        print(f'published scope for {published} live case(s)')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
