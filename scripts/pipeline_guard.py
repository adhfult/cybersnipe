#!/usr/bin/env python3
"""Validate a saved finding packet. This cannot establish that claims are truthful."""
import argparse
import json
from datetime import datetime, timezone
import sys
from pathlib import Path
from urllib.parse import urlsplit

if __package__:
    from .scope_guard import MAX_SCOPE_AGE, authorize, check_fresh, matches, validate_scope
else:
    from scope_guard import MAX_SCOPE_AGE, authorize, check_fresh, matches, validate_scope


class InvalidPacket(ValueError):
    pass


def load_json(path):
    try:
        obj = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise InvalidPacket(f'{path.name}: cannot read valid JSON: {exc}') from exc
    if not isinstance(obj, dict):
        raise InvalidPacket(f'{path.name}: expected object')
    return obj


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def checked_file(root, value):
    if not nonempty(value):
        raise InvalidPacket('evidence path must be a nonempty relative string')
    path = Path(value)
    if path.is_absolute() or '..' in path.parts or not path.parts or path.parts[0] != 'evidence':
        raise InvalidPacket(f'evidence path must remain in evidence/: {value!r}')
    realroot = root.resolve(strict=True)
    try:
        real = (root / path).resolve(strict=True)
        real.relative_to(realroot / 'evidence')
        if not real.is_file() or real.stat().st_size == 0:
            raise InvalidPacket(f'evidence is missing, empty or not a file: {value}')
    except (OSError, ValueError) as exc:
        raise InvalidPacket(f'evidence missing or escapes evidence directory: {value}') from exc
    return real


def check_fresh_scope(scope, now, max_age):
    """Scope freshness, delegated to scope_guard so there is exactly one rule."""
    try:
        check_fresh(scope, now=now, max_age=max_age)
    except (ValueError, TypeError) as exc:
        raise InvalidPacket(str(exc)) from exc


def validate(case, finding_dir, now=None, max_age=MAX_SCOPE_AGE):
    case, finding_dir = Path(case), Path(finding_dir)
    try:
        case_real = case.resolve(strict=True)
        finding_real = finding_dir.resolve(strict=True)
        finding_real.relative_to(case_real / 'findings')
    except (OSError, ValueError) as exc:
        raise InvalidPacket('finding must exist beneath the case findings directory') from exc
    scope = load_json(case_real / 'scope.json')
    try:
        validate_scope(scope)
    except (ValueError, TypeError) as exc:
        raise InvalidPacket(f'invalid scope: {exc}') from exc
    if scope['status'] != 'active':
        raise InvalidPacket('case scope is not active')
    if scope.get('cash_bounty_verified') is not True:
        raise InvalidPacket('case lacks verified cash bounty eligibility')
    check_fresh_scope(scope, now or datetime.now(timezone.utc), max_age)
    finding = load_json(finding_real / 'finding.json')
    if finding.get('bounty_eligible') is not True:
        raise InvalidPacket('asset lacks verified bounty eligibility')
    # A fix packet is required when one is claimed, and validated when present. An absent
    # packet is not a failure -- HackerOne reports do not require a patch -- but a packet that
    # exists and does not actually fix the finding must never reach review as if it did.
    if (finding_real / 'fix.patch').exists() or (finding_real / 'fix.json').exists():
        try:
            if __package__:
                from . import fix_guard
            else:
                import fix_guard
            fix_guard.verify_fix(finding_real)
        except ImportError as exc:
            raise InvalidPacket(f'fix packet present but fix_guard unavailable: {exc}') from exc
        except Exception as exc:  # noqa: BLE001 - FixError and any malformed-packet error
            raise InvalidPacket(f'fix packet invalid: {exc}') from exc
    for key in ('id', 'title', 'asset', 'scope_entry', 'summary', 'confirmed_impact'):
        if not nonempty(finding.get(key)):
            raise InvalidPacket(f'finding.{key} must be a nonempty string')
    if finding['id'] != finding_real.name:
        raise InvalidPacket('finding.id must match its directory name')
    steps = finding.get('reproduction_steps')
    if not isinstance(steps, list) or not steps or not all(nonempty(x) for x in steps):
        raise InvalidPacket('finding.reproduction_steps must be a nonempty string list')
    duplicate = finding.get('duplicate_check')
    if not isinstance(duplicate, dict) or duplicate.get('status') != 'completed':
        raise InvalidPacket('finding duplicate check is incomplete')
    queries = duplicate.get('queries')
    if not isinstance(queries, list) or not queries or not all(nonempty(q) for q in queries):
        raise InvalidPacket('duplicate check requires recorded queries')
    if not nonempty(duplicate.get('sources')) or not nonempty(duplicate.get('results')):
        raise InvalidPacket('duplicate check requires sources and results')
    asset = finding['asset']
    sources = {x['url']: x['ref'] for x in scope['source_assets']}
    if asset in sources:
        if not nonempty(sources[asset]):
            raise InvalidPacket('source asset must have a pinned ref before submission')
        if finding['scope_entry'] != asset:
            raise InvalidPacket('source scope_entry must equal the official source URL')
    else:
        try:
            host = authorize(scope, asset, now=now, max_age=max_age)
        except (ValueError, TypeError) as exc:
            raise InvalidPacket(f'asset outside HTTP scope: {exc}') from exc
        entry = finding['scope_entry']
        if entry not in scope['in_scope'] or not matches(host, entry):
            raise InvalidPacket('scope_entry does not authorize the asset')
    evidence = finding.get('evidence')
    if not isinstance(evidence, list) or not evidence:
        raise InvalidPacket('finding.evidence must be a nonempty path list')
    for item in evidence:
        checked_file(finding_real, item)
    for name in ('report.md', 'reproduction.md'):
        path = finding_real / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise InvalidPacket(f'{name} must be a nonempty regular file')
    review = load_json(finding_real / 'review.json')
    if review.get('finding_id') != finding['id'] or review.get('verdict') != 'pass':
        raise InvalidPacket('review must pass for this finding')
    for key in ('independent_reproduction', 'scope_confirmed', 'duplicate_check_confirmed', 'evidence_confirmed'):
        if review.get(key) is not True:
            raise InvalidPacket(f'review.{key} must be true')
    if not nonempty(review.get('notes')):
        raise InvalidPacket('review notes are required')
    submission_path = finding_real / 'submission.json'
    if submission_path.exists() or submission_path.is_symlink():
        submission = load_json(submission_path)
        if submission.get('status') != 'draft':
            raise InvalidPacket('submission is not draft: retry or submission is blocked')
        if 'attempted_at' in submission:
            raise InvalidPacket('draft has a submission attempt marker; automatic retry is blocked')
    return finding['id']


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', type=Path)
    parser.add_argument('finding', type=Path)
    args = parser.parse_args()
    try:
        finding_id = validate(args.case, args.finding)
    except (InvalidPacket, OSError) as exc:
        print(f'DENIED: {exc}', file=sys.stderr)
        return 1
    print(f'Packet checks passed: {finding_id}. Human verification and per-report approval still required.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
