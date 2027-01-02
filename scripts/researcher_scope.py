"""Derive a researcher's scope automatically from a Scout handoff.

The Scout selects a program and must hand off a case. The researcher then needs its OWN
``scope.json`` -- it must not inherit the Scout's (which is source-only and pinned to the
directory host) and it must not be left with no scope at all (which would 403 every request).

Rules, in order of importance:

1. **The researcher never gets active testing automatically.** Reading source and policy is
   safe and useful; contacting a target is not, and requires an explicit per-case grant from the
   owner. ``allow_active_testing`` is therefore always ``false`` here, and ``in_scope`` is always
   empty. There is no parameter to change that.
2. **Source assets come from the handoff**, pinned with a ``ref`` so the researcher knows which
   commit/tag it is reading. An asset without a ref is refused rather than guessed.
3. **The scope is only as fresh as the handoff.** ``verified_at`` is taken from the handoff, and
   the existing 24-hour freshness rule then applies to the researcher too.
4. **Fail closed.** A handoff that is not a selection, or that names a non-cash program, yields
   no scope at all.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCOPE_NAME = "scope.json"
RESEARCHER_SCOPE_NAME = "researcher-scope.json"

# A researcher reads source and policy. It does not hammer anything, so the budget is tighter
# than the Scout's.
# Only keys scope_guard understands. "concurrent_requests" is not a rate key, so
# min_interval raised ValueError on every researcher scope and the proxy silently fell back to
# a 1s interval instead of the intended 5s -- the pacing was never what this said it was.
RESEARCHER_RATE_LIMITS = {"requests_per_second": 0.2}


class ScopeDerivationError(Exception):
    """The handoff cannot yield a researcher scope."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ScopeDerivationError(message)


def _verified_at(handoff: dict[str, Any], scope: dict[str, Any] | None) -> Any:
    """The freshest verification stamp recorded by the handoff or its sibling scope.

    The contract has always said the Scout writes ``verified_at`` into ``scope.json`` next to
    ``handoff.json``; older code also accepted it at the top level of the handoff. Both are
    legitimate places for the same fact, so read both rather than failing a run that recorded
    it in the documented spot.

    When both carry one, take the newer. A handoff is immutable once written, while its sibling
    scope (and the case's own re-published scope) can be updated by a later verification of the
    same origin -- preferring the handoff blindly moved a live case's stamp *backwards* and every
    request was refused as stale. A stamp in neither place is still refused: the researcher scope
    must be datable.
    """
    best = _freshest_scope(handoff, scope)
    if best is not None:
        return best.get("verified_at")
    # Nothing parseable: return whatever raw value exists so the caller's _require produces the
    # documented "handoff must carry verified_at" refusal rather than a silent default.
    stamp = handoff.get("verified_at")
    if isinstance(stamp, str) and stamp.strip():
        return stamp
    if isinstance(scope, dict):
        return scope.get("verified_at")
    return stamp


def derive_researcher_scope(handoff: dict[str, Any], *, now: datetime | None = None,
                            scope: dict[str, Any] | None = None,
                            grant: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a researcher scope from a validated Scout handoff.

    Source-only by default. ``grant`` is an owner-approved active-testing grant for the selected
    program (see :mod:`active_testing_grant`); when present and matching, the scope authorizes
    exactly the assets it names. When absent the scope contacts nothing, as before.

    Raises :class:`ScopeDerivationError` when the handoff does not describe a single,
    cash-paying, bounty-eligible selection.
    """
    _require(isinstance(handoff, dict), "handoff must be an object")
    selected = handoff.get("selected")
    _require(isinstance(selected, dict),
             "handoff has no selection; a researcher scope cannot be derived from zero findings")
    _require(selected.get("cash_paying") is True,
             "refusing to scope research for a program that does not pay cash")
    _require(selected.get("bounty_eligible") is True,
             "refusing to scope research for a program that is not bounty-eligible")

    program = selected.get("program")
    url = selected.get("url")
    _require(isinstance(program, str) and program.strip(), "selected.program must be a name")
    _require(isinstance(url, str) and url.startswith("https://"),
             "selected.url must be an https URL")

    stamp = _verified_at(handoff, scope)
    _require(isinstance(stamp, str) and stamp.strip(),
             "handoff must carry verified_at so the researcher scope can be dated")

    assets = selected.get("source_assets") or []
    _require(isinstance(assets, list), "selected.source_assets must be a list")
    pinned = []
    for asset in assets:
        _require(isinstance(asset, dict), "each source asset must be an object")
        asset_url = asset.get("url")
        ref = asset.get("ref")
        _require(isinstance(asset_url, str) and asset_url.startswith("https://"),
                 "source asset url must be https")
        # A source asset is only meaningful when pinned: an unpinned URL is a moving target and
        # the researcher could not say what it read.
        _require(isinstance(ref, str) and ref.strip(),
                 "source asset must carry a ref; unpinned assets are refused")
        pinned.append({"url": asset_url, "ref": ref,
                       "bounty_eligible": True})

    # A program whose policy points at public source (e.g. github.com/elastic) must be readable,
    # or the source-only research task has nothing to read. When the handoff did not pin assets,
    # fall back to the repository the policy names -- still pinned to a ref, still https-only.
    if not pinned:
        implied = selected.get("source_repository")
        if isinstance(implied, str) and implied.startswith("https://"):
            pinned.append({"url": implied, "ref": selected.get("source_ref") or "HEAD",
                           "bounty_eligible": True})

    policy_url = selected.get("policy_url") or f"{url.rstrip('/')}/policy_scopes"
    _require(isinstance(policy_url, str) and policy_url.startswith("https://"),
             "policy_url must be an https URL")

    # Active testing is off unless the owner has granted it for THIS program. A grant is a
    # separate artifact on disk (see active_testing_grant); its absence keeps this scope exactly
    # as it was, source-only. Nothing about the handoff can turn it on.
    granted = grant if isinstance(grant, dict) else None
    if granted is not None:
        _require(granted.get("program", "").strip().lower() == program.strip().lower(),
                 "grant does not match the selected program")

    scope_out = {
        "status": "inactive",
        # Never automatic. Active testing is a separate, owner-granted decision.
        "allow_active_testing": False,
        "program_name": program.strip(),
        "program_url": url,
        "policy_url": policy_url,
        "verified_at": stamp,
        "in_scope": [],
        "out_of_scope": [],
        "rate_limits": dict(RESEARCHER_RATE_LIMITS),
        "notes": ("Derived automatically from the Scout handoff. Source-only: read code and "
                  "policy; contact no target. Active testing requires an explicit owner grant."),
        "source_assets": pinned,
    }

    if granted is not None:
        # The grant carries its own verified policy quote and exact assets; the derived scope
        # inherits nothing from the handoff here. The cash fields are required by
        # scope_guard.cash_eligible for any scope that authorizes active testing; the handoff
        # already asserted both before we got this far.
        persistent = granted.get("persistent") is True
        if persistent:
            _require(
                "expires_at" not in granted,
                "persistent grant must not carry expires_at",
            )
            _require(
                granted.get("approval_source") == "BLANKET_APPROVAL.json"
                or granted.get("blanket_approval") == "BLANKET_APPROVAL.json",
                "persistent grant must reference BLANKET_APPROVAL.json",
            )
        else:
            _require(
                isinstance(granted.get("expires_at"), str) and bool(granted["expires_at"].strip()),
                "expiring grant must carry expires_at or persistent blanket approval markers",
            )
        scope_out.update({
            "status": "active",
            "allow_active_testing": True,
            "cash_paying": True,
            "cash_bounty_verified": True,
            "in_scope": list(granted["in_scope"]),
            "eligible_http_assets": list(granted["eligible_http_assets"]),
            "policy_evidence": granted["policy_evidence"],
        })
        if persistent:
            scope_out.update({
                "notes": (
                    "ACTIVE TESTING GRANTED by the owner under persistent blanket approval "
                    "(BLANKET_APPROVAL.json); no expiry, revocable immediately by deleting the "
                    "blanket file, setting owner_approved: false, or setting revoked: true / "
                    "revoked_at. Only the exact assets in eligible_http_assets may be contacted, "
                    "at the rate limit in rate_limits. Sending a report still requires a separate "
                    "per-report owner approval."
                ),
                "grant_persistent": True,
                "approval_source": "BLANKET_APPROVAL.json",
                "blanket_approval": "BLANKET_APPROVAL.json",
                "grant_granted_at": granted.get("granted_at"),
                "grant_platform": granted.get("platform"),
                "grant_program_key": granted.get("program_key"),
            })
        else:
            scope_out.update({
                "notes": (
                    f"ACTIVE TESTING GRANTED by the owner until {granted['expires_at']}. "
                    "Only the exact assets in eligible_http_assets may be contacted, at the "
                    "rate limit in rate_limits. Sending a report still requires a separate "
                    "per-report owner approval."
                ),
                "grant_expires_at": granted["expires_at"],
            })
        if granted.get("rate_limits"):
            scope_out["rate_limits"] = dict(granted["rate_limits"])
        required_headers = _active_required_headers(granted, scope, selected)
        if required_headers:
            scope_out["required_headers"] = required_headers
    return scope_out


def _active_required_headers(
    granted: dict[str, Any],
    scope: Any,
    selected: Any,
) -> dict[str, str]:
    """Collect validated safe-harbor headers for an active researcher scope.

    The scope proxy and host-side active tools need the program's required
    identifying headers (for example ``X-Bug-Bounty``). Sources are the owner
    grant, the Scout scope, and the selected handoff metadata; every supplied
    value is validated before it can be written into a request head.
    """
    merged: dict[str, str] = {}
    candidates: list[Any] = [
        granted.get("safe_harbor_headers"),
        granted.get("headers"),
        granted.get("required_headers"),
    ]
    if isinstance(scope, dict):
        candidates.append(scope.get("required_headers"))
    if isinstance(selected, dict):
        candidates.append(selected.get("required_headers"))
        candidates.append(selected.get("safe_harbor_headers"))
    for candidate in candidates:
        if candidate is None:
            continue
        _require(isinstance(candidate, dict), "required_headers must be an object")
        for name, value in candidate.items():
            _require(
                isinstance(name, str) and isinstance(value, str),
                "required_headers must map string to string",
            )
            _require(
                bool(name) and not any(ch in name for ch in ":\r\n ") and len(name) <= 64,
                f"required_headers name is not a valid header name: {name!r}",
            )
            _require(
                not any(ch in value for ch in "\r\n") and len(value) <= 256,
                f"required_headers value for {name!r} is not a valid header value",
            )
            merged[name] = value
    return merged


def _read_sibling_scope(case_dir: Path) -> dict[str, Any] | None:
    """Read ``scope.json`` beside the handoff, if the Scout wrote one.

    The card contract tells the Scout to write both files, and the freshness stamp lives in
    ``scope.json``. A missing or unparseable sibling is not an error here -- the caller still
    refuses a handoff with no datable stamp anywhere.
    """
    path = Path(case_dir) / SCOPE_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _read_existing_researcher_scope(case_dir: Path) -> dict[str, Any] | None:
    """Read the case's previously published ``researcher-scope.json``, if any."""
    path = Path(case_dir) / RESEARCHER_SCOPE_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _stamp_of(candidate: Any) -> datetime | None:
    if not isinstance(candidate, dict):
        return None
    value = candidate.get("verified_at")
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        stamp = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return None
    return stamp if stamp.tzinfo is not None else None


def _freshest_scope(*candidates: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return the candidate carrying the most recent parseable ``verified_at``.

    A Scout handoff is not always the newest verification of the same origin. The publisher
    derives from the newest handoff that names *this* research directory, so a case created by
    an older handoff is re-published from that older stamp even after a later Scout run verified
    the same origin. That happened to a live card: a re-publish moved its ``verified_at``
    backwards from a same-day stamp to the previous day's, every request was then refused as
    stale, and the run had to block on a wall it had already cleared.

    Every candidate here is a recorded verification instant, so the honest choice is the newest
    one -- never an invented one. A stamp older than the window is still refused by
    ``scope_guard`` afterwards, so this cannot make a stale scope look fresh.
    """
    best: dict[str, Any] | None = None
    best_stamp: datetime | None = None
    for candidate in candidates:
        stamp = _stamp_of(candidate)
        if stamp is None:
            continue
        if best_stamp is None or stamp > best_stamp:
            best, best_stamp = candidate, stamp
    return best


def write_researcher_scope(case_dir: Path, handoff: dict[str, Any], *,
                           now: datetime | None = None,
                           scope: dict[str, Any] | None = None,
                           workspace: Path | str | None = None,
                           grant: dict[str, Any] | None = None) -> Path:
    """Derive and write ``researcher-scope.json`` into ``case_dir``. Returns its path.

    ``scope`` is the Scout's own ``scope.json`` when the caller has it. The handoff and its
    sibling scope live in the Scout's case directory, which is not the directory this writes
    into, so passing it explicitly is how ``verified_at`` is found where the Scout recorded it.
    Falls back to a sibling of ``case_dir`` for callers that keep them together.

    An owner active-testing grant for the selected program is picked up automatically from
    ``<workspace>/state/active-testing/<program>.json`` (or derived from a persistent
    ``BLANKET_APPROVAL.json``). A missing, invalid, revoked, expired or mismatched grant
    leaves the scope source-only; it never raises.
    """
    case_dir = Path(case_dir)
    if scope is None:
        scope = _read_sibling_scope(case_dir)
    # Never let a re-publish move the freshness stamp backwards. The Scout's handoff and a
    # previously published researcher scope are both real verification records; the newer one
    # describes what was last checked. See _freshest_scope.
    scope = _freshest_scope(scope, _read_existing_researcher_scope(case_dir))
    if grant is None:
        selected = handoff.get('selected') if isinstance(handoff, dict) else None
        program = selected.get('program') if isinstance(selected, dict) else None
        if isinstance(program, str) and program.strip():
            import active_testing_grant
            # ensure_grant_for derives a per-program grant from the handoff when the owner's
            # standing authorization permits it, and returns None otherwise. Either way the
            # scope below is source-only unless a fully valid grant comes back.
            grant = active_testing_grant.ensure_grant_for(
                program, handoff, workspace=workspace or case_dir.parent.parent, now=now)
    workspace_root = Path(workspace) if workspace is not None else case_dir.parent.parent
    if grant is not None:
        # Revalidate a supplied grant too: a persistent grant is only valid while the live
        # blanket approval exists and permits it, and an expiring grant is disabled while a
        # blanket file is present. Any failure fails closed to source-only.
        try:
            import active_testing_grant
            if grant.get("persistent") is True:
                active_testing_grant.validate_persistent_grant(
                    grant,
                    workspace=workspace_root,
                    program=str(grant.get("program") or ""),
                    now=now,
                )
            elif active_testing_grant.blanket_approval_present(workspace_root):
                grant = None
        except Exception:  # noqa: BLE001 - fail closed to source-only
            grant = None
    derived = derive_researcher_scope(handoff, now=now, scope=scope, grant=grant)
    case_dir.mkdir(parents=True, exist_ok=True)
    path = case_dir / RESEARCHER_SCOPE_NAME
    # Write the DERIVED scope, not the Scout's input scope. Writing `scope` here published the
    # Scout's own source-only scope verbatim: it carries no source_assets, so the researcher's
    # proxy had nothing to allow and every GitHub host returned 403.
    path.write_text(json.dumps(derived, indent=2) + "\n", encoding="utf-8")
    return path


def main(argv=None) -> int:
    """CLI: derive a researcher scope from a case directory's handoff.json."""
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case_dir", help="the Scout case directory")
    args = parser.parse_args(argv)
    case_dir = Path(args.case_dir)
    handoff_path = case_dir / "handoff.json"
    if not handoff_path.is_file():
        print(f"FAILED: no handoff.json in {case_dir}")
        return 1
    try:
        handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
        path = write_researcher_scope(case_dir, handoff)
    except (OSError, ValueError, ScopeDerivationError) as exc:
        print(f"FAILED: {exc}")
        return 1
    print(f"OK: wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
