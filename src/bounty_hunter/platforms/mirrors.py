"""Free community mirror parsers (bounty-targets-data & Immunefi) and Day-0 scope diffing.

Mirrors are Layer 2 ONLY (catalog diffing & target discovery). They NEVER serve as
sole authorization for cash-paying research or active testing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from bounty_hunter.core.models import ProgramSummary, ScopeAsset, ScopeDiff, utc_now
from bounty_hunter.core.payability import DEFAULT_ACCEPTED_CURRENCIES
from bounty_hunter.platforms.base import build_scope_asset, coerce_resolved_count

BOUNTY_TARGETS_MIRROR_URLS: dict[str, str] = {
    "hackerone": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json",
    "bugcrowd": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json",
    "intigriti": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/intigriti_data.json",
    "yeswehack": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/yeswehack_data.json",
    "hackenproof": "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackenproof_data.json",
}

IMMUNEFI_FEED_URL = "https://raw.githubusercontent.com/infosec-us-team/Immunefi-Bug-Bounty-Programs-Unofficial/main/projects.json"


@dataclass(frozen=True)
class MirrorProgram:
    """Normalized catalog + scope entry parsed from a free community mirror (unverified)."""

    summary: ProgramSummary
    assets: tuple[ScopeAsset, ...]
    exclusions: tuple[str, ...] = ()
    archived: bool = False
    triaged_by_platform: bool = False
    verified_via_mirror_only: bool = True


def _slug_from_url(url: str) -> str:
    path = urlsplit(str(url or "")).path.strip("/")
    if not path:
        return ""
    parts = [p for p in path.split("/") if p]
    if len(parts) >= 2 and parts[0] in ("engagements", "programs"):
        return parts[1].lower()
    return parts[-1].lower()


def _parse_hackerone_entry(item: dict[str, Any]) -> Optional[MirrorProgram]:
    handle = str(item.get("handle") or _slug_from_url(str(item.get("url") or ""))).strip()
    if not handle:
        return None
    targets = item.get("targets") or {}
    in_scope = targets.get("in_scope") or []
    out_scope = targets.get("out_of_scope") or []
    assets = tuple(
        build_scope_asset(
            platform="hackerone",
            program_handle=handle,
            raw_type=str(t.get("asset_type") or "other"),
            identifier=str(t.get("asset_identifier") or ""),
            bounty_eligible=bool(t.get("eligible_for_bounty", False)),
            max_severity=str(t.get("max_severity") or ""),
            instruction=str(t.get("instruction") or ""),
        )
        for t in in_scope
        if isinstance(t, dict) and t.get("asset_identifier")
    )
    exclusions = tuple(
        str(t.get("asset_identifier") or "")
        for t in out_scope
        if isinstance(t, dict) and t.get("asset_identifier")
    )
    summary = ProgramSummary(
        platform="hackerone",
        handle=handle,
        name=str(item.get("name") or handle),
        program_url=str(item.get("url") or f"https://hackerone.com/{handle}"),
        policy_url=str(item.get("url") or f"https://hackerone.com/{handle}"),
        submission_state=str(item.get("submission_state") or "open").lower(),
        offers_bounties=bool(item.get("offers_bounties", False)),
        has_live_surface=any(a.asset_type == "http" for a in assets),
        has_source=any(a.asset_type == "source" for a in assets),
    )
    return MirrorProgram(summary=summary, assets=assets, exclusions=exclusions)


def _parse_bugcrowd_entry(item: dict[str, Any]) -> Optional[MirrorProgram]:
    url = str(item.get("url") or "")
    handle = str(item.get("code") or item.get("handle") or _slug_from_url(url)).strip()
    if not handle:
        return None
    max_pay = int(item.get("max_payout") or 0)
    targets = item.get("targets") or {}
    in_scope = targets.get("in_scope") or []
    out_scope = targets.get("out_of_scope") or []
    assets = tuple(
        build_scope_asset(
            platform="bugcrowd",
            program_handle=handle,
            raw_type=str(t.get("type") or "other"),
            identifier=str(t.get("target") or t.get("uri") or t.get("name") or ""),
            bounty_eligible=max_pay > 0,
        )
        for t in in_scope
        if isinstance(t, dict) and (t.get("target") or t.get("uri") or t.get("name"))
    )
    exclusions = tuple(
        str(t.get("target") or t.get("uri") or t.get("name") or "")
        for t in out_scope
        if isinstance(t, dict) and (t.get("target") or t.get("uri") or t.get("name"))
    )
    summary = ProgramSummary(
        platform="bugcrowd",
        handle=handle,
        name=str(item.get("name") or handle),
        program_url=url or f"https://bugcrowd.com/engagements/{handle}",
        policy_url=url or f"https://bugcrowd.com/engagements/{handle}",
        submission_state="open",
        offers_bounties=max_pay > 0,
        max_payout=max_pay,
        has_live_surface=any(a.asset_type == "http" for a in assets),
        has_source=any(a.asset_type == "source" for a in assets),
    )
    return MirrorProgram(summary=summary, assets=assets, exclusions=exclusions)


def _parse_intigriti_entry(item: dict[str, Any]) -> Optional[MirrorProgram]:
    handle = str(item.get("handle") or _slug_from_url(str(item.get("url") or ""))).strip()
    if not handle:
        return None
    max_b = item.get("max_bounty") or {}
    max_val = int(float(max_b.get("value") or 0)) if isinstance(max_b, dict) else int(max_b or 0)
    currency = str((max_b.get("currency") if isinstance(max_b, dict) else None) or "EUR").upper()
    targets = item.get("targets") or {}
    in_scope = targets.get("in_scope") or []
    out_scope = targets.get("out_of_scope") or []
    assets = tuple(
        build_scope_asset(
            platform="intigriti",
            program_handle=handle,
            raw_type=str(t.get("type") or "other"),
            identifier=str(t.get("endpoint") or t.get("target") or ""),
            bounty_eligible=max_val > 0,
            max_severity=str(t.get("impact") or ""),
            instruction=str(t.get("description") or ""),
        )
        for t in in_scope
        if isinstance(t, dict) and (t.get("endpoint") or t.get("target"))
    )
    exclusions = tuple(
        str(t.get("endpoint") or t.get("target") or "")
        for t in out_scope
        if isinstance(t, dict) and (t.get("endpoint") or t.get("target"))
    )
    summary = ProgramSummary(
        platform="intigriti",
        handle=handle,
        name=str(item.get("name") or handle),
        program_url=str(item.get("url") or f"https://app.intigriti.com/programs/{handle}"),
        policy_url=str(item.get("url") or f"https://app.intigriti.com/programs/{handle}"),
        submission_state=str(item.get("status") or "open").lower(),
        offers_bounties=max_val > 0,
        max_payout=max_val,
        payout_currency=currency,
        has_live_surface=any(a.asset_type == "http" for a in assets),
        has_source=any(a.asset_type == "source" for a in assets),
    )
    return MirrorProgram(summary=summary, assets=assets, exclusions=exclusions)


def _parse_yeswehack_entry(item: dict[str, Any]) -> Optional[MirrorProgram]:
    handle = str(item.get("slug") or item.get("id") or "").strip()
    if not handle:
        return None
    disabled = bool(item.get("disabled", False))
    max_val = int(item.get("max_bounty") or 0)
    bounty = bool(item.get("bounty", max_val > 0))
    targets = item.get("targets") or {}
    in_scope = targets.get("in_scope") or []
    out_scope = targets.get("out_of_scope") or []
    assets = tuple(
        build_scope_asset(
            platform="yeswehack",
            program_handle=handle,
            raw_type=str(t.get("type") or "other"),
            identifier=str(t.get("target") or ""),
            bounty_eligible=bounty and not disabled,
        )
        for t in in_scope
        if isinstance(t, dict) and t.get("target")
    )
    exclusions = tuple(
        str(t.get("target") or "")
        for t in out_scope
        if isinstance(t, dict) and t.get("target")
    )
    summary = ProgramSummary(
        platform="yeswehack",
        handle=handle,
        name=str(item.get("name") or handle),
        program_url=f"https://yeswehack.com/programs/{handle}",
        policy_url=f"https://yeswehack.com/programs/{handle}",
        submission_state="disabled" if disabled else "open",
        offers_bounties=bounty and not disabled,
        max_payout=max_val,
        payout_currency=str(item.get("currency") or "EUR").upper(),
        has_live_surface=any(a.asset_type == "http" for a in assets),
        has_source=any(a.asset_type == "source" for a in assets),
    )
    return MirrorProgram(summary=summary, assets=assets, exclusions=exclusions, archived=disabled)


def _parse_hackenproof_entry(item: dict[str, Any]) -> Optional[MirrorProgram]:
    url = str(item.get("url") or "")
    handle = str(item.get("slug") or item.get("id") or _slug_from_url(url)).strip()
    if not handle:
        return None
    archived = bool(item.get("archived", False))
    triaged = bool(item.get("triaged_by_hackenproof", False))
    max_val = int(item.get("max_bounty") or item.get("bounty_reward") or 0)
    offers = bool(item.get("offers_bounties", max_val > 0)) and not archived
    currency = str(item.get("payout_currency") or "USD").strip().upper()
    targets = item.get("targets") or {}
    in_scope = targets.get("in_scope") or []
    out_scope = targets.get("out_of_scope") or []
    assets = tuple(
        build_scope_asset(
            platform="hackenproof",
            program_handle=handle,
            raw_type=str(t.get("type") or "other"),
            identifier=str(t.get("target") or t.get("url") or ""),
            bounty_eligible=offers,
            max_severity=str(t.get("severity") or ""),
        )
        for t in in_scope
        if isinstance(t, dict) and (t.get("target") or t.get("url"))
    )
    exclusions = tuple(
        str(t.get("target") or t.get("url") or "")
        for t in out_scope
        if isinstance(t, dict) and (t.get("target") or t.get("url"))
    )
    summary = ProgramSummary(
        platform="hackenproof",
        handle=handle,
        name=str(item.get("name") or handle),
        program_url=url or f"https://hackenproof.com/programs/{handle}",
        policy_url=url or f"https://hackenproof.com/programs/{handle}",
        submission_state="archived" if archived else "open",
        offers_bounties=offers,
        resolved_report_count=int(item.get("resolved_report_count") or 0),
        max_payout=max_val,
        payout_currency=currency,
        has_live_surface=any(a.asset_type == "http" for a in assets),
        has_source=any(a.asset_type in ("source", "contract") for a in assets),
    )
    return MirrorProgram(
        summary=summary,
        assets=assets,
        exclusions=exclusions,
        archived=archived,
        triaged_by_platform=triaged,
    )


_MIRROR_PARSERS = {
    "hackerone": _parse_hackerone_entry,
    "bugcrowd": _parse_bugcrowd_entry,
    "intigriti": _parse_intigriti_entry,
    "yeswehack": _parse_yeswehack_entry,
    "hackenproof": _parse_hackenproof_entry,
}


def parse_bounty_targets_mirror(platform_id: str, payload: Any) -> list[MirrorProgram]:
    """Parse an ``arkadiyt/bounty-targets-data`` JSON array for *platform_id*."""
    parser = _MIRROR_PARSERS.get(platform_id.lower())
    if parser is None:
        raise ValueError(f"unsupported mirror platform: {platform_id!r}")
    if not isinstance(payload, list):
        return []
    out: list[MirrorProgram] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        parsed = parser(item)
        if parsed is not None:
            out.append(parsed)
    return out


def parse_immunefi_feed(payload: Any, *, accepted_currencies: Iterable[str] = DEFAULT_ACCEPTED_CURRENCIES) -> list[MirrorProgram]:
    """Parse Immunefi public ``projects.json`` feed entries into normalized ``MirrorProgram`` records."""
    if isinstance(payload, dict):
        items = payload.get("projects") or payload.get("items") or []
    elif isinstance(payload, list):
        items = payload
    else:
        return []
    allowed = {str(c).strip().upper() for c in accepted_currencies if str(c).strip()}
    out: list[MirrorProgram] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        handle = str(item.get("id") or item.get("slug") or "").strip().lower()
        if not handle:
            continue
        raw_currencies = [str(c).strip().upper() for c in (item.get("payoutCurrencies") or []) if str(c).strip()]
        if not raw_currencies and item.get("payoutCurrency"):
            raw_currencies = [str(item["payoutCurrency"]).strip().upper()]
        if not raw_currencies:
            raw_currencies = ["USD"]
        accepted_match = [c for c in raw_currencies if c in allowed]
        chosen_currency = accepted_match[0] if accepted_match else raw_currencies[0]
        max_bounty = int(float(item.get("maxBounty") or item.get("max_bounty") or 0))
        state = str(item.get("status") or "open").lower()
        raw_assets = item.get("assets") or []
        assets = tuple(
            build_scope_asset(
                platform="immunefi",
                program_handle=handle,
                raw_type=str(a.get("type") or "other"),
                identifier=str(a.get("url") or a.get("identifier") or ""),
                bounty_eligible=bool(a.get("bounty_eligible", True)) and max_bounty > 0,
                instruction=str(a.get("description") or ""),
            )
            for a in raw_assets
            if isinstance(a, dict) and (a.get("url") or a.get("identifier"))
        )
        summary = ProgramSummary(
            platform="immunefi",
            handle=handle,
            name=str(item.get("project") or item.get("name") or handle),
            program_url=f"https://immunefi.com/bug-bounty/{handle}/",
            policy_url=f"https://immunefi.com/bug-bounty/{handle}/information/",
            submission_state=state,
            offers_bounties=max_bounty > 0,
            resolved_report_count=coerce_resolved_count(item, "resolvedCount", "resolved_report_count", default=1),
            max_payout=max_bounty,
            payout_currency=chosen_currency,
            has_live_surface=any(a.asset_type == "http" for a in assets),
            has_source=any(a.asset_type in ("source", "contract") for a in assets),
        )
        out.append(MirrorProgram(summary=summary, assets=assets, verified_via_mirror_only=True))
    return out


def _asset_fingerprint(asset: ScopeAsset) -> tuple[Any, ...]:
    return (
        asset.asset_type,
        asset.identifier,
        asset.origin,
        asset.paths,
        asset.excluded_paths,
        asset.ref,
        asset.bounty_eligible,
        asset.max_severity,
        asset.instruction,
    )


def compute_scope_diffs(
    previous_assets: Iterable[ScopeAsset],
    current_assets: Iterable[ScopeAsset],
) -> list[ScopeDiff]:
    """Compute per-program ``ScopeDiff`` deltas between two catalog snapshots (Day-0 sniper feed)."""
    prev_by_prog: dict[str, dict[str, ScopeAsset]] = {}
    for asset in previous_assets:
        key = f"{asset.platform}:{asset.program_handle}"
        prev_by_prog.setdefault(key, {})[asset.asset_key] = asset

    curr_by_prog: dict[str, dict[str, ScopeAsset]] = {}
    for asset in current_assets:
        key = f"{asset.platform}:{asset.program_handle}"
        curr_by_prog.setdefault(key, {})[asset.asset_key] = asset

    now = utc_now()
    diffs: list[ScopeDiff] = []
    for program_key in sorted(set(prev_by_prog) | set(curr_by_prog)):
        old_map = prev_by_prog.get(program_key, {})
        new_map = curr_by_prog.get(program_key, {})
        added = tuple(new_map[k] for k in sorted(new_map) if k not in old_map)
        removed = tuple(old_map[k] for k in sorted(old_map) if k not in new_map)
        changed = tuple(
            new_map[k]
            for k in sorted(new_map)
            if k in old_map and _asset_fingerprint(old_map[k]) != _asset_fingerprint(new_map[k])
        )
        if added or removed or changed:
            diffs.append(
                ScopeDiff(
                    program_key=program_key,
                    added=added,
                    removed=removed,
                    changed=changed,
                    recorded_at=now,
                )
            )
    return diffs
