"""Shared fail-closed helpers for v3 pipeline role implementations."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.core.config import LoadedConfig
from bounty_hunter.core.models import ProgramDetail, utc_now
from bounty_hunter.core.prompts import ComposedPrompt, PromptComposer

_JSON_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.IGNORECASE)


def load_role_prompt(
    role_name: str,
    *,
    family: Optional[str] = None,
    model: Optional[str] = None,
    job_name: Optional[str] = None,
    workspace: Optional[Path | str] = None,
    extra_files: Sequence[str] = (),
    inline_append: str = "",
    config: Optional[LoadedConfig] = None,
) -> str:
    """Load the layered prompt markdown for *role_name* plus optional model/job overlays."""
    composer = PromptComposer(workspace=workspace, config=config)
    return composer.compose(
        role_name,
        family=family,
        model=model,
        job_name=job_name,
        extra_files=extra_files,
        inline_append=inline_append,
    ).text


def resolve_role_prompt(
    role_name: str,
    router: Any = None,
    *,
    job_name: Optional[str] = None,
    workspace: Optional[Path | str] = None,
    config: Optional[LoadedConfig] = None,
) -> ComposedPrompt:
    """Resolve the composed prompt for *role_name* using active route family/model metadata."""
    family: Optional[str] = None
    model: Optional[str] = None
    roles_map = getattr(router, "roles", None)
    if isinstance(roles_map, Mapping):
        route = roles_map.get(role_name)
        if route is not None:
            family = getattr(route, "family", None) or None
            model = getattr(route, "model", None) or None
    composer = PromptComposer(workspace=workspace, config=config)
    return composer.compose(
        role_name,
        family=family,
        model=model,
        job_name=job_name,
    )


def parse_json_object(raw: str) -> dict[str, Any]:
    """Parse a JSON object from an LLM response, stripping optional code fences."""
    cleaned = _JSON_FENCE_RE.sub("", (raw or "").strip()).strip()
    if not cleaned:
        return {}
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                obj = json.loads(cleaned[start : end + 1])
                return obj if isinstance(obj, dict) else {}
            except ValueError:
                return {}
        return {}


def source_url_for_identifier(identifier: str) -> str:
    """Normalize a source repository identifier or URL to an HTTPS URL."""
    raw = str(identifier or "").strip()
    if raw.startswith("https://"):
        return raw
    if raw.startswith("http://"):
        return "https://" + raw[len("http://") :]
    if "/" in raw and "://" not in raw and " " not in raw:
        return f"https://github.com/{raw.strip('/')}"
    return raw


def build_scope_dict(
    detail: ProgramDetail,
    *,
    allow_active_testing: bool = False,
    pinned_refs: Optional[Mapping[str, str]] = None,
    default_ref: str = "",
) -> dict[str, Any]:
    """Build a fail-closed ``scope.json`` v2 dictionary from a verified ``ProgramDetail``."""
    s = detail.summary
    ref_map = {str(k).strip().lower(): str(v).strip() for k, v in (pinned_refs or {}).items() if str(v).strip()}
    if detail.verified_at is None or detail.verified_at.tzinfo is None:
        raise ValueError("ProgramDetail.verified_at must be a timezone-aware datetime (fail-closed)")
    verified_dt = detail.verified_at

    source_assets: list[dict[str, Any]] = []
    http_hosts: list[str] = []
    eligible_http: list[dict[str, Any]] = []

    for asset in detail.assets:
        if asset.asset_type in ("source", "contract"):
            # Fail closed: never authorize source/contract assets that are not
            # explicitly bounty-eligible, even if the program mixes eligibility.
            if asset.bounty_eligible is not True:
                continue
            url = source_url_for_identifier(asset.identifier)
            if not url.startswith("https://"):
                continue
            ref = (
                asset.ref.strip()
                or ref_map.get(asset.identifier.strip().lower(), "")
                or ref_map.get(url.lower(), "")
                or default_ref.strip()
            )
            source_assets.append(
                {
                    "url": url,
                    "ref": ref,
                    "bounty_eligible": True,
                }
            )
        elif allow_active_testing and asset.asset_type == "http" and asset.bounty_eligible:
            origin = asset.origin or (asset.identifier if asset.identifier.startswith("https://") else "")
            if origin.startswith("https://"):
                host = origin[len("https://") :].split("/", 1)[0].split(":", 1)[0].lower()
                if host and host not in http_hosts:
                    http_hosts.append(host)
                eligible_http.append(
                    {
                        "origin": origin,
                        "paths": list(asset.paths or ("/",)),
                        "excluded_paths": list(asset.excluded_paths or ()),
                        "bounty_eligible": True,
                    }
                )

    rate_limits: dict[str, Any] = {}
    for k in ("requests_per_second", "min_interval_seconds"):
        if k in detail.rate_limits and detail.rate_limits[k] is not None:
            rate_limits[k] = detail.rate_limits[k]

    status = "active" if (s.submission_state.lower() == "open" and detail.cash_paying) else "inactive"
    scope: dict[str, Any] = {
        "platform": s.platform,
        "handle": s.handle,
        "program_key": detail.program_key,
        "status": status,
        "allow_active_testing": bool(allow_active_testing),
        "program_name": s.name,
        "program_url": s.program_url,
        "policy_url": s.policy_url,
        "cash_paying": bool(detail.cash_paying),
        "cash_bounty_verified": bool(detail.cash_bounty_verified),
        "policy_evidence": detail.policy_evidence,
        "accepted_payout_currencies": list(detail.accepted_payout_currencies),
        "verified_at": verified_dt.isoformat(),
        "in_scope": http_hosts if allow_active_testing else [],
        "out_of_scope": [],
        "eligible_http_assets": eligible_http if allow_active_testing else [],
        "rate_limits": rate_limits,
        "notes": f"Platform {s.platform} ({detail.program_key}); exclusions: {', '.join(detail.exclusions) or 'none'}",
        "source_assets": source_assets,
        "exclusions": list(detail.exclusions),
    }
    if detail.required_headers:
        scope["required_headers"] = {str(k): str(v) for k, v in detail.required_headers.items()}
    return scope
