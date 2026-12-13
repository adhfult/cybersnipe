"""Declarative DirectVendor VRP adapter reading config/direct_programs/*.{yaml,yml,json}."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

from bounty_hunter.core.models import ProgramDetail, ProgramSummary, ScopeAsset, utc_now
from bounty_hunter.core.payability import DEFAULT_ACCEPTED_CURRENCIES, screen_payability, verify_policy_quote
from bounty_hunter.platforms.base import (
    DuplicateHit,
    PlatformAdapter,
    PlatformSubmissionSchema,
    build_scope_asset,
    coerce_resolved_count,
    compute_scope_hash,
    infer_live_surface,
    match_canonical_url,
    unverified_detail,
    validate_handle,
)

try:
    import yaml as _yaml  # type: ignore[import-not-found]
except ImportError:
    _yaml = None


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        inner = val[1:-1]
        if val.startswith('"'):
            inner = inner.replace('\\"', '"').replace("\\\\", "\\")
        return inner
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if val == "[]":
        return []
    if val == "{}":
        return {}
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Minimal stdlib YAML subset parser supporting mappings, scalars, and lists (incl. list of dicts)."""
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip()))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(tokens):
            return {}, idx
        indent0, line0 = tokens[idx]
        if line0.startswith("- "):
            items: list[Any] = []
            while idx < len(tokens):
                ind, ln = tokens[idx]
                if ind < indent0 or (ind == indent0 and not ln.startswith("- ")):
                    break
                if ind > indent0:
                    break
                rest = ln[2:].strip()
                if ":" in rest and not rest.startswith(('"', "'")):
                    k, _, v = rest.partition(":")
                    entry: dict[str, Any] = {}
                    v_str = v.strip()
                    if v_str:
                        entry[k.strip()] = _parse_scalar(v_str)
                        idx += 1
                    else:
                        child, idx = parse_block(idx + 1, ind + 2)
                        entry[k.strip()] = child
                    while idx < len(tokens) and tokens[idx][0] > ind and not tokens[idx][1].startswith("- "):
                        sub_ind, sub_ln = tokens[idx]
                        if ":" not in sub_ln:
                            idx += 1
                            continue
                        sk, _, sv = sub_ln.partition(":")
                        sv_str = sv.strip()
                        if sv_str:
                            entry[sk.strip()] = _parse_scalar(sv_str)
                            idx += 1
                        else:
                            sub_child, idx = parse_block(idx + 1, sub_ind + 1)
                            entry[sk.strip()] = sub_child
                    items.append(entry)
                else:
                    items.append(_parse_scalar(rest))
                    idx += 1
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(tokens):
            ind, ln = tokens[idx]
            if ind < min_indent or ln.startswith("- "):
                break
            if ":" not in ln:
                idx += 1
                continue
            key, _, val = ln.partition(":")
            k_name = key.strip()
            v_str = val.strip()
            if v_str:
                mapping[k_name] = _parse_scalar(v_str)
                idx += 1
            else:
                if idx + 1 < len(tokens) and tokens[idx + 1][0] > ind:
                    child, idx = parse_block(idx + 1, ind + 1)
                    mapping[k_name] = child
                elif idx + 1 < len(tokens) and tokens[idx + 1][0] == ind and tokens[idx + 1][1].startswith("- "):
                    child, idx = parse_block(idx + 1, ind)
                    mapping[k_name] = child
                else:
                    mapping[k_name] = {}
                    idx += 1
        return mapping, idx

    parsed, _ = parse_block(0, 0)
    return parsed if isinstance(parsed, dict) else {}


def parse_spec_text(text: str, *, filename: str = "", force_stdlib: bool = False) -> dict[str, Any]:
    """Parse a declarative direct-vendor spec from JSON or YAML (works without PyYAML)."""
    stripped = text.strip()
    if not stripped:
        return {}
    if filename.lower().endswith(".json") or stripped.startswith("{"):
        loaded = json.loads(stripped)
        return loaded if isinstance(loaded, dict) else {}
    if _yaml is not None and not force_stdlib:
        loaded = _yaml.safe_load(stripped)
        return loaded if isinstance(loaded, dict) else {}
    return _parse_simple_yaml(stripped)


class DirectVendorAdapter(PlatformAdapter):
    """Declarative direct-vendor VRP adapter (Google VRP, Meta, GitHub, MSRC, Apple, Mozilla, etc.)."""

    def __init__(self, *, programs_dir: Optional[Path | str] = None, **kwargs: Any) -> None:
        self.programs_dir = Path(programs_dir) if programs_dir is not None else Path("config/direct_programs")
        super().__init__(**kwargs)

    @property
    def platform_id(self) -> str:
        return "direct_vendor"

    @property
    def display_name(self) -> str:
        return "Direct Vendor VRP"

    def _load_specs(self) -> dict[str, dict[str, Any]]:
        specs: dict[str, dict[str, Any]] = {}
        if not self.programs_dir.is_dir():
            return specs
        for path in sorted(self.programs_dir.iterdir()):
            if not path.is_file() or path.suffix.lower() not in (".yaml", ".yml", ".json"):
                continue
            try:
                spec = parse_spec_text(path.read_text(encoding="utf-8"), filename=path.name)
            except (OSError, ValueError):
                continue
            handle = str(spec.get("handle") or path.stem).strip()
            if handle:
                specs[handle] = spec
        return specs

    def directory_hosts(self) -> tuple[str, ...]:
        hosts: list[str] = []
        for spec in self._load_specs().values():
            if str(spec.get("status") or "").lower() != "active":
                continue
            if spec.get("cash_paying") is not True:
                continue
            for key in ("program_url", "policy_url"):
                raw_url = str(spec.get(key) or "").strip()
                host = urlsplit(raw_url).hostname
                if host and host.lower() not in hosts:
                    hosts.append(host.lower())
        return tuple(hosts)

    def _build_assets(self, handle: str, spec: dict[str, Any], *, eligible: bool) -> tuple[ScopeAsset, ...]:
        assets: list[ScopeAsset] = []
        for item in spec.get("eligible_http_assets") or []:
            if not isinstance(item, dict) or not item.get("origin"):
                continue
            origin = str(item["origin"]).strip()
            paths = tuple(str(p) for p in (item.get("paths") or ["/"]))
            excluded = tuple(str(p) for p in (item.get("excluded_paths") or []))
            assets.append(
                build_scope_asset(
                    platform=self.platform_id,
                    program_handle=handle,
                    raw_type="http",
                    identifier=origin,
                    paths=paths,
                    excluded_paths=excluded,
                    bounty_eligible=eligible and bool(item.get("bounty_eligible", True)),
                )
            )
        for item in spec.get("source_assets") or []:
            if isinstance(item, dict) and item.get("url"):
                assets.append(
                    build_scope_asset(
                        platform=self.platform_id,
                        program_handle=handle,
                        raw_type="source",
                        identifier=str(item["url"]),
                        ref=str(item.get("ref") or ""),
                        bounty_eligible=eligible and bool(item.get("bounty_eligible", True)),
                    )
                )
        for item in spec.get("in_scope") or []:
            if isinstance(item, str) and item.strip():
                assets.append(
                    build_scope_asset(
                        platform=self.platform_id,
                        program_handle=handle,
                        raw_type="http" if "://" in item else "other",
                        identifier=item,
                        bounty_eligible=eligible,
                    )
                )
        return tuple(assets)

    def sync_catalog(self, *, limit: Optional[int] = None) -> list[ProgramSummary]:
        summaries: list[ProgramSummary] = []
        for handle, spec in self._load_specs().items():
            status = str(spec.get("status") or "inactive").lower()
            offers = spec.get("cash_paying") is True and status == "active"
            assets = self._build_assets(handle, spec, eligible=offers)
            currencies = spec.get("accepted_payout_currencies") or ["USD"]
            summaries.append(
                ProgramSummary(
                    platform=self.platform_id,
                    handle=handle,
                    name=str(spec.get("program_name") or handle),
                    program_url=str(spec.get("program_url") or ""),
                    policy_url=str(spec.get("policy_url") or spec.get("program_url") or ""),
                    submission_state=status,
                    offers_bounties=offers,
                    resolved_report_count=int(spec.get("resolved_report_count") or 0),
                    max_payout=int(spec.get("max_payout") or 0),
                    payout_currency=str(currencies[0] if currencies else "USD").upper(),
                    has_live_surface=any(a.asset_type == "http" and a.bounty_eligible for a in assets),
                    has_source=any(a.asset_type == "source" and a.bounty_eligible for a in assets),
                    updated_at=utc_now(),
                )
            )
        if limit is not None and limit >= 0:
            return summaries[:limit]
        return summaries

    def fetch_program_detail(self, handle: str, *, allow_mirror_fallback: bool = False) -> ProgramDetail:
        clean_handle = validate_handle(handle)
        spec = self._load_specs().get(clean_handle)
        if spec is None:
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                reason=f"unknown direct_vendor spec: {clean_handle!r}",
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        status = str(spec.get("status") or "inactive").lower()
        evidence = str(spec.get("policy_evidence") or "").strip()
        policy_text = str(spec.get("policy_text") or evidence)
        program_url = str(spec.get("program_url") or "")
        policy_url = str(spec.get("policy_url") or program_url)

        if status != "active" or spec.get("cash_paying") is not True or not evidence:
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                name=str(spec.get("program_name") or clean_handle),
                program_url=program_url,
                policy_url=policy_url,
                reason=f"{clean_handle}: direct_vendor requires status=active, cash_paying=true, and non-empty policy_evidence",
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        # Optional live Layer-3 verification if page_observer is configured
        verified_flag = spec.get("cash_bounty_verified") is True
        if self.page_observer is not None and policy_url:
            observed = self.page_observer.observe(policy_url, platform_id=self.platform_id, handle=clean_handle)
            if observed.error or observed.captcha_or_wall or not verify_policy_quote(observed.raw_text, evidence):
                return unverified_detail(
                    platform=self.platform_id,
                    handle=clean_handle,
                    name=str(spec.get("program_name") or clean_handle),
                    program_url=program_url,
                    policy_url=policy_url,
                    reason=f"{clean_handle}: Layer-3 live policy diff failed verification",
                    accepted_payout_currencies=self.accepted_payout_currencies,
                )
            verified_flag = True
            policy_text = observed.raw_text

        raw_currencies = tuple(
            str(c).strip().upper()
            for c in (spec.get("accepted_payout_currencies") or DEFAULT_ACCEPTED_CURRENCIES)
            if str(c).strip()
        )
        resolved = coerce_resolved_count(spec, "resolved_report_count", "resolvedCount", default=1)
        pay_verdict = screen_payability(
            {
                "platform": self.platform_id,
                "handle": clean_handle,
                "submission_state": "open",
                "offers_bounties": True,
                "payout_currency": raw_currencies[0] if raw_currencies else "USD",
                "resolved_report_count": resolved,
                "max_payout": int(spec.get("max_payout") or 0),
                "policy": policy_text,
            },
            accepted_currencies=raw_currencies,
        )
        if not verified_flag or not pay_verdict.eligible:
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                name=str(spec.get("program_name") or clean_handle),
                program_url=program_url,
                policy_url=policy_url,
                reason=f"{clean_handle}: {pay_verdict.reason if verified_flag else 'cash_bounty_verified=false'}",
                accepted_payout_currencies=self.accepted_payout_currencies,
            )
        assets = self._build_assets(clean_handle, spec, eligible=True)
        exclusions = tuple(str(x) for x in (spec.get("out_of_scope") or []) if str(x).strip())
        req_headers = {str(k): str(v) for k, v in (spec.get("required_headers") or {}).items()}
        rate_limits = dict(spec.get("rate_limits") or {})
        allow_active = bool(spec.get("allow_active_testing", False))
        now = utc_now()
        scope_hash = compute_scope_hash(
            platform=self.platform_id,
            handle=clean_handle,
            submission_state="open",
            cash_paying=True,
            cash_bounty_verified=True,
            allow_active_testing=allow_active,
            accepted_payout_currencies=raw_currencies,
            assets=assets,
            exclusions=exclusions,
            required_headers=req_headers,
            rate_limits=rate_limits,
        )
        summary = ProgramSummary(
            platform=self.platform_id,
            handle=clean_handle,
            name=str(spec.get("program_name") or clean_handle),
            program_url=program_url,
            policy_url=policy_url,
            submission_state="open",
            offers_bounties=True,
            resolved_report_count=resolved,
            max_payout=int(spec.get("max_payout") or 0),
            payout_currency=raw_currencies[0] if raw_currencies else "USD",
            has_live_surface=infer_live_surface(policy_text, assets),
            has_source=any(a.asset_type == "source" and a.bounty_eligible for a in assets),
            updated_at=now,
        )
        return ProgramDetail(
            summary=summary,
            policy_text=policy_text,
            policy_evidence=evidence,
            cash_paying=True,
            cash_bounty_verified=True,
            allow_active_testing=allow_active,
            accepted_payout_currencies=raw_currencies,
            rate_limits=rate_limits,
            required_headers=req_headers,
            exclusions=exclusions,
            assets=assets,
            verified_at=now,
            scope_hash=scope_hash,
        )

    def search_duplicates(self, handle: str, terms: str, *, limit: int = 10) -> list[DuplicateHit]:
        return []

    def canonical_report_url(self, url: str, *, handle: Optional[str] = None) -> Optional[str]:
        if not isinstance(url, str) or not url.startswith("https://"):
            return None
        specs = self._load_specs()
        candidates = [specs[handle]] if handle and handle in specs else [
            s for s in specs.values() if str(s.get("status") or "").lower() == "active" and s.get("cash_paying") is True
        ]
        for spec in candidates:
            raw_regex = str(spec.get("report_url_regex") or "").strip()
            if not raw_regex:
                continue
            anchored = raw_regex[:-1] + r"\Z" if raw_regex.endswith("$") else raw_regex
            try:
                pattern = re.compile(anchored)
            except re.error:
                continue
            matched = match_canonical_url(pattern, url)
            if matched is not None:
                return matched
        return None

    def submission_schema(self) -> PlatformSubmissionSchema:
        return PlatformSubmissionSchema(
            platform_id=self.platform_id,
            severity_taxonomy="direct_vendor",
            severity_levels=("low", "medium", "high", "critical"),
            required_fields=("title", "asset", "severity", "summary", "impact", "reproduction_steps"),
            optional_fields=("cwe", "cvss_vector", "patch_attached", "evidence"),
            supports_patch_attachment=True,
            supports_cwe=True,
            supports_cvss=True,
        )
