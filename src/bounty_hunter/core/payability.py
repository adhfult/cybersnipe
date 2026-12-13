"""Platform-neutral cash payability, disclaimer, SLSA vs app-logic, and currency screening."""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional

from bounty_hunter.core.models import PayabilityVerdict

DEFAULT_ACCEPTED_CURRENCIES: tuple[str, ...] = ("USD", "EUR", "GBP", "USDC", "USDT")

_NO_CASH_PATTERNS = (
    r"no monetary bount",
    r"no financial reward",
    r"no cash (reward|bount|payout)",
    r"not (offer|offering|offers) (a )?(monetary|financial|cash) (bount|reward)",
    r"temporarily suspended",
    r"bount(y|ies) (program )?(is |are |has been )?(currently )?suspended",
    r"suspended (our|the) (paid|bounty|monetary)",
    r"recognition[- ]only",
    r"swag[- ]only",
    r"points[- ]only",
    r"kudos[- ]only",
    r"no bount(y|ies) (will be|are|is) (awarded|paid|offered)",
    r"without (a )?bount",
    r"not eligible for (a )?bount",
    r"we do not pay",
    r"we don't pay",
    r"non[- ]monetary",
    r"no payout",
    r"(suspend|paus|halt)(ed|ing)?\s+(our\s+|the\s+|all\s+)?(paid\s+|cash\s+|monetary\s+)?bount",
    r"bount(y|ies)\s+(program\s+)?(is|are|has been|have been)\s+(currently\s+)?"
    r"(suspend|paus|halt|on hold|closed)",
    r"while we (process|work through) (our )?backlog",
    r"(temporarily\s+)?(paus|suspend|halt)(ed|ing)?\s+(our|the)\s+(program|bounty program)",
)

_SCOPED_EXCLUSION = re.compile(
    r"(is|are)\s+not\s+eligible\s+for\s+(a\s+|an\s+)?bount",
    re.I,
)

_POSITIVE_PAYOUT = re.compile(
    r"(bounty (amounts?|structure|table)|we (award|pay)\b|will pay|paid at triage|"
    r"payout (range|table)|reward amount|rewards? range)",
    re.I,
)

_CODE_ONLY_DOWNGRADE = (
    r"code[- ]only",
    r"without (a )?proof of exploitation",
    r"code review reports?",
    r"assessed at (a )?lower severity",
    r"lower severity level",
    r"static analysis",
)

_DOLLAR = re.compile(r"[$€£]\s?([0-9][0-9,]{1,7})")

_NON_CODE_REPO = re.compile(
    r"(^|/)(\.github|bug-bounty.*|.*-profiles|.*-config|.*-docs|.*-site|.*-website|"
    r".*-examples?|.*-samples?|.*-templates?|awesome-.*|.*-useragent|.*-burp.*|"
    r".*\.github\.io|homebrew-.*)$",
    re.I,
)

SUPPLY_ONLY = re.compile(r"slsa|supply chain|dependency confusion|build service|workflow", re.I)
APP_LOGIC_HINT = re.compile(r"connector|app|application|logic|handler|acl|authz|access control|dls", re.I)

SATURATION_REPORTS = 1500


def policy_disclaims_cash(policy: str) -> Optional[str]:
    """Return the matched disclaimer phrase when *policy* states no cash is paid."""
    if not policy:
        return None
    for pattern in _NO_CASH_PATTERNS:
        match = re.search(pattern, policy, re.I)
        if not match:
            continue
        start = max(0, match.start() - 160)
        window = policy[start : match.end() + 40]
        if _SCOPED_EXCLUSION.search(window) and not re.search(
            r"\b(program|all|entire|any)\b", window[:80], re.I
        ):
            continue
        return match.group(0)
    return None


def severity_ceiling(policy: str) -> Optional[str]:
    """Return the phrase indicating code-only findings are downgraded, if any."""
    for pattern in _CODE_ONLY_DOWNGRADE:
        match = re.search(pattern, policy or "", re.I)
        if match:
            return match.group(0)
    return None


def payout_confidence(record: dict[str, Any]) -> str:
    policy = str(record.get("policy") or "")
    if _DOLLAR.search(policy):
        return "stated"
    if re.search(r"\bbount(y|ies)\b", policy, re.I):
        return "mentioned"
    return "flag"


def max_payout(record: dict[str, Any]) -> int:
    explicit = record.get("max_payout")
    if isinstance(explicit, int) and explicit > 0:
        return explicit
    policy = str(record.get("policy") or "")
    amounts = [int(raw.replace(",", "")) for raw in _DOLLAR.findall(policy) if raw.replace(",", "").isdigit()]
    return max(amounts) if amounts else 0


def auditable_repos(repos: Iterable[str]) -> list[str]:
    out: list[str] = []
    for repo in repos:
        name = repo.strip()
        if not name or "/" not in name:
            continue
        if _NON_CODE_REPO.search(name):
            continue
        name = name.rstrip(".,)")
        if name not in out:
            out.append(name)
    return out


def payout_rank(row: dict[str, Any]) -> tuple:
    count = int(row.get("resolved_report_count") or 0)
    if count >= 100:
        pays = 2
    elif count >= 10:
        pays = 1
    elif count > 0:
        pays = 0
    else:
        pays = -1
    return (
        pays,
        row.get("has_live_surface") is True,
        row.get("code_only_downgrade") is None,
        count <= SATURATION_REPORTS,
        max_payout(row),
        count,
        bool(row.get("has_source")),
    )


def _check_slsa_and_asset_eligibility(
    assets: list[dict[str, Any]],
    handle: str,
    hint: str,
    app_logic: Optional[bool],
) -> tuple[bool, str]:
    eligible_rows = [
        r for r in assets if r.get("eligible_for_bounty") is True or r.get("bounty_eligible") is True
    ]
    if not eligible_rows:
        return False, f"{handle}: no bounty-eligible asset row"
    norm_hint = str(hint or "").strip().lower()
    if norm_hint:
        named = [
            r
            for r in eligible_rows
            if norm_hint in str(r.get("asset_identifier") or r.get("identifier") or "").lower()
        ]
        if named:
            ident = named[0].get("asset_identifier") or named[0].get("identifier")
            return True, f"{handle}: lists {ident!r} as bounty-eligible"

    source_rows = [
        r
        for r in eligible_rows
        if re.search(
            r"source|code|supply|package|github",
            f"{r.get('asset_identifier') or r.get('identifier') or ''} {r.get('asset_type') or ''}",
            re.I,
        )
    ]
    if app_logic is None:
        app_logic = bool(APP_LOGIC_HINT.search(norm_hint))
    if source_rows:
        supply_only = all(
            SUPPLY_ONLY.search(
                str(r.get("instruction") or r.get("asset_identifier") or r.get("identifier") or "")
            )
            for r in source_rows
        )
        if supply_only and app_logic:
            ident = source_rows[0].get("asset_identifier") or source_rows[0].get("identifier")
            return (
                False,
                f"{handle}: covers source only under SLSA supply-chain row ({ident!r}); "
                "build/dependency integrity, not application logic",
            )
        return True, f"{handle}: covers source via {source_rows[0].get('asset_identifier') or source_rows[0].get('identifier')!r}"

    non_wildcard = [
        r for r in eligible_rows if str(r.get("asset_type") or "").upper() != "WILDCARD"
    ]
    if norm_hint or app_logic or not non_wildcard:
        kinds = sorted({str(r.get("asset_type") or "unknown") for r in eligible_rows})
        return (
            False,
            f"{handle}: has no bounty-eligible row naming {hint or 'non-wildcard asset'} "
            f"(eligible rows: {kinds})",
        )
    return True, f"{handle}: asset eligibility verified"


def screen_payability(
    record: dict[str, Any],
    *,
    accepted_currencies: Iterable[str] = DEFAULT_ACCEPTED_CURRENCIES,
    hint: str = "",
    app_logic: Optional[bool] = None,
) -> PayabilityVerdict:
    """Platform-neutral fail-closed cash, disclaimer, currency, and SLSA screen."""
    if not isinstance(record, dict):
        return PayabilityVerdict(eligible=False, reason="not a program record", platform="unknown", handle="?")

    platform = str(record.get("platform") or "hackerone")
    handle = str(record.get("handle") or "?")
    state = str(record.get("submission_state") or record.get("status") or "").lower()
    if state not in ("open", "active"):
        return PayabilityVerdict(
            eligible=False,
            reason=f"{handle}: submission_state={state or 'missing'} (not open/active)",
            platform=platform,
            handle=handle,
        )
    if record.get("rejecting_submissions") or record.get("archived") or record.get("disabled"):
        return PayabilityVerdict(
            eligible=False,
            reason=f"{handle}: program archived, disabled, or rejecting submissions",
            platform=platform,
            handle=handle,
        )

    offers = record.get("offers_bounties")
    if offers is None:
        offers = record.get("bounty")
    if offers is None:
        offers = record.get("cash_paying")
    if offers is not True:
        return PayabilityVerdict(
            eligible=False,
            reason=f"{handle}: does not offer cash bounties",
            platform=platform,
            handle=handle,
        )

    currency = str(record.get("payout_currency") or "USD").strip().upper()
    allowed = {c.strip().upper() for c in accepted_currencies if str(c).strip()}
    if currency not in allowed:
        return PayabilityVerdict(
            eligible=False,
            reason=f"{handle}: payout currency {currency!r} not in accepted currencies {sorted(allowed)}",
            platform=platform,
            handle=handle,
            accepted_currency=currency,
        )

    policy = str(record.get("policy") or record.get("policy_text") or "")
    hit = _policy_disclaimer_blocks(policy)
    if hit:
        return PayabilityVerdict(
            eligible=False,
            reason=f"{handle}: policy disclaims cash ({hit!r})",
            platform=platform,
            handle=handle,
            disclaimers=(hit,),
            accepted_currency=currency,
        )

    resolved = record.get("resolved_report_count")
    if isinstance(resolved, int) and resolved <= 0:
        return PayabilityVerdict(
            eligible=False,
            reason=f"{handle}: resolved_report_count={resolved}",
            platform=platform,
            handle=handle,
            accepted_currency=currency,
        )

    assets = record.get("assets")
    app_logic_ok = True
    if isinstance(assets, list) and assets:
        ok_asset, asset_reason = _check_slsa_and_asset_eligibility(assets, handle, hint, app_logic)
        if not ok_asset:
            return PayabilityVerdict(
                eligible=False,
                reason=asset_reason,
                platform=platform,
                handle=handle,
                accepted_currency=currency,
                app_logic_eligible=False,
            )

    return PayabilityVerdict(
        eligible=True,
        reason=f"{handle}: open, cash-paying ({currency}), policy verified",
        platform=platform,
        handle=handle,
        payout_confidence=payout_confidence(record),
        max_payout=max_payout(record),
        code_only_downgrade=severity_ceiling(policy),
        accepted_currency=currency,
        app_logic_eligible=app_logic_ok,
    )


def _policy_disclaimer_blocks(policy: str) -> Optional[str]:
    """Return the disqualifying disclaimer phrase unless it is a narrow scoped exclusion with positive payout."""
    hit = policy_disclaims_cash(policy)
    if not hit:
        return None
    scoped_family = re.search(r"not eligible for (a |an )?bount", hit, re.I)
    if scoped_family and _POSITIVE_PAYOUT.search(policy):
        return None
    return hit
def verify_policy_quote(raw_page_text: str, quoted_evidence: str) -> bool:
    """Layer-3 anti-hallucination guard: quote must exist in raw page and not disclaim cash."""
    if not raw_page_text or not quoted_evidence or not quoted_evidence.strip():
        return False
    norm_raw = " ".join(raw_page_text.split())
    norm_quote = " ".join(quoted_evidence.split())
    if norm_quote not in norm_raw:
        return False
    if _policy_disclaimer_blocks(raw_page_text) is not None:
        return False
    return True
