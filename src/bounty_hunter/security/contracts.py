"""Unified fail-closed contract gates for the multi-platform bounty pipeline.

Combines:
- ``scout_handoff``: platform-neutral ``handoff.json`` v2 (``platform`` + ``program_key``)
- ``pipeline_guard``: finding packet, ``fix_guard``, evidence hygiene, duplicate check, submission guard
- ``review_guard``: freshness vs research, verdict parsing, distinct model family check
- ``second_opinion``: freshness vs review & >= 2 distinct non-reviewer model families concurring
- ``submit_gate``: cash + pipeline + review + 2nd opinion + fresh, unconsumed, ``scope_hash``-bound owner approval
- Board lineage checks backed by :mod:`bounty_hunter.security.board_store` (zero Hermes imports)
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from bounty_hunter.security import board_store, fix_guard, scope_guard

HANDOFF_NAME = "handoff.json"
SCOPE_NAME = "scope.json"
VERDICT_NAMES = ("review.md", "review.json")
DECISIONS = ("pass", "reject")
SECOND_OPINION_NAMES = ("second-opinion.md", "second-opinion.json")
MIN_SECOND_OPINION_FAMILIES = 2

DEDICATED_BOARD = board_store.DEDICATED_BOARD
ROLES = ("scout", "researcher", "reviewer")
ASSIGNEES = {"scout": "bounty-scout", "researcher": "bounty", "reviewer": "bounty-reviewer"}
TERMINAL_STATUSES = ("done", "archived")
DISPATCHABLE = ("ready", "running")
SYNTHETIC_PREFIX = "synthetic-"
MAX_REVIEW_AGE = timedelta(hours=24)
MAX_SCOPE_AGE = scope_guard.MAX_SCOPE_AGE

KEY_RE = re.compile(r"^(?P<role>[a-z]+):(?P<case>[A-Za-z0-9][A-Za-z0-9._-]{0,127})\Z")
CASE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def _default_workspace() -> Path:
    return Path(os.environ.get("BOUNTY_WORKSPACE", str(Path.home() / "bounty-workspace")))


class ContractDenied(ValueError):
    """Any contract gate failed. Callers must stop, never reroute."""


# Compatibility error aliases
HandoffError = ContractDenied
HandoffDenied = ContractDenied
InvalidPacket = ContractDenied


def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _deny(message: str) -> None:
    raise ContractDenied(message)


def _require(condition: Any, message: str) -> None:
    if not condition:
        raise ContractDenied(message)


def scope_hash(scope: dict[str, Any]) -> str:
    """Stable SHA-256 digest of ``scope`` bound into owner approvals."""
    return scope_guard.scope_hash(scope)


def parse_time(value: Any, label: str) -> datetime:
    try:
        return scope_guard.parse_time(value, label)
    except ValueError as exc:
        raise ContractDenied(str(exc)) from exc


def _load_json(path: Path) -> dict[str, Any]:
    if path.is_symlink():
        raise ContractDenied(f"{path.name}: must not be a symlink")
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ContractDenied(f"{path.name}: cannot read valid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise ContractDenied(f"{path.name}: expected JSON object")
    return obj


# --- 1. Scout handoff (v2 platform-neutral) --------------------------------


def _resolve_selected_platform(selected: dict[str, Any]) -> str:
    raw_platform = selected.get("platform")
    if raw_platform is not None:
        _require(
            isinstance(raw_platform, str) and bool(scope_guard.PLATFORM_RE.fullmatch(raw_platform)),
            f"selected.platform must be a lowercase slug, got {raw_platform!r}",
        )
        return raw_platform
    url = selected.get("url")
    _require(_nonempty(url), "selected.url is required")
    u = urlsplit(str(url))
    host = (u.hostname or "").lower()
    if u.scheme == "https" and host in scope_guard.HACKERONE_HOSTS:
        return "hackerone"
    raise ContractDenied(
        f"selected.platform is required when selected.url is not on hackerone.com: {url!r}"
    )


def verify_scout_handoff(case_dir: Path | str, case: str) -> dict[str, Any]:
    """Verify ``handoff.json`` v2 and sibling ``scope.json``, or raise ContractDenied."""
    case_dir = Path(case_dir)
    path = case_dir / HANDOFF_NAME
    _require(path.is_file(), f"no {HANDOFF_NAME} in {case_dir}")
    data = _load_json(path)
    _require("selected" in data, f"{HANDOFF_NAME} must have a 'selected' key")
    _require(
        data.get("idempotency_key") == f"scout:{case}",
        f"idempotency_key must be 'scout:{case}', got {data.get('idempotency_key')!r}",
    )

    selected = data["selected"]
    if selected is None:
        reason = data.get("reason")
        _require(
            _nonempty(reason),
            "a run with no selection must record a non-empty 'reason'",
        )
        return data

    _require(isinstance(selected, dict), "'selected' must be null or an object")
    _require(_nonempty(selected.get("program")), "selected.program must be a name")
    url = selected.get("url")
    _require(isinstance(url, str) and url.startswith("https://"), "selected.url must be an https URL")
    _require(selected.get("cash_paying") is True, "a selected program must be cash-paying")
    _require(selected.get("bounty_eligible") is True, "a selected program must be bounty-eligible")

    platform = _resolve_selected_platform(selected)
    pkey = selected.get("program_key")
    if pkey is not None:
        _require(
            isinstance(pkey, str) and ":" in pkey,
            f"selected.program_key must be '<platform>:<handle>', got {pkey!r}",
        )
        key_plat, key_handle = pkey.split(":", 1)
        _require(
            key_plat == platform and bool(scope_guard.HANDLE_RE.fullmatch(key_handle)),
            f"selected.program_key {pkey!r} disagrees with platform {platform!r}",
        )

    candidates = data.get("candidates_considered", [])
    _require(isinstance(candidates, list), "candidates_considered must be a list")

    scope_path = case_dir / SCOPE_NAME
    _require(scope_path.is_file(), f"no {SCOPE_NAME} beside {HANDOFF_NAME}")
    scope = _load_json(scope_path)
    _require(scope.get("allow_active_testing") is False, "a Scout handoff must not authorize active testing")
    _require(scope.get("in_scope") == [], "a Scout handoff must leave in_scope empty")
    parse_time(scope.get("verified_at"), f"{SCOPE_NAME}.verified_at")

    try:
        scope_platform = scope_guard.infer_platform(scope)
    except ValueError as exc:
        raise ContractDenied(str(exc)) from exc
    _require(
        scope_platform == platform,
        f"scope platform {scope_platform!r} disagrees with handoff platform {platform!r}",
    )
    if pkey is not None and scope.get("program_key") is not None:
        _require(
            scope.get("program_key") == pkey,
            f"scope program_key {scope.get('program_key')!r} disagrees with {pkey!r}",
        )
    return data


def verify_handoff_or_explain(case_dir: Path | str, case: str) -> tuple[bool, str]:
    try:
        data = verify_scout_handoff(case_dir, case)
    except ContractDenied as exc:
        return False, str(exc)
    selected = data.get("selected")
    if selected is None:
        return True, f"zero findings: {data.get('reason')}"
    return True, f"handoff -> {selected.get('program')} ({selected.get('url')})"


# --- 2. Cash eligibility ---------------------------------------------------


def _check_source_only(scope: dict[str, Any]) -> None:
    if scope.get("allow_active_testing") is not False:
        _deny("allow_active_testing must be exactly false for a source-only scope")
    if scope.get("in_scope") != []:
        _deny("source-only scope must not authorize in-scope HTTP hostnames")
    if scope.get("out_of_scope", []) != []:
        _deny("source-only scope must not carry HTTP out-of-scope hostnames")
    assets = scope.get("eligible_http_assets", [])
    if assets not in ([], None):
        _deny("source-only scope must not authorize HTTP assets")
    probe = dict(scope, eligible_http_assets=[])
    scope_guard.cash_eligible(probe)
    sources = scope.get("source_assets")
    if not isinstance(sources, list) or not sources:
        _deny("source-only scope requires at least one pinned source asset")
    for item in sources:
        if not isinstance(item, dict):
            _deny("each source asset must be an object")
        if item.get("bounty_eligible") is not True:
            _deny(f"source asset {item.get('url')!r} is not explicitly bounty-eligible")
        if not _nonempty(item.get("ref")):
            _deny(f"source asset {item.get('url')!r} is not pinned to a ref")


def check_cash(
    scope: dict[str, Any],
    now: datetime | None = None,
    max_age: timedelta = MAX_SCOPE_AGE,
) -> bool:
    """Verified cash-paying program with fresh scope (including ``ends_at`` expiry)."""
    if not isinstance(scope, dict):
        _deny("scope must be an object")
    try:
        scope_guard.validate_scope(scope)
        scope_guard.check_fresh(scope, now=now, max_age=max_age)
        if scope.get("allow_active_testing") is True:
            scope_guard.cash_eligible(scope)
            scope_guard.eligible_assets(scope)
        else:
            _check_source_only(scope)
    except ContractDenied:
        raise
    except (ValueError, TypeError) as exc:
        _deny(f"cash eligibility not verified: {exc}")
    if scope.get("status") != "active":
        _deny(f"program status is {scope.get('status')!r}, not active")
    if scope.get("cash_bounty_verified") is not True:
        _deny("cash_bounty_verified must be true")
    return True


# --- 3. Pipeline guard (finding packet + fix_guard + evidence + submission) -


def _checked_evidence_file(root: Path, value: Any) -> Path:
    if not _nonempty(value):
        _deny("evidence path must be a nonempty relative string")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != "evidence":
        _deny(f"evidence path must remain in evidence/: {value!r}")
    realroot = root.resolve(strict=True)
    candidate = root / path
    if candidate.is_symlink():
        _deny(f"evidence path must not be a symlink: {value!r}")
    try:
        real = candidate.resolve(strict=True)
        real.relative_to(realroot / "evidence")
        if not real.is_file() or real.stat().st_size == 0:
            _deny(f"evidence is missing, empty or not a file: {value}")
    except (OSError, ValueError) as exc:
        raise ContractDenied(f"evidence missing or escapes evidence directory: {value}") from exc
    return real


def check_pipeline(
    case_dir: Path | str,
    finding_dir: Path | str,
    now: datetime | None = None,
    max_age: timedelta = MAX_SCOPE_AGE,
) -> str:
    """Validate finding packet under ``case_dir/findings/``, returning ``finding.id``."""
    case, fdir = Path(case_dir), Path(finding_dir)
    try:
        case_real = case.resolve(strict=True)
        finding_real = fdir.resolve(strict=True)
        finding_real.relative_to(case_real / "findings")
    except (OSError, ValueError) as exc:
        raise ContractDenied("finding must exist beneath the case findings directory") from exc

    scope = _load_json(case_real / SCOPE_NAME)
    try:
        scope_guard.validate_scope(scope)
        scope_guard.check_fresh(scope, now=now or datetime.now(timezone.utc), max_age=max_age)
    except (ValueError, TypeError) as exc:
        raise ContractDenied(f"invalid or stale scope: {exc}") from exc
    if scope["status"] != "active":
        _deny("case scope is not active")
    if scope.get("cash_paying") is not True or not _nonempty(scope.get("policy_evidence")):
        _deny("case lacks verified cash-paying policy evidence")
    if scope.get("cash_bounty_verified") is not True:
        _deny("case lacks verified cash bounty eligibility")

    finding = _load_json(finding_real / "finding.json")
    if finding.get("bounty_eligible") is not True:
        _deny("asset lacks verified bounty eligibility")

    if (finding_real / fix_guard.PATCH_NAME).exists() or (finding_real / fix_guard.FIX_NAME).exists():
        try:
            fix_guard.verify_fix(finding_real)
        except fix_guard.FixError as exc:
            raise ContractDenied(f"fix packet invalid: {exc}") from exc

    for key in ("id", "title", "asset", "scope_entry", "summary", "confirmed_impact"):
        if not _nonempty(finding.get(key)):
            _deny(f"finding.{key} must be a nonempty string")
    if finding["id"] != finding_real.name:
        _deny("finding.id must match its directory name")

    steps = finding.get("reproduction_steps")
    if not isinstance(steps, list) or not steps or not all(_nonempty(x) for x in steps):
        _deny("finding.reproduction_steps must be a nonempty string list")

    duplicate = finding.get("duplicate_check")
    if not isinstance(duplicate, dict) or duplicate.get("status") != "completed":
        _deny("finding duplicate check is incomplete")
    queries = duplicate.get("queries")
    if not isinstance(queries, list) or not queries or not all(_nonempty(q) for q in queries):
        _deny("duplicate check requires recorded queries")
    if not _nonempty(duplicate.get("sources")) or not _nonempty(duplicate.get("results")):
        _deny("duplicate check requires sources and results")

    asset = finding["asset"]
    sources = {x["url"]: x["ref"] for x in scope["source_assets"]}
    if asset in sources:
        if not _nonempty(sources[asset]):
            _deny("source asset must have a pinned ref before submission")
        if finding["scope_entry"] != asset:
            _deny("source scope_entry must equal the official source URL")
    else:
        try:
            host = scope_guard.authorize(scope, asset, now=now, max_age=max_age)
        except (ValueError, TypeError) as exc:
            raise ContractDenied(f"asset outside HTTP scope: {exc}") from exc
        entry = finding["scope_entry"]
        if entry not in scope["in_scope"] or not scope_guard.matches(host, entry):
            _deny("scope_entry does not authorize the asset")

    evidence = finding.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        _deny("finding.evidence must be a nonempty path list")
    for item in evidence:
        _checked_evidence_file(finding_real, item)

    for name in ("report.md", "reproduction.md"):
        p = finding_real / name
        if p.is_symlink() or not p.is_file() or p.stat().st_size == 0:
            _deny(f"{name} must be a nonempty regular file")

    review = _load_json(finding_real / "review.json")
    if review.get("finding_id") != finding["id"] or review.get("verdict") != "pass":
        _deny("review must pass for this finding")
    for key in (
        "independent_reproduction",
        "scope_confirmed",
        "duplicate_check_confirmed",
        "evidence_confirmed",
    ):
        if review.get(key) is not True:
            _deny(f"review.{key} must be true")
    if not _nonempty(review.get("notes")):
        _deny("review notes are required")

    submission_path = finding_real / "submission.json"
    if submission_path.exists() or submission_path.is_symlink():
        if submission_path.is_symlink():
            _deny("submission.json must not be a symlink")
        submission = _load_json(submission_path)
        if submission.get("status") != "draft":
            _deny("submission is not draft: retry or submission is blocked")
        if "attempted_at" in submission:
            _deny("draft has a submission attempt marker; automatic retry is blocked")

    return finding["id"]


# --- 4. Review guard & model-family independence --------------------------


def infer_model_family(model_name: str, provider_or_family: str | None = None) -> str:
    """Normalize a model family identifier from an explicit family or model name."""
    prov = (provider_or_family or "").strip().lower()
    known_families = {
        "anthropic",
        "openai",
        "google",
        "deepseek",
        "qwen",
        "meta",
        "mistral",
        "zhipu",
        "xai",
        "cohere",
    }
    if prov in known_families:
        return prov
    m = (model_name or "").strip().lower()
    if any(tok in m for tok in ("claude",)):
        return "anthropic"
    if any(tok in m for tok in ("gpt-", "gpt4", "gpt5", "gpt6", "o1-", "o3-", "o4-", "codex")) or m in ("o1", "o3", "o4"):
        return "openai"
    if "gemini" in m:
        return "google"
    if "deepseek" in m:
        return "deepseek"
    if "qwen" in m:
        return "qwen"
    if "llama" in m:
        return "meta"
    if "mistral" in m or "mixtral" in m:
        return "mistral"
    if "glm" in m:
        return "zhipu"
    if "grok" in m:
        return "xai"
    return prov or m


def _newest(paths: list[Path]) -> tuple[float, Path] | None:
    newest: tuple[float, Path] | None = None
    for path in paths:
        try:
            stamp = path.stat().st_mtime
        except OSError:
            continue
        if newest is None or stamp > newest[0]:
            newest = (stamp, path)
    return newest


def _decision_from_lines(raw: str) -> str:
    lines = [line.strip().lstrip("#>-*+> \t").strip() for line in raw.splitlines()]
    for index, cleaned in enumerate(lines):
        if not cleaned.lower().startswith("decision"):
            continue
        rest = cleaned[len("decision") :].lstrip(" :*-—–\t").strip()
        if rest:
            word = rest.split()[0].strip("*:.,;").lower()
            if word in DECISIONS:
                return word
            continue
        for follow in lines[index + 1 : index + 3]:
            word = follow.strip("*:.,;").lower()
            if word in DECISIONS:
                return word
    return ""


def read_review_verdict(case_dir: Path | str) -> tuple[str | None, Any]:
    """Return ``('pass'|'reject', path)`` or ``(None, reason)``. Never raises."""
    cdir = Path(case_dir)
    if not cdir.is_dir():
        return None, f"case directory {cdir} does not exist"
    found = _newest([cdir / name for name in VERDICT_NAMES if (cdir / name).exists()])
    if found is None:
        return None, "no review.md or review.json -- reviewer finished without recording a decision"
    stamp, path = found
    research = _newest(
        [
            p
            for p in (
                cdir / "verdict.md",
                cdir / "fix.json",
                cdir / "finding" / "fix.json",
            )
            if p.exists()
        ]
    )
    if research is not None and stamp < research[0]:
        return (
            None,
            f"{path.name} predates the research it judges (written before {time.ctime(research[0])})",
        )
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return None, f"{path.name} is unreadable: {exc}"
    if not raw.strip():
        return None, f"{path.name} is empty"
    if path.suffix == ".json":
        try:
            data = json.loads(raw)
        except ValueError as exc:
            return None, f"{path.name} is not valid JSON: {exc}"
        if not isinstance(data, dict):
            return None, f"{path.name} must be a JSON object"
        decision = str(data.get("decision") or data.get("verdict") or "").strip().lower()
    else:
        decision = _decision_from_lines(raw)
    for word in DECISIONS:
        if decision.startswith(word):
            return word, path
    return None, f'{path.name} records no decision -- expected "DECISION: PASS" or "DECISION: REJECT"'


def check_review(
    review: dict[str, Any],
    case_id: str,
    author: str,
    *,
    now: datetime | None = None,
    max_age: timedelta = MAX_REVIEW_AGE,
    researcher_family: str | None = None,
    require_distinct_family: bool = False,
) -> str:
    """Validate independent passing review, freshness, and distinct model family."""
    if not isinstance(review, dict):
        _deny("review record is missing")
    if review.get("verdict") != "pass":
        _deny("review verdict is not pass")
    if review.get("case_id") != case_id:
        _deny("review is for a different case")
    reviewer = review.get("reviewer")
    if not _nonempty(reviewer):
        _deny("review.reviewer must name the reviewing profile")
    if reviewer == author:
        _deny(f"review is not independent: {reviewer} authored the work")
    if reviewer != ASSIGNEES["reviewer"]:
        _deny(f"review must come from {ASSIGNEES['reviewer']!r}, not {reviewer!r}")
    if review.get("independent") is not True:
        _deny("review.independent must be true")
    for key in (
        "independent_reproduction",
        "scope_confirmed",
        "duplicate_check_confirmed",
        "evidence_confirmed",
    ):
        if review.get(key) is not True:
            _deny(f"review.{key} must be true")
    if not _nonempty(review.get("notes")):
        _deny("review notes are required")

    res_fam = researcher_family or review.get("researcher_family")
    rev_fam = review.get("reviewer_family")
    if res_fam is not None or rev_fam is not None or require_distinct_family:
        if res_fam is not None and rev_fam is not None:
            if str(res_fam).strip().lower() == str(rev_fam).strip().lower():
                _deny(
                    f"review is not independent: reviewer_family {rev_fam!r} matches "
                    f"researcher_family {res_fam!r}"
                )
        elif require_distinct_family or res_fam is not None:
            _deny("review.reviewer_family is required to prove cross-family independence")

    reviewed = parse_time(review.get("reviewed_at"), "review.reviewed_at")
    age = (now or datetime.now(timezone.utc)) - reviewed
    if age < timedelta(0) or age > max_age:
        _deny(f"review is stale or in the future (age {age}); re-review before submission")
    return reviewer


# --- 5. Second opinion freshness & >=2 distinct-family gate ---------------


def second_opinion_verdict(text: str) -> str:
    """An explicit but empty or malformed verdict cannot count as concurrence."""
    lines = [line.strip().upper() for line in text.splitlines()
             if line.strip().upper().startswith("SECOND OPINION:")]
    if not lines:
        return ""
    return "CONCUR" if lines == ["SECOND OPINION: CONCUR"] else "DISSENT"


def _parse_second_opinion_md(text: str) -> list[dict[str, str]]:
    sections: list[dict[str, str]] = []
    current_model = ""
    current_hint = ""
    current_lines: list[str] = []
    header_re = re.compile(r"^##\s+([^\s(]+)\s*(?:\(([^)]+)\))?(.*)$")

    def flush() -> None:
        if not current_model:
            return
        body = "\n".join(current_lines)
        verdict = second_opinion_verdict(body)
        family = infer_model_family(current_model, current_hint)
        sections.append(
            {
                "model": current_model,
                "family": family,
                "verdict": verdict,
                "unavailable": ("UNAVAILABLE" in current_hint.upper()) or (not verdict and not body.strip()),
            }
        )

    for line in text.splitlines():
        m = header_re.match(line.strip())
        if m:
            flush()
            current_model = m.group(1).strip()
            current_hint = ((m.group(2) or "") + " " + (m.group(3) or "")).strip()
            current_lines = []
        else:
            current_lines.append(line)
    flush()
    return sections


def check_second_opinion(
    case_dir: Path | str,
    *,
    finding_dir: Path | str | None = None,
    reviewer_family: str | None = None,
    min_families: int = MIN_SECOND_OPINION_FAMILIES,
) -> list[str]:
    """Verify second-opinion exists, is newer than the review, has no DISSENT, and >= 2 distinct families concur."""
    cdir = Path(case_dir)
    review_candidates = [cdir / name for name in VERDICT_NAMES if (cdir / name).exists()]
    if finding_dir is not None:
        fdir = Path(finding_dir)
        review_candidates.extend(fdir / name for name in VERDICT_NAMES if (fdir / name).exists())
    review = _newest(review_candidates)
    if review is None:
        _deny("no review.md or review.json to second-guess")
    opinion = _newest([cdir / name for name in SECOND_OPINION_NAMES if (cdir / name).exists()])
    if opinion is None:
        _deny("missing second-opinion.md / second-opinion.json")
    if opinion[0] < review[0]:
        _deny(f"{opinion[1].name} predates the review ({review[1].name}); stale second opinion")

    op_path = opinion[1]
    raw = op_path.read_text(encoding="utf-8", errors="replace")
    if not raw.strip():
        _deny(f"{op_path.name} is empty")

    if op_path.suffix == ".json":
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            raise ContractDenied(f"{op_path.name} is invalid JSON: {exc}") from exc
        entries = payload.get("opinions") if isinstance(payload, dict) else None
        _require(isinstance(entries, list) and entries, f"{op_path.name} has no opinions")
        sections = [
            {
                "model": str(e.get("model", "")),
                "family": infer_model_family(str(e.get("model", "")), str(e.get("family") or e.get("provider") or "")),
                "verdict": str(e.get("verdict", "")).strip().upper(),
                "unavailable": bool(e.get("unavailable")),
            }
            for e in entries
            if isinstance(e, dict)
        ]
    else:
        sections = _parse_second_opinion_md(raw)

    rev_fam = reviewer_family.strip().lower() if isinstance(reviewer_family, str) and reviewer_family.strip() else None
    concurring_families: list[str] = []
    for sec in sections:
        if sec.get("unavailable"):
            continue
        verdict = sec.get("verdict", "")
        if verdict == "DISSENT":
            _deny(f"second opinion dissented ({sec.get('model') or 'unknown'})")
        if verdict != "CONCUR":
            continue
        fam = (sec.get("family") or "").strip().lower()
        if not fam:
            continue
        if rev_fam and fam == rev_fam:
            continue
        if fam not in concurring_families:
            concurring_families.append(fam)

    if len(concurring_families) < min_families:
        _deny(
            f"second opinion requires >= {min_families} distinct non-reviewer model families "
            f"concurring, got {len(concurring_families)} ({concurring_families})"
        )
    return concurring_families


# --- 6. Owner approval & submit_gate --------------------------------------


def check_submission_approval(
    approval: dict[str, Any],
    case_id: str,
    finding_id: str,
    *,
    expected_scope_hash: str | None = None,
    now: datetime | None = None,
    max_age: timedelta = MAX_REVIEW_AGE,
) -> str:
    """Validate fresh, unconsumed, scope_hash-bound per-report owner approval."""
    if not isinstance(approval, dict):
        _deny("submission requires a specific owner approval record")
    if approval.get("approver") != "owner":
        _deny("submission approval must come from the owner")
    if approval.get("case_id") != case_id or approval.get("finding_id") != finding_id:
        _deny("approval does not name this exact case and finding")
    if approval.get("action") != "submit-public-report":
        _deny("approval must authorize submit-public-report")
    if approval.get("approved") is not True:
        _deny("approval.approved must be true")
    if not _nonempty(approval.get("approval_id")):
        _deny("approval must carry a unique approval_id")
    if approval.get("consumed") is True:
        _deny("approval was already consumed by a prior submission")
    if not _nonempty(approval.get("scope_hash")):
        _deny("approval must pin the scope_hash it was granted against")
    if expected_scope_hash is not None and approval.get("scope_hash") != expected_scope_hash:
        _deny("approval scope_hash does not match the current scope")
    approved = parse_time(approval.get("approved_at"), "approval.approved_at")
    age = (now or datetime.now(timezone.utc)) - approved
    if age < timedelta(0) or age > max_age:
        _deny(f"approval is stale or in the future (age {age}); ask the owner again")
    return approval["approval_id"]


def consume_approval(
    approval: dict[str, Any],
    *,
    path: Path | str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Mark an approval record as consumed so it cannot be reused."""
    _require(isinstance(approval, dict), "approval must be a dict")
    _require(approval.get("consumed") is not True, "approval is already consumed")
    approval["consumed"] = True
    approval["consumed_at"] = (now or datetime.now(timezone.utc)).isoformat()
    if path is not None:
        Path(path).write_text(json.dumps(approval, indent=2) + "\n", encoding="utf-8")
    return approval


def submit_gate(
    case_dir: Path | str,
    finding_dir: Path | str,
    review: dict[str, Any],
    approval: dict[str, Any],
    case_id: str,
    author: str,
    *,
    now: datetime | None = None,
    second_opinion_required: bool = True,
    researcher_family: str | None = None,
    require_distinct_family: bool = True,
) -> tuple[str, str]:
    """Full fail-closed submission gate. Returns ``(finding_id, approval_id)``; never submits."""
    cdir = Path(case_dir)
    scope = _load_json(cdir / SCOPE_NAME)
    check_cash(scope, now=now)
    finding_id = check_pipeline(cdir, finding_dir, now=now)
    check_review(
        review,
        case_id,
        author,
        now=now,
        researcher_family=researcher_family,
        require_distinct_family=require_distinct_family,
    )
    if second_opinion_required:
        rev_fam = review.get("reviewer_family")
        if not _nonempty(rev_fam):
            _deny("review.reviewer_family is required when second_opinion_required=True")
        check_second_opinion(
            cdir,
            finding_dir=finding_dir,
            reviewer_family=rev_fam,
        )
    expected_hash = scope_hash(scope)
    approval_id = check_submission_approval(
        approval,
        case_id,
        finding_id,
        expected_scope_hash=expected_hash,
        now=now,
    )
    return finding_id, approval_id


# --- 7. Board binding & lineage (board_store only, zero Hermes imports) ---


def check_board(board: str) -> str:
    if not _nonempty(board):
        _deny("board must be a nonempty string")
    if board != DEDICATED_BOARD:
        _deny(f"handoffs require the dedicated board {DEDICATED_BOARD!r}, not {board!r}")
    return board


def bound_db_path(conn: sqlite3.Connection) -> Path:
    try:
        rows = conn.execute("PRAGMA database_list").fetchall()
    except sqlite3.Error as exc:
        raise ContractDenied(f"cannot inspect the board connection: {exc}") from exc
    for row in rows:
        if row[1] == "main":
            if not _nonempty(row[2]):
                _deny("board connection has no on-disk database; refusing in-memory board")
            return Path(row[2]).expanduser().resolve()
    _deny("board connection exposes no main database")
    raise AssertionError("unreachable")


def check_bound(conn: sqlite3.Connection, board: str = DEDICATED_BOARD) -> Path:
    check_board(board)
    expected = board_store.dedicated_db_path(board)
    actual = bound_db_path(conn)
    if actual != expected:
        _deny(
            f"connection is not bound to the dedicated board {board!r}: "
            f"opened {str(actual)!r}, expected {str(expected)!r}"
        )
    return actual


def open_board(board: str = DEDICATED_BOARD) -> sqlite3.Connection:
    check_board(board)
    if not board_store.board_exists(board):
        _deny(f"dedicated board {board!r} does not exist; it must be created explicitly")
    try:
        conn = board_store.connect(board=board)
    except (OSError, sqlite3.Error, ValueError) as exc:
        raise ContractDenied(f"cannot open the dedicated board {board!r}: {exc}") from exc
    try:
        check_bound(conn, board)
    except BaseException:
        conn.close()
        raise
    return conn


def check_workspace(workspace_kind: str, workspace_path: str, root: Path | None = None) -> Path:
    base = root if root is not None else _default_workspace()
    if workspace_kind != "dir":
        _deny(f"workspace must be a persistent dir workspace, not {workspace_kind!r}")
    if not _nonempty(workspace_path):
        _deny("workspace_path must be a nonempty absolute path")
    path = Path(workspace_path)
    if not path.is_absolute():
        _deny(f"workspace_path must be absolute, not {workspace_path!r}")
    if ".." in path.parts:
        _deny(f"workspace_path must not contain dot segments: {workspace_path!r}")
    try:
        path.relative_to(Path(base))
    except ValueError as exc:
        raise ContractDenied(f"workspace_path must stay under {base}: {workspace_path!r}") from exc
    return path


def idempotency_key(role: str, case_id: str) -> str:
    if role not in ROLES:
        _deny(f"unknown role {role!r}")
    if not _nonempty(case_id) or not CASE_ID_RE.fullmatch(case_id):
        _deny(f"case id must be a safe identifier, not {case_id!r}")
    return f"{role}:{case_id}"


def check_key(role: str, case_id: str, key: str | None) -> str:
    expected = idempotency_key(role, case_id)
    if key != expected:
        _deny(f"idempotency key must be {expected!r}, not {key!r}")
    return expected


def parse_key(key: str | None) -> tuple[str, str]:
    match = KEY_RE.fullmatch(key or "")
    if not match or match.group("role") not in ROLES:
        _deny(f"malformed handoff idempotency key: {key!r}")
    assert match is not None
    return match.group("role"), match.group("case")


def is_synthetic(case_id: str) -> bool:
    return isinstance(case_id, str) and case_id.startswith(SYNTHETIC_PREFIX)


def check_inactive_synthetic(case_id: str, statuses: list[str] | tuple[str, ...]) -> bool:
    if not is_synthetic(case_id):
        return False
    if not isinstance(statuses, (list, tuple)) or not statuses:
        _deny(f"synthetic case {case_id} has no cards to prove inactivity")
    live = [s for s in statuses if s in DISPATCHABLE]
    if live:
        _deny(f"synthetic case {case_id} is active ({live[0]}); it must stay inactive")
    return True


def _independent_cases(parsed: list[tuple[dict[str, Any], str, str]]) -> set[str]:
    exact = {key_case for _, _, key_case in parsed}
    return {
        key_case
        for key_case in exact
        if not any(key_case != other and key_case.startswith(other + "-") for other in exact)
    }


def _linked_to(card_id: str, member_ids: list[str], links: list[tuple[str, str]]) -> bool:
    others = set(member_ids) - {card_id}
    return any((card_id, other) in links or (other, card_id) in links for other in others)


def _belongs_to_case(
    card: dict[str, Any],
    key_case: str,
    case_id: str,
    other_cases: set[str],
    links: list[tuple[str, str]],
    members: list[dict[str, Any]],
) -> bool:
    if key_case == case_id or not key_case.startswith(case_id + "-") or key_case in other_cases:
        return False
    workspace = card.get("workspace_path")
    if _nonempty(workspace):
        try:
            name = Path(workspace).name
        except (TypeError, ValueError):
            name = ""
        if name == key_case:
            return False
    if _linked_to(card["id"], [other["id"] for other in members], links):
        return True
    if not members:
        return True
    return any(_nonempty(workspace) and workspace == other.get("workspace_path") for other in members)


def check_handoff(
    conn: sqlite3.Connection,
    case_id: str,
    author: str,
    *,
    root: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Validate Scout -> Researcher -> Reviewer lineage on the bound ``bug-bounty`` board."""
    check_bound(conn, DEDICATED_BOARD)
    cards = [
        dict(row)
        for row in conn.execute(
            "SELECT id, title, status, assignee, workspace_kind, workspace_path, idempotency_key FROM tasks"
        ).fetchall()
    ]
    links = [
        (row["parent_id"], row["child_id"])
        for row in conn.execute("SELECT parent_id, child_id FROM task_links").fetchall()
    ]
    if not _nonempty(case_id) or not CASE_ID_RE.fullmatch(case_id):
        _deny(f"case id must be a safe identifier, not {case_id!r}")

    parsed: list[tuple[dict[str, Any], str, str]] = []
    for card in cards:
        key = card.get("idempotency_key")
        if not key:
            continue
        try:
            parsed.append((card, *parse_key(key)))
        except ContractDenied:
            continue

    other_cases = _independent_cases(parsed) - {case_id}
    found: dict[str, dict[str, Any]] = {}
    for card, role, key_case in parsed:
        if key_case == case_id:
            if role in found:
                _deny(f"case {case_id} has more than one {role} card; lineage is ambiguous")
            found[role] = card

    members = list(found.values())
    for card, role, key_case in parsed:
        if key_case == case_id:
            continue
        if not _belongs_to_case(card, key_case, case_id, other_cases, links, members):
            continue
        if role in found:
            _deny(f"case {case_id} has more than one {role} card; lineage is ambiguous")
        found[role] = card

    missing = [r for r in ROLES if r not in found]
    if missing:
        _deny(f"case {case_id} is missing handoff card(s): {', '.join(missing)}")

    edges = set(links)
    for parent, child in (("scout", "researcher"), ("researcher", "reviewer")):
        if (found[parent]["id"], found[child]["id"]) not in edges:
            _deny(f"case {case_id} lacks the {parent} -> {child} parent/child link")

    ids = {card["id"]: role for role, card in found.items()}
    expected_parent = {"researcher": found["scout"]["id"], "reviewer": found["researcher"]["id"]}
    for parent_id, child_id in links:
        if child_id not in ids:
            continue
        role = ids[child_id]
        if role == "scout" or parent_id != expected_parent[role]:
            _deny(f"case {case_id} {role} card has an unexpected parent ({parent_id})")

    for role, card in found.items():
        check_key(role, case_id, card.get("idempotency_key"))
        if card.get("assignee") != ASSIGNEES[role]:
            _deny(f"{role} card has assignee {card.get('assignee')!r}, not {ASSIGNEES[role]!r}")
        check_workspace(card["workspace_kind"], card["workspace_path"], root=root)

    if author == ASSIGNEES["reviewer"]:
        _deny(f"review is not independent: {author} is the reviewer for this case")
    check_inactive_synthetic(case_id, [c["status"] for c in found.values()])
    if found["reviewer"]["status"] not in TERMINAL_STATUSES:
        _deny(f"reviewer card is {found['reviewer']['status']}, not done")
    return found
