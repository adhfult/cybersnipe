"""Deterministic, code-owned finding quality gate (P1).

Independent of any LLM.  Validates a ``finding.json`` mapping (plus resolved
evidence paths / optional PoC output), computes an evidence tier, enforces
severity caps without silently upgrading, rejects self-rated title labels and
incomplete duplicate checks, emits lint warnings, and produces a deterministic
0-100 score.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

SEVERITIES = ("info", "low", "medium", "high", "critical")
_SEVERITY_RANK = {sev: idx for idx, sev in enumerate(SEVERITIES)}

TIER_CAPS = {0: "info", 1: "medium", 2: "high", 3: "critical"}

_PRIORITY_TOKEN = (
    r"(?:p[0-9]+|sev(?:erity)?[\s_-]*[0-9]+|critical|high|medium|low|info(?:rmational)?)"
)
_TITLE_PREFIX_RE = re.compile(
    r"^\s*(?:[\[\(]\s*" + _PRIORITY_TOKEN + r"\s*[\]\)]|" + _PRIORITY_TOKEN + r"\s*[:：\-–—]\s*)",
    re.I,
)
_TITLE_BRACKET_RE = re.compile(
    r"[\[\(]\s*(?:p[0-9]+|critical|high|medium|low|info(?:rmational)?)\s*[\]\)]",
    re.I,
)
_TITLE_P_RE = re.compile(r"^\s*p[0-9]+\b", re.I)

_TAG_WORD_RE = (
    r"(?:command[\s_-]?output|poc[\s_-]?output|tool[\s_-]?output|"
    r"terminal[\s_-]?output|reproduced[\s_-]?output|command|poc)"
)
_EVIDENCE_PREFIX_RE = re.compile(r"^(" + _TAG_WORD_RE + r")\s*[:|]\s*(.+)$", re.I)
_EVIDENCE_SUFFIX_RE = re.compile(r"^(.+?)\s*(?:[\[\(]\s*(" + _TAG_WORD_RE + r")\s*[\]\)])\s*$", re.I)
_EVIDENCE_COLON_RE = re.compile(r"^(.+?)\s*[|]\s*(" + _TAG_WORD_RE + r")\s*$", re.I)

_COUNT_CLAIM_RE = re.compile(
    r"\b\d[\d,]*(?:\.\d+)?(?:\s*(?:k|m|bn|million|thousand|billion))?\+?\s+"
    r"(?:users?|accounts?|records?|customers?|hosts?|domains?|endpoints?|files?|"
    r"requests?|transactions?|devices?|sites?|subdomains?|instances?|rows?|items?|"
    r"people|victims?|credentials?|organi[sz]ations?|orgs?|tenants?|projects?|"
    r"repositor(?:y|ies)|repos?|orders?|payments?|cards?|emails?|messages?|"
    r"sessions?|tokens?|keys?|servers?|nodes?|clusters?|apps?|applications?)\b",
    re.I,
)
_DENOMINATOR_RE = re.compile(
    r"\b(?:out\s+of|among|across)\s+(?:the\s+)?\d|"
    r"\b(?:of|from)\s+(?:the\s+)?\d[\d,]*|"
    r"\b\d[\d,]*\s*/\s*\d|"
    r"\b\d+(?:\.\d+)?\s*%|"
    r"\b(?:tested|sampled|total|denominator|population|universe|sample\s+size|scanned)\b",
    re.I,
)
_HEDGE_RE = re.compile(
    r"\b(maybe|might|could|possibly|perhaps|potentially|seems?|appears?|likely|"
    r"unlikely|probably|suspected|allegedly|unclear|uncertain|may)\b",
    re.I,
)
_LIMITATIONS_RE = re.compile(
    r"\b(limitations?|restrain(?:t|ts|ed)?|caveats?|not\s+tested|did\s+not\s+test|"
    r"only\s+tested|out\s+of\s+scope|scope\s+note|bounded\s+to|restricted\s+to|"
    r"within\s+the\s+tested|no\s+further\s+impact)\b",
    re.I,
)
_IMPACT_MARKERS = (
    re.compile(r"\brecovered\b", re.I),
    re.compile(r"\bunauthori[sz]ed\s+(?:object|record|data|access|file)\b", re.I),
    re.compile(r"\bother\s+user'?s\b", re.I),
    re.compile(
        r"\b(?:admin|administrator)\b.{0,40}\b(?:access|privilege|panel|token|session|dashboard)\b",
        re.I,
    ),
    re.compile(r"\bprivilege\s+escalation\b", re.I),
    re.compile(
        r"\b(?:became|gained|obtained|achieved)\b.{0,30}\b(?:admin|administrator|root|superuser)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:rce|remote\s+code\s+execution|command\s+execution|arbitrary\s+command)\b", re.I
    ),
    re.compile(r"\buid=0\b", re.I),
    re.compile(r"\broot:[^:\s]*:0:0:", re.I),
    re.compile(r"\b(?:is_admin|isAdmin)\b\s*[:=]\s*true\b", re.I),
    re.compile(r"\b\d[\d,]*(?:\.\d+)?\s*(?:of|/)\s*\d[\d,]*\b", re.I),
    re.compile(r"\b\d+(?:\.\d+)?\s*%", re.I),
    re.compile(
        r"\b(?:confirmed|demonstrated|verified|reproduced)\b.{0,30}\b"
        r"(?:access|read|write|delete|modify|leak|exfiltrat|bypass|takeover)\w*\b",
        re.I,
    ),
    re.compile(
        r"\b(?:read|write|deleted?|modified|leaked|exfiltrated|dumped|bypassed)\b.{0,40}\b"
        r"(?:record|data|object|account|user|database|file|token|secret)s?\b",
        re.I,
    ),
    re.compile(r"\baccount\s+takeover\b", re.I),
    re.compile(r"\bsession\s+hijack(?:ing)?\b", re.I),
)

_LIMITATIONS_KEYS = (
    "limitations",
    "limitation",
    "restraint",
    "restraints",
    "caveats",
    "caveat",
    "scope_notes",
    "testing_limitations",
    "constraints",
    "restrictions",
)


@dataclass
class GateResult:
    """Deterministic result of :func:`evaluate_finding`."""

    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    claimed_severity: str = ""
    effective_severity: str = "info"
    evidence_tier: int = 0
    title: str = ""
    duplicate_ok: bool = False
    score: int = 0
    severity_cap: str = "info"
    promotion_decision: str = ""
    tip_evidence: dict[str, Any] = field(default_factory=dict)
    false_positive_matches: list[dict[str, Any]] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_severity: str = ""
    cvss_vector: str = ""

    @property
    def cap(self) -> str:
        return self.severity_cap


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _has_content(value: Any) -> bool:
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, Mapping):
        return bool(value)
    if isinstance(value, (list, tuple, set)):
        return any(_has_content(item) for item in value)
    return value is not None


def _has_self_rated_title(title: str) -> bool:
    return bool(
        _TITLE_PREFIX_RE.match(title)
        or _TITLE_BRACKET_RE.search(title)
        or _TITLE_P_RE.match(title)
    )


def _parse_evidence_entry(entry: Any) -> tuple[str, str]:
    """Return ``(path_text, tag_text)`` for a string or mapping evidence entry."""
    if isinstance(entry, Mapping):
        raw_path = (
            entry.get("path")
            or entry.get("file")
            or entry.get("ref")
            or entry.get("name")
            or ""
        )
        tag_parts = [
            entry.get(key)
            for key in ("type", "kind", "tag", "category", "source", "evidence_type", "evidence_kind")
            if entry.get(key)
        ]
        if entry.get("command_output") is True or entry.get("reproduced") is True:
            tag_parts.append("command_output")
        return (raw_path.strip() if isinstance(raw_path, str) else ""), " ".join(
            str(part) for part in tag_parts
        )
    if isinstance(entry, str):
        text = entry.strip()
        match = _EVIDENCE_PREFIX_RE.match(text)
        if match:
            return match.group(2).strip(), match.group(1)
        match = _EVIDENCE_SUFFIX_RE.match(text)
        if match:
            return match.group(1).strip(), match.group(2)
        match = _EVIDENCE_COLON_RE.match(text)
        if match:
            return match.group(1).strip(), match.group(2)
        return text, ""
    return "", ""


def _tag_is_command_output(tag: Any) -> bool:
    if not isinstance(tag, str) or not tag.strip():
        return False
    norm = re.sub(r"[\s_-]+", "", tag.strip().lower())
    if not norm:
        return False
    if norm in {
        "command",
        "poc",
        "commandoutput",
        "pocoutput",
        "tooloutput",
        "terminaloutput",
        "reproduced",
        "reproducedoutput",
    }:
        return True
    if "command" in norm and ("output" in norm or "result" in norm):
        return True
    if "terminal" in norm and "output" in norm:
        return True
    if "poc" in norm and "output" in norm:
        return True
    return False


_CMD_OUTPUT_PATH_RE = re.compile(
    r"(?:^|[/_.\-\s])(?:command|cmd|poc|tool|terminal)[_-]?(?:output|result|log)(?:[/_.\-\s]|$)",
    re.I,
)


def _has_tagged_command_output(finding: Mapping[str, Any]) -> bool:
    evidence = finding.get("evidence")
    if isinstance(evidence, list):
        for entry in evidence:
            path, tag = _parse_evidence_entry(entry)
            if _tag_is_command_output(tag):
                return True
            if path and _CMD_OUTPUT_PATH_RE.search(path):
                return True
    for key in ("evidence_type", "evidence_kind", "evidence_tag"):
        if _tag_is_command_output(finding.get(key)):
            return True
    tags = finding.get("evidence_tags")
    if isinstance(tags, Mapping):
        if any(_tag_is_command_output(value) for value in tags.values()):
            return True
    elif isinstance(tags, list):
        if any(_tag_is_command_output(value) for value in tags):
            return True
    return False


def resolve_evidence_paths(finding_dir: Path | str, finding: Mapping[str, Any]) -> list[Path]:
    """Resolve ``finding['evidence']`` entries safely relative to ``finding_dir``.

    Raises ``ValueError`` for missing/empty evidence, traversal, symlinks,
    missing files, or empty files.  Returned paths are resolved regular files.
    """
    if not isinstance(finding, Mapping):
        raise ValueError("finding must be a mapping")
    evidence = finding.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        raise ValueError("finding.evidence must be a non-empty list")
    root_dir = Path(finding_dir)
    try:
        root = root_dir.resolve(strict=True)
    except OSError as exc:
        raise ValueError(f"finding directory is unavailable: {exc}") from exc
    resolved: list[Path] = []
    for index, entry in enumerate(evidence):
        raw_path, _tag = _parse_evidence_entry(entry)
        if not raw_path or "\x00" in raw_path:
            raise ValueError(f"evidence[{index}] has an invalid path")
        rel = Path(raw_path)
        if rel.is_absolute() or ".." in rel.parts or not rel.parts:
            raise ValueError(f"evidence path escapes finding directory: {raw_path!r}")
        candidate = root_dir / rel
        if candidate.is_symlink():
            raise ValueError(f"evidence path must not be a symlink: {raw_path!r}")
        try:
            real = candidate.resolve(strict=True)
            real.relative_to(root)
        except (OSError, ValueError) as exc:
            raise ValueError(f"evidence is missing or escapes finding directory: {raw_path!r}") from exc
        try:
            stat_result = real.stat()
        except OSError as exc:
            raise ValueError(f"evidence is unavailable: {raw_path!r}") from exc
        if not real.is_file() or stat_result.st_size <= 0:
            raise ValueError(f"evidence is missing, empty or not a file: {raw_path!r}")
        resolved.append(real)
    return resolved


def _read_evidence_text(paths: Sequence[Path]) -> str:
    chunks: list[str] = []
    for path in paths:
        try:
            chunks.append(path.read_text(encoding="utf-8", errors="replace")[:200_000])
        except OSError:
            continue
    return "\n".join(chunks)


def _validate_evidence_entries(evidence: Any) -> list[str]:
    if evidence is None or (isinstance(evidence, list) and not evidence):
        return ["missing_evidence: finding.evidence must be a non-empty list"]
    if not isinstance(evidence, list):
        return ["invalid_evidence: finding.evidence must be a list"]
    errors: list[str] = []
    for index, entry in enumerate(evidence):
        path, _tag = _parse_evidence_entry(entry)
        if not path or "\x00" in path:
            errors.append(f"invalid_evidence: evidence[{index}] has no usable path")
    return errors


def _validate_duplicate_check(dup: Any) -> tuple[bool, list[str]]:
    if not isinstance(dup, Mapping):
        return False, ["duplicate_check_incomplete: duplicate_check mapping is required"]
    errors: list[str] = []
    status = str(dup.get("status") or "").strip().lower()
    if status in ("duplicate", "duplicate_found", "matched"):
        errors.append("duplicate_found: duplicate_check reports an existing duplicate")
    elif status != "completed":
        errors.append("duplicate_check_incomplete: status must be 'completed'")

    if dup.get("errors"):
        errors.append("duplicate_check_incomplete: duplicate_check.errors must be empty")

    queries = dup.get("queries")
    if not isinstance(queries, list) or not queries or not any(_has_content(q) for q in queries):
        errors.append("duplicate_check_incomplete: queries must be a non-empty list")
    if not _has_content(dup.get("sources")):
        errors.append("duplicate_check_incomplete: sources must be non-empty")
    if not _has_content(dup.get("results")):
        errors.append("duplicate_check_incomplete: results must be non-empty")

    if dup.get("duplicate") is True or dup.get("is_duplicate") is True:
        errors.append("duplicate_found: duplicate_check flagged a duplicate")
    verdict = str(dup.get("verdict") or "").strip().lower()
    if verdict in ("duplicate", "duplicate_found", "match", "matched"):
        errors.append("duplicate_found: duplicate_check verdict reports a duplicate")

    ok = not errors
    return ok, errors


def _impact_marker_present(text: str) -> bool:
    return any(pattern.search(text) for pattern in _IMPACT_MARKERS)


def _warn_or_error(
    message: str,
    errors: list[str],
    warnings: list[str],
    *,
    strict: bool = False,
) -> None:
    if strict:
        errors.append(message)
    else:
        warnings.append(message)


def evaluate_finding(
    finding: Mapping[str, Any],
    *,
    evidence_paths: Sequence[Path] = (),
    poc_output: str = "",
    has_reproduction: bool | None = None,
    duplicate_check: Mapping[str, Any] | None = None,
    strict: bool = False,
    finding_dir: Path | str | None = None,
    false_positive_ledger: Any = None,
    workspace: Path | str | None = None,
) -> GateResult:
    """Deterministically gate a finding mapping and return a :class:`GateResult`."""
    if not isinstance(finding, Mapping) or not finding:
        return GateResult(
            ok=False,
            errors=["missing_finding: finding must be a non-empty mapping"],
            warnings=[],
            claimed_severity="",
            effective_severity="info",
            evidence_tier=0,
            title="",
            duplicate_ok=False,
            score=0,
            severity_cap="info",
        )

    errors: list[str] = []
    warnings: list[str] = []

    # --- title / core required fields -------------------------------------
    title_raw = finding.get("title")
    title = title_raw.strip() if isinstance(title_raw, str) else ""
    if not title:
        errors.append("missing_title: title must be a non-empty string")
    elif _has_self_rated_title(title):
        errors.append(
            "self_rated_title: title must not contain self-rated priority labels "
            "(e.g. [P1], P0:, Critical:, High -)"
        )

    summary_raw = finding.get("summary")
    summary = summary_raw.strip() if isinstance(summary_raw, str) else ""
    if not summary:
        errors.append("missing_summary: summary must be a non-empty string")

    impact_raw = finding.get("confirmed_impact")
    confirmed_impact = impact_raw.strip() if isinstance(impact_raw, str) else ""
    if not confirmed_impact:
        errors.append("missing_confirmed_impact: confirmed_impact must be a non-empty string")

    steps_raw = finding.get("reproduction_steps")
    steps: list[str] = []
    if isinstance(steps_raw, list):
        steps = [s.strip() for s in steps_raw if isinstance(s, str) and s.strip()]
    if not steps:
        errors.append(
            "missing_reproduction_steps: reproduction_steps must be a non-empty list of steps"
        )

    evidence_raw = finding.get("evidence")
    evidence_errors = _validate_evidence_entries(evidence_raw)
    errors.extend(evidence_errors)

    # --- duplicate check ---------------------------------------------------
    dup = duplicate_check if duplicate_check is not None else finding.get("duplicate_check")
    duplicate_ok, dup_errors = _validate_duplicate_check(dup)
    errors.extend(dup_errors)

    # --- optional structured tip evidence + known false-positive catalog ---
    tip_normalized: dict[str, Any] = {}
    false_positive_matches: list[dict[str, Any]] = []
    ledger_obj: Any = false_positive_ledger
    try:
        from bounty_hunter.discovery.fp_ledger import (
            FalsePositiveLedger,
            extract_tip_evidence,
            match_false_positive,
            record_finding_false_positive,
            tip_evidence_gate_errors,
        )
    except Exception as exc:  # noqa: BLE001 — fail closed, never hide import issues
        errors.append(f"tip_evidence_error: failed to load tip evidence validator: {exc}")
        FalsePositiveLedger = None  # type: ignore[assignment]
        extract_tip_evidence = None  # type: ignore[assignment]
        match_false_positive = None  # type: ignore[assignment]
        record_finding_false_positive = None  # type: ignore[assignment]
        tip_evidence_gate_errors = None  # type: ignore[assignment]

    if extract_tip_evidence is not None:
        tip_normalized, tip_errors = extract_tip_evidence(finding)
        errors.extend(tip_errors)
        if tip_normalized:
            errors.extend(tip_evidence_gate_errors(tip_normalized, finding=finding))
    promoted_from_status = finding.get("promotion_decision")
    if not tip_normalized and isinstance(promoted_from_status, str):
        # A bare top-level promotion decision without the structured tip packet
        # is not enough to promote; existing findings without tip_evidence stay valid.
        if promoted_from_status.strip().lower() == "reportable":
            errors.append(
                "tip_evidence_promotion_missing: promotion_decision='reportable' requires "
                "a structured tip_evidence packet"
            )

    catalog_matches: list[dict[str, Any]] = []
    if match_false_positive is not None:
        catalog_matches = match_false_positive(finding)
        false_positive_matches.extend(catalog_matches)
        if catalog_matches:
            ids = ", ".join(str(item.get("id") or "") for item in catalog_matches[:4])
            first = catalog_matches[0]
            errors.append(
                f"known_false_positive: finding matches known false-positive pattern(s) "
                f"{ids}: {first.get('title', '')} — {first.get('reason', '')}"
            )

    if FalsePositiveLedger is not None and ledger_obj is None and workspace is not None:
        try:
            ledger_obj = FalsePositiveLedger(workspace)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"false_positive_ledger_error: {exc}")
            ledger_obj = None
    elif FalsePositiveLedger is not None and isinstance(ledger_obj, (str, Path)):
        try:
            ledger_obj = FalsePositiveLedger(ledger_obj)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"false_positive_ledger_error: {exc}")
            ledger_obj = None

    if ledger_obj is not None and hasattr(ledger_obj, "lookup_matches"):
        try:
            prior_matches = ledger_obj.lookup_matches(finding, limit=5)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"false_positive_ledger_error: {exc}")
            prior_matches = []
        for prior in prior_matches:
            entry = dict(prior)
            entry["kind"] = "ledger"
            false_positive_matches.append(entry)
        if prior_matches:
            top = prior_matches[0]
            errors.append(
                "known_false_positive_repeat: matches prior killed false positive "
                f"{top.get('key', '')} ({top.get('match_reason', 'similar')}): "
                f"{top.get('reason', '')}"
            )
        decision = str(tip_normalized.get("promotion_decision") or "")
        if (
            record_finding_false_positive is not None
            and (decision == "killed_false_positive" or bool(catalog_matches))
        ):
            try:
                record_finding_false_positive(
                    ledger_obj,
                    finding,
                    catalog_matches=catalog_matches,
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"false_positive_ledger_error: {exc}")

    # --- severity allowlist (strict, no synonym coercion) -----------------
    sev_raw = finding.get("severity")
    claimed_raw = sev_raw.strip() if isinstance(sev_raw, str) else ""
    severity_norm = claimed_raw.lower()
    severity_valid = False
    if not severity_norm:
        errors.append("missing_severity: severity must be one of info/low/medium/high/critical")
    elif severity_norm not in _SEVERITY_RANK:
        errors.append(
            f"invalid_severity: {claimed_raw!r} is not one of info/low/medium/high/critical"
        )
    else:
        severity_valid = True

    # --- evidence tier -----------------------------------------------------
    resolved_input_paths: list[Path] = []
    if evidence_paths:
        for index, raw_path in enumerate(evidence_paths):
            path_obj = Path(raw_path)
            try:
                if path_obj.is_symlink():
                    errors.append(f"invalid_evidence: evidence path must not be a symlink: {path_obj}")
                    continue
                if not path_obj.exists() or not path_obj.is_file():
                    errors.append(f"missing_evidence_file: evidence[{index}] unavailable: {path_obj}")
                    continue
                if path_obj.stat().st_size <= 0:
                    errors.append(f"invalid_evidence: evidence[{index}] is empty: {path_obj}")
                    continue
            except OSError as exc:
                errors.append(f"invalid_evidence: evidence[{index}] unreadable: {exc}")
                continue
            resolved_input_paths.append(path_obj)
    elif finding_dir is not None and not evidence_errors:
        try:
            resolved_input_paths = resolve_evidence_paths(finding_dir, finding)
        except ValueError as exc:
            errors.append(f"invalid_evidence: {exc}")

    poc_text = poc_output if isinstance(poc_output, str) else str(poc_output or "")
    if not poc_text.strip():
        fallback_output = finding.get("poc_output")
        if isinstance(fallback_output, str):
            poc_text = fallback_output
    tagged_command_output = _has_tagged_command_output(finding)

    steps_present = bool(steps)
    if has_reproduction is None:
        reproduction_ok = steps_present
    else:
        reproduction_ok = bool(has_reproduction)
        if not reproduction_ok and steps_present:
            _warn_or_error(
                "reproduction_unverified: has_reproduction=False limits evidence tier to static",
                errors,
                warnings,
                strict=strict,
            )

    evidence_text = _read_evidence_text(resolved_input_paths)
    combined_impact = " ".join([confirmed_impact, summary])
    impact_scan_text = "\n".join([combined_impact, poc_text, evidence_text])

    tier = 0
    if resolved_input_paths:
        tier = 1
    if steps_present and reproduction_ok and (poc_text.strip() or tagged_command_output):
        tier = max(tier, 2)
    if tier >= 2 and _impact_marker_present(impact_scan_text):
        tier = 3

    cap_severity = TIER_CAPS[tier]
    cap_rank = _SEVERITY_RANK[cap_severity]
    if severity_valid:
        claimed_rank = _SEVERITY_RANK[severity_norm]
        if claimed_rank > cap_rank:
            errors.append(
                f"severity_overclaim: claimed {severity_norm!r} exceeds evidence tier "
                f"{tier} cap {cap_severity!r}"
            )
        effective_severity = SEVERITIES[min(claimed_rank, cap_rank)]
    else:
        effective_severity = "info"

    # --- optional deterministic CVSS v3.1 rating --------------------------
    cvss_score: float | None = None
    cvss_severity = ""
    cvss_vector_out = ""
    cvss_present = any(
        key in finding for key in ("cvss", "cvss_vector", "cvss_metrics")
    )
    if cvss_present:
        try:
            from bounty_hunter.security.cvss import (
                evaluate_cvss,
                severity_rank,
            )
        except Exception as exc:  # noqa: BLE001 — fail closed on import problems
            errors.append(f"invalid_cvss: failed to load CVSS evaluator: {exc}")
        else:
            try:
                raw_cvss = finding.get("cvss")
                vector = finding.get("cvss_vector")
                metrics = finding.get("cvss_metrics")
                if isinstance(raw_cvss, str) and vector is None:
                    vector = raw_cvss
                elif isinstance(raw_cvss, Mapping) and metrics is None:
                    metrics = raw_cvss
                elif raw_cvss is not None and vector is None and metrics is None:
                    raise ValueError("cvss must be a vector string or metrics object")
                capabilities = finding.get("cvss_capabilities", finding.get("capabilities"))
                dubious = bool(
                    finding.get("cvss_dubious") is True
                    or str(tip_normalized.get("promotion_decision") or "") == "downgraded"
                )
                max_score = finding.get("cvss_max_score")
                rating = evaluate_cvss(
                    vector=vector,
                    metrics=metrics,
                    capabilities=capabilities,
                    max_score=max_score,
                    dubious=dubious,
                )
                cvss_score = float(rating["score"])
                cvss_severity = str(rating["severity"])
                cvss_vector_out = str(rating["vector"])
                if severity_valid and severity_rank(cvss_severity) != _SEVERITY_RANK[effective_severity]:
                    _warn_or_error(
                        "cvss_severity_mismatch: computed CVSS severity "
                        f"{cvss_severity!r} differs from effective severity {effective_severity!r}",
                        errors,
                        warnings,
                        strict=strict,
                    )
            except ValueError as exc:
                errors.append(f"invalid_cvss: {exc}")

    # --- lint warnings -----------------------------------------------------
    if _COUNT_CLAIM_RE.search(combined_impact) and not _DENOMINATOR_RE.search(
        " ".join([combined_impact, poc_text])
    ):
        _warn_or_error(
            "missing_measured_denominator: numeric impact/summary claim lacks a measured "
            "denominator or tested/total basis",
            errors,
            warnings,
            strict=strict,
        )

    hedge_scan = " ".join([title, summary, confirmed_impact])
    hedges = []
    for match in _HEDGE_RE.finditer(hedge_scan):
        word = match.group(1).lower()
        if word not in hedges:
            hedges.append(word)
    if hedges:
        _warn_or_error(
            f"hedge_language: speculative wording detected: {', '.join(hedges)}",
            errors,
            warnings,
            strict=strict,
        )

    has_limitations = any(_has_content(finding.get(key)) for key in _LIMITATIONS_KEYS)
    if not has_limitations:
        limitation_scan = " ".join(
            [
                title,
                summary,
                confirmed_impact,
                str(finding.get("next_step") or ""),
                str(finding.get("notes") or ""),
            ]
        )
        has_limitations = bool(_LIMITATIONS_RE.search(limitation_scan))
    if not has_limitations:
        _warn_or_error(
            "missing_limitations: include a restraint/limitations statement",
            errors,
            warnings,
            strict=strict,
        )

    poc_liveness = bool(poc_text.strip()) or tagged_command_output
    if not poc_liveness:
        _warn_or_error(
            "missing_poc_liveness: missing PoC command output/liveness evidence",
            errors,
            warnings,
            strict=strict,
        )

    score = max(0, min(100, 100 - 15 * len(errors) - 5 * len(warnings)))
    return GateResult(
        ok=not errors,
        errors=errors,
        warnings=warnings,
        claimed_severity=claimed_raw if not severity_valid else severity_norm,
        effective_severity=effective_severity,
        evidence_tier=tier,
        title=title,
        duplicate_ok=duplicate_ok,
        score=score,
        severity_cap=cap_severity,
        promotion_decision=str(tip_normalized.get("promotion_decision") or ""),
        tip_evidence=dict(tip_normalized),
        false_positive_matches=false_positive_matches,
        cvss_score=cvss_score,
        cvss_severity=cvss_severity,
        cvss_vector=cvss_vector_out,
    )


def _strip_priority_label(text: str) -> str:
    text = _TITLE_PREFIX_RE.sub("", text, count=1)
    text = _TITLE_BRACKET_RE.sub(" ", text)
    return text


def _normalize_title(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = _strip_priority_label(value).lower()
    text = re.sub(r"[^a-z0-9]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def _finding_asset(finding: Mapping[str, Any]) -> str:
    for key in ("asset", "target", "target_asset", "url", "asset_url"):
        value = finding.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _normalize_asset(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip().lower()
    if not text:
        return ""
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text)
    text = text.split("#", 1)[0].split("?", 1)[0]
    text = re.sub(r"^www\.", "", text)
    text = re.sub(r"/+", "/", text).rstrip("/")
    return text


def _iter_existing(existing_findings: Any) -> list[tuple[str, Mapping[str, Any]]]:
    items: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(existing_findings, Mapping):
        for key, value in existing_findings.items():
            if isinstance(value, Mapping):
                fid = str(value.get("finding_id") or value.get("id") or key)
                items.append((fid, value))
        return items
    if isinstance(existing_findings, Sequence) and not isinstance(existing_findings, (str, bytes)):
        for index, value in enumerate(existing_findings):
            if not isinstance(value, Mapping):
                continue
            fid = str(
                value.get("finding_id")
                or value.get("id")
                or value.get("hypothesis_id")
                or f"finding-{index}"
            )
            items.append((fid, value))
    return items


def duplicate_scan(
    finding: Mapping[str, Any],
    existing_findings: Sequence[Mapping[str, Any]] | Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Return deterministic likely-duplicate matches against ``existing_findings``.

    Compares normalized title and asset, using ``difflib.SequenceMatcher`` for
    stable similarity scores.  An empty list means no likely duplicate.
    """
    if not isinstance(finding, Mapping):
        return []
    norm_title = _normalize_title(finding.get("title"))
    norm_asset = _normalize_asset(_finding_asset(finding))
    matches: list[dict[str, Any]] = []
    for existing_id, existing in _iter_existing(existing_findings):
        other_title = _normalize_title(existing.get("title"))
        other_asset = _normalize_asset(_finding_asset(existing))
        if not norm_title and not norm_asset:
            continue
        if not other_title and not other_asset:
            continue
        title_sim = (
            difflib.SequenceMatcher(None, norm_title, other_title).ratio()
            if norm_title and other_title
            else 0.0
        )
        asset_sim = (
            difflib.SequenceMatcher(None, norm_asset, other_asset).ratio()
            if norm_asset and other_asset
            else 0.0
        )
        exact_title = bool(norm_title and other_title and norm_title == other_title)
        exact_asset = bool(norm_asset and other_asset and norm_asset == other_asset)
        reason = ""
        if exact_title:
            reason = "normalized_title_match"
        elif exact_asset and (title_sim >= 0.55 or not norm_title or not other_title):
            reason = "same_asset_similar_title"
        elif title_sim >= 0.86:
            reason = "high_title_similarity"
        elif asset_sim >= 0.9 and title_sim >= 0.5:
            reason = "similar_asset_and_title"
        if not reason:
            continue
        matches.append(
            {
                "finding_id": existing_id,
                "id": existing_id,
                "title": str(existing.get("title") or ""),
                "asset": _finding_asset(existing),
                "similarity": round(max(title_sim, asset_sim), 4),
                "title_similarity": round(title_sim, 4),
                "asset_similarity": round(asset_sim, 4),
                "reason": reason,
            }
        )
    matches.sort(key=lambda item: (-item["similarity"], item["finding_id"]))
    return matches


def false_positive_scan(
    finding: Mapping[str, Any],
    *,
    ledger: Any = None,
    workspace: Path | str | None = None,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Return catalog and prior-ledger false-positive matches for *finding*.

    Non-breaking companion to :func:`duplicate_scan`.
    """
    try:
        from bounty_hunter.discovery.fp_ledger import false_positive_scan as _scan
    except Exception:
        return []
    return _scan(finding, ledger=ledger, workspace=workspace, limit=limit)


__all__ = [
    "GateResult",
    "SEVERITIES",
    "TIER_CAPS",
    "duplicate_scan",
    "evaluate_finding",
    "false_positive_scan",
    "resolve_evidence_paths",
]
