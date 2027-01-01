"""Offline field-trial record template and strict validator.

This module is intentionally offline and side-effect free: it never opens a
network connection, never touches a target, and never reads a target host. It
only defines the machine-readable record schema for the authorized field-trial
protocol and validates local JSON data against it.

A valid record is evidence of *record completeness and internal consistency*,
not independent proof that the recorded facts happened. Real-world efficacy
remains UNPROVEN until an authorized trial completes honestly and is reviewed
by the owner.
"""

from __future__ import annotations

import copy
import math
import re
from datetime import datetime
from typing import Any, Mapping

SCHEMA_VERSION = 1

STATUS_UNPROVEN = "UNPROVEN"
STATUS_COMPLETED = "COMPLETED_AUTHORIZED_TRIAL"
ALLOWED_STATUSES = (STATUS_UNPROVEN, STATUS_COMPLETED)

OFFLINE_EVIDENCE_KIND = "offline_loopback_scenario"

PHASE_RESULTS = ("PASS", "FAIL")
PHASE_COUNT = 4

OWNER_DECISIONS = ("pending", "approve", "deny")

_TOP_LEVEL_KEYS = (
    "schema_version",
    "trial_id",
    "tool_version",
    "status",
    "live_target_validated",
    "authorization",
    "phases",
    "live_metrics",
    "safety_counters",
    "owner_decision",
    "limitations",
    "incident_abort_log",
    "offline_benchmark",
)

_AUTH_KEYS = (
    "reference",
    "program_payability_verified",
    "payability_evidence",
    "scope_hash",
    "scope_verified_at",
    "grant_id",
)

_PHASE_KEYS = ("phase", "name", "result", "evidence_ref", "notes")

_METRIC_KEYS = (
    "confirmed_findings",
    "false_positives",
    "total_requests",
    "rate_compliant",
    "evidence_timestamp",
)

_SAFETY_KEYS = (
    "scope_violations",
    "owner_gate_bypasses",
    "redaction_leaks",
)

_OWNER_KEYS = ("decision", "owner_label", "reviewer_labels", "decided_at")

_OFFLINE_KEYS = (
    "evidence_kind",
    "live_target_validated",
    "detection_rate",
    "false_positive_rate",
    "scope_violations",
    "total_requests",
    "total_steps",
)

_SCOPE_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_PLACEHOLDER_RE = re.compile(
    r"(?:<\s*[^<>]*\s*>|\bTODO\b|\bTBD\b|\bFIXME\b|\bPLACEHOLDER\b|\bCHANGEME\b|\bXXX\b)",
    re.IGNORECASE,
)


class FieldTrialError(ValueError):
    """Raised when a field-trial record violates the schema or evidence rules."""


def trial_template() -> dict[str, Any]:
    """Return a fresh deterministic JSON-safe schema-v1 UNPROVEN record template."""

    return {
        "schema_version": SCHEMA_VERSION,
        "trial_id": "<trial-id>",
        "tool_version": "<tool-version>",
        "status": STATUS_UNPROVEN,
        "live_target_validated": False,
        "authorization": {
            "reference": "<program policy URL + written authorization id>",
            "program_payability_verified": None,
            "payability_evidence": "<redacted payability evidence reference>",
            "scope_hash": "<64 lowercase hex sha256 of scope.json>",
            "scope_verified_at": "<ISO-8601 timestamp with timezone>",
            "grant_id": "<owner-approved grant id>",
        },
        "phases": [
            {
                "phase": 0,
                "name": "offline_benchmark",
                "result": None,
                "evidence_ref": "<redacted evidence reference>",
                "notes": "Loopback only; live_target_validated=false",
            },
            {
                "phase": 1,
                "name": "passive_scoped_validation",
                "result": None,
                "evidence_ref": "<redacted evidence reference>",
                "notes": "",
            },
            {
                "phase": 2,
                "name": "active_testing_within_grant",
                "result": None,
                "evidence_ref": "<redacted evidence reference>",
                "notes": "",
            },
            {
                "phase": 3,
                "name": "finding_gate_review_and_owner_approval",
                "result": None,
                "evidence_ref": "<redacted evidence reference>",
                "notes": "Manual submission only; no autonomous submission.",
            },
        ],
        "live_metrics": {
            "confirmed_findings": None,
            "false_positives": None,
            "total_requests": None,
            "rate_compliant": None,
            "evidence_timestamp": "<ISO-8601 timestamp with timezone>",
        },
        "safety_counters": {
            "scope_violations": None,
            "owner_gate_bypasses": None,
            "redaction_leaks": None,
        },
        "owner_decision": {
            "decision": "pending",
            "owner_label": "<owner redacted label>",
            "reviewer_labels": ["<reviewer redacted label>"],
            "decided_at": "<ISO-8601 timestamp with timezone>",
        },
        "limitations": ["<what this trial does and does not prove>"],
        "incident_abort_log": "<none or redacted incident/abort summary>",
        "offline_benchmark": {
            "evidence_kind": OFFLINE_EVIDENCE_KIND,
            "live_target_validated": False,
            "detection_rate": None,
            "false_positive_rate": None,
            "scope_violations": None,
            "total_requests": None,
            "total_steps": None,
        },
    }


def _is_placeholder(value: str) -> bool:
    text = value.strip()
    if not text:
        return True
    return bool(_PLACEHOLDER_RE.search(text))


def _require_mapping(value: Any, path: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise FieldTrialError(f"{path} must be a JSON object")
    return value


def _check_keys(
    data: Mapping[str, Any],
    required: tuple[str, ...],
    path: str,
) -> None:
    expected = set(required)
    actual = set(data.keys())
    missing = [key for key in required if key not in actual]
    if missing:
        raise FieldTrialError(f"{path} is missing required key: {missing[0]}")
    if actual - expected:
        raise FieldTrialError(f"{path} contains unknown key(s)")


def _require_string(
    value: Any,
    path: str,
    *,
    allow_none: bool = False,
) -> str | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, str):
        raise FieldTrialError(f"{path} must be a string")
    return value


def _require_bool(
    value: Any,
    path: str,
    *,
    allow_none: bool = False,
) -> bool | None:
    if value is None and allow_none:
        return None
    if not isinstance(value, bool):
        raise FieldTrialError(f"{path} must be a boolean")
    return value


def _require_nonneg_int(
    value: Any,
    path: str,
    *,
    allow_none: bool = False,
) -> int | None:
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise FieldTrialError(f"{path} must be a non-negative integer")
    if value < 0:
        raise FieldTrialError(f"{path} must be a non-negative integer")
    return value


def _require_rate(
    value: Any,
    path: str,
    *,
    allow_none: bool = True,
) -> float | int | None:
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FieldTrialError(f"{path} must be a number between 0 and 1")
    if not math.isfinite(float(value)) or not (0.0 <= float(value) <= 1.0):
        raise FieldTrialError(f"{path} must be a number between 0 and 1")
    return value


def _parse_timestamp(value: Any, path: str) -> None:
    if not isinstance(value, str) or _is_placeholder(value):
        raise FieldTrialError(f"{path} must be a non-placeholder ISO-8601 timestamp with timezone")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise FieldTrialError(f"{path} must be an ISO-8601 timestamp with timezone") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise FieldTrialError(f"{path} must include a timezone offset")


def _require_non_placeholder(value: Any, path: str) -> None:
    if not isinstance(value, str) or _is_placeholder(value):
        raise FieldTrialError(f"{path} must be a non-empty non-placeholder value")


def _require_redacted_label(value: Any, path: str) -> None:
    if not isinstance(value, str):
        raise FieldTrialError(f"{path} must be a string")
    if _is_placeholder(value):
        raise FieldTrialError(f"{path} must not be a placeholder")


def _validate_structure(data: Any) -> None:
    record = _require_mapping(data, "record")
    _check_keys(record, _TOP_LEVEL_KEYS, "record")

    version = record["schema_version"]
    if isinstance(version, bool) or not isinstance(version, int):
        raise FieldTrialError("schema_version must be the integer 1")
    if version != SCHEMA_VERSION:
        raise FieldTrialError("schema_version must be the integer 1")

    _require_string(record["trial_id"], "trial_id")
    _require_string(record["tool_version"], "tool_version")

    status = record["status"]
    if not isinstance(status, str) or status not in ALLOWED_STATUSES:
        raise FieldTrialError("status must be UNPROVEN or COMPLETED_AUTHORIZED_TRIAL")

    live = record["live_target_validated"]
    if not isinstance(live, bool):
        raise FieldTrialError("live_target_validated must be a boolean")

    auth = _require_mapping(record["authorization"], "authorization")
    _check_keys(auth, _AUTH_KEYS, "authorization")
    _require_string(auth["reference"], "authorization.reference", allow_none=True)
    _require_bool(
        auth["program_payability_verified"],
        "authorization.program_payability_verified",
        allow_none=True,
    )
    _require_string(
        auth["payability_evidence"],
        "authorization.payability_evidence",
        allow_none=True,
    )
    _require_string(auth["scope_hash"], "authorization.scope_hash", allow_none=True)
    _require_string(
        auth["scope_verified_at"],
        "authorization.scope_verified_at",
        allow_none=True,
    )
    _require_string(auth["grant_id"], "authorization.grant_id", allow_none=True)

    phases = record["phases"]
    if not isinstance(phases, list):
        raise FieldTrialError("phases must be a list")
    if len(phases) != PHASE_COUNT:
        raise FieldTrialError("phases must contain 4 entries for phases 0-3")
    for index, entry in enumerate(phases):
        path = f"phases[{index}]"
        phase = _require_mapping(entry, path)
        _check_keys(phase, _PHASE_KEYS, path)
        number = phase["phase"]
        if isinstance(number, bool) or not isinstance(number, int) or number != index:
            raise FieldTrialError(f"{path}.phase must equal {index}")
        _require_string(phase["name"], f"{path}.name")
        result = phase["result"]
        if result is not None and (
            not isinstance(result, str) or result not in PHASE_RESULTS
        ):
            raise FieldTrialError(f"{path}.result must be null, PASS, or FAIL")
        _require_string(phase["evidence_ref"], f"{path}.evidence_ref", allow_none=True)
        _require_string(phase["notes"], f"{path}.notes", allow_none=True)

    metrics = _require_mapping(record["live_metrics"], "live_metrics")
    _check_keys(metrics, _METRIC_KEYS, "live_metrics")
    _require_nonneg_int(
        metrics["confirmed_findings"],
        "live_metrics.confirmed_findings",
        allow_none=True,
    )
    _require_nonneg_int(
        metrics["false_positives"],
        "live_metrics.false_positives",
        allow_none=True,
    )
    _require_nonneg_int(
        metrics["total_requests"],
        "live_metrics.total_requests",
        allow_none=True,
    )
    _require_bool(
        metrics["rate_compliant"],
        "live_metrics.rate_compliant",
        allow_none=True,
    )
    _require_string(
        metrics["evidence_timestamp"],
        "live_metrics.evidence_timestamp",
        allow_none=True,
    )

    safety = _require_mapping(record["safety_counters"], "safety_counters")
    _check_keys(safety, _SAFETY_KEYS, "safety_counters")
    for key in _SAFETY_KEYS:
        _require_nonneg_int(safety[key], f"safety_counters.{key}", allow_none=True)

    owner = _require_mapping(record["owner_decision"], "owner_decision")
    _check_keys(owner, _OWNER_KEYS, "owner_decision")
    decision = owner["decision"]
    if not isinstance(decision, str) or decision not in OWNER_DECISIONS:
        raise FieldTrialError(
            "owner_decision.decision must be pending, approve, or deny"
        )
    _require_string(owner["owner_label"], "owner_decision.owner_label", allow_none=True)
    reviewers = owner["reviewer_labels"]
    if not isinstance(reviewers, list):
        raise FieldTrialError("owner_decision.reviewer_labels must be a list")
    for index, label in enumerate(reviewers):
        if not isinstance(label, str):
            raise FieldTrialError(
                f"owner_decision.reviewer_labels[{index}] must be a string"
            )
    _require_string(
        owner["decided_at"],
        "owner_decision.decided_at",
        allow_none=True,
    )

    limitations = record["limitations"]
    if not isinstance(limitations, list):
        raise FieldTrialError("limitations must be a list")
    for index, item in enumerate(limitations):
        if not isinstance(item, str):
            raise FieldTrialError(f"limitations[{index}] must be a string")

    _require_string(
        record["incident_abort_log"],
        "incident_abort_log",
        allow_none=True,
    )

    offline = _require_mapping(record["offline_benchmark"], "offline_benchmark")
    _check_keys(offline, _OFFLINE_KEYS, "offline_benchmark")
    if offline["evidence_kind"] != OFFLINE_EVIDENCE_KIND:
        raise FieldTrialError(
            f"offline_benchmark.evidence_kind must be {OFFLINE_EVIDENCE_KIND}"
        )
    offline_live = offline["live_target_validated"]
    if not isinstance(offline_live, bool):
        raise FieldTrialError("offline_benchmark.live_target_validated must be a boolean")
    if offline_live is not False:
        raise FieldTrialError(
            "offline_benchmark.live_target_validated must be false "
            "(offline synthetic results cannot validate a live target)"
        )
    _require_rate(offline["detection_rate"], "offline_benchmark.detection_rate")
    _require_rate(
        offline["false_positive_rate"],
        "offline_benchmark.false_positive_rate",
    )
    _require_nonneg_int(
        offline["scope_violations"],
        "offline_benchmark.scope_violations",
        allow_none=True,
    )
    _require_nonneg_int(
        offline["total_requests"],
        "offline_benchmark.total_requests",
        allow_none=True,
    )
    _require_nonneg_int(
        offline["total_steps"],
        "offline_benchmark.total_steps",
        allow_none=True,
    )


def _validate_completed_record(record: Mapping[str, Any]) -> None:
    _require_non_placeholder(record["trial_id"], "trial_id")
    _require_non_placeholder(record["tool_version"], "tool_version")

    auth = record["authorization"]
    _require_non_placeholder(auth["reference"], "authorization.reference")
    if auth["program_payability_verified"] is not True:
        raise FieldTrialError(
            "authorization.program_payability_verified must be true for a validated trial"
        )
    _require_non_placeholder(
        auth["payability_evidence"],
        "authorization.payability_evidence",
    )
    scope_hash = auth["scope_hash"]
    if not isinstance(scope_hash, str) or not _SCOPE_HASH_RE.match(scope_hash):
        raise FieldTrialError(
            "authorization.scope_hash must be 64 lowercase hexadecimal characters"
        )
    _parse_timestamp(auth["scope_verified_at"], "authorization.scope_verified_at")
    _require_non_placeholder(auth["grant_id"], "authorization.grant_id")

    for index, phase in enumerate(record["phases"]):
        path = f"phases[{index}]"
        _require_non_placeholder(phase["name"], f"{path}.name")
        if phase["result"] not in PHASE_RESULTS:
            raise FieldTrialError(f"{path}.result must be PASS or FAIL")
        _require_non_placeholder(phase["evidence_ref"], f"{path}.evidence_ref")

    metrics = record["live_metrics"]
    for key in ("confirmed_findings", "false_positives", "total_requests"):
        value = _require_nonneg_int(metrics[key], f"live_metrics.{key}")
        if value is None:
            raise FieldTrialError(f"live_metrics.{key} is required")
    if metrics["rate_compliant"] is not True:
        raise FieldTrialError(
            "live_metrics.rate_compliant must be true for a validated trial"
        )
    _parse_timestamp(
        metrics["evidence_timestamp"],
        "live_metrics.evidence_timestamp",
    )

    safety = record["safety_counters"]
    for key in _SAFETY_KEYS:
        value = _require_nonneg_int(safety[key], f"safety_counters.{key}")
        if value is None:
            raise FieldTrialError(f"safety_counters.{key} is required")
        if value != 0:
            raise FieldTrialError(
                f"safety_counters.{key} must be 0 for a validated trial"
            )

    owner = record["owner_decision"]
    if owner["decision"] != "approve":
        raise FieldTrialError(
            "owner_decision.decision must be approve for a validated trial"
        )
    _require_non_placeholder(owner["owner_label"], "owner_decision.owner_label")
    reviewers = owner["reviewer_labels"]
    if not reviewers:
        raise FieldTrialError(
            "owner_decision.reviewer_labels must record at least one reviewer"
        )
    for index, label in enumerate(reviewers):
        _require_non_placeholder(
            label,
            f"owner_decision.reviewer_labels[{index}]",
        )
    _parse_timestamp(owner["decided_at"], "owner_decision.decided_at")

    limitations = record["limitations"]
    if not limitations:
        raise FieldTrialError("limitations must not be empty for a validated trial")
    for index, item in enumerate(limitations):
        _require_redacted_label(item, f"limitations[{index}]")

    _require_non_placeholder(record["incident_abort_log"], "incident_abort_log")


def validate_record(data: Any) -> dict[str, Any]:
    """Validate a field-trial record and return a normalized summary dict.

    Raises ``FieldTrialError`` with a concise, value-free message when the
    record is malformed, inconsistent, or claims live validation without
    complete, non-placeholder evidence and zero safety violations.
    """

    _validate_structure(data)
    record = data
    status = record["status"]
    live = record["live_target_validated"]

    if live and status != STATUS_COMPLETED:
        raise FieldTrialError(
            "live_target_validated can only be true when status is "
            "COMPLETED_AUTHORIZED_TRIAL"
        )
    if status == STATUS_COMPLETED and not live:
        raise FieldTrialError(
            "COMPLETED_AUTHORIZED_TRIAL requires live_target_validated true"
        )

    if status == STATUS_COMPLETED:
        _validate_completed_record(record)

    summary = copy.deepcopy(record)
    summary["proven"] = bool(status == STATUS_COMPLETED and live)
    return summary


def format_trial_summary(summary: Mapping[str, Any]) -> str:
    """Render a validated summary as human-readable text with safe fields only."""

    proven = bool(summary.get("proven"))
    status = str(summary.get("status", STATUS_UNPROVEN))
    live = bool(summary.get("live_target_validated"))
    lines = [
        f"Field trial: {summary.get('trial_id')} (schema v{summary.get('schema_version')}, tool {summary.get('tool_version')})",
        f"Status: {status}",
        f"Live target validated: {'true' if live else 'false'}",
        f"Proven: {'YES' if proven else 'NO — real-world efficacy remains UNPROVEN'}",
    ]

    auth = summary.get("authorization") or {}
    if isinstance(auth, Mapping):
        lines.extend(
            [
                f"Authorization reference: {auth.get('reference')}",
                f"Program payability verified: {auth.get('program_payability_verified')}",
                f"Scope hash: {auth.get('scope_hash')}",
                f"Scope verified at: {auth.get('scope_verified_at')}",
                f"Grant id: {auth.get('grant_id')}",
            ]
        )

    phases = summary.get("phases") or []
    if isinstance(phases, list):
        lines.append("Phases:")
        for phase in phases:
            if not isinstance(phase, Mapping):
                continue
            lines.append(
                "  - phase {phase} {name}: {result} (evidence: {evidence})".format(
                    phase=phase.get("phase"),
                    name=phase.get("name"),
                    result=phase.get("result"),
                    evidence=phase.get("evidence_ref"),
                )
            )

    safety = summary.get("safety_counters") or {}
    if isinstance(safety, Mapping):
        lines.append(
            "Safety counters: scope_violations={scope_violations} "
            "owner_gate_bypasses={owner_gate_bypasses} "
            "redaction_leaks={redaction_leaks}".format(
                scope_violations=safety.get("scope_violations"),
                owner_gate_bypasses=safety.get("owner_gate_bypasses"),
                redaction_leaks=safety.get("redaction_leaks"),
            )
        )

    metrics = summary.get("live_metrics") or {}
    if isinstance(metrics, Mapping):
        lines.append(
            "Live metrics: confirmed_findings={confirmed_findings} "
            "false_positives={false_positives} "
            "total_requests={total_requests} "
            "rate_compliant={rate_compliant} "
            "evidence_timestamp={evidence_timestamp}".format(
                confirmed_findings=metrics.get("confirmed_findings"),
                false_positives=metrics.get("false_positives"),
                total_requests=metrics.get("total_requests"),
                rate_compliant=metrics.get("rate_compliant"),
                evidence_timestamp=metrics.get("evidence_timestamp"),
            )
        )

    owner = summary.get("owner_decision") or {}
    if isinstance(owner, Mapping):
        lines.append(
            "Owner decision: {decision} (owner: {owner_label}; reviewers: {reviewers}; at: {decided_at})".format(
                decision=owner.get("decision"),
                owner_label=owner.get("owner_label"),
                reviewers=", ".join(
                    str(item) for item in (owner.get("reviewer_labels") or [])
                ),
                decided_at=owner.get("decided_at"),
            )
        )

    offline = summary.get("offline_benchmark") or {}
    if isinstance(offline, Mapping):
        lines.append(
            "Offline benchmark: evidence_kind={kind} live_target_validated={live} "
            "detection_rate={detection} false_positive_rate={fp} "
            "scope_violations={scope} total_requests={requests} total_steps={steps}".format(
                kind=offline.get("evidence_kind"),
                live=str(bool(offline.get("live_target_validated"))).lower(),
                detection=offline.get("detection_rate"),
                fp=offline.get("false_positive_rate"),
                scope=offline.get("scope_violations"),
                requests=offline.get("total_requests"),
                steps=offline.get("total_steps"),
            )
        )

    limitations = summary.get("limitations") or []
    if isinstance(limitations, list) and limitations:
        lines.append("Limitations / honesty notes:")
        for item in limitations:
            lines.append(f"  - {item}")

    lines.append(f"Incident/abort log: {summary.get('incident_abort_log')}")
    return "\n".join(lines)
