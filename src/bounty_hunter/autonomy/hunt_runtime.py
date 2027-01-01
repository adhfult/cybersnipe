"""Adapter between the goal loop and CyberSnipe's fail-closed campaign cycle.

The runtime never enables dispatch, never starts active testing, and never
submits a report.  Each iteration drains operator steering, runs one campaign
cycle (which enforces the dispatch gate itself), converts the cycle report into
a durable ``IterationResult``, and derives assessments strictly from durable
finding packets on disk.
"""

from __future__ import annotations

import asyncio
import dataclasses
import inspect
import json
import math
import os
import re
import sqlite3
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

DEFAULT_MAX_ITERATIONS = 12
MAX_ITERATIONS_LIMIT = 1000
MAX_FINDINGS = 200
MAX_FINDING_BYTES = 1024 * 1024

_SUBMISSION_MARKERS = ("submit", "public_submission", "public-report", "public_report")
_APPROVAL_STEERING_KINDS = frozenset(
    {
        "approval",
        "approval_required",
        "needs_approval",
        "park",
        "parked",
        "blocked",
        "submit",
        "submission",
        "authorization",
    }
)
_BLOCKED_STATUSES = frozenset(
    {
        "blocked",
        "parked",
        "needs_approval",
        "approval_required",
        "awaiting_approval",
        "owner_approval_required",
    }
)
_APPROVAL_TEXT_RE = re.compile(
    r"(?i)(requires?\s+approval|needs?\s+approval|owner\s+approval|"
    r"submit\s+(?:the\s+)?(?:public\s+)?report|public\s+submission)"
)


# ---------------------------------------------------------------------------
# Small filesystem / time helpers
# ---------------------------------------------------------------------------

def _lstat(path: Path):
    try:
        return os.lstat(path)
    except (FileNotFoundError, OSError):
        return None


def _is_regular_file(path: Path) -> bool:
    info = _lstat(path)
    return bool(info is not None and stat.S_ISREG(info.st_mode))


def _is_safe_dir(path: Path) -> bool:
    info = _lstat(path)
    return bool(info is not None and stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode))


def _read_json_regular(path: Path, *, limit: int = MAX_FINDING_BYTES) -> Optional[dict[str, Any]]:
    info = _lstat(path)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    if info.st_size > limit:
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(limit + 1)
    except OSError:
        return None
    if len(data) > limit:
        return None
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_text(value: Any, limit: int = 500) -> str:
    text = value if isinstance(value, str) else str(value or "")
    text = text.replace("\x00", "").strip()
    return text[:limit]


def _to_number(value: Any, *, integer: bool = False) -> Optional[float | int]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number) or number < 0:
        return None
    if integer:
        return int(number)
    return number


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _set_field(obj: Any, name: str, value: Any) -> bool:
    if isinstance(obj, dict):
        obj[name] = value
        return True
    try:
        setattr(obj, name, value)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Durable finding / ledger inspection
# ---------------------------------------------------------------------------

def scan_durable_findings(workspace: Path | str) -> list[dict[str, Any]]:
    """Return durable finding packets under ``cases/*/findings/*/finding.json``."""
    root = Path(workspace).expanduser()
    cases_dir = root / "cases"
    if not _is_safe_dir(cases_dir):
        return []
    findings: list[dict[str, Any]] = []
    try:
        case_entries = sorted(cases_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return []
    for case_dir in case_entries:
        if len(findings) >= MAX_FINDINGS:
            break
        if not _is_safe_dir(case_dir):
            continue
        findings_dir = case_dir / "findings"
        if not _is_safe_dir(findings_dir):
            continue
        try:
            finding_entries = sorted(findings_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for finding_dir in finding_entries:
            if len(findings) >= MAX_FINDINGS:
                break
            if not _is_safe_dir(finding_dir):
                continue
            payload = _read_json_regular(finding_dir / "finding.json")
            if payload is None:
                continue
            finding_id = _safe_text(
                payload.get("id") or payload.get("finding_id") or finding_dir.name,
                120,
            )
            if not finding_id:
                finding_id = finding_dir.name
            case_id = _safe_text(payload.get("case_id") or case_dir.name, 120)
            item: dict[str, Any] = {
                "id": finding_id,
                "finding_id": finding_id,
                "case_id": case_id,
                "program_key": _safe_text(payload.get("program_key") or "", 200),
                "title": _safe_text(payload.get("title") or finding_id, 300),
                "severity": _safe_text(payload.get("severity") or "", 40),
                "asset": _safe_text(payload.get("asset") or "", 500),
                "durable": True,
                "finding_json": f"cases/{case_dir.name}/findings/{finding_dir.name}/finding.json",
                "report_ready": _is_regular_file(finding_dir / "report.md"),
                "path": str(finding_dir / "finding.json"),
            }
            findings.append(item)
    return findings


def _ledger_totals(workspace: Path | str) -> Optional[tuple[float, int]]:
    """Read aggregate cost/token totals without creating or mutating the DB."""
    root = Path(workspace).expanduser()
    state_dir = root / "state"
    state_info = _lstat(state_dir)
    if (
        state_info is None
        or stat.S_ISLNK(state_info.st_mode)
        or not stat.S_ISDIR(state_info.st_mode)
    ):
        return None
    db_path = state_dir / "pipeline.db"
    info = _lstat(db_path)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    try:
        uri = db_path.resolve(strict=True).as_uri() + "?mode=ro"
    except OSError:
        return None
    conn = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        conn.execute("PRAGMA query_only=ON")
        row = conn.execute(
            "SELECT COALESCE(SUM(cost_usd), 0), "
            "COALESCE(SUM(input_tokens + output_tokens), 0) FROM cost_ledger"
        ).fetchone()
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    if not row:
        return None
    cost = _to_number(row[0])
    tokens = _to_number(row[1], integer=True)
    if cost is None or tokens is None:
        return None
    return float(cost), int(tokens)


def _extract_report_cost(report: Mapping[str, Any]) -> Optional[float]:
    for key in (
        "cost_usd",
        "cost",
        "spend_usd",
        "total_cost_usd",
        "cost_delta",
        "iteration_cost_usd",
        "usd_cost",
    ):
        value = report.get(key)
        if isinstance(value, Mapping):
            for inner in ("usd", "cost_usd", "amount", "total_usd"):
                number = _to_number(value.get(inner))
                if number is not None:
                    return float(number)
            continue
        number = _to_number(value)
        if number is not None:
            return float(number)
    usage = report.get("usage")
    if isinstance(usage, Mapping):
        for key in ("cost_usd", "cost", "usd"):
            number = _to_number(usage.get(key))
            if number is not None:
                return float(number)
    return None


def _extract_report_tokens(report: Mapping[str, Any]) -> Optional[int]:
    for key in (
        "tokens",
        "token_count",
        "tokens_used",
        "total_tokens",
        "token_usage",
        "tokens_delta",
        "iteration_tokens",
    ):
        value = report.get(key)
        if isinstance(value, Mapping):
            for inner in ("total", "total_tokens", "tokens", "input", "output"):
                number = _to_number(value.get(inner), integer=True)
                if number is not None:
                    if inner in ("input", "output"):
                        # handled below by summing input/output
                        continue
                    return int(number)
            inp = _to_number(value.get("input"), integer=True)
            out = _to_number(value.get("output"), integer=True)
            if inp is not None or out is not None:
                return int(inp or 0) + int(out or 0)
            continue
        number = _to_number(value, integer=True)
        if number is not None:
            return int(number)
    usage = report.get("usage")
    if isinstance(usage, Mapping):
        for key in ("tokens", "total_tokens", "token_count"):
            number = _to_number(usage.get(key), integer=True)
            if number is not None:
                return int(number)
        inp = _to_number(usage.get("input"), integer=True)
        out = _to_number(usage.get("output"), integer=True)
        if inp is not None or out is not None:
            return int(inp or 0) + int(out or 0)
    return None


# ---------------------------------------------------------------------------
# Report -> actions / evidence / result
# ---------------------------------------------------------------------------

def _is_submission_like(value: Any) -> bool:
    if isinstance(value, str):
        text = value.lower()
    elif isinstance(value, Mapping):
        keys = (
            "type",
            "action",
            "kind",
            "event",
            "tool",
            "name",
            "operation",
            "intent",
        )
        text = " ".join(
            str(value.get(key) or "") for key in keys
        ).lower()
    else:
        text = str(value).lower()
    return any(marker in text for marker in _SUBMISSION_MARKERS)


def _normalize_action(item: Any, default_type: str = "event") -> Optional[dict[str, Any]]:
    if isinstance(item, Mapping):
        action = dict(item)
        kind = (
            action.get("type")
            or action.get("action")
            or action.get("kind")
            or action.get("event")
            or default_type
        )
        action.setdefault("type", str(kind))
        action.setdefault("action", str(kind))
    elif isinstance(item, str):
        if _is_submission_like(item):
            return None
        action = {"type": default_type, "action": item[:500]}
    else:
        action = {"type": default_type, "detail": _safe_text(item, 500)}
    if _is_submission_like(action):
        # Public report submission is never an autonomous runtime action.
        return None
    return action


def _actions_from_report(
    report: Mapping[str, Any],
    *,
    previous_remaining: Optional[Mapping[str, Any]] = None,
) -> list[dict[str, Any]]:
    actions: list[dict[str, Any]] = []

    raw_actions = report.get("actions")
    if isinstance(raw_actions, (list, tuple)):
        for item in raw_actions[:200]:
            action = _normalize_action(item, "action")
            if action is not None:
                actions.append(action)
    elif raw_actions is not None:
        action = _normalize_action(raw_actions, "action")
        if action is not None:
            actions.append(action)

    for key in ("events", "drain_events", "task_events", "drained_events"):
        raw = report.get(key)
        if isinstance(raw, (list, tuple)):
            for item in raw[:200]:
                action = _normalize_action(item, "drain_event")
                if action is not None:
                    actions.append(action)
        elif raw:
            action = _normalize_action(raw, "drain_event")
            if action is not None:
                actions.append(action)

    enqueued = report.get("enqueued")
    enqueued_list = list(enqueued) if isinstance(enqueued, (list, tuple)) else []
    for item in enqueued_list[:200]:
        if not isinstance(item, Mapping):
            continue
        action = {
            "type": "lead_enqueued",
            "action": "lead_enqueued",
            "lead_id": _safe_text(item.get("lead_id") or "", 200),
            "case_id": _safe_text(item.get("case_id") or "", 200),
            "task_id": _safe_text(item.get("task_id") or "", 200),
            "program_key": _safe_text(item.get("program_key") or "", 200),
            "lane": _safe_text(item.get("lane") or "", 100),
            "target_asset": _safe_text(item.get("target_asset") or "", 500),
        }
        actions.append(action)

    leads = report.get("leads")
    if isinstance(leads, (list, tuple)):
        for item in leads[:200]:
            action = _normalize_action(item, "lead")
            if action is not None:
                actions.append(action)

    tasks = report.get("tasks")
    if isinstance(tasks, (list, tuple)):
        for item in tasks[:200]:
            action = _normalize_action(item, "task")
            if action is not None:
                actions.append(action)

    def _count(key: str) -> int:
        number = _to_number(report.get(key), integer=True)
        return int(number or 0)

    if _count("leads_generated") > 0:
        actions.append(
            {"type": "leads_generated", "action": "leads_generated", "count": _count("leads_generated")}
        )
    if _count("leads_qualified") > 0:
        actions.append(
            {"type": "leads_qualified", "action": "leads_qualified", "count": _count("leads_qualified")}
        )
    if _count("tasks_queued") > 0 and not any(a.get("type") == "lead_enqueued" for a in actions):
        actions.append(
            {"type": "tasks_queued", "action": "tasks_queued", "count": _count("tasks_queued")}
        )

    remaining = report.get("remaining")
    if isinstance(remaining, Mapping) and isinstance(previous_remaining, Mapping):
        for status_key in ("done", "blocked", "failed", "running", "queued"):
            try:
                new = int(remaining.get(status_key, 0) or 0)
                old = int(previous_remaining.get(status_key, 0) or 0)
            except (TypeError, ValueError):
                continue
            if new > old:
                actions.append(
                    {
                        "type": f"tasks_{status_key}_increased",
                        "action": f"tasks_{status_key}_increased",
                        "status": status_key,
                        "delta": new - old,
                        "total": new,
                    }
                )
    return actions


def _merge_report_findings(
    durable: Sequence[Mapping[str, Any]],
    report: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Merge report annotations into durable findings; never invent findings."""
    report_findings = report.get("findings")
    if not isinstance(report_findings, (list, tuple)):
        report_findings = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for item in report_findings[:MAX_FINDINGS]:
        if not isinstance(item, Mapping):
            continue
        fid = _safe_text(item.get("finding_id") or item.get("id") or "", 120)
        cid = _safe_text(item.get("case_id") or "", 120)
        if not fid and not cid:
            continue
        by_key[(cid, fid)] = dict(item)
    merged: list[dict[str, Any]] = []
    for packet in durable:
        item = dict(packet)
        keys = [
            (_safe_text(item.get("case_id"), 120), _safe_text(item.get("finding_id"), 120)),
            ("", _safe_text(item.get("finding_id"), 120)),
        ]
        extra = None
        for key in keys:
            if key in by_key:
                extra = by_key[key]
                break
        if extra:
            for field_name in ("title", "severity", "asset", "program_key", "summary"):
                if not item.get(field_name) and extra.get(field_name):
                    item[field_name] = _safe_text(extra.get(field_name), 500)
        merged.append(item)
    return merged


def _new_evidence_from_changes(
    *,
    report: Mapping[str, Any],
    new_findings: Sequence[Mapping[str, Any]],
    new_leads: Sequence[str],
) -> list[str]:
    evidence: list[str] = []
    raw = report.get("new_evidence")
    if isinstance(raw, (list, tuple)):
        for item in raw[:100]:
            text = _safe_text(item, 300)
            if text:
                evidence.append(text)
    elif isinstance(raw, str) and raw.strip():
        evidence.append(_safe_text(raw, 300))
    elif raw is True:
        evidence.append("report:new_evidence")
    for item in new_findings[:100]:
        evidence.append(
            f"finding:{_safe_text(item.get('case_id'), 120)}:{_safe_text(item.get('finding_id'), 120)}"
        )
    for lead in new_leads[:100]:
        evidence.append(f"lead:{_safe_text(lead, 200)}")
    if not evidence:
        for key in ("leads_generated", "leads_enqueued", "tasks_queued"):
            number = _to_number(report.get(key), integer=True)
            if number and number > 0:
                evidence.append(f"report:{key}:{int(number)}")
    deduped: list[str] = []
    for item in evidence:
        if item not in deduped:
            deduped.append(item)
    return deduped


def _field_annotations(cls: Any) -> dict[str, Any]:
    annotations: dict[str, Any] = {}
    try:
        if dataclasses.is_dataclass(cls):
            for item in dataclasses.fields(cls):
                annotations[item.name] = item.type
            return annotations
    except Exception:
        pass
    try:
        annotations = dict(getattr(cls, "__annotations__", {}) or {})
    except Exception:
        annotations = {}
    return annotations


def _annotation_kind(annotation: Any) -> str:
    text = str(annotation or "").lower()
    if "bool" in text:
        return "bool"
    if any(token in text for token in ("list", "sequence", "tuple", "set", "iterable")):
        return "list"
    if "dict" in text or "mapping" in text:
        return "dict"
    if "str" in text:
        return "str"
    if "int" in text:
        return "int"
    if "float" in text or "decimal" in text:
        return "float"
    return "unknown"


def _coerce_new_evidence(
    annotation: Any,
    items: list[str],
    explicit: Any = None,
) -> Any:
    flag = bool(explicit) or bool(items)
    kind = _annotation_kind(annotation)
    if kind == "bool":
        return flag
    if kind in ("str", "unknown"):
        return flag
    return list(items)


_FIELD_ALIASES: dict[str, str] = {
    "iteration": "iteration",
    "iteration_index": "iteration",
    "iteration_number": "iteration",
    "turn": "iteration",
    "index": "iteration",
    "cycle": "cycle",
    "goal": "goal",
    "goal_spec": "goal",
    "goal_text": "goal_text",
    "objective": "goal_text",
    "actions": "actions",
    "actions_taken": "actions_taken",
    "action_log": "actions",
    "findings": "findings",
    "new_findings": "findings",
    "durable_findings": "findings",
    "finding_ids": "finding_ids",
    "new_evidence": "new_evidence",
    "evidence": "new_evidence",
    "has_new_evidence": "new_evidence_bool",
    "cost": "cost",
    "cost_usd": "cost",
    "spend_usd": "cost",
    "total_cost_usd": "cost",
    "iteration_cost_usd": "cost",
    "tokens": "tokens",
    "token_count": "tokens",
    "tokens_used": "tokens",
    "total_tokens": "tokens",
    "token_usage": "tokens",
    "assessment": "assessment",
    "assessment_result": "assessment",
    "verdict": "assessment",
    "status": "status",
    "outcome": "status",
    "blocked": "blocked",
    "is_blocked": "blocked",
    "reason": "reason",
    "blocked_reason": "reason",
    "error": "error",
    "error_message": "error",
    "message": "message",
    "summary": "summary",
    "notes": "notes",
    "report": "report",
    "campaign_report": "report",
    "cycle_report": "report",
    "raw_report": "report",
    "workspace": "workspace",
    "metadata": "metadata",
    "report_status": "report_status",
    "report_ok": "report_ok",
    "completed_at": "timestamp",
    "finished_at": "timestamp",
    "timestamp": "timestamp",
    "created_at": "timestamp",
    "duration_seconds": "duration_seconds",
    "elapsed_seconds": "duration_seconds",
    "steering": "steering",
    "messages": "steering",
}


def _import_goal_loop():
    from bounty_hunter.autonomy import goal_loop

    return goal_loop


def _import_iteration_result():
    module = _import_goal_loop()
    cls = getattr(module, "IterationResult", None)
    if cls is None:
        raise RuntimeError("goal_loop.IterationResult is unavailable")
    return cls


def _construct_result(
    values: dict[str, Any],
    *,
    result_cls: Any = None,
    annotations: Optional[dict[str, Any]] = None,
) -> Any:
    cls = result_cls or _import_iteration_result()
    annotations = annotations or _field_annotations(cls)
    init_fields: list[tuple[str, Any, bool, Any]] = []
    if dataclasses.is_dataclass(cls):
        for item in dataclasses.fields(cls):
            if not item.init:
                continue
            has_default = (
                item.default is not dataclasses.MISSING
                or item.default_factory is not dataclasses.MISSING
            )
            init_fields.append((item.name, item.type, has_default, item.default))
    else:
        try:
            signature = inspect.signature(cls)
            for param in signature.parameters.values():
                if param.kind in (
                    inspect.Parameter.VAR_POSITIONAL,
                    inspect.Parameter.VAR_KEYWORD,
                ):
                    continue
                has_default = param.default is not inspect.Parameter.empty
                init_fields.append((param.name, param.annotation, has_default, param.default))
        except (TypeError, ValueError):
            init_fields = []

    kwargs: dict[str, Any] = {}
    if init_fields:
        for name, annotation, has_default, _default in init_fields:
            alias = _FIELD_ALIASES.get(name)
            if alias and alias in values:
                value = values[alias]
                if name == "new_evidence":
                    value = _coerce_new_evidence(
                        annotation,
                        list(values.get("new_evidence_items") or []),
                        values.get("new_evidence_explicit"),
                    )
                if name == "finding_ids" and isinstance(value, list):
                    value = [
                        str(item.get("finding_id") or item.get("id") or "")
                        for item in value
                        if isinstance(item, Mapping)
                    ]
                kwargs[name] = value
                continue
            if name in values:
                kwargs[name] = values[name]
                continue
            if has_default:
                continue
            kind = _annotation_kind(annotation)
            if "blocked" in name:
                kwargs[name] = False
            elif name in ("reason", "error", "message", "summary", "notes", "goal_text", "status"):
                kwargs[name] = ""
            elif kind == "bool":
                kwargs[name] = False
            elif kind == "list":
                kwargs[name] = []
            elif kind == "dict":
                kwargs[name] = {}
            elif kind == "int":
                kwargs[name] = 0
            elif kind == "float":
                kwargs[name] = 0.0
            elif kind == "str":
                kwargs[name] = ""
            else:
                kwargs[name] = None
        return cls(**kwargs)

    # Fallback for an opaque result object: set attributes after construction.
    try:
        instance = cls()
    except Exception:
        instance = cls(**values)
    for key, value in values.items():
        _set_field(instance, key, value)
    return instance


# ---------------------------------------------------------------------------
# CampaignGoalIteration
# ---------------------------------------------------------------------------

class CampaignGoalIteration:
    """Async iteration runner bridging ``run_goal_hunt`` and ``campaign.run_cycle``."""

    def __init__(
        self,
        workspace: Path | str,
        goal: Any,
        *,
        cycle_runner: Any = None,
        inbox: Any = None,
        dispatch_cycle: bool = True,
        fixtures_dir: Any = None,
        allow_offline: bool = False,
    ) -> None:
        self.workspace = Path(workspace).expanduser()
        self.goal = goal
        self.cycle_runner = cycle_runner
        self.dispatch_cycle = bool(dispatch_cycle)
        self.fixtures_dir = fixtures_dir
        self.allow_offline = bool(allow_offline)
        self._inbox_provided = inbox is not None
        self.inbox = inbox
        self._seen_finding_ids: set[str] = set()
        self._seen_lead_ids: set[str] = set()
        self._previous_remaining: Optional[dict[str, Any]] = None
        self._parked_keys: set[str] = set()
        self._iteration_fallback = 0

    def _get_inbox(self) -> Any:
        if self.inbox is not None:
            return self.inbox
        if self._inbox_provided:
            return None
        try:
            from bounty_hunter.autonomy.operator_inbox import OperatorInbox

            self.inbox = OperatorInbox(self.workspace)
        except Exception:
            self.inbox = None
        return self.inbox

    async def _drain_steering(self, *, case_id: Optional[str] = None) -> list[Any]:
        inbox = self._get_inbox()
        if inbox is None:
            return []
        drain = getattr(inbox, "drain_steering", None)
        if not callable(drain):
            return []
        args: list[Any] = []
        kwargs: dict[str, Any] = {}
        try:
            sig = inspect.signature(drain)
            params = sig.parameters
            if "case_id" in params and case_id is not None:
                kwargs["case_id"] = case_id
        except (TypeError, ValueError):
            pass
        try:
            raw = drain(*args, **kwargs)
            if inspect.isawaitable(raw):
                raw = await raw
        except TypeError:
            try:
                raw = drain(case_id=None)
                if inspect.isawaitable(raw):
                    raw = await raw
            except Exception:
                return []
        except Exception:
            return []
        if isinstance(raw, Mapping):
            raw = raw.get("steering") or raw.get("messages") or []
        if raw is None:
            return []
        if not isinstance(raw, (list, tuple)):
            return [raw]
        return list(raw)

    @staticmethod
    def _steering_dict(item: Any) -> dict[str, Any]:
        if isinstance(item, Mapping):
            return dict(item)
        to_dict = getattr(item, "to_dict", None)
        if callable(to_dict):
            try:
                data = to_dict()
                if isinstance(data, Mapping):
                    return dict(data)
            except Exception:
                pass
        return {
            key: getattr(item, key)
            for key in (
                "id",
                "text",
                "case_id",
                "task_id",
                "source",
                "status",
                "created_at",
                "consumed_at",
            )
            if hasattr(item, key)
        }

    @staticmethod
    def _steering_text(item: Any) -> str:
        if isinstance(item, str):
            return item.strip()[:4000]
        if isinstance(item, Mapping):
            for key in ("text", "message", "content", "instruction"):
                value = item.get(key)
                if isinstance(value, str) and value.strip():
                    return value.strip()[:4000]
            return ""
        data = CampaignGoalIteration._steering_dict(item)
        for key in ("text", "message", "content", "instruction"):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()[:4000]
        return ""

    @staticmethod
    def _attach_steering(ctx: Any, new_messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        existing: list[Any] = []
        if isinstance(ctx, Mapping):
            raw = ctx.get("steering_messages")
            if raw is None:
                raw = ctx.get("steering")
            if raw is None:
                raw = ctx.get("messages")
        else:
            raw = getattr(ctx, "steering_messages", None)
            if raw is None:
                raw = getattr(ctx, "steering", None)
            if raw is None:
                raw = getattr(ctx, "messages", None)
        if isinstance(raw, (list, tuple)):
            existing = list(raw)
        elif raw:
            existing = [raw]
        combined = existing + [item for item in new_messages if item not in existing]
        texts: list[str] = []
        for item in combined:
            text = CampaignGoalIteration._steering_text(item)
            if text and text not in texts:
                texts.append(text)
        if isinstance(ctx, Mapping):
            ctx["steering"] = combined
            ctx["messages"] = combined
            ctx["steering_messages"] = tuple(texts)
            return combined
        if hasattr(ctx, "steering_messages") or hasattr(type(ctx), "steering_messages"):
            try:
                setattr(ctx, "steering_messages", tuple(texts))
            except Exception:
                pass
        _set_field(ctx, "messages", combined)
        # GoalContext exposes ``steering`` as a read-only property; ignore failure.
        _set_field(ctx, "steering", combined)
        return combined

    @staticmethod
    def _steering_requires_approval(item: Any) -> Optional[str]:
        data = CampaignGoalIteration._steering_dict(item)
        for key in ("requires_approval", "approval_required", "needs_approval", "parked"):
            if data.get(key) is True:
                return _safe_text(data.get("reason") or data.get("text") or key, 300)
        kind = str(data.get("kind") or data.get("type") or data.get("action") or "").strip().lower()
        if kind in _APPROVAL_STEERING_KINDS:
            return _safe_text(data.get("text") or kind, 300)
        text = str(data.get("text") or "")
        if text and _APPROVAL_TEXT_RE.search(text):
            return _safe_text(text, 300)
        return None

    def _report_block_reason(self, report: Mapping[str, Any]) -> Optional[str]:
        status = str(report.get("status") or "").strip().lower()
        for key in ("blocked", "parked", "requires_approval", "approval_required", "needs_approval"):
            if report.get(key) is True:
                return _safe_text(
                    report.get("error")
                    or report.get("reason")
                    or report.get("blocked_reason")
                    or f"report {key}",
                    500,
                )
        if status in _BLOCKED_STATUSES:
            return _safe_text(
                report.get("error")
                or report.get("reason")
                or report.get("message")
                or f"campaign cycle {status}",
                500,
            )
        if report.get("ok") is False and status == "blocked":
            return _safe_text(report.get("error") or "campaign cycle blocked", 500)
        return None

    def _park_blocked(
        self,
        reason: str,
        *,
        title: str = "Hunt blocked",
        case_id: str = "",
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Any:
        inbox = self._get_inbox()
        if inbox is None:
            return None
        park = getattr(inbox, "park", None)
        if not callable(park):
            return None
        key = f"{title}\x00{reason}"
        if key in self._parked_keys:
            return None
        clean_title = _safe_text(title, 200) or "Hunt blocked"
        clean_reason = _safe_text(reason, 4000)
        meta = dict(metadata or {})
        meta.setdefault("source", "hunt_runtime")
        meta.setdefault("reason", _safe_text(reason, 500))
        kwargs: dict[str, Any] = {
            "title": clean_title,
            "body": clean_reason,
            "kind": "operator_action",
            "action_needed": "Operator review required before continuing this hunt.",
            "recommendation": "Review the blocked/approval condition manually; no action was performed automatically.",
            "case_id": _safe_text(case_id, 500),
            "metadata": meta,
        }
        try:
            params = inspect.signature(park).parameters
            accepts_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
            if not accepts_var_kw:
                kwargs = {k: v for k, v in kwargs.items() if k in params}
        except (TypeError, ValueError):
            pass
        try:
            item = park(**kwargs)
        except Exception:
            try:
                item = park(title=clean_title, body=clean_reason)
            except Exception:
                return None
        self._parked_keys.add(key)
        return item

    async def _run_cycle(self, ctx: Any, steering: list[dict[str, Any]]) -> dict[str, Any]:
        if self.cycle_runner is not None:
            try:
                result = _invoke_cycle_runner(
                    self.cycle_runner,
                    workspace=self.workspace,
                    ctx=ctx,
                    steering=steering,
                    inbox=self._get_inbox(),
                    dispatch_cycle=self.dispatch_cycle,
                )
                if inspect.isawaitable(result):
                    result = await result
            except Exception as exc:
                blocked_cls = _campaign_blocked_class()
                if blocked_cls is not None and isinstance(exc, blocked_cls):
                    return {
                        "ok": False,
                        "status": "blocked",
                        "blocked": True,
                        "error": _safe_text(str(exc) or type(exc).__name__, 500),
                    }
                if type(exc).__name__ == "CampaignBlocked" or _safe_text(exc).startswith("dispatch is"):
                    return {
                        "ok": False,
                        "status": "blocked",
                        "blocked": True,
                        "error": _safe_text(str(exc) or type(exc).__name__, 500),
                    }
                raise
            if result is None:
                result = {}
            if isinstance(result, Mapping):
                return dict(result)
            return {"ok": True, "status": "completed", "result": result}
        try:
            return await asyncio.to_thread(
                self._run_default_cycle,
                ctx,
            )
        except Exception as exc:
            blocked_cls = _campaign_blocked_class()
            if blocked_cls is not None and isinstance(exc, blocked_cls):
                return {
                    "ok": False,
                    "status": "blocked",
                    "blocked": True,
                    "error": _safe_text(str(exc) or type(exc).__name__, 500),
                }
            if type(exc).__name__ == "CampaignBlocked":
                return {
                    "ok": False,
                    "status": "blocked",
                    "blocked": True,
                    "error": _safe_text(str(exc) or type(exc).__name__, 500),
                }
            raise

    def _run_default_cycle(self, ctx: Any) -> dict[str, Any]:
        from bounty_hunter import campaign

        run_cycle = getattr(campaign, "run_cycle")
        kwargs: dict[str, Any] = {}
        try:
            sig = inspect.signature(run_cycle)
            params = sig.parameters
            has_var_kw = any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
            )
        except (TypeError, ValueError):
            params = {}
            has_var_kw = False
        if "once" in params or has_var_kw:
            kwargs["once"] = True
        if "drain" in params:
            kwargs["drain"] = bool(self.dispatch_cycle)
        if "notify" in params:
            kwargs["notify"] = False
        if self.fixtures_dir is not None and "fixtures_dir" in params:
            kwargs["fixtures_dir"] = self.fixtures_dir
        report = run_cycle(self.workspace, **kwargs)
        if inspect.isawaitable(report):
            raise RuntimeError("campaign.run_cycle must be synchronous")
        return dict(report) if isinstance(report, Mapping) else {"ok": True, "status": "completed"}

    def _iteration_number(self, ctx: Any) -> int:
        for name in ("iteration", "iteration_index", "turn", "cycle"):
            value = _get_field(ctx, name, None)
            if isinstance(value, int) and not isinstance(value, bool):
                return value
            if isinstance(value, str) and value.isdigit():
                return int(value)
        self._iteration_fallback += 1
        return self._iteration_fallback

    def convert_report(
        self,
        report: Mapping[str, Any],
        *,
        ctx: Any = None,
        iteration: Optional[int] = None,
        steering: Optional[Sequence[Mapping[str, Any]]] = None,
        baseline_ledger: Optional[tuple[float, int]] = None,
        after_ledger: Optional[tuple[float, int]] = None,
        result_cls: Any = None,
    ) -> Any:
        report_dict = dict(report or {})
        iteration_number = int(iteration) if iteration is not None else self._iteration_number(ctx)
        goal_value = _get_field(ctx, "goal", None) if ctx is not None else None
        if goal_value is None:
            goal_value = self.goal

        actions = _actions_from_report(
            report_dict,
            previous_remaining=self._previous_remaining,
        )
        remaining = report_dict.get("remaining")
        if isinstance(remaining, Mapping):
            self._previous_remaining = {
                key: remaining.get(key)
                for key in ("done", "blocked", "failed", "running", "queued", "tasks_total")
            }

        durable_findings = scan_durable_findings(self.workspace)
        findings = _merge_report_findings(durable_findings, report_dict)
        new_findings = [
            item
            for item in findings
            if f"{item.get('case_id')}:{item.get('finding_id')}" not in self._seen_finding_ids
        ]
        for item in findings:
            self._seen_finding_ids.add(f"{item.get('case_id')}:{item.get('finding_id')}")
        for item in new_findings:
            actions.append(
                {
                    "type": "finding_durable",
                    "action": "finding_durable",
                    "case_id": _safe_text(item.get("case_id"), 200),
                    "finding_id": _safe_text(item.get("finding_id"), 200),
                    "title": _safe_text(item.get("title"), 300),
                }
            )

        new_leads: list[str] = []
        for action in actions:
            if action.get("type") != "lead_enqueued":
                continue
            lead_key = str(action.get("lead_id") or action.get("case_id") or "")
            if lead_key and lead_key not in self._seen_lead_ids:
                self._seen_lead_ids.add(lead_key)
                new_leads.append(lead_key)

        evidence_items = _new_evidence_from_changes(
            report=report_dict,
            new_findings=new_findings,
            new_leads=new_leads,
        )

        ledger_cost = None
        ledger_tokens = None
        if baseline_ledger is not None and after_ledger is not None:
            cost_delta = float(after_ledger[0]) - float(baseline_ledger[0])
            token_delta = int(after_ledger[1]) - int(baseline_ledger[1])
            if cost_delta > 0:
                ledger_cost = cost_delta
            if token_delta > 0:
                ledger_tokens = token_delta
        report_cost = _extract_report_cost(report_dict)
        report_tokens = _extract_report_tokens(report_dict)
        cost = float(ledger_cost if ledger_cost is not None else (report_cost or 0.0))
        tokens = int(ledger_tokens if ledger_tokens is not None else (report_tokens or 0))

        block_reason = self._report_block_reason(report_dict)
        blocked = bool(block_reason)
        if blocked:
            assessment_decision = "blocked"
            status = "blocked"
        elif findings:
            assessment_decision = "done"
            status = "done"
        else:
            assessment_decision = "continue"
            status = str(report_dict.get("status") or "completed")

        cls = result_cls or _import_iteration_result()
        annotations = _field_annotations(cls)
        assessment_annotation = annotations.get("assessment")
        assessment_kind = _annotation_kind(assessment_annotation)
        assessment_reason = block_reason or (
            "durable finding packet present" if findings else "no durable finding yet"
        )
        if assessment_kind == "dict":
            assessment_value: Any = {
                "decision": assessment_decision,
                "status": status,
                "reason": assessment_reason,
                "durable_findings": len(findings),
            }
        else:
            assessment_value = assessment_decision

        focus = _safe_text(
            report_dict.get("focus")
            or report_dict.get("next_focus")
            or (_get_field(ctx, "focus", "") if ctx is not None else ""),
            300,
        )
        finding_paths = [
            _safe_text(item.get("finding_json") or item.get("path") or "", 1000)
            for item in findings
        ]
        finding_paths = [path for path in finding_paths if path]
        finding_ids = [
            str(item.get("finding_id") or item.get("id") or "") for item in findings
        ]
        summary = (
            block_reason
            if blocked and block_reason
            else (
                f"cycle {report_dict.get('cycle', iteration_number)}: "
                f"{len(actions)} action(s), {len(findings)} durable finding(s)"
            )
        )
        metadata: dict[str, Any] = {
            "assessment_status": assessment_decision,
            "status": assessment_decision,
            "done": assessment_decision == "done",
            "pivot": False,
            "iteration": iteration_number,
            "goal": _goal_text(goal_value),
            "actions": actions,
            "finding_records": findings,
            "finding_ids": finding_ids,
            "finding_paths": finding_paths,
            "new_evidence": bool(evidence_items),
            "reason": block_reason or "",
            "blocked": blocked,
            "campaign_report_ok": report_dict.get("ok"),
            "campaign_report_status": report_dict.get("status"),
            "cycle": report_dict.get("cycle", iteration_number),
            "cost_usd": cost,
            "tokens": tokens,
            "steering": list(steering or []),
        }

        values: dict[str, Any] = {
            "iteration": iteration_number,
            "goal": goal_value,
            "goal_text": _goal_text(goal_value),
            "actions": actions,
            "actions_taken": len(actions),
            "findings": finding_paths,
            "finding_ids": finding_ids,
            "finding_records": findings,
            "new_evidence": bool(evidence_items),
            "new_evidence_explicit": bool(evidence_items),
            "new_evidence_items": evidence_items,
            "cost": cost,
            "tokens": tokens,
            "assessment": assessment_value,
            "status": status,
            "blocked": blocked,
            "reason": block_reason or "",
            "error": block_reason or "",
            "message": block_reason or "",
            "summary": summary,
            "notes": "",
            "report": report_dict,
            "cycle": report_dict.get("cycle", iteration_number),
            "workspace": str(self.workspace),
            "metadata": metadata,
            "report_status": str(report_dict.get("status") or ""),
            "report_ok": bool(report_dict.get("ok", False)),
            "focus": focus,
            "timestamp": _now_iso(),
            "duration_seconds": 0.0,
            "steering": list(steering or []),
        }
        return _construct_result(values, result_cls=cls, annotations=annotations)

    async def __call__(self, ctx: Any) -> Any:
        iteration_number = self._iteration_number(ctx)

        # Forced settlement passes must not run another campaign cycle.
        if bool(_get_field(ctx, "settlement", False)):
            settlement_report = {
                "ok": True,
                "status": "settlement",
                "cycle": iteration_number,
            }
            return self.convert_report(
                settlement_report,
                ctx=ctx,
                iteration=iteration_number,
                steering=None,
            )

        steering_raw = await self._drain_steering()
        steering = [self._steering_dict(item) for item in steering_raw]
        combined_steering = self._attach_steering(ctx, steering)

        approval_reason = None
        for item in steering:
            approval_reason = self._steering_requires_approval(item)
            if approval_reason:
                break
        if approval_reason:
            self._park_blocked(
                approval_reason,
                title="Hunt requires owner approval",
                metadata={"steering": steering},
            )
            report = {
                "ok": False,
                "status": "blocked",
                "blocked": True,
                "requires_approval": True,
                "error": approval_reason,
            }
            return self.convert_report(
                report,
                ctx=ctx,
                iteration=iteration_number,
                steering=combined_steering,
                result_cls=None,
            )

        baseline = _ledger_totals(self.workspace)
        try:
            report = await self._run_cycle(ctx, steering)
        except Exception as exc:
            report = {
                "ok": False,
                "status": "blocked",
                "blocked": True,
                "error": _safe_text(f"{type(exc).__name__}: {exc}", 500),
            }
        after = _ledger_totals(self.workspace)
        report_dict = dict(report or {})
        block_reason = self._report_block_reason(report_dict)
        if block_reason:
            self._park_blocked(
                block_reason,
                title="Hunt blocked by campaign gate",
                metadata={
                    "report_status": report_dict.get("status"),
                    "iteration": iteration_number,
                },
            )
        return self.convert_report(
            report_dict,
            ctx=ctx,
            iteration=iteration_number,
            steering=combined_steering,
            baseline_ledger=baseline,
            after_ledger=after,
        )

    async def run_iteration(self, ctx: Any) -> Any:
        return await self(ctx)


def _goal_text(goal: Any) -> str:
    if isinstance(goal, str):
        return _safe_text(goal, 4000)
    if isinstance(goal, Mapping):
        for key in ("goal", "objective", "description", "text", "goal_text", "statement"):
            value = goal.get(key)
            if isinstance(value, str) and value.strip():
                return _safe_text(value, 4000)
        return ""
    for name in ("goal", "objective", "description", "text", "goal_text", "statement"):
        value = getattr(goal, name, None)
        if isinstance(value, str) and value.strip():
            return _safe_text(value, 4000)
    return _safe_text(goal, 4000)


def _campaign_blocked_class():
    try:
        from bounty_hunter.campaign import CampaignBlocked

        return CampaignBlocked
    except Exception:
        return None


def _invoke_cycle_runner(
    runner: Any,
    *,
    workspace: Path,
    ctx: Any,
    steering: Sequence[Mapping[str, Any]],
    inbox: Any,
    dispatch_cycle: bool,
) -> Any:
    iteration = None
    if isinstance(ctx, Mapping):
        iteration = ctx.get("iteration")
    else:
        iteration = getattr(ctx, "iteration", None)
    goal = None
    if isinstance(ctx, Mapping):
        goal = ctx.get("goal")
    else:
        goal = getattr(ctx, "goal", None)
    values: dict[str, Any] = {
        "workspace": workspace,
        "ws": workspace,
        "root": workspace,
        "ctx": ctx,
        "context": ctx,
        "iteration_context": ctx,
        "iteration_ctx": ctx,
        "iteration": iteration,
        "iteration_number": iteration,
        "goal": goal,
        "steering": list(steering),
        "steering_messages": list(steering),
        "messages": list(steering),
        "inbox": inbox,
        "dispatch_cycle": dispatch_cycle,
    }
    try:
        sig = inspect.signature(runner)
    except (TypeError, ValueError):
        return runner(ctx)
    params = list(sig.parameters.values())
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
    args: list[Any] = []
    kwargs: dict[str, Any] = {}
    unmatched_required_pos: list[inspect.Parameter] = []
    for param in params:
        if param.kind in (
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        ):
            continue
        if param.name in values:
            value = values[param.name]
            if param.kind == inspect.Parameter.POSITIONAL_ONLY:
                args.append(value)
            else:
                kwargs[param.name] = value
        elif param.default is inspect.Parameter.empty:
            if param.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            ):
                unmatched_required_pos.append(param)
            else:
                kwargs[param.name] = None
    if unmatched_required_pos:
        assignment = [ctx, workspace, list(steering)]
        for idx, param in enumerate(unmatched_required_pos):
            value = assignment[idx] if idx < len(assignment) else None
            if param.kind == inspect.Parameter.POSITIONAL_OR_KEYWORD:
                kwargs[param.name] = value
            else:
                args.append(value)
    if has_var_kw:
        for key in (
            "workspace",
            "ctx",
            "iteration",
            "goal",
            "steering",
            "inbox",
            "dispatch_cycle",
        ):
            kwargs.setdefault(key, values[key])
    return runner(*args, **kwargs)


# ---------------------------------------------------------------------------
# GoalSpec compatibility helpers
# ---------------------------------------------------------------------------

def _goal_spec_field_names(cls: Any) -> list[tuple[str, Any, bool]]:
    items: list[tuple[str, Any, bool]] = []
    if dataclasses.is_dataclass(cls):
        for item in dataclasses.fields(cls):
            if not item.init:
                continue
            has_default = (
                item.default is not dataclasses.MISSING
                or item.default_factory is not dataclasses.MISSING
            )
            items.append((item.name, item.type, has_default))
        return items
    try:
        sig = inspect.signature(cls)
        for param in sig.parameters.values():
            if param.kind in (
                inspect.Parameter.VAR_POSITIONAL,
                inspect.Parameter.VAR_KEYWORD,
            ):
                continue
            items.append((param.name, param.annotation, param.default is not inspect.Parameter.empty))
    except (TypeError, ValueError):
        pass
    return items


def _build_goal_spec(
    goal_module: Any,
    goal: Any,
    *,
    max_iterations: Optional[int],
    overrides: Optional[Mapping[str, Any]] = None,
) -> Any:
    goal_cls = getattr(goal_module, "GoalSpec", None)
    if goal_cls is None:
        return goal
    if isinstance(goal, goal_cls):
        if max_iterations is None and not overrides:
            return goal
        updates: dict[str, Any] = dict(overrides or {})
        if max_iterations is not None:
            field_names = {name for name, _, _ in _goal_spec_field_names(goal_cls)}
            if "max_iterations" in field_names:
                updates["max_iterations"] = max_iterations
        if not updates:
            return goal
        if dataclasses.is_dataclass(goal_cls):
            try:
                return dataclasses.replace(goal, **updates)
            except Exception:
                pass
        try:
            for key, value in updates.items():
                setattr(goal, key, value)
        except Exception:
            pass
        return goal

    overrides = dict(overrides or {})
    if isinstance(goal, Mapping):
        provided = dict(goal)
    else:
        provided = {"goal": _goal_text(goal)}
    if max_iterations is not None:
        overrides.setdefault("max_iterations", max_iterations)
    fields = _goal_spec_field_names(goal_cls)
    kwargs: dict[str, Any] = {}
    if fields:
        field_names = [name for name, _, _ in fields]
        # Map common aliases for the goal text.
        text_value = _goal_text(goal)
        for name, annotation, has_default in fields:
            if name in provided:
                kwargs[name] = provided[name]
            elif name in overrides:
                kwargs[name] = overrides[name]
            elif name in ("goal", "objective", "description", "text", "goal_text", "statement"):
                kwargs[name] = text_value
            elif name in ("id", "goal_id"):
                kwargs[name] = f"goal-{int(datetime.now(timezone.utc).timestamp())}"
            elif not has_default:
                kind = _annotation_kind(annotation)
                if kind == "bool":
                    kwargs[name] = False
                elif kind == "list":
                    kwargs[name] = []
                elif kind == "dict":
                    kwargs[name] = {}
                elif kind == "int":
                    kwargs[name] = 0
                elif kind == "float":
                    kwargs[name] = 0.0
                elif kind == "str":
                    kwargs[name] = ""
                else:
                    kwargs[name] = None
        for key, value in overrides.items():
            if key in field_names and key not in kwargs:
                kwargs[key] = value
        return goal_cls(**kwargs)
    return goal_cls(**_merge_goal_kwargs(provided, overrides))


def _merge_goal_kwargs(provided: Mapping[str, Any], overrides: Mapping[str, Any]) -> dict[str, Any]:
    merged = dict(provided)
    for key, value in overrides.items():
        if key not in merged or merged[key] is None:
            merged[key] = value
    return merged


# ---------------------------------------------------------------------------
# Public runtime entry points
# ---------------------------------------------------------------------------

def _workspace_max_iterations(workspace: Path, fallback: int = DEFAULT_MAX_ITERATIONS) -> int:
    try:
        from bounty_hunter.core.config_io import load_yaml_file

        path = workspace / "config" / "pipeline.yaml"
        if not _is_regular_file(path):
            return fallback
        data = load_yaml_file(path)
    except Exception:
        return fallback
    autonomy = data.get("autonomy") if isinstance(data, Mapping) else None
    if not isinstance(autonomy, Mapping):
        return fallback
    value = _to_number(autonomy.get("max_iterations"), integer=True)
    if value is None or value <= 0:
        return fallback
    return min(int(value), MAX_ITERATIONS_LIMIT)


def _validate_max_iterations(max_iterations: Any, workspace: Path) -> int:
    if max_iterations is None:
        return _workspace_max_iterations(workspace)
    value = _to_number(max_iterations, integer=True)
    if value is None or value < 1:
        raise ValueError("max_iterations must be a positive integer")
    if value > MAX_ITERATIONS_LIMIT:
        raise ValueError(f"max_iterations must be at most {MAX_ITERATIONS_LIMIT}")
    return int(value)


def _run_maybe_awaitable(value: Any) -> Any:
    if not inspect.isawaitable(value):
        return value
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(value)
    # A caller already owns an event loop; run the coroutine in a helper thread.
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, value).result()


def _assessment_provider_factory(workspace: Path):
    """Deterministic assessment callback compatible with ``goal_loop``.

    The runtime normally passes ``assessment_provider=None`` so ``goal_loop``
    derives the assessment from the converted ``IterationResult`` metadata
    (which is itself derived strictly from durable finding packets).
    """

    def _provider(ctx: Any, result: Any = None) -> Any:
        try:
            from bounty_hunter.autonomy.goal_loop import derive_assessment
            from bounty_hunter.autonomy.stop_engine import Assessment
        except Exception:
            return None
        if result is not None:
            derived = derive_assessment(result)
            if getattr(result, "blocked", False):
                return Assessment(
                    status="blocked",
                    summary=derived.summary or "hunt blocked",
                    next_focus=derived.next_focus,
                    new_evidence=derived.new_evidence,
                    findings=derived.findings,
                )
            return derived
        findings = scan_durable_findings(workspace)
        if findings:
            return Assessment(status="done", summary="durable finding packet present")
        return Assessment(status="continue", summary="no durable finding yet")

    return _provider


def _call_goal_hunt(
    module: Any,
    *,
    workspace: Path,
    goal_spec: Any,
    iteration_runner: Any,
    assessment_provider: Any = None,
    settlement_writer: Any = None,
    extra: Optional[Mapping[str, Any]] = None,
) -> Any:
    run_goal_hunt = getattr(module, "run_goal_hunt", None)
    if not callable(run_goal_hunt):
        raise RuntimeError("goal_loop.run_goal_hunt is unavailable")
    try:
        sig = inspect.signature(run_goal_hunt)
        params = sig.parameters
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        params = {}
        has_var_kw = False
    available = {
        "workspace": workspace,
        "ws": workspace,
        "goal": goal_spec,
        "goal_spec": goal_spec,
        "spec": goal_spec,
        "iteration_runner": iteration_runner,
        "runner": iteration_runner,
        "assessment_provider": assessment_provider,
        "settlement_writer": settlement_writer,
    }
    if extra:
        available.update(extra)
    kwargs: dict[str, Any] = {}
    positional: list[Any] = []
    # Positional params need values in declaration order.
    try:
        ordered = list(inspect.signature(run_goal_hunt).parameters.values())
    except (TypeError, ValueError):
        ordered = []
    for idx, param in enumerate(ordered):
        if param.kind in (
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        ):
            continue
        name = param.name
        if name in available:
            value = available[name]
            if param.kind == inspect.Parameter.POSITIONAL_ONLY:
                positional.append(value)
            else:
                kwargs[name] = value
        elif idx < 3 and param.default is inspect.Parameter.empty:
            # Unknown positional names for the core (workspace, spec, runner).
            fallback_values = (workspace, goal_spec, iteration_runner)
            positional.append(fallback_values[idx])
        elif name in ("max_iterations", "max_seconds", "max_stagnation", "max_no_action", "max_unparseable", "forced_settlement"):
            if extra and name in extra:
                kwargs[name] = extra[name]
        elif param.default is inspect.Parameter.empty and not has_var_kw:
            kind = _annotation_kind(param.annotation)
            if kind == "bool":
                kwargs[name] = False
            elif kind == "int":
                kwargs[name] = 0
            elif kind == "float":
                kwargs[name] = 0.0
            elif kind == "str":
                kwargs[name] = ""
            elif kind == "list":
                kwargs[name] = []
            elif kind == "dict":
                kwargs[name] = {}
            else:
                kwargs[name] = None
    if has_var_kw and extra:
        for key, value in extra.items():
            kwargs.setdefault(key, value)
    return run_goal_hunt(*positional, **kwargs)


def run_campaign_goal_hunt(
    workspace: Path | str,
    goal: Any,
    *,
    max_iterations: Optional[int] = None,
    cycle_runner: Any = None,
    inbox: Any = None,
    dispatch_cycle: bool = True,
    fixtures_dir: Any = None,
    allow_offline: bool = False,
    assessment_provider: Any = None,
    settlement_writer: Any = None,
    goal_overrides: Optional[Mapping[str, Any]] = None,
    **goal_kwargs: Any,
) -> Any:
    """Run the goal loop over the existing fail-closed campaign cycle."""
    workspace_path = Path(workspace).expanduser()
    effective_max = _validate_max_iterations(max_iterations, workspace_path)
    goal_module = _import_goal_loop()
    overrides: dict[str, Any] = dict(goal_overrides or {})
    for key, value in goal_kwargs.items():
        if value is not None:
            overrides[key] = value
    goal_spec = _build_goal_spec(
        goal_module,
        goal,
        max_iterations=effective_max,
        overrides=overrides or None,
    )
    iteration = CampaignGoalIteration(
        workspace_path,
        goal_spec,
        cycle_runner=cycle_runner,
        inbox=inbox,
        dispatch_cycle=dispatch_cycle,
        fixtures_dir=fixtures_dir,
        allow_offline=allow_offline,
    )
    # When no provider is supplied, goal_loop derives the assessment from the
    # IterationResult metadata (durable findings only).
    provider = assessment_provider
    extra: dict[str, Any] = {"max_iterations": effective_max}
    for field_name in (
        "max_iterations",
        "max_seconds",
        "max_stagnation",
        "max_no_action",
        "max_unparseable",
        "forced_settlement",
        "max_same_focus",
        "max_blocked",
    ):
        if hasattr(goal_spec, field_name):
            extra[field_name] = getattr(goal_spec, field_name)
    if overrides:
        extra.update(overrides)
    result = _call_goal_hunt(
        goal_module,
        workspace=workspace_path,
        goal_spec=goal_spec,
        iteration_runner=iteration,
        assessment_provider=provider,
        settlement_writer=settlement_writer,
        extra=extra,
    )
    return _run_maybe_awaitable(result)


def run_hunt(
    workspace: Path | str,
    goal: Any,
    *,
    max_iterations: Optional[int] = None,
    dispatch_cycle: bool = True,
    cycle_runner: Any = None,
    inbox: Any = None,
    **kwargs: Any,
) -> Any:
    """Convenience entry point for operator/CLI goal hunts."""
    return run_campaign_goal_hunt(
        workspace,
        goal,
        max_iterations=max_iterations,
        cycle_runner=cycle_runner,
        inbox=inbox,
        dispatch_cycle=dispatch_cycle,
        **kwargs,
    )


def format_goal_outcome(outcome: Any) -> str:
    """Format a ``GoalOutcome`` (or mapping) as stable operator-readable text."""
    if outcome is None:
        return "status: unknown"
    if isinstance(outcome, str):
        return outcome
    if isinstance(outcome, Mapping):
        data = dict(outcome)
    else:
        to_dict = getattr(outcome, "to_dict", None)
        if callable(to_dict):
            try:
                maybe = to_dict()
                data = dict(maybe) if isinstance(maybe, Mapping) else {}
            except Exception:
                data = {}
        else:
            data = {
                key: getattr(outcome, key)
                for key in (
                    "status",
                    "outcome",
                    "state",
                    "reason",
                    "stop_reason",
                    "summary",
                    "iterations",
                    "iteration_count",
                    "findings",
                    "cost_usd",
                    "total_cost_usd",
                    "tokens",
                    "total_tokens",
                    "settled",
                    "settlement",
                    "settlement_path",
                    "settlement_md_path",
                    "goal",
                    "goal_id",
                )
                if hasattr(outcome, key)
            }
    status = data.get("status") or data.get("outcome") or data.get("state") or "unknown"
    reason = data.get("reason") or data.get("stop_reason") or data.get("summary") or ""
    iterations = data.get("iterations")
    if iterations is None:
        iterations = data.get("iteration_count")
    if isinstance(iterations, (list, tuple)):
        iterations = len(iterations)
    findings = data.get("findings")
    if isinstance(findings, (list, tuple)):
        findings_count = len(findings)
    else:
        findings_count = findings
    cost = data.get("cost_usd")
    if cost is None:
        cost = data.get("total_cost_usd")
    tokens = data.get("tokens")
    if tokens is None:
        tokens = data.get("total_tokens")
    lines = [f"status: {status}"]
    if reason:
        lines.append(f"reason: {_safe_text(reason, 500)}")
    if iterations is not None:
        lines.append(f"iterations: {iterations}")
    if findings_count is not None:
        lines.append(f"findings: {findings_count}")
    if cost is not None:
        lines.append(f"cost_usd: {cost}")
    if tokens is not None:
        lines.append(f"tokens: {tokens}")
    summary = data.get("summary")
    if summary and summary != reason:
        lines.append(f"summary: {_safe_text(summary, 500)}")
    settled = data.get("settled")
    if settled is None:
        settled = data.get("settlement")
    if settled:
        lines.append(f"settlement: {_safe_text(settled, 300)}")
    settlement_path = data.get("settlement_path")
    if settlement_path:
        lines.append(f"settlement_path: {_safe_text(settlement_path, 500)}")
    return "\n".join(lines)


__all__ = [
    "CampaignGoalIteration",
    "DEFAULT_MAX_ITERATIONS",
    "MAX_ITERATIONS_LIMIT",
    "format_goal_outcome",
    "run_campaign_goal_hunt",
    "run_hunt",
    "scan_durable_findings",
]
