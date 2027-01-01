"""Goal-driven autonomous hunt loop with durable state and settlement.

The loop is deliberately deterministic and fail-closed:

* The model/runner can steer with assessments, but the code-owned
  ``StopEngine`` decides whether to continue, pivot, act, settle, or stop.
* Findings are only counted when the provided path resolves to an existing
  regular, non-symlink ``finding.json`` file contained within the workspace
  (or an explicitly provided finding root).  Model-provided strings alone are
  never trusted as durable evidence.
* State and settlement files are written privately (0600/0700) with atomic
  replace, refusing symlink targets/components.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import stat
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Optional, Sequence

from bounty_hunter.autonomy.stop_engine import (
    ASSESSMENT_STATUSES,
    Assessment,
    StopDecision,
    StopEngine,
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class GoalSpec:
    goal: str
    max_iterations: int = 12
    max_seconds: float = 3600.0
    max_cost_usd: Optional[float] = None
    max_tokens: Optional[int] = None
    max_no_action: int = 2
    max_stagnation: int = 3
    max_unparseable: int = 2
    max_same_focus: int = 3
    max_blocked: int = 2
    require_evidence_for_done: bool = True
    goal_id: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.goal, str) or not self.goal.strip():
            raise ValueError("goal must be a non-empty string")
        if int(self.max_iterations) <= 0:
            raise ValueError("max_iterations must be positive")
        if float(self.max_seconds) < 0:
            raise ValueError("max_seconds must be non-negative")
        if self.max_cost_usd is not None and float(self.max_cost_usd) < 0:
            raise ValueError("max_cost_usd must be non-negative")
        if self.max_tokens is not None and int(self.max_tokens) < 0:
            raise ValueError("max_tokens must be non-negative")
        for name in (
            "max_no_action",
            "max_stagnation",
            "max_unparseable",
            "max_same_focus",
            "max_blocked",
        ):
            if int(getattr(self, name)) <= 0:
                raise ValueError(f"{name} must be positive")


@dataclass
class IterationResult:
    summary: str = ""
    actions_taken: int = 0
    new_evidence: bool = False
    findings: tuple[str, ...] = ()
    cost_usd: float = 0.0
    tokens: int = 0
    focus: str = ""
    blocked: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.findings, tuple):
            self.findings = tuple(self.findings or ())
        self.actions_taken = max(0, int(self.actions_taken))
        self.cost_usd = max(0.0, float(self.cost_usd))
        self.tokens = max(0, int(self.tokens))
        self.summary = str(self.summary or "")
        self.focus = str(self.focus or "")
        if not isinstance(self.metadata, dict):
            self.metadata = dict(self.metadata or {})


@dataclass
class GoalContext:
    iteration: int
    goal: str
    steering_messages: tuple[str, ...] = ()
    last_result: Optional[IterationResult] = None
    last_assessment: Optional[Assessment] = None
    settlement: bool = False
    goal_spec: Optional[GoalSpec] = None
    focus: str = ""
    last_decision: Optional[StopDecision] = None

    @property
    def steering(self) -> tuple[str, ...]:
        return self.steering_messages


@dataclass
class GoalOutcome:
    status: str
    reason: str
    iterations: int
    findings: tuple[str, ...]
    settlement_path: Optional[Path]
    state_path: Optional[Path]
    decisions: list[StopDecision]
    total_cost_usd: float
    total_tokens: int
    summary: str = ""
    goal: str = ""
    goal_id: str = ""
    settlement_md_path: Optional[Path] = None

    @property
    def action(self) -> str:
        return self.status


# ---------------------------------------------------------------------------
# Durable finding verification
# ---------------------------------------------------------------------------

def _verify_within_root(
    root_raw: Path,
    root_resolved: Path,
    candidate_abs: Path,
) -> Optional[Path]:
    try:
        rel = candidate_abs.relative_to(root_raw)
    except ValueError:
        return None
    if not rel.parts:
        return None
    current = root_raw
    for part in rel.parts:
        if part in ("", ".", ".."):
            return None
        current = current / part
        info = _lstat(current)
        if info is None or stat.S_ISLNK(info.st_mode):
            return None
    info = _lstat(current)
    if info is None or stat.S_ISLNK(info.st_mode):
        return None
    if stat.S_ISDIR(info.st_mode):
        target = current / "finding.json"
        tinfo = _lstat(target)
        if tinfo is None or stat.S_ISLNK(tinfo.st_mode) or not stat.S_ISREG(tinfo.st_mode):
            return None
    elif stat.S_ISREG(info.st_mode) and current.name == "finding.json":
        target = current
    else:
        return None
    try:
        resolved = target.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    try:
        if resolved != root_resolved and root_resolved not in resolved.parents:
            return None
    except (ValueError, OSError):
        return None
    finfo = _lstat(resolved)
    if finfo is None or stat.S_ISLNK(finfo.st_mode) or not stat.S_ISREG(finfo.st_mode):
        return None
    return target


def verify_finding_paths(
    workspace: Path | str,
    candidates: Iterable[Any],
    extra_roots: Sequence[Path | str] = (),
) -> tuple[list[str], list[str]]:
    """Return ``(verified_display_paths, rejected_candidates)``.

    Only candidates that resolve to a regular, non-symlink ``finding.json``
    contained within ``workspace`` (or one of ``extra_roots``) are accepted.
    """

    ws_raw = Path(os.path.abspath(str(Path(workspace).expanduser())))
    roots: list[tuple[Path, Path]] = []
    for raw in (ws_raw, *(Path(os.path.abspath(str(Path(r).expanduser()))) for r in extra_roots)):
        try:
            resolved = raw.resolve(strict=True)
            info = _lstat(resolved)
        except (OSError, RuntimeError):
            continue
        if info is None or not stat.S_ISDIR(info.st_mode):
            continue
        if raw in [item[0] for item in roots]:
            continue
        roots.append((raw, resolved))

    verified: list[str] = []
    rejected: list[str] = []
    seen_resolved: set[str] = set()
    for candidate in candidates:
        if isinstance(candidate, Path):
            text = str(candidate)
        elif isinstance(candidate, str):
            text = candidate.strip()
        else:
            rejected.append(str(candidate))
            continue
        if not text or "\x00" in text:
            rejected.append(text)
            continue
        cand_path = Path(text).expanduser()
        if not cand_path.is_absolute():
            cand_path = ws_raw / cand_path
        cand_abs = Path(os.path.normpath(str(cand_path)))
        matched: Optional[Path] = None
        for root_raw, root_resolved in roots:
            matched = _verify_within_root(root_raw, root_resolved, cand_abs)
            if matched is not None:
                break
        if matched is None:
            rejected.append(text)
            continue
        try:
            key = str(matched.resolve(strict=True))
        except (OSError, RuntimeError):
            rejected.append(text)
            continue
        if key in seen_resolved:
            continue
        seen_resolved.add(key)
        try:
            display = str(matched.relative_to(ws_raw))
        except ValueError:
            display = str(matched)
        verified.append(display)
    return verified, rejected


# ---------------------------------------------------------------------------
# Private filesystem helpers (atomic, no symlink following)
# ---------------------------------------------------------------------------

def _is_posix_os() -> bool:
    return getattr(os, "name", "") == "posix"


def _lstat(path: Path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return None


def _apply_fd_mode(fd: int, mode: int) -> None:
    fchmod = getattr(os, "fchmod", None)
    if not callable(fchmod):
        if _is_posix_os():
            raise OSError("fchmod unavailable")
        return
    try:
        fchmod(fd, mode)
    except (OSError, NotImplementedError):
        if _is_posix_os():
            raise


def _ensure_private_dir(path: Path, mode: int = 0o700) -> Path:
    path = Path(path)
    info = _lstat(path)
    if info is None:
        try:
            os.mkdir(path, mode)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ValueError("unable to create private directory") from exc
        info = _lstat(path)
    if info is None:
        raise ValueError("unable to inspect private directory")
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("private directory must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("private path must be a directory")
    try:
        os.chmod(path, mode)
    except (OSError, NotImplementedError, AttributeError) as exc:
        if _is_posix_os():
            raise ValueError("unable to secure private directory permissions") from exc
    return path


def _ensure_workspace_private_dir(
    workspace: Path,
    *parts: str,
) -> Path:
    ws = Path(workspace)
    info = _lstat(ws)
    if info is None:
        try:
            os.makedirs(ws, mode=0o700, exist_ok=True)
        except OSError as exc:
            raise ValueError("unable to create workspace directory") from exc
        info = _lstat(ws)
    if info is None:
        raise ValueError("unable to inspect workspace directory")
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("workspace directory must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("workspace path must be a directory")
    ws_resolved = ws.resolve(strict=True)
    cur = ws
    for part in parts:
        if not part or part in (".", "..") or "/" in part or "\\" in part:
            raise ValueError(f"unsafe private path component: {part!r}")
        cur = cur / part
        cinfo = _lstat(cur)
        if cinfo is None:
            try:
                os.mkdir(cur, 0o700)
            except FileExistsError:
                pass
            except OSError as exc:
                raise ValueError("unable to create private directory") from exc
            cinfo = _lstat(cur)
        if cinfo is None:
            raise ValueError("unable to inspect private directory")
        if stat.S_ISLNK(cinfo.st_mode):
            raise ValueError("private directory must not be a symlink")
        if not stat.S_ISDIR(cinfo.st_mode):
            raise ValueError("private path must be a directory")
        try:
            os.chmod(cur, 0o700)
        except (OSError, NotImplementedError, AttributeError) as exc:
            if _is_posix_os():
                raise ValueError("unable to secure private directory permissions") from exc
    resolved = cur.resolve(strict=True)
    if resolved != ws_resolved and ws_resolved not in resolved.parents:
        raise ValueError("private directory escaped workspace containment")
    return cur


def _atomic_write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    path = Path(path)
    info = _lstat(path)
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("refusing symlink destination")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("refusing non-regular destination")
    parent_info = _lstat(path.parent)
    if parent_info is None or stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
        raise ValueError("refusing unsafe destination directory")
    token = os.urandom(8).hex()
    temp = path.with_name(f".{path.name}.tmp-{token}")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd: Optional[int] = None
    try:
        fd = os.open(temp, flags, mode)
        _apply_fd_mode(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        try:
            os.fsync(fd)
        except OSError:
            pass
        os.close(fd)
        fd = None
        latest = _lstat(path)
        if latest is not None:
            if stat.S_ISLNK(latest.st_mode):
                raise ValueError("refusing symlink destination")
            if not stat.S_ISREG(latest.st_mode):
                raise ValueError("refusing non-regular destination")
        os.replace(temp, path)
        try:
            dir_fd = os.open(
                path.parent,
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
            )
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _write_json_private(path: Path, data: Any, mode: int = 0o600) -> None:
    _ensure_private_dir(Path(path).parent, 0o700)
    payload = (json.dumps(data, indent=2, sort_keys=False, default=str) + "\n").encode("utf-8")
    _atomic_write_private(path, payload, mode)


# ---------------------------------------------------------------------------
# Serialization and deterministic defaults
# ---------------------------------------------------------------------------

def _normalize_now(now_fn: Callable[[], Any]) -> datetime:
    value = now_fn()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    return utc_now()


def _now_iso(now_fn: Callable[[], Any]) -> str:
    return _normalize_now(now_fn).isoformat()


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(v) for v in value]
    return str(value)


def _decision_to_dict(decision: StopDecision) -> dict[str, Any]:
    return {
        "action": decision.action,
        "reason": decision.reason,
        "iteration": decision.iteration,
        "focus": decision.focus,
        "force_settlement": bool(decision.force_settlement),
        "settlement_required": bool(decision.settlement_required),
        "metadata": _json_safe(decision.metadata),
    }


def _result_to_dict(
    iteration: int,
    result: IterationResult,
    *,
    kind: str = "iteration",
    assessment: Optional[Assessment] = None,
    verified_findings: Sequence[str] = (),
    rejected_findings: Sequence[str] = (),
    effective_new_evidence: bool = False,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "kind": kind,
        "iteration": iteration,
        "summary": result.summary,
        "actions_taken": result.actions_taken,
        "new_evidence": bool(result.new_evidence),
        "effective_new_evidence": bool(effective_new_evidence),
        "findings_claimed": list(result.findings),
        "findings_verified": list(verified_findings),
        "findings_rejected": list(rejected_findings),
        "cost_usd": result.cost_usd,
        "tokens": result.tokens,
        "focus": result.focus,
        "blocked": bool(result.blocked),
        "metadata": _json_safe(result.metadata),
    }
    if assessment is not None:
        payload["assessment"] = {
            "status": assessment.status,
            "summary": assessment.summary,
            "next_focus": assessment.next_focus,
            "new_evidence": bool(assessment.new_evidence),
            "findings": list(assessment.findings),
            "confidence": assessment.confidence,
        }
    else:
        payload["assessment"] = None
    return payload


def derive_assessment(
    result: IterationResult,
    verified_findings: Sequence[str] = (),
) -> Assessment:
    """Derive a deterministic assessment when no provider is supplied."""

    meta = result.metadata or {}
    status = "continue"
    meta_status = meta.get("assessment_status", meta.get("status"))
    if isinstance(meta_status, str) and meta_status in ASSESSMENT_STATUSES:
        status = meta_status
    elif meta.get("done") is True:
        status = "done"
    elif meta.get("pivot") is True:
        status = "pivot"
    summary = result.summary or str(meta.get("summary", "") or "")
    findings = tuple(verified_findings) if verified_findings else tuple(result.findings)
    confidence = meta.get("confidence")
    if confidence is not None:
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            confidence = None
    return Assessment(
        status=status,
        summary=summary,
        next_focus=result.focus,
        new_evidence=bool(result.new_evidence),
        findings=findings,
        confidence=confidence,
    )


def render_settlement_md(payload: dict[str, Any]) -> str:
    findings = list(payload.get("findings") or [])
    lines = [
        "# Goal Settlement",
        "",
        f"- Goal: {payload.get('goal', '')}",
        f"- Goal ID: {payload.get('goal_id', '')}",
        f"- Status: {payload.get('status', '')}",
        f"- Reason: {payload.get('reason', '')}",
        f"- Iterations: {payload.get('iterations', 0)}",
        f"- Cost (USD): {payload.get('cost_usd', 0.0)}",
        f"- Tokens: {payload.get('tokens', 0)}",
        f"- Settled At: {payload.get('settled_at', '')}",
        "",
        "## Summary",
        "",
        str(payload.get("summary") or "(none)"),
        "",
        "## Findings",
        "",
    ]
    if findings:
        lines.extend(f"- {item}" for item in findings)
    else:
        lines.append("- (none)")
    return "\n".join(lines) + "\n"


_GOAL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def _validate_goal_id(goal_id: str) -> str:
    if not isinstance(goal_id, str) or not _GOAL_ID_RE.fullmatch(goal_id):
        raise ValueError("unsafe goal_id")
    if ".." in goal_id or goal_id.endswith("."):
        raise ValueError("unsafe goal_id")
    return goal_id


def _make_goal_id(goal_text: str, now_dt: datetime) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", goal_text.lower()).strip("-")[:32] or "goal"
    digest = hashlib.sha256(goal_text.encode("utf-8")).hexdigest()[:8]
    stamp = now_dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return f"{stamp}-{slug}-{digest}"


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


# ---------------------------------------------------------------------------
# Main goal loop
# ---------------------------------------------------------------------------

async def run_goal_hunt(
    workspace: Path | str,
    goal_spec: GoalSpec | str,
    iteration_runner: Callable[[GoalContext], Awaitable[IterationResult] | IterationResult],
    assessment_provider: Optional[
        Callable[[GoalContext, IterationResult], Awaitable[Optional[Assessment]] | Optional[Assessment]]
    ] = None,
    settlement_writer: Optional[
        Callable[[Path, GoalSpec, dict[str, Any]], Awaitable[Any] | Any]
    ] = None,
    clock: Callable[[], float] = time.monotonic,
    now_fn: Callable[[], Any] = utc_now,
    steering: Optional[
        Iterable[str]
        | str
        | Callable[[GoalContext], Awaitable[Iterable[str]] | Iterable[str]]
    ] = None,
    finding_roots: Sequence[Path | str] = (),
) -> GoalOutcome:
    """Run a goal-driven hunt until the deterministic StopEngine stops it."""

    if isinstance(goal_spec, str):
        spec = GoalSpec(goal=goal_spec)
    elif isinstance(goal_spec, GoalSpec):
        spec = goal_spec
    else:
        raise TypeError("goal_spec must be a GoalSpec or goal string")

    ws = Path(workspace).expanduser()
    goals_dir = _ensure_workspace_private_dir(ws, "state", "autonomy", "goals")
    settlements_dir = _ensure_workspace_private_dir(ws, "state", "autonomy", "settlements")
    ws_abs = Path(os.path.abspath(str(ws)))

    now_dt = _normalize_now(now_fn)
    started_at = now_dt.isoformat()
    goal_id = (
        _validate_goal_id(spec.goal_id)
        if spec.goal_id is not None
        else _make_goal_id(spec.goal, now_dt)
    )
    state_path = goals_dir / f"{goal_id}.json"

    engine = StopEngine(
        max_iterations=spec.max_iterations,
        max_no_action=spec.max_no_action,
        max_stagnation=spec.max_stagnation,
        max_unparseable=spec.max_unparseable,
        max_same_focus=spec.max_same_focus,
        max_blocked=spec.max_blocked,
        require_evidence_for_done=spec.require_evidence_for_done,
    )

    started_mono = float(clock())
    iteration = 0
    last_result: Optional[IterationResult] = None
    last_assessment: Optional[Assessment] = None
    last_decision: Optional[StopDecision] = None
    last_new_evidence = False
    decisions: list[StopDecision] = []
    results_log: list[dict[str, Any]] = []
    verified_findings: list[str] = []
    verified_set: set[str] = set()
    rejected_findings: list[str] = []
    total_cost = 0.0
    total_tokens = 0
    settlement_written = False
    settlement_path: Optional[Path] = None
    settlement_md_path: Optional[Path] = None
    settlement_summary_override = ""
    extra_roots = tuple(finding_roots)

    def persist_state(*, status: str, reason: str, summary: str = "") -> None:
        payload = {
            "goal_id": goal_id,
            "goal": spec.goal,
            "status": status,
            "reason": reason,
            "summary": summary or settlement_summary_override,
            "iteration": iteration,
            "iterations": iteration,
            "findings": list(verified_findings),
            "rejected_findings": list(rejected_findings),
            "decisions": [_decision_to_dict(d) for d in decisions],
            "results": list(results_log),
            "total_cost_usd": total_cost,
            "total_tokens": total_tokens,
            "settlement_written": settlement_written,
            "settlement_path": str(settlement_path) if settlement_path is not None else None,
            "settlement_md_path": (
                str(settlement_md_path) if settlement_md_path is not None else None
            ),
            "started_at": started_at,
            "updated_at": _now_iso(now_fn),
        }
        _write_json_private(state_path, payload)

    def record_findings(candidates: Iterable[Any]) -> tuple[list[str], list[str]]:
        verified_now, rejected_now = verify_finding_paths(
            ws_abs,
            candidates,
            extra_roots,
        )
        new_verified: list[str] = []
        for item in verified_now:
            if item not in verified_set:
                verified_set.add(item)
                verified_findings.append(item)
                new_verified.append(item)
        new_rejected: list[str] = []
        for bad in rejected_now:
            if bad not in rejected_findings:
                rejected_findings.append(bad)
                new_rejected.append(bad)
        return new_verified, new_rejected

    async def build_context(*, iteration_no: int, settlement_flag: bool, focus: str) -> GoalContext:
        ctx = GoalContext(
            iteration=iteration_no,
            goal=spec.goal,
            steering_messages=(),
            last_result=last_result,
            last_assessment=last_assessment,
            settlement=settlement_flag,
            goal_spec=spec,
            focus=focus,
            last_decision=last_decision,
        )
        source = steering
        if callable(source):
            try:
                source = await _maybe_await(source(ctx))
            except TypeError:
                source = await _maybe_await(source(ctx.iteration))
        if source is None:
            messages: tuple[str, ...] = ()
        elif isinstance(source, str):
            messages = (source,) if source.strip() else ()
        else:
            try:
                messages = tuple(str(item) for item in source if str(item).strip())
            except TypeError:
                messages = ()
        ctx.steering_messages = messages
        return ctx

    def budget_exhausted() -> bool:
        if float(spec.max_seconds) >= 0 and (float(clock()) - started_mono) >= float(spec.max_seconds):
            return True
        if spec.max_cost_usd is not None and total_cost >= float(spec.max_cost_usd):
            return True
        if spec.max_tokens is not None and total_tokens >= int(spec.max_tokens):
            return True
        return False

    def current_focus() -> str:
        if last_assessment is not None and last_assessment.next_focus:
            return last_assessment.next_focus
        if last_decision is not None:
            return last_decision.focus
        return ""

    def evaluate_engine(
        *,
        at_iteration: int,
        budget_flag: bool,
        blocked_flag: bool,
        focus_value: Optional[str] = None,
        new_evidence_value: Optional[bool] = None,
    ) -> StopDecision:
        return engine.evaluate(
            iteration=at_iteration,
            assessment=last_assessment,
            actions_taken=last_result.actions_taken if last_result is not None else 0,
            durable_findings=len(verified_findings),
            history=decisions,
            budget_exhausted=budget_flag,
            settlement_written=settlement_written,
            blocked=blocked_flag,
            focus=focus_value if focus_value is not None else current_focus(),
            new_evidence=new_evidence_value,
        )

    def current_summary(decision: StopDecision) -> str:
        if settlement_summary_override:
            return settlement_summary_override
        if last_result is not None and last_result.summary.strip():
            return last_result.summary.strip()
        if last_assessment is not None and last_assessment.summary.strip():
            return last_assessment.summary.strip()
        return decision.reason

    async def write_settlement(*, status: str, reason: str, summary: str) -> None:
        nonlocal settlement_written, settlement_path, settlement_md_path
        if settlement_written:
            return
        payload = {
            "goal_id": goal_id,
            "goal": spec.goal,
            "status": status,
            "reason": reason,
            "findings": list(verified_findings),
            "rejected_findings": list(rejected_findings),
            "iterations": iteration,
            "cost_usd": total_cost,
            "total_cost_usd": total_cost,
            "tokens": total_tokens,
            "total_tokens": total_tokens,
            "summary": summary,
            "settled_at": _now_iso(now_fn),
        }
        if settlement_writer is not None:
            value = await _maybe_await(settlement_writer(ws, spec, payload))
            if isinstance(value, (str, Path)):
                settlement_path = Path(value)
            else:
                settlement_path = None
            settlement_md_path = None
        else:
            json_path = settlements_dir / f"{goal_id}.json"
            md_path = settlements_dir / f"{goal_id}.md"
            _write_json_private(json_path, payload)
            _atomic_write_private(md_path, render_settlement_md(payload).encode("utf-8"), 0o600)
            settlement_path = json_path
            settlement_md_path = md_path
        settlement_written = True

    async def perform_settlement_pass(decision: StopDecision) -> None:
        nonlocal last_result, total_cost, total_tokens, settlement_summary_override
        focus = decision.focus or current_focus()
        ctx = await build_context(
            iteration_no=iteration,
            settlement_flag=True,
            focus=focus,
        )
        result = await _maybe_await(iteration_runner(ctx))
        if result is None:
            return
        if not isinstance(result, IterationResult):
            raise TypeError("iteration_runner must return IterationResult")
        new_verified, new_rejected = record_findings(result.findings)
        total_cost += float(result.cost_usd)
        total_tokens += int(result.tokens)
        last_result = result
        if result.summary.strip():
            settlement_summary_override = result.summary.strip()
        results_log.append(
            _result_to_dict(
                iteration,
                result,
                kind="settlement",
                assessment=None,
                verified_findings=new_verified,
                rejected_findings=new_rejected,
                effective_new_evidence=bool(result.new_evidence or new_verified),
            )
        )

    last_final: Optional[tuple[str, str, str]] = None

    async def handle_decision(decision: StopDecision) -> Optional[tuple[str, str, str]]:
        nonlocal last_final, last_decision, settlement_written
        if decision.action == "blocked":
            reason = decision.reason
            summary = current_summary(decision)
            if decision.settlement_required and not settlement_written:
                await write_settlement(status="blocked", reason=reason, summary=summary)
            persist_state(status="blocked", reason=reason, summary=summary)
            last_final = ("blocked", reason, summary)
            return last_final

        if decision.force_settlement and not settlement_written:
            await perform_settlement_pass(decision)
            summary = current_summary(decision)
            cause = str(decision.metadata.get("stop_cause") or "forced_settlement")
            settle_reason = f"{cause} reached; forced settlement recorded"
            await write_settlement(status="done", reason=settle_reason, summary=summary)
            budget_flag = bool(decision.metadata.get("budget_exhausted")) or cause == "budget_exhausted"
            decision2 = evaluate_engine(
                at_iteration=iteration,
                budget_flag=budget_flag,
                blocked_flag=bool(last_result.blocked) if last_result is not None else False,
                focus_value=decision.focus,
                new_evidence_value=last_new_evidence,
            )
            decisions.append(decision2)
            last_decision = decision2
            persist_state(status="running", reason=decision2.reason, summary=summary)
            if decision2.action in {"done", "blocked"}:
                reason2 = decision2.reason
                if decision2.action == "blocked" and not settlement_written:
                    await write_settlement(status="blocked", reason=reason2, summary=summary)
                persist_state(status=decision2.action, reason=reason2, summary=summary)
                last_final = (decision2.action, reason2, summary)
                return last_final
            return None

        if decision.action == "done":
            summary = current_summary(decision)
            if decision.settlement_required and not settlement_written:
                await write_settlement(status="done", reason=decision.reason, summary=summary)
            persist_state(status="done", reason=decision.reason, summary=summary)
            last_final = ("done", decision.reason, summary)
            return last_final

        return None

    persist_state(status="running", reason="goal hunt started", summary="")

    while last_final is None:
        if budget_exhausted():
            decision = evaluate_engine(
                at_iteration=iteration,
                budget_flag=True,
                blocked_flag=bool(last_result.blocked) if last_result is not None else False,
            )
            decisions.append(decision)
            last_decision = decision
            persist_state(status="running", reason=decision.reason)
            outcome = await handle_decision(decision)
            if outcome is not None:
                break
            # Safety against a non-progressing pre-budget evaluation.
            break

        if iteration >= spec.max_iterations:
            decision = evaluate_engine(
                at_iteration=iteration,
                budget_flag=False,
                blocked_flag=bool(last_result.blocked) if last_result is not None else False,
            )
            decisions.append(decision)
            last_decision = decision
            persist_state(status="running", reason=decision.reason)
            outcome = await handle_decision(decision)
            if outcome is not None:
                break
            break

        iteration += 1
        focus_in = last_decision.focus if last_decision is not None else ""
        ctx = await build_context(
            iteration_no=iteration,
            settlement_flag=False,
            focus=focus_in,
        )
        result = await _maybe_await(iteration_runner(ctx))
        if not isinstance(result, IterationResult):
            raise TypeError("iteration_runner must return IterationResult")

        new_verified, new_rejected = record_findings(result.findings)
        total_cost += float(result.cost_usd)
        total_tokens += int(result.tokens)

        if assessment_provider is not None:
            assessment = await _maybe_await(assessment_provider(ctx, result))
            if assessment is not None and not isinstance(assessment, Assessment):
                raise TypeError("assessment_provider must return Assessment or None")
        else:
            assessment = derive_assessment(result, new_verified)

        assessment_new_verified: list[str] = []
        if assessment is not None and assessment.findings:
            assessment_new_verified, assessment_new_rejected = record_findings(assessment.findings)
            new_rejected = list(new_rejected) + [
                item for item in assessment_new_rejected if item not in new_rejected
            ]
        newly_verified = list(new_verified) + [
            item for item in assessment_new_verified if item not in new_verified
        ]
        effective_new_evidence = bool(
            (assessment.new_evidence if assessment is not None else False) or newly_verified
        )
        last_result = result
        last_assessment = assessment
        last_new_evidence = effective_new_evidence
        results_log.append(
            _result_to_dict(
                iteration,
                result,
                kind="iteration",
                assessment=assessment,
                verified_findings=newly_verified,
                rejected_findings=new_rejected,
                effective_new_evidence=effective_new_evidence,
            )
        )

        budget_after = budget_exhausted()
        focus_value = (
            assessment.next_focus
            if assessment is not None and assessment.next_focus
            else result.focus
        )
        decision = evaluate_engine(
            at_iteration=iteration,
            budget_flag=budget_after,
            blocked_flag=bool(result.blocked),
            focus_value=focus_value,
            new_evidence_value=effective_new_evidence,
        )
        decisions.append(decision)
        last_decision = decision
        persist_state(status="running", reason=decision.reason)
        outcome = await handle_decision(decision)
        if outcome is not None:
            break

    if last_final is None:
        last_final = (
            "blocked",
            "goal loop exited without a terminal decision",
            current_summary(last_decision) if last_decision is not None else "",
        )
        persist_state(status="blocked", reason=last_final[1], summary=last_final[2])

    final_status, final_reason, final_summary = last_final
    persist_state(status=final_status, reason=final_reason, summary=final_summary)
    return GoalOutcome(
        status=final_status,
        reason=final_reason,
        iterations=iteration,
        findings=tuple(verified_findings),
        settlement_path=settlement_path,
        state_path=state_path,
        decisions=list(decisions),
        total_cost_usd=total_cost,
        total_tokens=total_tokens,
        summary=final_summary,
        goal=spec.goal,
        goal_id=goal_id,
        settlement_md_path=settlement_md_path,
    )
