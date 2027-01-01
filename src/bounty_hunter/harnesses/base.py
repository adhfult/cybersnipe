"""Abstract AgentHarness interface, shared telemetry bridge, and safe CLI helpers."""

from __future__ import annotations

import abc
import asyncio
import inspect
import json
import re
import subprocess
import time
from tempfile import NamedTemporaryFile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Mapping, Optional, Sequence

from bounty_hunter.core.budget_scaler import BudgetScaler, BudgetState
from bounty_hunter.core.models import BudgetTier, Role, WatchdogAction, WatchdogEvent, utc_now
from bounty_hunter.core.watchdog import Watchdog

_UNSAFE_CMD_RE = re.compile(r"[;&|`$><\n\r\x00]")
_EOF = object()


def sanitize_http_headers(headers: Any) -> dict[str, str]:
    """Validate and sanitize outbound HTTP headers, rejecting CRLF, NUL, and colon in names."""
    if headers is None:
        return {}
    if not isinstance(headers, Mapping):
        raise ValueError("headers must be a mapping")
    clean: dict[str, str] = {}
    for raw_name, raw_val in headers.items():
        if not isinstance(raw_name, str) or not isinstance(raw_val, str):
            raise ValueError("header names and values must be strings")
        name = raw_name.strip()
        if not name:
            raise ValueError("header name must be non-empty")
        if any(ch in name for ch in "\r\n\x00:") or any(ch in raw_val for ch in "\r\n\x00"):
            raise ValueError(f"invalid control characters or colon in header {name!r}")
        clean[name] = raw_val
    return clean


@dataclass(frozen=True)
class HarnessEvent:
    """Streaming telemetry event emitted by any harness into Watchdog / orchestrator."""

    kind: str  # turn_start | llm_response | tool_call | tool_result | watchdog | budget_tier | pivot | error | complete
    task_id: str
    branch_id: str
    turn: int = 0
    tool: str = ""
    arguments: Mapping[str, Any] = field(default_factory=dict)
    output_prefix: str = ""
    has_progress: bool = False
    watchdog_event: Optional[WatchdogEvent] = None
    budget_tier: Optional[BudgetTier] = None
    message: str = ""
    timestamp: datetime = field(default_factory=utc_now)


EventCallback = Callable[[HarnessEvent], Awaitable[None] | None]


@dataclass(frozen=True)
class WorkerRequest:
    """Normalized execution request passed to any :class:`AgentHarness`."""

    task_id: str
    case_id: str
    role: Role | str
    prompt: str
    case_dir: Path
    workspace_dir: Optional[Path] = None
    review_dir: Optional[Path] = None
    profile_name: Optional[str] = None
    branch_id: str = "br-1"
    hypothesis_id: str = "H1"
    system_prompt: str = ""
    max_turns: Optional[int] = None
    timeout_seconds: Optional[float] = None
    exclude_families: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass
class WorkerOutcome:
    """Normalized execution outcome returned by any :class:`AgentHarness`."""

    status: str  # completed | no_finding | killed_by_watchdog | budget_exceeded | pivoted | error
    summary: str
    final_tier: BudgetTier = BudgetTier.TIER_0
    turns_used: int = 0
    branches_explored: int = 1
    watchdog_events: list[WatchdogEvent] = field(default_factory=list)
    artifacts: list[str] = field(default_factory=list)
    cost_usd: float = 0.0
    total_tokens: int = 0
    error: Optional[str] = None
    metadata: dict[str, Any] = field(default_factory=dict)


def role_to_default_profile(role: Role | str) -> str:
    """Map pipeline role to its default fail-closed sandbox profile."""
    val = role.value if isinstance(role, Role) else str(role).strip().lower()
    if val == "scout":
        return "scout_ro"
    if val == "browser_worker":
        return "browser_lp"
    if val in ("reviewer", "second_opinion"):
        return "reviewer_ro"
    if val == "submitter":
        return "submitter_ro"
    return "source_python"


def validate_safe_executable(command: str) -> str:
    """Validate a CLI executable name or path without allowing shell metacharacters."""
    if not isinstance(command, str) or not command.strip():
        raise ValueError("harness executable command must be a non-empty string")
    cleaned = command.strip()
    if _UNSAFE_CMD_RE.search(cleaned):
        raise ValueError(f"unsafe characters in harness command: {command!r}")
    return cleaned


class HarnessTelemetryBridge:
    """Connects live harness events directly to Watchdog and BudgetScaler."""

    def __init__(
        self,
        *,
        task_id: str,
        branch_id: str,
        watchdog: Optional[Watchdog] = None,
        budget_scaler: Optional[BudgetScaler] = None,
        on_event: Optional[EventCallback] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.task_id = task_id
        self.branch_id = branch_id
        self.watchdog = watchdog or Watchdog()
        self.budget_scaler = budget_scaler or BudgetScaler()
        self.budget: BudgetState = self.budget_scaler.initial_budget()
        self.on_event = on_event
        self._clock = clock
        self._branch_started_at = clock()
        self.watchdog_events: list[WatchdogEvent] = []

    def elapsed_seconds(self) -> float:
        return max(0.0, self._clock() - self._branch_started_at)

    def reset_for_branch(self, new_branch_id: str) -> None:
        self.branch_id = new_branch_id
        self.watchdog.reset_branch(new_branch_id)
        self.budget = self.budget_scaler.initial_budget()
        self._branch_started_at = self._clock()

    async def emit(self, event: HarnessEvent) -> None:
        if self.on_event is None:
            return
        res = self.on_event(event)
        if inspect.isawaitable(res):
            await res

    async def observe_action(
        self,
        tool: str,
        args: Any,
        output_prefix: str = "",
        *,
        has_progress: bool = False,
        turn: int = 0,
        advance_idle: bool = True,
    ) -> WatchdogEvent:
        ev = self.watchdog.record_action(
            self.task_id,
            self.branch_id,
            tool,
            args,
            output_prefix,
            has_progress=has_progress,
            elapsed_seconds=self.elapsed_seconds(),
            allocated_seconds=float(self.budget.allocated_seconds),
            advance_idle=advance_idle,
            turn=turn if turn else None,
        )
        self.watchdog_events.append(ev)
        await self.emit(
            HarnessEvent(
                kind="watchdog" if ev.action != WatchdogAction.ALLOW else "tool_result",
                task_id=self.task_id,
                branch_id=self.branch_id,
                turn=turn,
                tool=tool,
                arguments=args if isinstance(args, Mapping) else {"value": args},
                output_prefix=str(output_prefix)[:160],
                has_progress=has_progress,
                watchdog_event=ev,
                budget_tier=self.budget.tier,
                message=ev.reason,
            )
        )
        return ev

    async def observe_turn(
        self,
        *,
        has_progress: bool = False,
        turn: int = 0,
        reasoning: Optional[str] = None,
    ) -> WatchdogEvent:
        ev = self.watchdog.record_turn(
            self.task_id,
            self.branch_id,
            has_progress=has_progress,
            elapsed_seconds=self.elapsed_seconds(),
            allocated_seconds=float(self.budget.allocated_seconds),
            reasoning=reasoning,
        )
        self.watchdog_events.append(ev)
        if ev.action != WatchdogAction.ALLOW:
            await self.emit(
                HarnessEvent(
                    kind="watchdog",
                    task_id=self.task_id,
                    branch_id=self.branch_id,
                    turn=turn,
                    has_progress=has_progress,
                    watchdog_event=ev,
                    budget_tier=self.budget.tier,
                    message=ev.reason,
                )
            )
        return ev

    async def observe_reasoning(
        self,
        reasoning: str,
        *,
        turn: int = 0,
    ) -> WatchdogEvent:
        ev = self.watchdog.record_reasoning(
            self.task_id,
            self.branch_id,
            reasoning,
            turn=turn if turn else None,
        )
        self.watchdog_events.append(ev)
        if ev.action != WatchdogAction.ALLOW:
            await self.emit(
                HarnessEvent(
                    kind="watchdog",
                    task_id=self.task_id,
                    branch_id=self.branch_id,
                    turn=turn,
                    watchdog_event=ev,
                    budget_tier=self.budget.tier,
                    message=ev.reason,
                )
            )
        return ev

    async def observe_error(
        self,
        *,
        status_code: Optional[int] = None,
        message: str = "",
        turn: int = 0,
    ) -> WatchdogEvent:
        ev = self.watchdog.record_error(
            self.task_id,
            self.branch_id,
            status_code=status_code,
            message=message,
        )
        self.watchdog_events.append(ev)
        await self.emit(
            HarnessEvent(
                kind="watchdog",
                task_id=self.task_id,
                branch_id=self.branch_id,
                turn=turn,
                watchdog_event=ev,
                budget_tier=self.budget.tier,
                message=ev.reason,
            )
        )
        return ev

    async def unlock_tier(self, target: BudgetTier, **criteria: Any) -> BudgetState:
        self.budget = self.budget_scaler.unlock_tier(self.budget, target, **criteria)
        await self.emit(
            HarnessEvent(
                kind="budget_tier",
                task_id=self.task_id,
                branch_id=self.branch_id,
                budget_tier=self.budget.tier,
                message=self.budget.reason,
            )
        )
        return self.budget


class AgentHarness(abc.ABC):
    """Abstract agent execution harness trapped inside sandbox + Watchdog + BudgetScaler."""

    @property
    @abc.abstractmethod
    def name(self) -> str:
        raise NotImplementedError

    @abc.abstractmethod
    async def execute(
        self,
        req: WorkerRequest,
        on_event: Optional[EventCallback] = None,
    ) -> WorkerOutcome:
        raise NotImplementedError


def terminate_process(proc: subprocess.Popen[Any]) -> None:
    """Terminate and reap a child CLI process cleanly."""
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=1.0)
    except Exception:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=1.0)
        except Exception:
            pass
    for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None), getattr(proc, "stdin", None)):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


async def iter_process_lines(
    proc: subprocess.Popen[Any],
    *,
    timeout_seconds: float,
) -> AsyncIterator[str]:
    """Stream lines from ``proc.stdout`` without blocking the event loop, enforcing *timeout_seconds*."""
    import threading

    loop = asyncio.get_running_loop()
    queue: asyncio.Queue[object] = asyncio.Queue()
    deadline = time.monotonic() + max(0.05, float(timeout_seconds))

    def _reader() -> None:
        try:
            if proc.stdout is not None:
                for raw in proc.stdout:
                    loop.call_soon_threadsafe(queue.put_nowait, raw)
        except (OSError, ValueError, RuntimeError):
            pass
        finally:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, _EOF)
            except RuntimeError:
                pass

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError("subprocess stdout deadline exceeded")
        item = await asyncio.wait_for(queue.get(), timeout=remaining)
        if item is _EOF:
            break
        yield str(item)


async def wait_process_bounded(
    proc: subprocess.Popen[Any],
    *,
    timeout_seconds: float,
) -> int:
    """Wait for ``proc`` exit without blocking the event loop."""
    return await asyncio.wait_for(asyncio.to_thread(proc.wait), timeout=max(0.05, float(timeout_seconds)))


def write_private_config(directory: Path, prefix: str, payload: Mapping[str, Any]) -> Path:
    """Allocate a separate private config per invocation, including concurrent retries."""
    directory.mkdir(parents=True, exist_ok=True)
    stream = NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory,
                                prefix=prefix, suffix=".json", delete=False)
    path = Path(stream.name)
    try:
        with stream:
            json.dump(payload, stream, indent=2)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return path


async def collect_cli_output(
    proc: subprocess.Popen[str], req: WorkerRequest, bridge: HarnessTelemetryBridge,
    *, command: str, timeout_message: str,
) -> WorkerOutcome:
    """Observe every event while retaining only the final summary line."""
    last_line = ""
    turns = 0
    eff_timeout = float(req.timeout_seconds or bridge.budget.allocated_seconds)
    try:
        if proc.stdout is not None:
            async for raw in iter_process_lines(proc, timeout_seconds=eff_timeout):
                line = raw.strip()
                if not line:
                    continue
                last_line = line
                turns += 1
                try:
                    obj = json.loads(line)
                except ValueError:
                    obj = None
                if isinstance(obj, Mapping) and obj.get("tool"):
                    wd_ev = await bridge.observe_action(
                        str(obj["tool"]),
                        obj.get("args") or {},
                        str(obj.get("output") or "")[:160],
                        has_progress=bool(obj.get("has_progress", False)),
                        turn=turns,
                    )
                    if wd_ev.action == WatchdogAction.KILL_BRANCH:
                        terminate_process(proc)
                        return WorkerOutcome(
                            status="killed_by_watchdog",
                            summary=wd_ev.reason,
                            final_tier=bridge.budget.tier,
                            turns_used=turns,
                            watchdog_events=list(bridge.watchdog_events),
                            error=wd_ev.reason,
                        )
                else:
                    await bridge.emit(
                        HarnessEvent(
                            kind="llm_response",
                            task_id=req.task_id,
                            branch_id=req.branch_id,
                            turn=turns,
                            message=line[:500],
                        )
                    )
        rc = await wait_process_bounded(proc, timeout_seconds=eff_timeout)
    except (asyncio.TimeoutError, subprocess.TimeoutExpired):
        terminate_process(proc)
        return WorkerOutcome(
            status="killed_by_watchdog",
            summary=timeout_message,
            final_tier=bridge.budget.tier,
            turns_used=turns,
            watchdog_events=list(bridge.watchdog_events),
            error="timeout",
        )
    except BaseException:
        terminate_process(proc)
        raise

    summary = last_line or f"{command} exited with code {rc}"
    return WorkerOutcome(
        status="completed" if rc == 0 else "error",
        summary=summary,
        final_tier=bridge.budget.tier,
        turns_used=turns,
        watchdog_events=list(bridge.watchdog_events),
        error=None if rc == 0 else summary,
    )
