"""Async event-driven work-stealing orchestrator with /proc/meminfo RAM governor."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

from bounty_hunter.core.models import TaskRecord, TaskStatus
from bounty_hunter.core.state_machine import InvalidTransitionError, StateMachine
from bounty_hunter.core.store import Store

TaskRunner = Callable[[TaskRecord], Awaitable[TaskStatus]]


def parse_meminfo_available_mb(text: str) -> Optional[int]:
    """Parse ``MemAvailable`` (or fallback ``MemFree``) in MiB from ``/proc/meminfo`` text."""
    avail_kb: Optional[int] = None
    free_kb: Optional[int] = None
    for line in text.splitlines():
        if line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                avail_kb = int(parts[1])
                break
        elif line.startswith("MemFree:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                free_kb = int(parts[1])
    chosen = avail_kb if avail_kb is not None else free_kb
    return chosen // 1024 if chosen is not None else None


def read_available_ram_mb(meminfo_path: Path = Path("/proc/meminfo")) -> Optional[int]:
    try:
        return parse_meminfo_available_mb(meminfo_path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None


class Orchestrator:
    """Zero-idle async work-stealing dispatcher backed by SQLite WAL."""

    def __init__(
        self,
        store: Store,
        fsm: StateMachine,
        *,
        runner: Optional[TaskRunner] = None,
        max_workers: int = 4,
        min_free_ram_mb_per_worker: int = 768,
    ) -> None:
        self.store = store
        self.fsm = fsm
        self.runner = runner
        self.max_workers = max(1, int(max_workers))
        self.min_free_ram_mb_per_worker = max(128, int(min_free_ram_mb_per_worker))
        self._wakeup = asyncio.Event()
        self._active: set[asyncio.Task[None]] = set()
        self._cancel_reason: Optional[str] = None

    def notify(self) -> None:
        """Wake the dispatch loop immediately when a lead is queued or settles."""
        self._wakeup.set()

    def effective_concurrency(self, *, available_mb: Optional[int] = None) -> int:
        avail = available_mb if available_mb is not None else read_available_ram_mb()
        if avail is None:
            return self.max_workers
        by_ram = max(1, avail // self.min_free_ram_mb_per_worker)
        return min(self.max_workers, by_ram)

    def _block_barrier_rejected(self, task: TaskRecord, reason: str) -> None:
        """Settle a queued task that failed the pre-dispatch barrier with a visible reason."""
        message = f"pre-dispatch barrier: {reason}".strip()
        if len(message) > 500:
            message = message[:497].rstrip() + "..."
        try:
            self.fsm.transition(task.task_id, TaskStatus.BLOCKED, last_error=message)
        except InvalidTransitionError:
            # The task changed concurrently (or vanished); do not crash the dispatch loop.
            return

    def _next_dispatchable_tasks(self, limit: int) -> list[TaskRecord]:
        if limit <= 0:
            return []
        queued = self.store.list_tasks(status=TaskStatus.QUEUED)
        picked: list[TaskRecord] = []
        for task in queued:
            if len(picked) >= limit:
                break
            try:
                self.fsm.pre_dispatch_barrier(task.task_id)
            except InvalidTransitionError as exc:
                self._block_barrier_rejected(task, str(exc))
                continue
            picked.append(task)
        return picked

    async def _execute_one(self, task: TaskRecord) -> None:
        if self.runner is None:
            raise RuntimeError("dispatch requires a task runner")
        self.fsm.transition(task.task_id, TaskStatus.PROVISIONING)
        self.fsm.transition(task.task_id, TaskStatus.READY)
        running_task = self.fsm.transition(task.task_id, TaskStatus.RUNNING, worker_pid=os.getpid())
        try:
            outcome = await self.runner(running_task)
        except asyncio.CancelledError:
            self._settle_failure(task.task_id, self._cancel_reason or "runner cancelled")
            raise
        except Exception as exc:  # noqa: BLE001 — fail closed and transition running -> failed
            self._settle_failure(task.task_id, f"{type(exc).__name__}: {exc}")
            return
        current = self.store.get_task(task.task_id)
        current_status = current.status if current is not None else None
        if current_status != TaskStatus.RUNNING:
            # The runner transitioned the task itself (e.g. researcher -> validating -> done/failed/triage).
            if current_status in (
                TaskStatus.DONE,
                TaskStatus.TRIAGE,
                TaskStatus.NEEDS_PIVOT,
                TaskStatus.BLOCKED,
                TaskStatus.FAILED,
            ):
                return
            if current_status == TaskStatus.VALIDATING and outcome in (
                TaskStatus.DONE,
                TaskStatus.TRIAGE,
                TaskStatus.NEEDS_PIVOT,
                TaskStatus.BLOCKED,
                TaskStatus.FAILED,
            ):
                self.fsm.transition(task.task_id, outcome)
                return
            self._settle_failure(task.task_id, f"unexpected runner status: {current_status!r}")
            return
        if outcome in (TaskStatus.DONE, TaskStatus.TRIAGE, TaskStatus.NEEDS_PIVOT, TaskStatus.BLOCKED, TaskStatus.FAILED):
            if outcome in (TaskStatus.DONE, TaskStatus.TRIAGE):
                self.fsm.transition(task.task_id, TaskStatus.VALIDATING)
            self.fsm.transition(task.task_id, outcome)
        else:
            self.fsm.transition(
                task.task_id,
                TaskStatus.FAILED,
                last_error=f"unexpected runner outcome: {outcome!r}",
            )

    def _settle_failure(self, task_id: str, last_error: str) -> None:
        """Transition a task to FAILED unless the runner already settled it."""
        current = self.store.get_task(task_id)
        if current is None:
            return
        if current.status in (
            TaskStatus.DONE,
            TaskStatus.TRIAGE,
            TaskStatus.NEEDS_PIVOT,
            TaskStatus.BLOCKED,
            TaskStatus.FAILED,
        ):
            return
        try:
            self.fsm.transition(task_id, TaskStatus.FAILED, last_error=last_error)
        except InvalidTransitionError:
            return

    def _settled(self, future: asyncio.Task[None]) -> None:
        self._active.discard(future)
        self.notify()

    def _start_ready(self, group: asyncio.TaskGroup) -> None:
        capacity = self.effective_concurrency() - len(self._active)
        for task in self._next_dispatchable_tasks(capacity):
            worker = group.create_task(self._execute_one(task))
            self._active.add(worker)
            worker.add_done_callback(self._settled)

    async def run_until_empty(
        self,
        *,
        stop_check: Optional[Callable[[], bool]] = None,
    ) -> None:
        """Drain dispatchable tasks and propagate transition failures to the caller.

        When *stop_check* is supplied it is polled while waiting for active
        workers.  Once it reports True, no new tasks are started and active
        worker tasks are cancelled; cancelled workers settle their RUNNING task
        to FAILED with a visible cancellation reason while queued tasks remain
        queued.
        """
        self._cancel_reason = None
        stopped = False

        def _should_stop() -> bool:
            if stop_check is None:
                return False
            try:
                return bool(stop_check())
            except Exception:
                return False

        async with asyncio.TaskGroup() as group:
            while True:
                if _should_stop():
                    stopped = True
                    break
                self._wakeup.clear()
                self._start_ready(group)
                if not self._active:
                    return
                if stop_check is None:
                    await self._wakeup.wait()
                    continue
                wait_wake = asyncio.create_task(self._wakeup.wait())
                try:
                    while True:
                        done, _pending = await asyncio.wait(
                            {wait_wake}, timeout=0.05
                        )
                        if done:
                            break
                        if _should_stop():
                            stopped = True
                            break
                finally:
                    if not wait_wake.done():
                        wait_wake.cancel()
                    await asyncio.gather(wait_wake, return_exceptions=True)
                if stopped:
                    break
            if stopped:
                self._cancel_reason = "cancelled: campaign stop requested"
                active = list(self._active)
                for worker in active:
                    if not worker.done():
                        worker.cancel()
                if active:
                    await asyncio.gather(*active, return_exceptions=True)
                for worker in active:
                    self._active.discard(worker)

    async def run_forever(
        self,
        *,
        poll_interval_seconds: float = 5.0,
        stop_event: Optional[asyncio.Event] = None,
        on_cycle: Optional[Callable[[], Any]] = None,
        on_shutdown: Optional[Callable[[], Any]] = None,
    ) -> None:
        """Run continuously until *stop_event* is set, draining active workers gracefully."""
        interval = max(0.05, float(poll_interval_seconds))
        stop = stop_event or asyncio.Event()
        try:
            async with asyncio.TaskGroup() as group:
                while not stop.is_set():
                    self._wakeup.clear()
                    if on_cycle is not None:
                        res = on_cycle()
                        if asyncio.iscoroutine(res):
                            await res
                    if stop.is_set():
                        break
                    self._start_ready(group)
                    wait_wake = asyncio.create_task(self._wakeup.wait())
                    wait_stop = asyncio.create_task(stop.wait())
                    try:
                        await asyncio.wait(
                            {wait_wake, wait_stop},
                            timeout=interval,
                            return_when=asyncio.FIRST_COMPLETED,
                        )
                    finally:
                        for pending in (wait_wake, wait_stop):
                            if not pending.done():
                                pending.cancel()
                        await asyncio.gather(wait_wake, wait_stop, return_exceptions=True)
        finally:
            if on_shutdown is not None:
                res = on_shutdown()
                if asyncio.iscoroutine(res):
                    await res
