"""Atomic SQLite state machine, lineage enforcement, barriers, and crash recovery."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Optional

from bounty_hunter.core.models import (
    BudgetTier,
    Role,
    TaskRecord,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.policy import CEILING
from bounty_hunter.core.store import Store, _iso

MAX_SCOPE_AGE = CEILING

ALLOWED_TRANSITIONS: dict[TaskStatus, frozenset[TaskStatus]] = {
    TaskStatus.PENDING: frozenset({TaskStatus.QUEUED, TaskStatus.BLOCKED, TaskStatus.ARCHIVED}),
    TaskStatus.QUEUED: frozenset({TaskStatus.PROVISIONING, TaskStatus.BLOCKED, TaskStatus.ARCHIVED}),
    TaskStatus.PROVISIONING: frozenset({TaskStatus.READY, TaskStatus.FAILED, TaskStatus.BLOCKED}),
    TaskStatus.READY: frozenset({TaskStatus.RUNNING, TaskStatus.BLOCKED, TaskStatus.FAILED}),
    TaskStatus.RUNNING: frozenset(
        {TaskStatus.VALIDATING, TaskStatus.NEEDS_PIVOT, TaskStatus.BLOCKED, TaskStatus.FAILED}
    ),
    TaskStatus.VALIDATING: frozenset(
        {TaskStatus.DONE, TaskStatus.TRIAGE, TaskStatus.NEEDS_PIVOT, TaskStatus.BLOCKED, TaskStatus.FAILED}
    ),
    TaskStatus.DONE: frozenset({TaskStatus.ARCHIVED}),
    TaskStatus.TRIAGE: frozenset({TaskStatus.QUEUED, TaskStatus.ARCHIVED}),
    TaskStatus.NEEDS_PIVOT: frozenset(
        {TaskStatus.QUEUED, TaskStatus.BLOCKED, TaskStatus.FAILED, TaskStatus.ARCHIVED}
    ),
    TaskStatus.BLOCKED: frozenset({TaskStatus.QUEUED, TaskStatus.ARCHIVED}),
    TaskStatus.FAILED: frozenset({TaskStatus.QUEUED, TaskStatus.TRIAGE, TaskStatus.ARCHIVED}),
    TaskStatus.ARCHIVED: frozenset(),
}

SYNTHETIC_FORBIDDEN_STATUSES: frozenset[TaskStatus] = frozenset(
    {TaskStatus.PROVISIONING, TaskStatus.READY, TaskStatus.RUNNING}
)

LINEAGE_PARENTS: dict[Role, Optional[Role]] = {
    Role.SCOUT: None,
    Role.RESEARCHER: Role.SCOUT,
    Role.REVIEWER: Role.RESEARCHER,
    Role.SUBMITTER: Role.REVIEWER,
}

ROLE_ASSIGNEES: dict[Role, str] = {
    Role.SCOUT: "bounty-scout",
    Role.RESEARCHER: "bounty",
    Role.REVIEWER: "bounty-reviewer",
    Role.SUBMITTER: "bounty-submitter",
}


class InvalidTransitionError(ValueError):
    """Raised when a task state transition violates the atomic FSM or safety barriers."""


class LineageError(ValueError):
    """Raised when task lineage violates the strict scout -> researcher -> reviewer -> submitter chain."""


def _default_pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


class StateMachine:
    """Atomic state machine backed by ``Store``."""

    def __init__(self, store: Store, *, scope_age: timedelta = CEILING) -> None:
        if not timedelta(0) < scope_age <= CEILING:
            raise ValueError("invalid scope freshness limit")
        self.scope_age = scope_age
        self.store = store

    def create_task(
        self,
        *,
        task_id: str,
        case_id: str,
        role: Role,
        workspace_path: str,
        parent_id: Optional[str] = None,
        priority: int = 0,
        ev_score: float = 0.0,
        assignee: Optional[str] = None,
        idempotency_key: Optional[str] = None,
    ) -> TaskRecord:
        if not workspace_path or not Path(workspace_path).is_absolute():
            raise InvalidTransitionError(f"workspace_path must be absolute: {workspace_path!r}")

        expected_parent_role = LINEAGE_PARENTS.get(role)
        if role in LINEAGE_PARENTS:
            if expected_parent_role is None and parent_id is not None:
                raise LineageError(f"{role.value} task cannot have a parent ({parent_id})")
            if expected_parent_role is not None:
                if parent_id is None:
                    raise LineageError(f"{role.value} task requires a {expected_parent_role.value} parent")
                parent = self.store.get_task(parent_id)
                if parent is None:
                    raise LineageError(f"parent task {parent_id!r} does not exist")
                if parent.case_id != case_id:
                    raise LineageError(f"parent task {parent_id!r} belongs to case {parent.case_id!r}")
                if parent.role != expected_parent_role:
                    raise LineageError(
                        f"{role.value} parent must be {expected_parent_role.value}, not {parent.role.value}"
                    )

        resolved_assignee = assignee if assignee is not None else ROLE_ASSIGNEES.get(role, role.value)
        if role in ROLE_ASSIGNEES and resolved_assignee != ROLE_ASSIGNEES[role]:
            raise LineageError(
                f"{role.value} task must be assigned to {ROLE_ASSIGNEES[role]!r}, not {resolved_assignee!r}"
            )

        key = idempotency_key or f"{role.value}:{case_id}"
        existing = self.store.get_task_by_key(key)
        if existing is not None:
            return existing

        task = TaskRecord(
            task_id=task_id,
            case_id=case_id,
            role=role,
            status=TaskStatus.PENDING,
            assignee=resolved_assignee,
            idempotency_key=key,
            workspace_kind="dir",
            workspace_path=workspace_path,
            parent_id=parent_id,
            priority=priority,
            ev_score=ev_score,
            budget_tier=BudgetTier.TIER_0,
        )
        self.store.insert_task(task)
        self.store.record_task_event(task_id, "created", {"role": role.value, "case_id": case_id})
        return task

    def validate_lineage(self, case_id: str) -> dict[Role, TaskRecord]:
        """Verify strict ``scout -> researcher -> reviewer -> submitter`` edges for *case_id*."""
        tasks = self.store.list_tasks(case_id=case_id)
        by_role: dict[Role, TaskRecord] = {}
        for t in tasks:
            if t.role in LINEAGE_PARENTS:
                if t.role in by_role:
                    raise LineageError(f"case {case_id} has duplicate {t.role.value} tasks")
                by_role[t.role] = t

        edges = set(self.store.list_edges(case_id))
        ordered = (Role.SCOUT, Role.RESEARCHER, Role.REVIEWER, Role.SUBMITTER)
        present_indices = [idx for idx, r in enumerate(ordered) if r in by_role]
        if not present_indices:
            raise LineageError(f"case {case_id} has no pipeline tasks")
        for idx in range(present_indices[-1] + 1):
            role = ordered[idx]
            if role not in by_role:
                raise LineageError(f"case {case_id} is missing intermediate role {role.value}")
            if idx > 0:
                parent_role = ordered[idx - 1]
                parent_id = by_role[parent_role].task_id
                child_id = by_role[role].task_id
                if (parent_id, child_id) not in edges:
                    raise LineageError(f"case {case_id} missing edge {parent_role.value} -> {role.value}")
                for e_parent, e_child in edges:
                    if e_child == child_id and e_parent != parent_id:
                        raise LineageError(f"case {case_id} {role.value} has unexpected parent {e_parent}")
            else:
                scout_id = by_role[Role.SCOUT].task_id
                for e_parent, e_child in edges:
                    if e_child == scout_id:
                        raise LineageError(f"case {case_id} scout has unexpected parent {e_parent}")
        return by_role

    def pre_dispatch_barrier(self, task_id: str, *, now: Optional[datetime] = None) -> TaskRecord:
        """Fail-closed checks required before a task can enter ``provisioning`` / ``ready`` / ``running``."""
        task = self.store.get_task(task_id)
        if task is None:
            raise InvalidTransitionError(f"unknown task {task_id!r}")
        if task.role in ROLE_ASSIGNEES and task.assignee != ROLE_ASSIGNEES[task.role]:
            raise InvalidTransitionError(
                f"task {task_id!r} assignee {task.assignee!r} does not match role {ROLE_ASSIGNEES[task.role]!r}"
            )
        case = self.store.get_case(task.case_id)
        if case is None:
            raise InvalidTransitionError(f"missing case {task.case_id!r}")
        if case.synthetic or task.case_id.startswith("synthetic-"):
            raise InvalidTransitionError(f"synthetic case {task.case_id!r} must remain inactive")
        if not task.workspace_path or not Path(task.workspace_path).is_absolute():
            raise InvalidTransitionError("task workspace_path must be absolute")

        prog = self.store.get_program_row(case.program_key)
        if prog is None:
            raise InvalidTransitionError(f"missing program {case.program_key!r}")
        if not prog["cash_paying"] or not prog["cash_bounty_verified"]:
            raise InvalidTransitionError(f"program {case.program_key!r} is not verified cash-paying")
        if not isinstance(prog["policy_evidence"], str) or not prog["policy_evidence"].strip():
            raise InvalidTransitionError(f"program {case.program_key!r} is missing policy_evidence")
        if not prog["scope_hash"] or case.scope_hash != prog["scope_hash"]:
            raise InvalidTransitionError(f"case {task.case_id!r} scope_hash does not match program scope_hash")
        if str(prog["submission_state"]).lower() != "open":
            raise InvalidTransitionError(f"program {case.program_key!r} is not open")
        verified_raw = prog["verified_at"]
        if not verified_raw:
            raise InvalidTransitionError(f"program {case.program_key!r} has no verified_at timestamp")
        raw_text = str(verified_raw).strip()
        try:
            verified_dt = datetime.fromisoformat(raw_text[:-1] + "+00:00" if raw_text.endswith("Z") else raw_text)
        except ValueError as exc:
            raise InvalidTransitionError(f"program {case.program_key!r} verified_at invalid: {exc}") from exc
        if verified_dt.tzinfo is None:
            raise InvalidTransitionError(f"program {case.program_key!r} verified_at must carry a timezone")
        age = (now or utc_now()) - verified_dt
        if age < timedelta(0) or age > self.scope_age:
            raise InvalidTransitionError(f"program {case.program_key!r} scope verification is stale ({age})")

        if task.role == Role.SCOUT:
            if task.parent_id is not None:
                raise InvalidTransitionError(f"scout task {task_id!r} cannot have a parent")
        elif task.role in LINEAGE_PARENTS:
            expected_parent_role = LINEAGE_PARENTS[task.role]
            if task.parent_id is None:
                raise InvalidTransitionError(f"{task.role.value} task {task_id!r} has no parent_id")
            parent = self.store.get_task(task.parent_id)
            if parent is None or parent.case_id != task.case_id or parent.role != expected_parent_role:
                raise InvalidTransitionError(f"parent task {task.parent_id!r} invalid for {task.role.value}")
            if parent.status not in (TaskStatus.DONE, TaskStatus.ARCHIVED, TaskStatus.TRIAGE):
                raise InvalidTransitionError(f"parent task {task.parent_id!r} is not complete")
        elif task.parent_id is not None:
            parent = self.store.get_task(task.parent_id)
            if parent is None or parent.case_id != task.case_id:
                raise InvalidTransitionError(f"parent task {task.parent_id!r} invalid for {task.role.value}")
            if parent.status not in (TaskStatus.DONE, TaskStatus.ARCHIVED, TaskStatus.TRIAGE):
                raise InvalidTransitionError(f"parent task {task.parent_id!r} is not complete")
        return task

    def post_run_barrier(self, task_id: str, *, artifacts_valid: bool, reason: str = "") -> TaskRecord:
        """Gate ``validating -> done`` on mechanical output verification."""
        if not artifacts_valid:
            return self.transition(
                task_id,
                TaskStatus.FAILED,
                last_error=reason or "post-run artifact validation failed",
            )
        return self.transition(task_id, TaskStatus.DONE)

    def transition(
        self,
        task_id: str,
        target: TaskStatus,
        *,
        worker_pid: Optional[int] = None,
        last_error: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> TaskRecord:
        """Atomically transition *task_id* to *target* with compare-and-swap."""
        with self.store.write_txn():
            task = self.store.get_task(task_id)
            if task is None:
                raise InvalidTransitionError(f"unknown task {task_id!r}")
            if target not in ALLOWED_TRANSITIONS[task.status]:
                raise InvalidTransitionError(
                    f"illegal FSM transition {task.status.value} -> {target.value} for {task_id}"
                )
            if target in SYNTHETIC_FORBIDDEN_STATUSES:
                case = self.store.get_case(task.case_id)
                if (case and case.synthetic) or task.case_id.startswith("synthetic-"):
                    raise InvalidTransitionError(
                        f"synthetic case {task.case_id!r} cannot enter {target.value}"
                    )

            stamp = _iso(now or utc_now())
            new_pid = worker_pid if target == TaskStatus.RUNNING else (None if target in (
                TaskStatus.DONE, TaskStatus.TRIAGE, TaskStatus.FAILED, TaskStatus.BLOCKED, TaskStatus.ARCHIVED, TaskStatus.NEEDS_PIVOT
            ) else task.worker_pid)
            attempt = task.attempt + 1 if target == TaskStatus.RUNNING else task.attempt

            cur = self.store.conn.execute(
                """
                UPDATE tasks
                SET status = ?,
                    worker_pid = ?,
                    last_error = COALESCE(?, last_error),
                    attempt = ?,
                    last_heartbeat_at = CASE WHEN ? = 'running' THEN ? ELSE last_heartbeat_at END,
                    updated_at = ?
                WHERE task_id = ? AND status = ?
                """,
                (
                    target.value,
                    new_pid,
                    last_error,
                    attempt,
                    target.value,
                    stamp,
                    stamp,
                    task_id,
                    task.status.value,
                ),
            )
            if cur.rowcount != 1:
                raise InvalidTransitionError(f"concurrent modification on {task_id}")
            self.store.conn.execute(
                "INSERT INTO task_events (task_id, kind, payload, created_at) VALUES (?, ?, ?, ?)",
                (
                    task_id,
                    "transition",
                    json.dumps({"from": task.status.value, "to": target.value}),
                    stamp,
                ),
            )
        updated = self.store.get_task(task_id)
        assert updated is not None
        return updated


def recover_dead_workers(
    store: Store,
    *,
    is_pid_alive: Callable[[int], bool] = _default_pid_alive,
) -> list[str]:
    """Detect ``running`` tasks with dead worker PIDs and fail them atomically."""
    recovered: list[str] = []
    running = store.list_tasks(status=TaskStatus.RUNNING)
    fsm = StateMachine(store)
    for task in running:
        if task.worker_pid is None:
            continue
        if not is_pid_alive(task.worker_pid):
            fsm.transition(
                task.task_id,
                TaskStatus.FAILED,
                last_error=f"worker PID {task.worker_pid} died unexpectedly",
            )
            recovered.append(task.task_id)
    return recovered
