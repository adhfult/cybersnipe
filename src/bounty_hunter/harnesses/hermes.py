"""First-class Hermes Agent CLI/profile adapter preserving full backward compatibility."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.models import Role, WatchdogAction
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.harnesses.base import (
    AgentHarness,
    EventCallback,
    HarnessEvent,
    HarnessTelemetryBridge,
    WorkerOutcome,
    WorkerRequest,
    iter_process_lines,
    role_to_default_profile,
    terminate_process,
    validate_safe_executable,
    wait_process_bounded,
)
from bounty_hunter.sandboxes.bwrap import KANBAN_WORKSPACE_ENV, PROXY_SOCKET_ENV

_ROLE_TO_HERMES_PROFILE: dict[str, str] = {
    "scout": "bounty-scout",
    "browser_worker": "bounty-scout",
    "lead_analyst": "bounty",
    "planner": "bounty",
    "researcher": "bounty-researcher",
    "fixer": "bounty",
    "report_writer": "bounty",
    "reviewer": "bounty-reviewer",
    "second_opinion": "bounty-reviewer",
    "submitter": "bounty-submitter",
}

_LEGACY_PROFILES = frozenset({"bounty-scout", "bounty", "bounty-researcher", "bounty-reviewer", "bounty-submitter"})


def role_to_hermes_profile(role: Role | str) -> str:
    """Map v3 role or legacy Hermes profile name to a canonical Hermes profile."""
    raw = role.value if isinstance(role, Role) else str(role).strip()
    if raw in _LEGACY_PROFILES:
        return raw
    return _ROLE_TO_HERMES_PROFILE.get(raw.lower(), "bounty")


class HermesHarness(AgentHarness):
    """Adapter executing Hermes Agent CLI profiles inside ``bwrap_sandbox``."""

    def __init__(
        self,
        *,
        hermes_bin: Optional[str] = None,
        agent_dir_env: str = "HERMES_AGENT_DIR",
        backend: str = "bwrap_sandbox",
        watchdog: Optional[Watchdog] = None,
        budget_scaler: Optional[BudgetScaler] = None,
        extra_args: tuple[str, ...] = (),
    ) -> None:
        self._hermes_bin = validate_safe_executable(hermes_bin) if hermes_bin else None
        self.agent_dir_env = agent_dir_env
        self.backend = backend
        self._watchdog = watchdog
        self._budget_scaler = budget_scaler
        self.extra_args = tuple(extra_args)

    @property
    def name(self) -> str:
        return "hermes"

    def _resolve_bin(self) -> str:
        if self._hermes_bin:
            return self._hermes_bin
        found = shutil.which("hermes")
        if not found:
            raise FileNotFoundError("hermes CLI binary not found on PATH")
        return found

    def build_command(
        self,
        req: WorkerRequest,
        *,
        proxy_socket: Optional[Path] = None,
    ) -> tuple[list[str], dict[str, str]]:
        """Build safe ``shell=False`` argv + environment preserving Hermes profile compatibility."""
        exe = self._resolve_bin()
        profile = role_to_hermes_profile(req.metadata.get("hermes_profile") or req.role)
        argv = [
            exe,
            "--profile",
            profile,
            "run",
            "--non-interactive",
            *self.extra_args,
            "--prompt",
            req.prompt,
        ]
        env = os.environ.copy()
        case_dir = str(Path(req.case_dir).resolve())
        env[KANBAN_WORKSPACE_ENV] = case_dir
        env["BOUNTY_SANDBOX_PROFILE"] = req.profile_name or role_to_default_profile(req.role)
        env["HERMES_TERMINAL_BACKEND"] = self.backend
        if proxy_socket is not None:
            env[PROXY_SOCKET_ENV] = str(proxy_socket)
            env["BOUNTY_SCOPE_PROXY_SOCKET"] = str(proxy_socket)
        if self.agent_dir_env in os.environ:
            env[self.agent_dir_env] = os.environ[self.agent_dir_env]
        return argv, env

    async def execute(
        self,
        req: WorkerRequest,
        on_event: Optional[EventCallback] = None,
    ) -> WorkerOutcome:
        bridge = HarnessTelemetryBridge(
            task_id=req.task_id,
            branch_id=req.branch_id,
            watchdog=self._watchdog or Watchdog(),
            budget_scaler=self._budget_scaler or BudgetScaler(),
            on_event=on_event,
        )
        try:
            argv, env = self.build_command(req)
        except (FileNotFoundError, ValueError) as exc:
            return WorkerOutcome(status="error", summary=str(exc), error=str(exc))

        proc = subprocess.Popen(
            argv,
            cwd=str(Path(req.case_dir).resolve()),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )

        lines: list[str] = []
        turns = 0
        eff_timeout = float(req.timeout_seconds or bridge.budget.allocated_seconds)
        try:
            if proc.stdout is not None:
                async for raw in iter_process_lines(proc, timeout_seconds=eff_timeout):
                    text = raw.strip()
                    if not text:
                        continue
                    lines.append(text)
                    turns += 1
                    try:
                        obj = json.loads(text)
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
                                message=text[:500],
                            )
                        )
            rc = await wait_process_bounded(proc, timeout_seconds=eff_timeout)
        except (asyncio.TimeoutError, subprocess.TimeoutExpired):
            terminate_process(proc)
            return WorkerOutcome(
                status="killed_by_watchdog",
                summary="Hermes process timed out",
                final_tier=bridge.budget.tier,
                turns_used=turns,
                watchdog_events=list(bridge.watchdog_events),
                error="timeout",
            )

        status = "completed" if rc == 0 else "error"
        summary = lines[-1] if lines else f"hermes exited with code {rc}"
        return WorkerOutcome(
            status=status,
            summary=summary,
            final_tier=bridge.budget.tier,
            turns_used=turns,
            watchdog_events=list(bridge.watchdog_events),
            error=None if rc == 0 else summary,
        )
