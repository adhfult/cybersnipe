"""OpenCode CLI/SDK adapter attaching Scoped MCPServer and streaming JSONL into Watchdog."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.models import WatchdogAction
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.harnesses.base import (
    AgentHarness,
    write_private_config,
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
from bounty_hunter.harnesses.mcp_server import mcp_stdio_descriptor


class OpenCodeHarness(AgentHarness):
    """OpenCode adapter confined to our scoped MCPServer + ExecutionSandbox boundary."""

    def __init__(
        self,
        *,
        command: str = "opencode",
        args: tuple[str, ...] = ("run", "--format", "json"),
        watchdog: Optional[Watchdog] = None,
        budget_scaler: Optional[BudgetScaler] = None,
    ) -> None:
        self.command = validate_safe_executable(command)
        self.args = tuple(args)
        self._watchdog = watchdog
        self._budget_scaler = budget_scaler

    @property
    def name(self) -> str:
        return "opencode"

    def prepare_run(self, req: WorkerRequest, config_dir: Path) -> tuple[list[str], Path]:
        """Write scoped MCP config denying raw host bash and build safe ``shell=False`` argv."""
        exe = shutil.which(self.command)
        if not exe:
            raise FileNotFoundError(f"opencode executable {self.command!r} not found")
        profile = req.profile_name or role_to_default_profile(req.role)
        proxy_sock = req.metadata.get("proxy_socket")
        mcp_cfg = {
            "$schema": "https://opencode.ai/config.json",
            "permission": {"bash": "deny", "edit": "deny", "webfetch": "deny"},
            "mcp": {
                "bounty_scoped_mcp": {
                    "type": "local",
                    "enabled": True,
                    **mcp_stdio_descriptor(req.case_dir, profile=profile, proxy_socket=proxy_sock),
                }
            },
        }
        cfg_path = write_private_config(config_dir, ".opencode-mcp-", mcp_cfg)
        argv = [exe, *self.args, req.prompt]
        return argv, cfg_path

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
        case_dir = Path(req.case_dir).resolve()
        try:
            argv, cfg_path = self.prepare_run(req, case_dir)
        except (FileNotFoundError, ValueError) as exc:
            return WorkerOutcome(status="error", summary=str(exc), error=str(exc))

        try:
            env = os.environ.copy()
            env["OPENCODE_CONFIG"] = str(cfg_path)
            proc = subprocess.Popen(
                argv,
                cwd=str(case_dir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
            )

        except BaseException:
            cfg_path.unlink(missing_ok=True)
            raise
        turns = 0
        last_text = ""
        eff_timeout = float(req.timeout_seconds or bridge.budget.allocated_seconds)
        try:
            if proc.stdout is not None:
                async for raw in iter_process_lines(proc, timeout_seconds=eff_timeout):
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        event = json.loads(line)
                    except ValueError:
                        last_text = line
                        continue
                    if not isinstance(event, Mapping):
                        continue
                    etype = str(event.get("type") or "")
                    part = event.get("part") if isinstance(event.get("part"), Mapping) else {}

                    if etype == "tool_use":
                        turns += 1
                        tool_name = str(part.get("tool") or event.get("tool") or "unknown")
                        tool_in = part.get("input") or event.get("input") or {}
                        tool_out = str(part.get("output") or event.get("output") or "")[:160]
                        progress = tool_name in ("checklist_update", "scope_fetch", "fix_verify")
                        wd_ev = await bridge.observe_action(
                            tool_name,
                            tool_in,
                            tool_out,
                            has_progress=progress,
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
                    elif etype == "error":
                        msg = str(event.get("error") or part.get("text") or "opencode error")
                        wd_ev = await bridge.observe_error(message=msg, turn=turns)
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
                    elif etype == "text":
                        last_text = str(part.get("text") or event.get("text") or last_text)
                        await bridge.emit(
                            HarnessEvent(
                                kind="llm_response",
                                task_id=req.task_id,
                                branch_id=req.branch_id,
                                turn=turns,
                                message=last_text[:500],
                            )
                        )
            rc = await wait_process_bounded(proc, timeout_seconds=eff_timeout)
        except (asyncio.TimeoutError, subprocess.TimeoutExpired):
            terminate_process(proc)
            return WorkerOutcome(
                status="killed_by_watchdog",
                summary="OpenCode timed out",
                final_tier=bridge.budget.tier,
                turns_used=turns,
                watchdog_events=list(bridge.watchdog_events),
                error="timeout",
            )
        except BaseException:
            terminate_process(proc)
            raise
        finally:
            cfg_path.unlink(missing_ok=True)

        return WorkerOutcome(
            status="completed" if rc == 0 else "error",
            summary=last_text or f"opencode exited with code {rc}",
            final_tier=bridge.budget.tier,
            turns_used=turns,
            watchdog_events=list(bridge.watchdog_events),
            error=None if rc == 0 else (last_text or f"exit {rc}"),
        )
