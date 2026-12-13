"""Declarative GenericCLIHarness supporting Goose, Aider, Cline, Pi, Crush, and llama.cpp scripts."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.models import WatchdogAction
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
from bounty_hunter.harnesses.mcp_server import mcp_stdio_descriptor


class GenericCLIHarness(AgentHarness):
    """Safe argv-only (never ``shell=True``) runner for open/local CLI agent tools."""

    def __init__(
        self,
        *,
        command: str = "goose",
        args_template: Sequence[str] = ("run", "--no-session", "--prompt", "{prompt}"),
        env_overrides: Optional[Mapping[str, str]] = None,
        watchdog: Optional[Watchdog] = None,
        budget_scaler: Optional[BudgetScaler] = None,
    ) -> None:
        self.command = validate_safe_executable(command)
        self.args_template = tuple(str(a) for a in args_template)
        self.env_overrides = dict(env_overrides or {})
        self._watchdog = watchdog
        self._budget_scaler = budget_scaler

    @property
    def name(self) -> str:
        return "generic_cli"

    def write_mcp_config(self, req: WorkerRequest, config_dir: Path) -> Path:
        """Write scoped MCP JSON config so the external CLI connects only to our MCPServer."""
        profile = req.profile_name or role_to_default_profile(req.role)
        cfg_dir = Path(config_dir)
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_path = cfg_dir / f".generic-mcp-{req.task_id}.json"
        payload = {
            "mcpServers": {
                "bounty_scoped_mcp": mcp_stdio_descriptor(
                    req.case_dir,
                    profile=profile,
                    proxy_socket=req.metadata.get("proxy_socket"),
                )
            }
        }
        cfg_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return cfg_path

    def build_argv(self, req: WorkerRequest, *, mcp_config: Path) -> list[str]:
        """Expand argv placeholders safely on individual tokens (never via shell interpolation)."""
        exe = shutil.which(self.command)
        if not exe:
            raise FileNotFoundError(f"CLI harness executable {self.command!r} not found")
        case_dir = str(Path(req.case_dir).resolve())
        mapping = {
            "prompt": req.prompt,
            "case_dir": case_dir,
            "case_id": req.case_id,
            "task_id": req.task_id,
            "role": req.role.value if hasattr(req.role, "value") else str(req.role),
            "mcp_config": str(mcp_config),
        }
        argv = [exe]
        for token in self.args_template:
            if "\x00" in token:
                raise ValueError("NUL byte in argv template")
            argv.append(token.format(**mapping))
        return argv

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
        mcp_cfg = self.write_mcp_config(req, case_dir)
        try:
            argv = self.build_argv(req, mcp_config=mcp_cfg)
        except (FileNotFoundError, ValueError, KeyError) as exc:
            mcp_cfg.unlink(missing_ok=True)
            return WorkerOutcome(status="error", summary=str(exc), error=str(exc))

        env = os.environ.copy()
        env["BOUNTY_MCP_CONFIG"] = str(mcp_cfg)
        env["BOUNTY_CASE_DIR"] = str(case_dir)
        for k, v in self.env_overrides.items():
            env[str(k)] = str(v)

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
        lines: list[str] = []
        turns = 0
        eff_timeout = float(req.timeout_seconds or bridge.budget.allocated_seconds)
        try:
            if proc.stdout is not None:
                async for raw in iter_process_lines(proc, timeout_seconds=eff_timeout):
                    line = raw.strip()
                    if not line:
                        continue
                    lines.append(line)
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
                summary="GenericCLI harness timed out",
                final_tier=bridge.budget.tier,
                turns_used=turns,
                watchdog_events=list(bridge.watchdog_events),
                error="timeout",
            )
        finally:
            try:
                mcp_cfg.unlink(missing_ok=True)
            except OSError:
                pass

        summary = lines[-1] if lines else f"{self.command} exited with code {rc}"
        return WorkerOutcome(
            status="completed" if rc == 0 else "error",
            summary=summary,
            final_tier=bridge.budget.tier,
            turns_used=turns,
            watchdog_events=list(bridge.watchdog_events),
            error=None if rc == 0 else summary,
        )
