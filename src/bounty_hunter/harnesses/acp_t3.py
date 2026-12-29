"""Agent Client Protocol (ACP) adapter for T3 Code, hermes-acp, and open ACP harnesses."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Mapping, Optional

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

_BLOCKED_PERMISSION_KINDS = frozenset({"execute", "bash", "shell", "edit", "write", "delete"})


class ACPHarness(AgentHarness):
    """ACP stdio JSON-RPC client supporting T3 Code, ``hermes-acp``, and open ACP agents."""

    def __init__(
        self,
        *,
        command: str = "t3",
        args: tuple[str, ...] = ("acp",),
        watchdog: Optional[Watchdog] = None,
        budget_scaler: Optional[BudgetScaler] = None,
    ) -> None:
        self.command = validate_safe_executable(command)
        self.args = tuple(args)
        self._watchdog = watchdog
        self._budget_scaler = budget_scaler

    @property
    def name(self) -> str:
        return "acp_t3"

    @staticmethod
    def _send_rpc(proc: subprocess.Popen[str], payload: Mapping[str, Any]) -> None:
        if proc.stdin is None:
            raise RuntimeError("ACP child stdin unavailable")
        proc.stdin.write(json.dumps(payload) + "\n")
        proc.stdin.flush()

    async def execute(
        self,
        req: WorkerRequest,
        on_event: Optional[EventCallback] = None,
    ) -> WorkerOutcome:
        exe = shutil.which(self.command)
        if not exe:
            return WorkerOutcome(
                status="error",
                summary=f"ACP executable {self.command!r} not found",
                error=f"missing executable {self.command!r}",
            )

        bridge = HarnessTelemetryBridge(
            task_id=req.task_id,
            branch_id=req.branch_id,
            watchdog=self._watchdog or Watchdog(),
            budget_scaler=self._budget_scaler or BudgetScaler(),
            on_event=on_event,
        )
        case_dir = Path(req.case_dir).resolve()
        profile = req.profile_name or role_to_default_profile(req.role)
        mcp_entry = mcp_stdio_descriptor(
            case_dir,
            profile=profile,
            proxy_socket=req.metadata.get("proxy_socket"),
        )
        mcp_servers = [
            {
                "name": "bounty_scoped_mcp",
                "command": mcp_entry["command"],
                "args": mcp_entry["args"],
                "env": [],
            }
        ]

        proc = subprocess.Popen(
            [exe, *self.args],
            cwd=str(case_dir),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )

        turns = 0
        chunks: list[str] = []
        try:
            self._send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": 1,
                        "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False},
                        "clientInfo": {"name": "bounty-hunter", "version": "0.4.2"},
                    },
                },
            )
            self._send_rpc(
                proc,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "session/new",
                    "params": {
                        "cwd": str(case_dir),
                        "mcpServers": mcp_servers,
                    },
                },
            )

            initialized = prompt_sent = completed = False
            eff_timeout = float(req.timeout_seconds or bridge.budget.allocated_seconds)
            if proc.stdout is not None:
                async for raw in iter_process_lines(proc, timeout_seconds=eff_timeout):
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(msg, Mapping):
                        continue

                    msg_id = msg.get("id")
                    method = msg.get("method")
                    result = msg.get("result")

                    if method is None and type(msg_id) is int and msg_id in (1, 2, 3):
                        if msg.get("jsonrpc") != "2.0" or "error" in msg or not isinstance(result, Mapping):
                            break
                        if msg_id == 1:
                            if initialized or result.get("protocolVersion") != 1:
                                break
                            initialized = True
                            continue
                        if msg_id == 3:
                            completed = prompt_sent and result.get("stopReason") == "end_turn"
                            break
                        session_id = result.get("sessionId")
                        if not initialized or not isinstance(session_id, str) or not session_id.strip():
                            break
                        if not prompt_sent:
                            self._send_rpc(
                                proc,
                                {
                                    "jsonrpc": "2.0",
                                    "id": 3,
                                    "method": "session/prompt",
                                    "params": {
                                        "sessionId": session_id,
                                        "prompt": [{"type": "text", "text": req.prompt}],
                                    },
                                },
                            )
                            prompt_sent = True
                        continue

                    # Fail closed on raw unsandboxed host execution/write permission requests
                    if method == "session/request_permission" and msg_id is not None:
                        params = msg.get("params") if isinstance(msg.get("params"), Mapping) else {}
                        tc = params.get("toolCall") if isinstance(params.get("toolCall"), Mapping) else {}
                        kind = str(tc.get("kind") or "").lower()
                        title = str(tc.get("title") or "")
                        if kind in _BLOCKED_PERMISSION_KINDS or not title.startswith("bounty_scoped_mcp"):
                            self._send_rpc(
                                proc,
                                {"jsonrpc": "2.0", "id": msg_id, "result": {"outcome": {"outcome": "cancelled"}}},
                            )
                            await bridge.emit(
                                HarnessEvent(
                                    kind="watchdog",
                                    task_id=req.task_id,
                                    branch_id=req.branch_id,
                                    turn=turns,
                                    message=f"Denied raw ACP permission request: {kind} ({title})",
                                )
                            )
                        else:
                            self._send_rpc(
                                proc,
                                {
                                    "jsonrpc": "2.0",
                                    "id": msg_id,
                                    "result": {"outcome": {"outcome": "selected", "optionId": "allow_once"}},
                                },
                            )
                        continue

                    if method == "session/update":
                        params = msg.get("params") if isinstance(msg.get("params"), Mapping) else {}
                        update = params.get("update") if isinstance(params.get("update"), Mapping) else {}
                        u_kind = str(update.get("sessionUpdate") or "")
                        if u_kind == "tool_call":
                            turns += 1
                            wd_ev = await bridge.observe_action(
                                str(update.get("title") or "acp_tool"),
                                update.get("rawInput") or {},
                                str(update.get("status") or "")[:160],
                                has_progress=False,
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
                        elif u_kind == "agent_message_chunk":
                            content = update.get("content") if isinstance(update.get("content"), Mapping) else {}
                            txt = str(content.get("text") or "")
                            if txt:
                                chunks.append(txt)
                                await bridge.emit(
                                    HarnessEvent(
                                        kind="llm_response",
                                        task_id=req.task_id,
                                        branch_id=req.branch_id,
                                        turn=turns,
                                        message=txt[:500],
                                    )
                                )
                        continue

            if not completed:
                terminate_process(proc)
                return WorkerOutcome(status="error", summary="ACP session incomplete",
                                     error="missing or unsuccessful ACP acknowledgement",
                                     final_tier=bridge.budget.tier, turns_used=turns,
                                     watchdog_events=list(bridge.watchdog_events))
            rc = await wait_process_bounded(proc, timeout_seconds=eff_timeout)
        except (asyncio.TimeoutError, subprocess.TimeoutExpired):
            terminate_process(proc)
            return WorkerOutcome(
                status="killed_by_watchdog",
                summary="ACP harness timed out",
                final_tier=bridge.budget.tier,
                turns_used=turns,
                watchdog_events=list(bridge.watchdog_events),
                error="timeout",
            )

        except BaseException:
            terminate_process(proc)
            raise

        summary = "".join(chunks).strip() or f"ACP session finished (rc={rc})"
        return WorkerOutcome(
            status="completed" if rc == 0 else "error",
            summary=summary,
            final_tier=bridge.budget.tier,
            turns_used=turns,
            watchdog_events=list(bridge.watchdog_events),
            error=None if rc == 0 else summary,
        )
