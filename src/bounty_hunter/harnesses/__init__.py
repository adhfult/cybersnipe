"""Open, indie, and Hermes-first agent harness registry and factory."""

from __future__ import annotations

from typing import Any, Mapping, Optional

from bounty_hunter.harnesses.acp_t3 import ACPHarness
from bounty_hunter.harnesses.base import (
    AgentHarness,
    EventCallback,
    HarnessEvent,
    HarnessTelemetryBridge,
    WorkerOutcome,
    WorkerRequest,
    role_to_default_profile,
)
from bounty_hunter.harnesses.generic_cli import GenericCLIHarness
from bounty_hunter.harnesses.hermes import HermesHarness, role_to_hermes_profile
from bounty_hunter.harnesses.mcp_server import MCPServer, mcp_stdio_descriptor
from bounty_hunter.harnesses.native import NATIVE_TOOLS, NativeHarness
from bounty_hunter.harnesses.opencode import OpenCodeHarness

HARNESS_REGISTRY: dict[str, type[AgentHarness]] = {
    "native": NativeHarness,
    "hermes": HermesHarness,
    "opencode": OpenCodeHarness,
    "acp_t3": ACPHarness,
    "generic_cli": GenericCLIHarness,
}

_DISALLOWED_PROPRIETARY = frozenset({"claude", "claude_code", "claude-code", "codex", "openai_codex", "openai-codex"})


def create_harness(
    name: str = "native",
    config: Optional[Mapping[str, Any]] = None,
    **kwargs: Any,
) -> AgentHarness:
    """Instantiate a registered open/indie/Hermes harness. Refuses proprietary Big-Tech CLI lock-in."""
    key = str(name or "native").strip().lower()
    if key in _DISALLOWED_PROPRIETARY:
        raise ValueError(
            f"Harness {name!r} is disallowed: only open, indie, local, or Hermes-first harnesses are supported"
        )
    if key not in HARNESS_REGISTRY:
        raise ValueError(f"Unknown harness {name!r}; available: {sorted(HARNESS_REGISTRY)}")

    cfg = dict(config or {})
    cfg.update(kwargs)

    if key == "native":
        return NativeHarness(
            router=cfg.get("router"),
            sandbox_factory=cfg.get("sandbox_factory"),
            watchdog=cfg.get("watchdog"),
            budget_scaler=cfg.get("budget_scaler"),
            context_pruning_on_pivot=bool(cfg.get("context_pruning_on_pivot", True)),
            max_turns_per_branch=cfg.get("max_turns_per_branch"),
        )
    if key == "hermes":
        return HermesHarness(
            hermes_bin=cfg.get("hermes_bin"),
            agent_dir_env=str(cfg.get("agent_dir_env") or "HERMES_AGENT_DIR"),
            backend=str(cfg.get("backend") or "bwrap_sandbox"),
            watchdog=cfg.get("watchdog"),
            budget_scaler=cfg.get("budget_scaler"),
        )
    if key == "opencode":
        return OpenCodeHarness(
            command=str(cfg.get("command") or "opencode"),
            args=tuple(cfg.get("args") or ("run", "--format", "json")),
            watchdog=cfg.get("watchdog"),
            budget_scaler=cfg.get("budget_scaler"),
        )
    if key == "acp_t3":
        return ACPHarness(
            command=str(cfg.get("command") or "t3"),
            args=tuple(cfg.get("args") or ("acp",)),
            watchdog=cfg.get("watchdog"),
            budget_scaler=cfg.get("budget_scaler"),
        )
    return GenericCLIHarness(
        command=str(cfg.get("command") or "goose"),
        args_template=tuple(cfg.get("args") or cfg.get("args_template") or ("run", "--no-session", "--prompt", "{prompt}")),
        env_overrides=cfg.get("env_overrides"),
        watchdog=cfg.get("watchdog"),
        budget_scaler=cfg.get("budget_scaler"),
    )


__all__ = [
    "ACPHarness",
    "AgentHarness",
    "EventCallback",
    "GenericCLIHarness",
    "HARNESS_REGISTRY",
    "HarnessEvent",
    "HarnessTelemetryBridge",
    "HermesHarness",
    "MCPServer",
    "NATIVE_TOOLS",
    "NativeHarness",
    "OpenCodeHarness",
    "WorkerOutcome",
    "WorkerRequest",
    "create_harness",
    "mcp_stdio_descriptor",
    "role_to_default_profile",
    "role_to_hermes_profile",
]
