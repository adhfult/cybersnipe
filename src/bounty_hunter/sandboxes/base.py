"""Abstract sandbox interfaces and typed runtime contracts."""

from __future__ import annotations

import abc
import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional


@dataclass(frozen=True)
class ResourceLimits:
    """Memory, PID, CPU, and wall-clock bounds enforced around sandbox execution."""

    memory_mb: int = 1024
    swap_mb: int = 0
    pids_limit: int = 256
    cpu_seconds: Optional[int] = None
    timeout_seconds: int = 120
    use_systemd_scope: bool = True
    use_prlimit: bool = True


@dataclass(frozen=True)
class SandboxSpec:
    """Declarative specification for constructing an isolated execution sandbox."""

    task_id: str
    profile_name: str = "source_python"
    workspace: Optional[Path] = None
    case_dir: Optional[Path] = None
    review_dir: Optional[Path] = None
    helpers_dir: Optional[Path] = None
    toolchains_dir: Optional[Path] = None
    proxy_socket: Optional[Path] = None
    workspace_mode: Optional[str] = None
    allow_proxy: Optional[bool] = None
    toolchains: tuple[str, ...] = ()
    arch: str = ""
    env_overrides: Mapping[str, str] = field(default_factory=dict)
    resource_limits: ResourceLimits = field(default_factory=ResourceLimits)
    persistent: bool = False
    state_root: Optional[Path] = None
    protected_paths: Optional[tuple[Path, ...]] = None
    container_image: str = ""


@dataclass(frozen=True)
class PreflightResult:
    """Outcome of a live isolation verification inside the sandbox."""

    ok: bool
    netns: str = ""
    details: str = ""
    violations: tuple[str, ...] = ()


@dataclass(frozen=True)
class CommandResult:
    """Result of executing a single command inside an isolated sandbox."""

    returncode: int
    output: str
    timed_out: bool = False
    duration_ms: float = 0.0
    truncated: bool = False


class ExecutionSandbox(abc.ABC):
    """Fail-closed execution sandbox interface. Never fall back to host execution."""

    @property
    @abc.abstractmethod
    def spec(self) -> SandboxSpec:
        raise NotImplementedError

    @property
    @abc.abstractmethod
    def is_isolated(self) -> bool:
        raise NotImplementedError

    @abc.abstractmethod
    def preflight(self) -> PreflightResult:
        raise NotImplementedError

    @abc.abstractmethod
    def execute(
        self,
        command: str,
        *,
        cwd: Optional[str] = None,
        timeout: Optional[int] = None,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        raise NotImplementedError

    async def aexecute(
        self,
        command: str,
        *,
        cwd: Optional[str] = None,
        timeout: Optional[int] = None,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        """Async wrapper around :meth:`execute`."""
        return await asyncio.to_thread(
            self.execute,
            command,
            cwd=cwd,
            timeout=timeout,
            stdin_data=stdin_data,
        )

    @abc.abstractmethod
    def cleanup(self) -> None:
        raise NotImplementedError

    def __enter__(self) -> "ExecutionSandbox":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.cleanup()
