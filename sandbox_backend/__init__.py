"""Compatibility shim for Hermes ``bwrap-sandbox`` plugin and legacy imports.

Delegates the entire Bubblewrap sandbox engine to ``bounty_hunter.sandboxes.bwrap``.
Subclasses Hermes ``TerminalEnvironmentProvider`` / ``BaseEnvironment`` when Hermes is
installed, and falls back seamlessly to standalone ABC stubs when Hermes is absent.
"""

from __future__ import annotations

import os
import subprocess  # noqa: F401 — re-exported for mock.patch.object(sb.subprocess, ...)
import sys
from pathlib import Path
from typing import Any


def _ensure_src_on_path() -> None:
    try:
        import bounty_hunter.sandboxes.bwrap  # noqa: F401
        return
    except ImportError:
        pass
    candidates: list[Path] = []
    ws_env = os.environ.get("BOUNTY_WORKSPACE")
    if ws_env:
        candidates.append(Path(ws_env) / "src")
    here = Path(__file__).resolve()
    candidates.append(here.parents[1] / "src")
    candidates.append(Path.home() / "bounty-workspace" / "src")
    for cand in candidates:
        if (cand / "bounty_hunter" / "sandboxes" / "bwrap.py").is_file():
            text = str(cand)
            if text not in sys.path:
                sys.path.insert(0, text)
            return


_ensure_src_on_path()

from bounty_hunter.sandboxes import bwrap as _bwrap  # noqa: E402
from bounty_hunter.sandboxes.bwrap import (  # noqa: E402, F401
    BACKEND_NAME,
    DEFAULT_BWRAP,
    DEFAULT_HELPERS_HOST,
    DEFAULT_TOOLCHAINS_HOST,
    ETC_ALLOWLIST,
    HELPERS_SETTING,
    KANBAN_WORKSPACE_ENV,
    PROXY_SOCKET_ENV,
    PROXY_SOCKET_SETTING,
    RUBY_GEM_HOME,
    RUBY_LIB,
    RUBY_VERSION_DIR,
    SANDBOX_HELPERS,
    SANDBOX_HOME,
    SANDBOX_PATH,
    SANDBOX_PROXY_DIR,
    SANDBOX_PROXY_SOCKET,
    SANDBOX_TMP,
    SANDBOX_TOOLCHAINS,
    SANDBOX_WORKSPACE,
    USR_MERGE_LINKS,
    WORKSPACE_BOUND,
    WORKSPACE_EPHEMERAL,
    WORKSPACE_ROOT_SETTING,
    WORKSPACE_SETTING,
    WORKSPACE_SOURCE_ENV,
    WORKSPACE_SOURCES,
    SandboxError,
    SandboxIsolationError,
    SandboxPolicyError,
    SandboxUnavailableError,
    _TASK_ID_RE,
    _claim_tmp,
    _host_env,
    _live_environments_for,
    _live_holders,
    _netns_identity,
    _per_case_proxy_socket,
    _register_tmp,
    _release_tmp,
    _safe_dir_name,
    _unregister_tmp,
    build_bwrap_argv,
    check_bind_source,
    default_protected_paths,
    default_state_root,
)

try:
    from agent.terminal_env_provider import TerminalEnvironmentProvider
    from tools.environments.base import BaseEnvironment, env_uses_host_filesystem
    HERMES_AVAILABLE = True
except ImportError:
    TerminalEnvironmentProvider = _bwrap.StandaloneTerminalEnvironmentProvider
    BaseEnvironment = _bwrap.StandaloneBaseEnvironment
    env_uses_host_filesystem = _bwrap.env_uses_host_filesystem
    HERMES_AVAILABLE = False


class BubblewrapEnvironment(_bwrap._BubblewrapMixin, BaseEnvironment):
    """Bubblewrap environment bound to Hermes BaseEnvironment or standalone stub."""

    def _build_bwrap_argv(self, *args: Any, **kwargs: Any) -> list[str]:
        return build_bwrap_argv(*args, **kwargs)


class BubblewrapProvider(_bwrap._BubblewrapProviderMixin, TerminalEnvironmentProvider):
    """Bubblewrap provider bound to Hermes TerminalEnvironmentProvider or standalone stub."""

    _environment_cls = BubblewrapEnvironment


def register(ctx: Any) -> None:
    """Plugin entry point (inert until the owner installs this as a Hermes plugin)."""
    ctx.register_terminal_environment_provider(BubblewrapProvider.registered(ctx))


__all__ = [
    "BubblewrapProvider",
    "BubblewrapEnvironment",
    "TerminalEnvironmentProvider",
    "BaseEnvironment",
    "env_uses_host_filesystem",
    "HERMES_AVAILABLE",
    "SandboxError",
    "SandboxUnavailableError",
    "SandboxPolicyError",
    "SandboxIsolationError",
    "build_bwrap_argv",
    "check_bind_source",
    "default_protected_paths",
    "default_state_root",
    "register",
    "DEFAULT_BWRAP",
    "WORKSPACE_SETTING",
]
