"""Thin Hermes plugin wrapper registering ``bounty_hunter.sandboxes.bwrap``."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any


def _ensure_src_on_path() -> None:
    try:
        import bounty_hunter.sandboxes.bwrap  # noqa: F401
        return
    except ImportError:
        pass
    here = Path(__file__).resolve()
    candidates = [
        Path(os.environ["BOUNTY_WORKSPACE"]) / "src" if os.environ.get("BOUNTY_WORKSPACE") else None,
        here.parents[2] / "src",
    ]
    for cand in candidates:
        if cand is not None and (cand / "bounty_hunter" / "sandboxes" / "bwrap.py").is_file():
            sys.path.insert(0, str(cand))
            return


_ensure_src_on_path()

from bounty_hunter.sandboxes import bwrap as _bwrap  # noqa: E402

try:
    from agent.terminal_env_provider import TerminalEnvironmentProvider
    from tools.environments.base import BaseEnvironment

    HERMES_AVAILABLE = True
except ImportError:
    TerminalEnvironmentProvider = _bwrap.StandaloneTerminalEnvironmentProvider
    BaseEnvironment = _bwrap.StandaloneBaseEnvironment
    HERMES_AVAILABLE = False


class BubblewrapEnvironment(_bwrap._BubblewrapMixin, BaseEnvironment):
    """Bubblewrap environment bound to Hermes BaseEnvironment or standalone fallback."""


class BubblewrapProvider(_bwrap._BubblewrapProviderMixin, TerminalEnvironmentProvider):
    """Bubblewrap provider bound to Hermes TerminalEnvironmentProvider or standalone fallback."""

    _environment_cls = BubblewrapEnvironment


def register(ctx: Any) -> None:
    """Register the fail-closed Bubblewrap terminal provider with Hermes."""
    ctx.register_terminal_environment_provider(BubblewrapProvider.registered(ctx))


__all__ = [
    "BubblewrapEnvironment",
    "BubblewrapProvider",
    "HERMES_AVAILABLE",
    "register",
]
