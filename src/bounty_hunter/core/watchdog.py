"""3-Layer Watchdog: action-loop detection, mechanical stagnation monitor, and typed error matrix."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from typing import Any, Optional

from bounty_hunter.core.models import ErrorKind, WatchdogAction, WatchdogEvent

_PERMANENT_POLICY_RE = re.compile(
    r"(scope refusal|out of scope|missing active[- ]testing grant|non[- ]paying|403 forbidden|denied by scope)",
    re.I,
)
_PERMANENT_ENV_RE = re.compile(
    r"(missing build toolchain|binary not found|sandbox isolation|command not found|no such binary)",
    re.I,
)
_TRANSIENT_RE = re.compile(
    r"(rate limit|too many requests|timed out|timeout|connection reset|temporarily unavailable|50[234])",
    re.I,
)


def classify_error(*, status_code: Optional[int] = None, message: str = "") -> ErrorKind:
    """Classify an error into transient (retryable) vs permanent policy/env (0 retries)."""
    if status_code == 403 or _PERMANENT_POLICY_RE.search(message):
        return ErrorKind.PERMANENT_POLICY
    if _PERMANENT_ENV_RE.search(message):
        return ErrorKind.PERMANENT_ENV
    if status_code in (429, 500, 502, 503, 504) or _TRANSIENT_RE.search(message):
        return ErrorKind.TRANSIENT
    return ErrorKind.FATAL


def action_fingerprint(tool: str, args: Any, output_prefix: str = "") -> str:
    canonical_args = json.dumps(args, sort_keys=True, separators=(",", ":"), default=str)
    norm_out = " ".join(str(output_prefix)[:160].split())
    payload = f"{tool}\x1f{canonical_args}\x1f{norm_out}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


class Watchdog:
    """Real-time event interceptor enforcing loop, stagnation, and error policies."""

    def __init__(
        self,
        *,
        warn_repeats: int = 2,
        kill_repeats: int = 3,
        max_idle_turns: int = 12,
        transient_max_retries: int = 3,
        permanent_max_retries: int = 0,
        backoff_base_seconds: float = 2.0,
    ) -> None:
        self.warn_repeats = warn_repeats
        self.kill_repeats = kill_repeats
        self.max_idle_turns = max_idle_turns
        self.transient_max_retries = transient_max_retries
        self.permanent_max_retries = permanent_max_retries
        self.backoff_base_seconds = backoff_base_seconds

        self._loop_counts: dict[tuple[str, str], int] = defaultdict(int)
        self._idle_turns: dict[str, int] = defaultdict(int)
        self._transient_retries: dict[str, int] = defaultdict(int)

    def idle_turns(self, branch_id: str) -> int:
        return self._idle_turns.get(branch_id, 0)

    def reset_branch(self, branch_id: str) -> None:
        self._idle_turns.pop(branch_id, None)
        self._transient_retries.pop(branch_id, None)
        for key in [k for k in self._loop_counts if k[0] == branch_id]:
            self._loop_counts.pop(key, None)

    def record_action(
        self,
        task_id: str,
        branch_id: str,
        tool: str,
        args: Any,
        output_prefix: str = "",
        *,
        has_progress: bool = False,
        elapsed_seconds: float = 0.0,
        allocated_seconds: Optional[float] = None,
        advance_idle: bool = True,
    ) -> WatchdogEvent:
        if allocated_seconds is not None and elapsed_seconds > allocated_seconds:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"tier time budget exhausted ({elapsed_seconds:.1f}s > {allocated_seconds:.1f}s)",
                idle_turns=self._idle_turns[branch_id],
            )

        fp = action_fingerprint(tool, args, output_prefix)
        self._loop_counts[(branch_id, fp)] += 1
        repeats = self._loop_counts[(branch_id, fp)]

        if advance_idle:
            if has_progress:
                self._idle_turns[branch_id] = 0
            else:
                self._idle_turns[branch_id] += 1
        idle = self._idle_turns[branch_id]

        if repeats >= self.kill_repeats:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"action loop detected ({repeats} identical repeats of {tool})",
                fingerprint=fp,
                repeat_count=repeats,
                idle_turns=idle,
            )

        if advance_idle and idle >= self.max_idle_turns:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"mechanical stagnation: {idle} idle turns without state delta",
                fingerprint=fp,
                repeat_count=repeats,
                idle_turns=idle,
            )

        if repeats >= self.warn_repeats:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.WARN,
                reason=f"repeated identical action ({repeats}/{self.kill_repeats} for {tool})",
                fingerprint=fp,
                repeat_count=repeats,
                idle_turns=idle,
            )

        return WatchdogEvent(
            task_id=task_id,
            branch_id=branch_id,
            layer=2,
            action=WatchdogAction.ALLOW,
            reason="ok",
            fingerprint=fp,
            repeat_count=repeats,
            idle_turns=idle,
        )

    def record_turn(
        self,
        task_id: str,
        branch_id: str,
        *,
        has_progress: bool = False,
        elapsed_seconds: float = 0.0,
        allocated_seconds: Optional[float] = None,
    ) -> WatchdogEvent:
        """Advance the mechanical stagnation counter once per model turn."""
        if allocated_seconds is not None and elapsed_seconds > allocated_seconds:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"tier time budget exhausted ({elapsed_seconds:.1f}s > {allocated_seconds:.1f}s)",
                idle_turns=self._idle_turns[branch_id],
            )
        if has_progress:
            self._idle_turns[branch_id] = 0
        else:
            self._idle_turns[branch_id] += 1
        idle = self._idle_turns[branch_id]
        if idle >= self.max_idle_turns:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"mechanical stagnation: {idle} idle turns without state delta",
                idle_turns=idle,
            )
        return WatchdogEvent(
            task_id=task_id,
            branch_id=branch_id,
            layer=2,
            action=WatchdogAction.ALLOW,
            reason="ok",
            idle_turns=idle,
        )

    def record_error(
        self,
        task_id: str,
        branch_id: str,
        *,
        status_code: Optional[int] = None,
        message: str = "",
    ) -> WatchdogEvent:
        kind = classify_error(status_code=status_code, message=message)
        if kind in (ErrorKind.PERMANENT_POLICY, ErrorKind.PERMANENT_ENV, ErrorKind.FATAL):
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=3,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"permanent error ({kind.value}): {message or status_code}",
                error_kind=kind,
            )

        self._transient_retries[branch_id] += 1
        attempt = self._transient_retries[branch_id]
        if attempt > self.transient_max_retries:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=3,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"transient retry budget exhausted ({attempt - 1}/{self.transient_max_retries})",
                error_kind=kind,
            )
        delay = self.backoff_base_seconds * (2 ** (attempt - 1))
        return WatchdogEvent(
            task_id=task_id,
            branch_id=branch_id,
            layer=3,
            action=WatchdogAction.BACKOFF,
            reason=f"transient error retry {attempt}/{self.transient_max_retries} (backoff {delay:.1f}s)",
            error_kind=kind,
        )
